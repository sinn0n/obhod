use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::net_pin::connect_tcp_pinned;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;

const MAX_DNS_BODY: usize = 16 * 1024;
const CONN_WINDOW_INCREMENT: u32 = 0x7FFF_FFFF - 65_535;
const H2_IDLE_LIMIT: Duration = Duration::from_secs(18);
const H2_MAX_STREAM_ID: u32 = 1999;
const H2_MAX_IDLE_PER_KEY: usize = 2;

#[derive(Hash, PartialEq, Eq, Clone)]
struct PoolKey {
    host: String,
    port: u16,
    ip: IpAddr,
    pin_if_index: u32,
}

struct PooledH2Conn {
    tls: StreamOwned<ClientConnection, TcpStream>,
    next_stream_id: u32,
    last_used: Instant,
}

fn h2_pool() -> &'static Mutex<HashMap<PoolKey, Vec<PooledH2Conn>>> {
    static POOL: OnceLock<Mutex<HashMap<PoolKey, Vec<PooledH2Conn>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn key_gate(key: &PoolKey) -> Arc<Mutex<()>> {
    static GATES: OnceLock<Mutex<HashMap<PoolKey, Arc<Mutex<()>>>>> = OnceLock::new();
    let map_mutex = GATES.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut map) = map_mutex.lock() else {
        return Arc::new(Mutex::new(()));
    };
    map.entry(key.clone())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn take_pooled_conn(key: &PoolKey) -> Option<PooledH2Conn> {
    let mut guard = h2_pool().lock().ok()?;
    let list = guard.get_mut(key)?;
    while let Some(conn) = list.pop() {
        if conn.last_used.elapsed() < H2_IDLE_LIMIT && conn.next_stream_id <= H2_MAX_STREAM_ID {
            return Some(conn);
        }
    }
    None
}

fn put_pooled_conn(key: PoolKey, mut conn: PooledH2Conn) {
    if conn.next_stream_id > H2_MAX_STREAM_ID {
        return;
    }
    conn.last_used = Instant::now();
    if let Ok(mut guard) = h2_pool().lock() {
        let list = guard.entry(key).or_default();
        list.retain(|c| c.last_used.elapsed() < H2_IDLE_LIMIT);
        if list.len() < H2_MAX_IDLE_PER_KEY {
            list.push(conn);
        }
    }
}

fn h2_tls_config_for_ip(ip: IpAddr) -> Arc<ClientConfig> {
    static BASE: OnceLock<ClientConfig> = OnceLock::new();
    static PER_IP: OnceLock<Mutex<HashMap<IpAddr, Arc<ClientConfig>>>> = OnceLock::new();

    let base = BASE.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls ring protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        cfg
    });

    let make_for_ip = || {
        let mut cfg = base.clone();
        cfg.resumption = Resumption::in_memory_sessions(16);
        Arc::new(cfg)
    };

    let Ok(mut map) = PER_IP.get_or_init(|| Mutex::new(HashMap::new())).lock() else {
        return make_for_ip();
    };
    map.entry(ip).or_insert_with(make_for_ip).clone()
}

/// Performs an RFC 8484 DNS-over-HTTPS GET query over a pooled HTTP/2 (`h2`) connection
/// directly against `ip:port`, verifying the TLS certificate for `host` and optionally
/// pinning the socket via `IP_UNICAST_IF` (`pin_if_index`).
///
/// Reusing warm HTTP/2 connections (`stream_id = 1, 3, 5, ...`) avoids per-IP TCP SYN / TLS
/// handshake rate-limiting on Smart-DNS servers such as `dns.dns-ai.ru`.
pub fn query_doh_h2_ip(
    host: &str,
    port: u16,
    base_path: &str,
    ip: IpAddr,
    dns_query: &[u8],
    timeout: Duration,
    pin_if_index: u32,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let b64 = base64url_no_pad(dns_query);
    let full_path = if base_path.contains('?') {
        format!("{base_path}&dns={b64}")
    } else {
        format!("{base_path}?dns={b64}")
    };
    let authority = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };

    let key = PoolKey {
        host: host.to_string(),
        port,
        ip,
        pin_if_index,
    };

    // Serialize queries to the same `(host, ip, pin)` so concurrent startup threads share ONE
    // warm HTTP/2 connection (`streams 1, 3, 5...`) instead of opening burst parallel TCP SYNs!
    let gate = key_gate(&key);
    let _serial = gate.lock().ok();

    // 1. Try warm pooled HTTP/2 connection first
    if let Some(mut pooled) = take_pooled_conn(&key) {
        let stream_id = pooled.next_stream_id;
        pooled.next_stream_id += 2;
        if let Ok(body) = exchange_h2_stream(
            &mut pooled.tls,
            &authority,
            &full_path,
            stream_id,
            false,
            deadline,
            host,
            ip,
        ) {
            put_pooled_conn(key, pooled);
            return Ok(body);
        }
    }

    // 2. Open fresh pinned TCP + TLS (`h2`) connection and store it in pool on success
    let mut fresh = open_fresh_h2_conn(host, port, ip, pin_if_index, deadline)?;
    let stream_id = fresh.next_stream_id;
    fresh.next_stream_id += 2;
    let body = exchange_h2_stream(
        &mut fresh.tls,
        &authority,
        &full_path,
        stream_id,
        true,
        deadline,
        host,
        ip,
    )?;
    put_pooled_conn(key, fresh);
    Ok(body)
}

fn open_fresh_h2_conn(
    host: &str,
    port: u16,
    ip: IpAddr,
    pin_if_index: u32,
    deadline: Instant,
) -> Result<PooledH2Conn, String> {
    let addr = SocketAddr::new(ip, port);
    let connect_budget = remaining(deadline)?;
    let tcp = connect_tcp_pinned(addr, connect_budget, pin_if_index)
        .map_err(|e| format!("DoH TCP {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let rem = remaining(deadline)?;
    let _ = tcp.set_read_timeout(Some(rem));
    let _ = tcp.set_write_timeout(Some(rem));

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("некорректный SNI '{host}': {e}"))?;
    let tls_conn = ClientConnection::new(h2_tls_config_for_ip(ip), server_name)
        .map_err(|e| format!("rustls init: {e}"))?;
    let mut tls = StreamOwned::new(tls_conn, tcp);

    while tls.conn.is_handshaking() {
        let _ = tls.sock.set_read_timeout(Some(remaining(deadline)?));
        let _ = tls.sock.set_write_timeout(Some(remaining(deadline)?));
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("DoH TLS {host}@{ip}: {e}"))?;
    }
    if tls.conn.alpn_protocol() != Some(b"h2") {
        return Err(format!("DoH {host}@{ip} не выбрал ALPN h2"));
    }

    Ok(PooledH2Conn {
        tls,
        next_stream_id: 1,
        last_used: Instant::now(),
    })
}

#[allow(clippy::too_many_arguments)]
fn exchange_h2_stream(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    authority: &str,
    full_path: &str,
    stream_id: u32,
    send_preface: bool,
    deadline: Instant,
    host: &str,
    ip: IpAddr,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(256);
    if send_preface {
        out.extend_from_slice(H2_PREFACE);
        out.extend_from_slice(&encode_frame(FRAME_SETTINGS, 0, 0, &[]));
        out.extend_from_slice(&encode_frame(
            FRAME_WINDOW_UPDATE,
            0,
            0,
            &(CONN_WINDOW_INCREMENT & 0x7FFF_FFFF).to_be_bytes(),
        ));
    }
    let hdr_block = encode_doh_request_headers(authority, full_path);
    out.extend_from_slice(&encode_frame(
        FRAME_HEADERS,
        FLAG_END_STREAM | FLAG_END_HEADERS,
        stream_id,
        &hdr_block,
    ));

    let _ = tls.sock.set_write_timeout(Some(remaining(deadline)?));
    tls.write_all(&out)
        .map_err(|e| format!("DoH H2 write: {e}"))?;
    tls.flush().map_err(|e| format!("DoH H2 flush: {e}"))?;

    let mut body = Vec::new();
    let mut header_buf = [0u8; 9];
    loop {
        let rem = remaining(deadline)?;
        let _ = tls.sock.set_read_timeout(Some(rem));
        tls.read_exact(&mut header_buf)
            .map_err(|e| format!("DoH H2 header read: {e}"))?;

        let payload_len = ((header_buf[0] as usize) << 16)
            | ((header_buf[1] as usize) << 8)
            | (header_buf[2] as usize);
        let frame_type = header_buf[3];
        let flags = header_buf[4];
        let frame_stream = u32::from_be_bytes([
            header_buf[5] & 0x7F,
            header_buf[6],
            header_buf[7],
            header_buf[8],
        ]);

        if payload_len > 64 * 1024 {
            return Err(format!("DoH H2 слишком большой фрейм: {payload_len}"));
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            let _ = tls.sock.set_read_timeout(Some(remaining(deadline)?));
            tls.read_exact(&mut payload)
                .map_err(|e| format!("DoH H2 payload read: {e}"))?;
        }

        match frame_type {
            FRAME_SETTINGS => {
                if (flags & FLAG_ACK) == 0 {
                    let ack = encode_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                    let _ = tls.write_all(&ack);
                    let _ = tls.flush();
                }
            }
            FRAME_PING => {
                if (flags & FLAG_ACK) == 0 && payload.len() == 8 {
                    let ack = encode_frame(FRAME_PING, FLAG_ACK, 0, &payload);
                    let _ = tls.write_all(&ack);
                    let _ = tls.flush();
                }
            }
            FRAME_DATA if frame_stream == stream_id => {
                let data_slice = strip_padding(&payload, flags)?;
                if body.len() + data_slice.len() > MAX_DNS_BODY {
                    return Err("DoH ответ превышает 16 КБ".to_string());
                }
                body.extend_from_slice(data_slice);
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            FRAME_HEADERS if frame_stream == stream_id => {
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            FRAME_RST_STREAM if frame_stream == stream_id => {
                let code = if payload.len() >= 4 {
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                } else {
                    0
                };
                return Err(format!("DoH H2 RST_STREAM (code={code})"));
            }
            FRAME_GOAWAY => {
                if !body.is_empty() {
                    break;
                }
                return Err("DoH H2 GOAWAY до ответа".to_string());
            }
            _ => {}
        }
    }

    if body.len() < 12 {
        return Err(format!(
            "DoH {host}@{ip} вернул пустой или не-DNS ответ ({} байт)",
            body.len()
        ));
    }
    Ok(body)
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        Err("таймаут DoH HTTP/2".to_string())
    } else {
        Ok(deadline - now)
    }
}

fn strip_padding(payload: &[u8], flags: u8) -> Result<&[u8], String> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err("некорректный padding в DATA фрейме".to_string());
    }
    let pad_len = payload[0] as usize;
    if 1 + pad_len > payload.len() {
        return Err("padding превышает длину DATA фрейме".to_string());
    }
    Ok(&payload[1..payload.len() - pad_len])
}

pub fn encode_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut f = Vec::with_capacity(9 + payload.len());
    f.push(((len >> 16) & 0xFF) as u8);
    f.push(((len >> 8) & 0xFF) as u8);
    f.push((len & 0xFF) as u8);
    f.push(kind);
    f.push(flags);
    f.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn encode_hpack_int(out: &mut Vec<u8>, mut value: usize, prefix_bits: u32, first_mask: u8) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(first_mask | (value as u8));
        return;
    }
    out.push(first_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value % 128) + 128) as u8);
        value /= 128;
    }
    out.push(value as u8);
}

fn encode_hpack_literal(out: &mut Vec<u8>, bytes: &[u8]) {
    encode_hpack_int(out, bytes.len(), 7, 0x00);
    out.extend_from_slice(bytes);
}

/// Encodes RFC 8484 DoH GET headers without dynamic HPACK table indexing.
pub fn encode_doh_request_headers(authority: &str, path: &str) -> Vec<u8> {
    let mut h = Vec::with_capacity(192);
    // Static table indexed: :method GET (2), :scheme https (7)
    h.push(0x82);
    h.push(0x87);
    // Literal without indexing, indexed name :authority (1)
    encode_hpack_int(&mut h, 1, 4, 0x00);
    encode_hpack_literal(&mut h, authority.as_bytes());
    // Literal without indexing, indexed name :path (4)
    encode_hpack_int(&mut h, 4, 4, 0x00);
    encode_hpack_literal(&mut h, path.as_bytes());
    // Literal without indexing, new name `accept: application/dns-message`
    encode_hpack_int(&mut h, 0, 4, 0x00);
    encode_hpack_literal(&mut h, b"accept");
    encode_hpack_literal(&mut h, b"application/dns-message");
    h
}

pub fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_hpack_and_frames_cleanly_even_for_long_paths() {
        let long_path = format!("/dns-query?dns={}", "A".repeat(220));
        let hdr = encode_doh_request_headers("dns.dns-ai.ru", &long_path);
        assert!(hdr.starts_with(&[0x82, 0x87]));
        let frm = encode_frame(FRAME_HEADERS, FLAG_END_STREAM | FLAG_END_HEADERS, 3, &hdr);
        assert_eq!(frm[3], FRAME_HEADERS);
        assert_eq!(frm[4], FLAG_END_STREAM | FLAG_END_HEADERS);
        assert_eq!(&frm[5..9], &3u32.to_be_bytes());
        assert_eq!(frm.len(), 9 + hdr.len());
    }
}
