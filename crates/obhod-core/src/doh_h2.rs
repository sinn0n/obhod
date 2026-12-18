use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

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

fn h2_tls_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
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
        Arc::new(cfg)
    })
    .clone()
}

/// Performs an RFC 8484 DNS-over-HTTPS GET query over HTTP/2 (`h2`) directly against `ip:port`,
/// verifying the TLS certificate for `host` and optionally pinning the socket to `pin_if_index`.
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
    let addr = SocketAddr::new(ip, port);

    let tcp = connect_tcp_pinned(addr, timeout, pin_if_index)
        .map_err(|e| format!("DoH TCP {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let rem = remaining(deadline)?;
    let _ = tcp.set_read_timeout(Some(rem));
    let _ = tcp.set_write_timeout(Some(rem));

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("некорректный SNI '{host}': {e}"))?;
    let tls_conn = ClientConnection::new(h2_tls_config(), server_name)
        .map_err(|e| format!("rustls init: {e}"))?;
    let mut tls = StreamOwned::new(tls_conn, tcp);

    // Complete TLS handshake explicitly so we verify ALPN negotiated `h2`.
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

    // Send HTTP/2 connection preface + empty SETTINGS + connection WINDOW_UPDATE + Stream 1 HEADERS
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(H2_PREFACE);
    out.extend_from_slice(&encode_frame(FRAME_SETTINGS, 0, 0, &[]));
    out.extend_from_slice(&encode_frame(
        FRAME_WINDOW_UPDATE,
        0,
        0,
        &(CONN_WINDOW_INCREMENT & 0x7FFF_FFFF).to_be_bytes(),
    ));
    let hdr_block = encode_doh_request_headers(&authority, &full_path);
    out.extend_from_slice(&encode_frame(
        FRAME_HEADERS,
        FLAG_END_STREAM | FLAG_END_HEADERS,
        1,
        &hdr_block,
    ));

    let _ = tls.sock.set_write_timeout(Some(remaining(deadline)?));
    tls.write_all(&out)
        .map_err(|e| format!("DoH H2 write: {e}"))?;
    tls.flush().map_err(|e| format!("DoH H2 flush: {e}"))?;

    // Read HTTP/2 frames until Stream 1 ends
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
        let stream_id = u32::from_be_bytes([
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
            FRAME_DATA if stream_id == 1 => {
                let data_slice = strip_padding(&payload, flags)?;
                if body.len() + data_slice.len() > MAX_DNS_BODY {
                    return Err("DoH ответ превышает 16 КБ".to_string());
                }
                body.extend_from_slice(data_slice);
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            FRAME_HEADERS if stream_id == 1 => {
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
            FRAME_RST_STREAM if stream_id == 1 => {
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
        return Err("padding превышает длину DATA фрейма".to_string());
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
    fn encodes_h2_frame_and_doh_headers_correctly() {
        let f = encode_frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        assert_eq!(f, vec![0, 0, 0, FRAME_SETTINGS, FLAG_ACK, 0, 0, 0, 0]);

        let hdrs = encode_doh_request_headers("dns.dns-ai.ru", "/dns-query?dns=AAAB");
        assert_eq!(hdrs[0], 0x82);
        assert_eq!(hdrs[1], 0x87);
        assert!(hdrs.windows(b"dns.dns-ai.ru".len()).any(|w| w == b"dns.dns-ai.ru"));
        assert!(hdrs
            .windows(b"application/dns-message".len())
            .any(|w| w == b"application/dns-message"));
    }

    #[test]
    fn encodes_hpack_long_string_length_above_127() {
        let mut out = Vec::new();
        let long = vec![b'a'; 140];
        encode_hpack_literal(&mut out, &long);
        // 127 (0x7F) + continuation (140 - 127 = 13 = 0x0D) + 140 bytes
        assert_eq!(out[0], 0x7F);
        assert_eq!(out[1], 13);
        assert_eq!(out.len(), 142);
    }
}
