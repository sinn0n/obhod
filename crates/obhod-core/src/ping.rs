use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use obhod_ipc::{AppSettings, PingSample, ProbeTargetResult};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_millis(2500);
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_millis(2500);

/// Sends a real RFC 5246/8446 TLS ClientHello with the given SNI and verifies
/// that the remote server replies with a TLS Handshake record (`0x16 0x03 ...`).
///
/// Unlike a bare TCP connect, this directly detects TSPU/DPI SNI drops and RSTs!
pub fn probe_tls_sni(host: &str, port: u16, timeout: Duration) -> Result<u32, String> {
    let addr = resolve_first_ipv4_or_any(host, port)?;
    probe_tls_sni_addr(addr, host, timeout)
}

/// Same as `probe_tls_sni`, connecting directly to a specific socket address (used by Smart-DNS verification).
pub fn probe_tls_sni_addr(addr: SocketAddr, sni_host: &str, timeout: Duration) -> Result<u32, String> {
    probe_tls_sni_addr_pinned(addr, sni_host, timeout, 0)
}

/// Sends a real TLS ClientHello with SNI to `addr`, optionally pinned via `IP_UNICAST_IF`.
pub fn probe_tls_sni_addr_pinned(
    addr: SocketAddr,
    sni_host: &str,
    timeout: Duration,
    pin_if_index: u32,
) -> Result<u32, String> {
    let start = Instant::now();
    let mut stream = crate::net_pin::connect_tcp_pinned(addr, timeout, pin_if_index)
        .map_err(|e| format!("TCP connect: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let client_hello = build_tls_client_hello(sni_host);
    stream
        .write_all(&client_hello)
        .map_err(|e| format!("TLS write: {e}"))?;

    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("TLS read (возможен сброс DPI/ТСПУ): {e}"))?;

    let elapsed_ms = start.elapsed().as_millis() as u32;

    // 0x16 = Handshake (ServerHello), 0x03 = TLS major version
    if header[0] == 0x16 && header[1] == 0x03 {
        Ok(elapsed_ms)
    } else if header[0] == 0x15 && header[1] == 0x03 {
        Err("TLS Alert от сервера (возможна фильтрация/отказ SNI)".to_string())
    } else {
        Err(format!(
            "неожиданный ответ вместо TLS ServerHello: {:02x} {:02x}",
            header[0], header[1]
        ))
    }
}

/// Sends a minimal RFC 5389 STUN Binding Request over UDP and checks for a Binding Response.
pub fn probe_udp_stun(host: &str, port: u16, timeout: Duration) -> Result<u32, String> {
    let addr = resolve_first_ipv4_or_any(host, port)?;
    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind: {e}"))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| format!("UDP timeout: {e}"))?;

    // 20-byte RFC 5389 STUN Binding Request: type 0x0001, length 0, magic cookie 0x2112A442, 12-byte tx id
    let req: [u8; 20] = [
        0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 0x4F, 0x42, 0x48, 0x4F, 0x44, 0x31, 0x32,
        0x33, 0x34, 0x35, 0x36, 0x37,
    ];

    let start = Instant::now();
    sock.send_to(&req, addr)
        .map_err(|e| format!("STUN send: {e}"))?;

    let mut resp = [0u8; 128];
    let (n, _) = sock
        .recv_from(&mut resp)
        .map_err(|e| format!("STUN recv: {e}"))?;
    let elapsed_ms = start.elapsed().as_millis() as u32;

    // 0x0101 = Binding Success Response, magic cookie 0x2112A442 at bytes 4..8
    if n >= 20 && resp[0] == 0x01 && resp[1] == 0x01 && resp[4..8] == [0x21, 0x12, 0xA4, 0x42] {
        Ok(elapsed_ms)
    } else {
        Err("некорректный STUN-ответ".to_string())
    }
}

/// Measures multi-sample TCP RTT and jitter to a target endpoint.
pub fn measure_tcp_rtt(
    name: &str,
    host: &str,
    port: u16,
    samples: usize,
    baseline_ms: Option<u32>,
) -> PingSample {
    let addr = match resolve_first_ipv4_or_any(host, port) {
        Ok(a) => a,
        Err(e) => {
            return PingSample {
                name: name.to_string(),
                host: host.to_string(),
                port,
                ok: false,
                rtt_ms: None,
                jitter_ms: None,
                baseline_ms,
                delta_ms: None,
                error: Some(e),
            };
        }
    };

    let mut rtts = Vec::with_capacity(samples);
    let mut last_err = None;
    for _ in 0..samples.max(1) {
        let t0 = Instant::now();
        match TcpStream::connect_timeout(&addr, DEFAULT_CONNECT_TIMEOUT) {
            Ok(_) => {
                rtts.push(t0.elapsed().as_millis() as u32);
            }
            Err(e) => {
                last_err = Some(e.to_string());
            }
        }
    }

    if rtts.is_empty() {
        return PingSample {
            name: name.to_string(),
            host: host.to_string(),
            port,
            ok: false,
            rtt_ms: None,
            jitter_ms: None,
            baseline_ms,
            delta_ms: None,
            error: last_err,
        };
    }

    rtts.sort_unstable();
    let median = rtts[rtts.len() / 2];
    let jitter = if rtts.len() >= 2 {
        Some(rtts[rtts.len() - 1].saturating_sub(rtts[0]))
    } else {
        Some(0)
    };
    let delta_ms = baseline_ms.map(|b| median as i32 - b as i32);

    PingSample {
        name: name.to_string(),
        host: host.to_string(),
        port,
        ok: true,
        rtt_ms: Some(median),
        jitter_ms: jitter,
        baseline_ms,
        delta_ms,
        error: None,
    }
}

/// Measures ping & jitter across core gaming/voice/web targets (parallel threads).
pub fn measure_standard_pings(baselines: &[(String, u32)]) -> Vec<PingSample> {
    let targets = [
        ("Apex / EA", "gosredirector.ea.com", 443u16),
        ("Cloudflare EU", "1.1.1.1", 443u16),
        ("Discord Gateway", "gateway.discord.gg", 443u16),
        ("Telegram", "web.telegram.org", 443u16),
        ("YouTube", "www.youtube.com", 443u16),
    ];

    let handles: Vec<_> = targets
        .into_iter()
        .map(|(name, host, port)| {
            let base = baselines
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| *v);
            std::thread::spawn(move || measure_tcp_rtt(name, host, port, 3, base))
        })
        .collect();

    handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect()
}

/// Runs fast parallel TLS-SNI + STUN checks for all currently enabled service profiles.
pub fn run_service_probes(settings: &AppSettings) -> Vec<ProbeTargetResult> {
    let mut specs: Vec<(&'static str, &'static str, u16, bool)> = Vec::new();
    if settings.profiles.discord {
        specs.push(("discord", "discord.com", 443, false));
        specs.push(("discord", "gateway.discord.gg", 443, false));
        if settings.discord.voice_udp_bypass {
            specs.push(("discord", "stun.cloudflare.com", 3478, true));
        }
    }
    if settings.profiles.apex {
        specs.push(("apex", "gosredirector.ea.com", 443, false));
        specs.push(("apex", "www.cloudflare.com", 443, false));
    }
    if settings.profiles.youtube {
        specs.push(("youtube", "www.youtube.com", 443, false));
    }
    if settings.profiles.telegram {
        specs.push(("telegram", "web.telegram.org", 443, false));
        specs.push(("telegram", "t.me", 443, false));
    }

    let handles: Vec<_> = specs
        .into_iter()
        .map(|(service, host, port, is_stun)| {
            std::thread::spawn(move || {
                let res = if is_stun {
                    probe_udp_stun(host, port, DEFAULT_IO_TIMEOUT)
                } else {
                    probe_tls_sni(host, port, DEFAULT_IO_TIMEOUT)
                };
                match res {
                    Ok(ms) => ProbeTargetResult {
                        service: service.to_string(),
                        target: format!("{host}:{port}"),
                        ok: true,
                        rtt_ms: Some(ms),
                        detail: None,
                    },
                    Err(e) => ProbeTargetResult {
                        service: service.to_string(),
                        target: format!("{host}:{port}"),
                        ok: false,
                        rtt_ms: None,
                        detail: Some(e),
                    },
                }
            })
        })
        .collect();

    handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect()
}

fn resolve_first_ipv4_or_any(host: &str, port: u16) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolve {host}: {e}"))?
        .collect();
    addrs
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| format!("DNS не вернул адресов для {host}"))
}

/// Builds a valid minimal TLS 1.2 ClientHello with SNI, supported_groups, and signature_algorithms.
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();

    // SNI extension (0x0000)
    let mut sni_ext = Vec::with_capacity(9 + sni_bytes.len());
    let server_name_len = (sni_bytes.len() as u16) + 3;
    let ext_len = server_name_len + 2;
    sni_ext.extend_from_slice(&[0x00, 0x00]); // extension_type = server_name
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    sni_ext.extend_from_slice(&server_name_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    // Supported groups (x25519, secp256r1) + ec_point_formats + signature_algorithms
    let extra_exts: &[u8] = &[
        // supported_groups (0x000a)
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17,
        // ec_point_formats (0x000b)
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
        // signature_algorithms (0x000d)
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
    ];

    let total_exts_len = (sni_ext.len() + extra_exts.len()) as u16;

    // ClientHello body
    let mut body = Vec::with_capacity(128 + sni_bytes.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    // 32 bytes client random
    body.extend_from_slice(&[
        0x5a, 0x91, 0x3c, 0x17, 0x4f, 0x22, 0x89, 0x01, 0x6b, 0x7e, 0x9d, 0xc4, 0x12, 0x34, 0x56,
        0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
        0xbb, 0xcc,
    ]);
    body.push(0x00); // session_id length = 0
    // Cipher suites (4 modern suites)
    let ciphers: &[u8] = &[
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    ];
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    body.extend_from_slice(&total_exts_len.to_be_bytes());
    body.extend_from_slice(&sni_ext);
    body.extend_from_slice(extra_exts);

    // Handshake wrapper (type 0x01 + 24-bit length)
    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(0x01);
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    // TLS Record wrapper (0x16, 0x03, 0x01, 16-bit length)
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_tls_client_hello_with_sni() {
        let pkt = build_tls_client_hello("discord.com");
        assert_eq!(pkt[0], 0x16);
        assert_eq!(pkt[1], 0x03);
        assert_eq!(pkt[2], 0x01);
        let rec_len = u16::from_be_bytes([pkt[3], pkt[4]]) as usize;
        assert_eq!(rec_len + 5, pkt.len());
        assert_eq!(pkt[5], 0x01); // ClientHello
        assert!(pkt.windows(b"discord.com".len()).any(|w| w == b"discord.com"));
    }
}
