use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tracing::{info, warn};

use crate::route_table::{ParsedUpstreamProxy, RouteTable, UpstreamProxyKind};

pub const LISTEN_IP: &str = "127.0.0.1";
pub const DEFAULT_PROXY_PORT: u16 = 53129;
const FALLBACK_PROXY_PORTS: [u16; 6] = [43129, 44129, 45129, 46129, 47129, 48129];
const LIVE_CONNECT_BUDGET: Duration = Duration::from_secs(3);

/// Loopback-only HTTP CONNECT tunnel proxy (zero TLS interception, zero custom CA).
/// Routes ONLY Antigravity gate hosts through `UserProxy` -> `SmartDnsDirect`,
/// while tunnelling every other destination directly.
pub struct LocalConnectProxy {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalConnectProxy {
    pub fn start(routes: RouteTable) -> Result<Self, String> {
        let mut listener = None;
        let mut chosen_port = DEFAULT_PROXY_PORT;

        for p in std::iter::once(DEFAULT_PROXY_PORT).chain(FALLBACK_PROXY_PORTS) {
            if let Ok(l) = TcpListener::bind((LISTEN_IP, p)) {
                chosen_port = p;
                listener = Some(l);
                break;
            }
        }

        let listener = listener.ok_or_else(|| {
            "не удалось занять ни основной порт 53129, ни запасные 43129-48129".to_string()
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);

        info!(
            addr = %format!("{LISTEN_IP}:{chosen_port}"),
            "Локальный HTTP CONNECT прокси Antigravity запущен (без расшифровки TLS)"
        );

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let r = routes.clone();
                        thread::spawn(move || {
                            let _ = handle_client(stream, &r);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        });

        Ok(Self {
            port: chosen_port,
            stop_flag,
            handle: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LocalConnectProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_client(client: TcpStream, routes: &RouteTable) -> io::Result<()> {
    let _ = client.set_nonblocking(false);
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    // Drain remaining HTTP headers
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") {
        let mut c = client;
        let _ = c.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
        return Ok(());
    }

    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(['[', ']']), p.parse::<u16>().unwrap_or(443)),
        None => (target, 443),
    };

    let upstream = match dial_target(host, port, routes) {
        Ok(s) => s,
        Err(e) => {
            warn!(host, port, "CONNECT не удался: {e}");
            let mut c = client;
            let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return Ok(());
        }
    };

    let mut client_write = client.try_clone()?;
    client_write.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client_write.flush()?;

    // Clear short handshake timeouts before full-duplex streaming
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    pump_bidirectional(client, upstream);
    Ok(())
}

fn dial_target(host: &str, port: u16, routes: &RouteTable) -> Result<TcpStream, String> {
    if routes.is_gate_host(host) {
        // 1. User's own proxy (highest priority)
        if let Some(proxy) = routes.user_proxy_if_ready() {
            let key = format!("proxy:{}:{}", proxy.host, proxy.port);
            match dial_via_upstream_proxy(&proxy, host, port) {
                Ok(s) => {
                    routes.mark_success(&key, "свой прокси");
                    return Ok(s);
                }
                Err(e) => {
                    warn!(host, "Свой прокси не ответил ({e}), увожу в cooldown");
                    routes.mark_failure(&key);
                }
            }
        }

        // 2. Verified Smart-DNS substituted IPv4 endpoints
        for (provider, ip, _) in routes.usable_smart_dns_ips(host) {
            let key = format!("ip:{ip}");
            let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
            match TcpStream::connect_timeout(&addr, LIVE_CONNECT_BUDGET) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    routes.mark_success(&key, &format!("Smart-DNS ({provider})"));
                    return Ok(s);
                }
                Err(e) => {
                    warn!(host, %ip, provider, "Smart-DNS выход отказал ({e}), увожу в cooldown");
                    routes.mark_failure(&key);
                }
            }
        }
    }

    // 3. Direct TCP passthrough (standard path for non-gate hosts or last-resort fallback)
    dial_direct(host, port)
}

fn dial_direct(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS {host}: {e}"))?
        .collect();
    let addr = addrs
        .iter()
        .copied()
        .find(SocketAddr::is_ipv4)
        .or_else(|| addrs.first().copied())
        .ok_or_else(|| format!("нет адресов для {host}"))?;
    let s = TcpStream::connect_timeout(&addr, LIVE_CONNECT_BUDGET)
        .map_err(|e| format!("TCP {addr}: {e}"))?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

fn dial_via_upstream_proxy(
    proxy: &ParsedUpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    let mut s = dial_direct(&proxy.host, proxy.port)?;
    let _ = s.set_read_timeout(Some(LIVE_CONNECT_BUDGET));
    let _ = s.set_write_timeout(Some(LIVE_CONNECT_BUDGET));

    match proxy.kind {
        UpstreamProxyKind::HttpConnect => {
            let mut req = format!(
                "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
            );
            if let Some(ref user) = proxy.username {
                let raw = format!("{user}:{}", proxy.password.as_deref().unwrap_or(""));
                req.push_str(&format!(
                    "Proxy-Authorization: Basic {}\r\n",
                    base64_encode(raw.as_bytes())
                ));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes())
                .map_err(|e| format!("proxy write: {e}"))?;

            let mut resp = [0u8; 512];
            let n = s.read(&mut resp).map_err(|e| format!("proxy read: {e}"))?;
            let head = String::from_utf8_lossy(&resp[..n]);
            let status_line = head.lines().next().unwrap_or("");
            if status_line.contains(" 200 ") {
                Ok(s)
            } else {
                Err(format!("upstream CONNECT отказал: {status_line}"))
            }
        }
        UpstreamProxyKind::Socks5 => {
            let use_auth = proxy.username.is_some();
            if use_auth {
                s.write_all(&[0x05, 0x02, 0x00, 0x02])
                    .map_err(|e| format!("socks5 hello: {e}"))?;
            } else {
                s.write_all(&[0x05, 0x01, 0x00])
                    .map_err(|e| format!("socks5 hello: {e}"))?;
            }
            let mut m = [0u8; 2];
            s.read_exact(&mut m)
                .map_err(|e| format!("socks5 method: {e}"))?;
            if m[0] != 0x05 {
                return Err("неверный ответ SOCKS5".to_string());
            }
            if m[1] == 0x02 {
                let u = proxy.username.as_deref().unwrap_or("").as_bytes();
                let p = proxy.password.as_deref().unwrap_or("").as_bytes();
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(u.len().min(255) as u8);
                auth.extend_from_slice(&u[..u.len().min(255)]);
                auth.push(p.len().min(255) as u8);
                auth.extend_from_slice(&p[..p.len().min(255)]);
                s.write_all(&auth)
                    .map_err(|e| format!("socks5 auth write: {e}"))?;
                let mut ares = [0u8; 2];
                s.read_exact(&mut ares)
                    .map_err(|e| format!("socks5 auth read: {e}"))?;
                if ares[1] != 0x00 {
                    return Err("ошибка авторизации SOCKS5".to_string());
                }
            } else if m[1] != 0x00 {
                return Err(format!("SOCKS5 отклонил метод: {}", m[1]));
            }

            let hbytes = target_host.as_bytes();
            let mut req = Vec::with_capacity(7 + hbytes.len());
            req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hbytes.len().min(255) as u8]);
            req.extend_from_slice(&hbytes[..hbytes.len().min(255)]);
            req.extend_from_slice(&target_port.to_be_bytes());
            s.write_all(&req)
                .map_err(|e| format!("socks5 connect write: {e}"))?;

            let mut rep = [0u8; 10];
            s.read_exact(&mut rep[..4])
                .map_err(|e| format!("socks5 connect read: {e}"))?;
            if rep[1] != 0x00 {
                return Err(format!("SOCKS5 ошибка подключения: код {}", rep[1]));
            }
            match rep[3] {
                0x01 => {
                    let mut skip = [0u8; 6];
                    s.read_exact(&mut skip).map_err(|e| e.to_string())?;
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    s.read_exact(&mut len).map_err(|e| e.to_string())?;
                    let mut skip = vec![0u8; len[0] as usize + 2];
                    s.read_exact(&mut skip).map_err(|e| e.to_string())?;
                }
                0x04 => {
                    let mut skip = [0u8; 18];
                    s.read_exact(&mut skip).map_err(|e| e.to_string())?;
                }
                _ => {}
            }
            Ok(s)
        }
    }
}

fn pump_bidirectional(mut client: TcpStream, mut upstream: TcpStream) {
    let Ok(mut c_read) = client.try_clone() else {
        return;
    };
    let Ok(mut u_write) = upstream.try_clone() else {
        return;
    };

    let t = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(std::net::Shutdown::Write);
    });

    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"alice:secret"), "YWxpY2U6c2VjcmV0");
    }
}
