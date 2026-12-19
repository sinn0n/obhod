use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use obhod_core::net_pin::{connect_tcp_pinned, current_isp_pin_if_index};
use obhod_core::smart_dns::{is_public_ipv4, resolve_genuine_ipv4};
use tracing::{info, warn};

use crate::route_table::{ParsedUpstreamProxy, RouteTable, UpstreamProxyKind};

pub const LISTEN_IP: &str = "127.0.0.1";
pub const DEFAULT_PROXY_PORT: u16 = 53129;
const FALLBACK_PROXY_PORTS: [u16; 6] = [43129, 44129, 45129, 46129, 47129, 48129];
const LIVE_CONNECT_BUDGET: Duration = Duration::from_secs(4);
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_millis(2200);

/// Loopback-only HTTP CONNECT tunnel proxy (zero TLS interception, zero custom CA).
/// Routes Antigravity gate hosts through `UserProxy` -> `SmartDnsDirect (ISP-pinned)` -> `ActiveVpn`,
/// while tunnelling non-gate hosts (such as `oauth2.googleapis.com`) directly to their real public IPs.
pub struct LocalConnectProxy {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalConnectProxy {
    pub fn start(routes: RouteTable) -> Result<Self, String> {
        let mut listener = None;
        let mut chosen_port = DEFAULT_PROXY_PORT;

        // Retry primary port 53129 first (up to 2.5s) so takeover after stopping external ag_dns
        // cleanly binds the exact port expected by `AG_LS_PROXY=http://127.0.0.1:53129`.
        for attempt in 0..10 {
            if let Ok(l) = TcpListener::bind((LISTEN_IP, DEFAULT_PROXY_PORT)) {
                chosen_port = DEFAULT_PROXY_PORT;
                listener = Some(l);
                break;
            }
            if attempt < 9 {
                thread::sleep(Duration::from_millis(250));
            }
        }

        if listener.is_none() {
            for p in FALLBACK_PROXY_PORTS {
                if let Ok(l) = TcpListener::bind((LISTEN_IP, p)) {
                    chosen_port = p;
                    listener = Some(l);
                    break;
                }
            }
        }

        let listener = listener.ok_or_else(|| {
            "не удалось занять ни основной порт 53129, ни запасные 43129-48129".to_string()
        })?;
        Self::start_with_listener(listener, chosen_port, routes)
    }

    /// Starts the proxy on an already-bound listener (used by unit/integration tests on ephemeral ports).
    pub fn start_with_listener(
        listener: TcpListener,
        port: u16,
        routes: RouteTable,
    ) -> Result<Self, String> {
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);

        info!(
            addr = %format!("{LISTEN_IP}:{port}"),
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
                        thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        });

        Ok(Self {
            port,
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

fn handle_client(mut client: TcpStream, routes: &RouteTable) -> io::Result<()> {
    let _ = client.set_nonblocking(false);
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    // Read HTTP request header byte-by-byte until `\r\n\r\n` so we NEVER over-read TLS bytes.
    let head = match read_http_head(&mut client) {
        Ok(h) if !h.is_empty() => h,
        _ => return Ok(()),
    };

    let head_str = String::from_utf8_lossy(&head);
    let request_line = head_str.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
        let _ = client.flush();
        return Ok(());
    }

    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h.trim_matches(['[', ']']), p.parse::<u16>().unwrap_or(443)),
        None => (target.trim_matches(['[', ']']), 443),
    };

    let dialed = match dial_target(host, port, routes) {
        Ok(d) => d,
        Err(e) => {
            warn!(host, port, "CONNECT не удался: {e}");
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            let _ = client.flush();
            return Ok(());
        }
    };
    let upstream = dialed.stream;

    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    let tunnel_id = if dialed.is_gate {
        match (client.try_clone(), upstream.try_clone()) {
            (Ok(c_ctrl), Ok(u_ctrl)) => Some(routes.register_gate_tunnel(
                host,
                dialed.route_ip,
                c_ctrl,
                u_ctrl,
            )),
            _ => None,
        }
    } else {
        None
    };

    pump_bidirectional(client, upstream);

    if let Some(tid) = tunnel_id {
        routes.unregister_gate_tunnel(tid);
    }
    Ok(())
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header exceeds 8 KiB",
            ));
        }
        match stream.read(&mut b)? {
            0 => return Ok(Vec::new()),
            _ => buf.push(b[0]),
        }
    }
    Ok(buf)
}

struct DialedTarget {
    stream: TcpStream,
    is_gate: bool,
    route_ip: Option<Ipv4Addr>,
}

fn dial_target(host: &str, port: u16, routes: &RouteTable) -> Result<DialedTarget, String> {
    // Reject loopback targets to prevent infinite proxy self-loops (e.g. 127.65.71.x or 127.0.0.1:53129).
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Err(format!("отклонён петлевой адрес назначения: {host}:{port}"));
        }
    }

    if routes.is_gate_host(host) {
        // 1. User's own proxy (highest priority)
        if let Some(proxy) = routes.user_proxy_if_ready() {
            let key = format!("proxy:{}:{}", proxy.host, proxy.port);
            match dial_via_upstream_proxy(&proxy, host, port) {
                Ok(s) => {
                    routes.mark_success(&key, "свой прокси");
                    return Ok(DialedTarget {
                        stream: s,
                        is_gate: true,
                        route_ip: None,
                    });
                }
                Err(e) => {
                    warn!(host, "Свой прокси не ответил ({e}), увожу в cooldown");
                    routes.mark_failure(&key);
                }
            }
        }

        // 2. Ensure Smart-DNS candidates are populated (fast on-demand probe on cold start)
        routes.ensure_host_ready(host);
        let pin = current_isp_pin_if_index();

        for (provider, ip, _, use_isp_pin) in routes.usable_smart_dns_ips(host) {
            let key = format!("ip:{ip}");
            let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
            let first_pin = if use_isp_pin { pin } else { 0 };
            let conn = connect_tcp_pinned(addr, LIVE_CONNECT_BUDGET, first_pin).or_else(|e| {
                if first_pin != 0 {
                    connect_tcp_pinned(addr, LIVE_CONNECT_BUDGET, 0)
                } else {
                    Err(e)
                }
            });
            match conn {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    routes.mark_success(&key, &format!("Smart-DNS ({provider} · {ip})"));
                    return Ok(DialedTarget {
                        stream: s,
                        is_gate: true,
                        route_ip: Some(ip),
                    });
                }
                Err(e) => {
                    warn!(host, %ip, provider, "Smart-DNS выход отказал ({e}), увожу в cooldown");
                    routes.mark_failure(&key);
                }
            }
        }

        // 3. If a VPN tunnel is currently active (`pin != 0`) and Smart-DNS exits were all benched/unavailable,
        // connect to genuine Google IPs UNPINNED (`0`) so the connection cleanly rides the active VPN tunnel.
        if pin != 0 {
            let genuine = resolve_genuine_ipv4(host, DNS_RESOLVE_TIMEOUT);
            for ip in genuine {
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                if let Ok(s) = connect_tcp_pinned(addr, LIVE_CONNECT_BUDGET, 0) {
                    let _ = s.set_nodelay(true);
                    routes.mark_success("vpn:active", "через активный VPN");
                    return Ok(DialedTarget {
                        stream: s,
                        is_gate: true,
                        route_ip: None,
                    });
                }
            }
        }

        // 4. For auxiliary voice host (`aicode.googleapis.com`), fall back directly to genuine Google
        // if Smart-DNS does not substitute it (never reuse another host's SNI proxy IP blindly).
        if host.eq_ignore_ascii_case("aicode.googleapis.com") {
            let genuine = resolve_genuine_ipv4(host, DNS_RESOLVE_TIMEOUT);
            for ip in genuine {
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                if let Ok(s) = TcpStream::connect_timeout(&addr, LIVE_CONNECT_BUDGET) {
                    let _ = s.set_nodelay(true);
                    return Ok(DialedTarget {
                        stream: s,
                        is_gate: true,
                        route_ip: None,
                    });
                }
            }
        }

        return Err(format!(
            "нет рабочего маршрута для {host}:{port} (проверьте интернет или укажите свой прокси/DNS)"
        ));
    }

    // Non-gate hosts (e.g., oauth2.googleapis.com, accounts.google.com, www.googleapis.com)
    dial_direct_safe(host, port).map(|stream| DialedTarget {
        stream,
        is_gate: false,
        route_ip: None,
    })
}

/// Connects directly to `host:port` while strictly skipping loopback addresses and
/// falling back to clean reference DNS (`8.8.8.8`/`1.1.1.1`) if system DNS fails or loops.
fn dial_direct_safe(host: &str, port: u16) -> Result<TcpStream, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_loopback() {
            return Err(format!("запрещён прямой CONNECT к loopback {host}:{port}"));
        }
        let s = TcpStream::connect_timeout(&SocketAddr::new(ip, port), LIVE_CONNECT_BUDGET)
            .map_err(|e| format!("TCP {ip}:{port}: {e}"))?;
        let _ = s.set_nodelay(true);
        return Ok(s);
    }

    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map(|it| {
            it.filter(|a| match a.ip() {
                IpAddr::V4(v4) => !v4.is_loopback(),
                IpAddr::V6(v6) => !v6.is_loopback(),
            })
            .collect()
        })
        .unwrap_or_default();

    // If system DNS returned nothing useful (or only loopback), resolve via reference DNS 8.8.8.8 / 1.1.1.1
    if addrs.is_empty() {
        for ip in resolve_genuine_ipv4(host, DNS_RESOLVE_TIMEOUT) {
            addrs.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
        }
    }

    // Prefer genuine public IPv4 first (or any non-loopback address if behind TUN Fake-IP)
    addrs.sort_by_key(|a| match a.ip() {
        IpAddr::V4(v4) if is_public_ipv4(v4) => 0u8,
        IpAddr::V4(_) => 1u8,
        IpAddr::V6(_) => 2u8,
    });

    let mut last_err = format!("DNS не вернул адресов для {host}");
    for addr in addrs.into_iter().take(4) {
        match TcpStream::connect_timeout(&addr, LIVE_CONNECT_BUDGET) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last_err = format!("TCP {addr}: {e}"),
        }
    }
    Err(last_err)
}

fn dial_via_upstream_proxy(
    proxy: &ParsedUpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    if (proxy.host == LISTEN_IP || proxy.host.eq_ignore_ascii_case("localhost"))
        && proxy.port == DEFAULT_PROXY_PORT
    {
        return Err("нельзя указать собственный порт Obhod 53129 как внешний прокси".to_string());
    }
    let addr = (proxy.host.as_str(), proxy.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS прокси {}: {e}", proxy.host))?
        .next()
        .ok_or_else(|| format!("нет адресов для прокси {}", proxy.host))?;
    let mut s = TcpStream::connect_timeout(&addr, LIVE_CONNECT_BUDGET)
        .map_err(|e| format!("TCP прокси {addr}: {e}"))?;
    let _ = s.set_nodelay(true);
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

pub fn pump_bidirectional(mut client: TcpStream, mut upstream: TcpStream) {
    let Ok(mut c_write) = client.try_clone() else {
        return;
    };
    let Ok(mut u_write) = upstream.try_clone() else {
        return;
    };

    let t = thread::spawn(move || {
        match io::copy(&mut client, &mut u_write) {
            Ok(_) => {
                let _ = u_write.shutdown(Shutdown::Write);
            }
            Err(_) => {
                let _ = u_write.shutdown(Shutdown::Both);
            }
        }
    });

    let _ = io::copy(&mut upstream, &mut c_write);
    // Send graceful FIN first, wait briefly so unread client bytes do not trigger a Windows TCP RST,
    // then full shutdown to release the companion reader thread cleanly.
    let _ = c_write.shutdown(Shutdown::Write);
    thread::sleep(Duration::from_millis(40));
    let _ = c_write.shutdown(Shutdown::Both);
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
    use obhod_core::smart_dns::SmartDnsPool;

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"alice:secret"), "YWxpY2U6c2VjcmV0");
    }

    #[test]
    fn rejects_loopback_connect_targets_to_prevent_self_loop() {
        let pool = SmartDnsPool {
            version: 3,
            gate_hosts: vec!["cloudcode-pa.googleapis.com".to_string()],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let routes = RouteTable::new(pool, None, None);
        let listener = TcpListener::bind((LISTEN_IP, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut proxy = LocalConnectProxy::start_with_listener(listener, port, routes).unwrap();

        let mut client = TcpStream::connect((LISTEN_IP, port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .write_all(b"CONNECT 127.65.71.1:443 HTTP/1.1\r\nHost: 127.65.71.1:443\r\n\r\n")
            .unwrap();
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.contains("502 Bad Gateway"), "got: {text}");

        proxy.stop();
    }

    #[test]
    fn rejects_non_connect_http_methods_cleanly() {
        let pool = SmartDnsPool {
            version: 3,
            gate_hosts: vec!["cloudcode-pa.googleapis.com".to_string()],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let routes = RouteTable::new(pool, None, None);
        let listener = TcpListener::bind((LISTEN_IP, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut proxy = LocalConnectProxy::start_with_listener(listener, port, routes).unwrap();

        let mut client = TcpStream::connect((LISTEN_IP, port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp = [0u8; 256];
        let n = client.read(&mut resp).unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(text.contains("405 Method Not Allowed"), "got: {text}");

        proxy.stop();
    }

    #[test]
    fn tunnels_bidirectional_payload_through_upstream_connect_proxy() {
        // 1. Mock upstream HTTP CONNECT proxy echoing every byte after 200 Connection Established
        let mock_up = TcpListener::bind((LISTEN_IP, 0)).unwrap();
        let mock_port = mock_up.local_addr().unwrap().port();
        let mock_handle = thread::spawn(move || {
            let (mut s, _) = mock_up.accept().unwrap();
            let head = read_http_head(&mut s).unwrap();
            let req_line = String::from_utf8_lossy(&head);
            assert!(req_line.starts_with("CONNECT daily-cloudcode-pa.googleapis.com:443"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });

        // 2. Start real LocalConnectProxy configured with mock upstream proxy
        let pool = SmartDnsPool {
            version: 3,
            gate_hosts: vec!["daily-cloudcode-pa.googleapis.com".to_string()],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let upstream_url = format!("http://{LISTEN_IP}:{mock_port}");
        let routes = RouteTable::new(pool, Some(&upstream_url), None);
        let listener = TcpListener::bind((LISTEN_IP, 0)).unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let mut proxy = LocalConnectProxy::start_with_listener(listener, proxy_port, routes).unwrap();

        // 3. Connect as Antigravity client -> verify 200 + bidirectional byte echo
        let mut client = TcpStream::connect((LISTEN_IP, proxy_port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .write_all(
                b"CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:443\r\n\r\n",
            )
            .unwrap();
        let head = read_http_head(&mut client).unwrap();
        assert!(String::from_utf8_lossy(&head).contains("200 Connection Established"));

        client.write_all(b"HELLO_ANTIGRAVITY_TLS_FRAME").unwrap();
        let mut echoed = [0u8; 27];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"HELLO_ANTIGRAVITY_TLS_FRAME");

        proxy.stop();
        mock_handle.join().unwrap();
    }

    #[test]
    fn simulates_antigravity_live_failover_on_region_400_log_event() {
        use std::fs::{self, File};
        use obhod_core::smart_dns::VerifiedSmartDnsCandidate;
        use crate::ls_log_watch::LogScanner;

        // 1. Bind primary "bad" exit on 127.0.0.2 and secondary "good" exit on 127.0.0.3 (same port)
        let bad_listener = TcpListener::bind(("127.0.0.2", 0)).unwrap();
        let target_port = bad_listener.local_addr().unwrap().port();
        let good_listener = TcpListener::bind(("127.0.0.3", target_port)).unwrap();

        let bad_handle = thread::spawn(move || {
            let (mut s, _) = bad_listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req = [0u8; 128];
            let _ = s.read(&mut req);
            let _ = s.write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 52\r\n\r\nFAILED_PRECONDITION: User location is not supported.",
            );
            // Keep pooled socket open until Obhod's LogScanner forcibly evicts it!
            let mut hold = [0u8; 16];
            let _ = s.read(&mut hold);
        });

        let good_handle = thread::spawn(move || {
            let (mut s, _) = good_listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req = [0u8; 128];
            let _ = s.read(&mut req);
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 31\r\n\r\ndata: {\"responseId\":\"sim_ok\"}\n\n",
            )
            .unwrap();
        });

        let pool = SmartDnsPool {
            version: 4,
            gate_hosts: vec!["daily-cloudcode-pa.googleapis.com".to_string()],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let routes = RouteTable::new(pool, None, None);
        let bad_ip = Ipv4Addr::new(127, 0, 0, 2);
        let good_ip = Ipv4Addr::new(127, 0, 0, 3);
        routes.store_verified_candidates(
            "daily-cloudcode-pa.googleapis.com",
            vec![
                VerifiedSmartDnsCandidate {
                    provider_name: "sim-ru-exit".to_string(),
                    substituted_ip: bad_ip,
                    ttl: 90,
                    tls_rtt_ms: 50,
                    use_isp_pin: false,
                    priority_tier: 0,
                },
                VerifiedSmartDnsCandidate {
                    provider_name: "sim-nl-exit".to_string(),
                    substituted_ip: good_ip,
                    ttl: 90,
                    tls_rtt_ms: 120,
                    use_isp_pin: false,
                    priority_tier: 0,
                },
            ],
        );

        let proxy_listener = TcpListener::bind((LISTEN_IP, 0)).unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let mut proxy =
            LocalConnectProxy::start_with_listener(proxy_listener, proxy_port, routes.clone())
                .unwrap();

        let tmp_dir = std::env::temp_dir().join(format!(
            "obhod_sim_failover_{}_{}",
            std::process::id(),
            proxy_port
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let log_path = tmp_dir.join("language_server.log");
        File::create(&log_path).unwrap();
        let mut scanner = LogScanner::new();
        scanner.poll_paths_and_apply(std::slice::from_ref(&log_path), &routes);

        // 2. First Antigravity connection lands on `bad_ip`, receives HTTP 400 region error, and stays pooled
        let mut client1 = TcpStream::connect((LISTEN_IP, proxy_port)).unwrap();
        client1
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let connect_cmd = format!(
            "CONNECT daily-cloudcode-pa.googleapis.com:{target_port} HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com:{target_port}\r\n\r\n"
        );
        client1.write_all(connect_cmd.as_bytes()).unwrap();
        let head1 = read_http_head(&mut client1).unwrap();
        assert!(String::from_utf8_lossy(&head1).contains("200 Connection Established"));

        client1
            .write_all(b"POST /v1internal:streamGenerateContent HTTP/1.1\r\n\r\n")
            .unwrap();
        let mut reply1 = [0u8; 256];
        let n1 = client1.read(&mut reply1).unwrap();
        let text1 = String::from_utf8_lossy(&reply1[..n1]);
        assert!(text1.contains("User location is not supported"), "got: {text1}");

        // 3. Antigravity writes the region-400 error to `language_server.log` -> Obhod's LogScanner reacts!
        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(
                f,
                "I1219 13:34:25.000000 1 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent"
            )
            .unwrap();
            writeln!(
                f,
                "E1219 13:34:26.000000 1 errorreport.go:287] FAILED_PRECONDITION (code 400): User location is not supported for the API use."
            )
            .unwrap();
        }
        scanner.poll_paths_and_apply(std::slice::from_ref(&log_path), &routes);

        // Verify `bad_ip` is benched AND pooled `client1` socket was forcibly closed!
        assert!(routes.is_ip_refused(bad_ip));
        let mut eof_check = [0u8; 16];
        assert!(matches!(client1.read(&mut eof_check), Ok(0) | Err(_)));

        // 4. Antigravity immediately retries CONNECT -> automatically routed to `good_ip` (NL exit)!
        let mut client2 = TcpStream::connect((LISTEN_IP, proxy_port)).unwrap();
        client2
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client2.write_all(connect_cmd.as_bytes()).unwrap();
        let head2 = read_http_head(&mut client2).unwrap();
        assert!(String::from_utf8_lossy(&head2).contains("200 Connection Established"));

        client2
            .write_all(b"POST /v1internal:streamGenerateContent HTTP/1.1\r\n\r\n")
            .unwrap();
        let mut reply2 = [0u8; 256];
        let n2 = client2.read(&mut reply2).unwrap();
        let text2 = String::from_utf8_lossy(&reply2[..n2]);
        assert!(text2.contains("HTTP/1.1 200 OK") && text2.contains("sim_ok"), "got: {text2}");

        // 5. Antigravity logs `ResponseID:` -> `good_ip` becomes model-proven!
        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(
                f,
                "I1219 13:34:28.000000 1 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse ResponseID: sim_ok"
            )
            .unwrap();
        }
        scanner.poll_paths_and_apply(std::slice::from_ref(&log_path), &routes);
        assert!(routes.is_ip_proven(good_ip));

        drop(client2);
        proxy.stop();
        bad_handle.join().unwrap();
        good_handle.join().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
