use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tracing::{info, warn};

use crate::proxy_server::{pump_bidirectional, LISTEN_IP};

/// Dedicated loopback IPv4 per Antigravity gate host (`127.65.71.x` = "A", "G").
/// Allows an already-running Antigravity process (even without `HTTPS_PROXY` / `AG_LS_PROXY`)
/// to reach our local route table via Windows NRPT DNS with zero TLS interception.
pub const LOOPBACK_GATE_HOSTS: [(&str, Ipv4Addr); 3] = [
    ("cloudcode-pa.googleapis.com", Ipv4Addr::new(127, 65, 71, 1)),
    (
        "daily-cloudcode-pa.googleapis.com",
        Ipv4Addr::new(127, 65, 71, 2),
    ),
    ("aicode.googleapis.com", Ipv4Addr::new(127, 65, 71, 3)),
];

pub const LOOPBACK_DOOR_TTL: u32 = 30;
const GATE_PORT: u16 = 443;
const MAX_OPENING: usize = 64;
const ROUTE_BUDGET: Duration = Duration::from_secs(12);

/// Returns the dedicated loopback IPv4 assigned to an Antigravity gate host, if any.
pub fn loopback_ip_for_host(host: &str) -> Option<Ipv4Addr> {
    let trimmed = host.trim().trim_end_matches('.');
    LOOPBACK_GATE_HOSTS
        .iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(trimmed))
        .map(|(_, ip)| *ip)
}

/// Transparent loopback TCP listeners on `127.65.71.{1,2,3}:443` forwarding into our
/// `LocalConnectProxy` via HTTP `CONNECT` without terminating TLS.
pub struct LoopbackDoor {
    stop_flag: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl LoopbackDoor {
    pub fn start(proxy_port: u16) -> Result<Self, String> {
        let mut listeners = Vec::with_capacity(LOOPBACK_GATE_HOSTS.len());
        for (host, ip) in LOOPBACK_GATE_HOSTS {
            let addr = SocketAddr::from((ip, GATE_PORT));
            let listener = bind_with_retry(addr)?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("loopback set_nonblocking {addr}: {e}"))?;
            listeners.push((host, listener));
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let opening = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(listeners.len());

        for (host, listener) in listeners {
            let stop = Arc::clone(&stop_flag);
            let open_cnt = Arc::clone(&opening);
            handles.push(thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            let cnt = Arc::clone(&open_cnt);
                            thread::spawn(move || forward_connection(client, host, proxy_port, cnt));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(40));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            }));
        }

        info!(
            proxy_port,
            "Loopback-шлюз Antigravity запущен (127.65.71.1-3:443 -> 127.0.0.1:{proxy_port})"
        );
        Ok(Self { stop_flag, handles })
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for LoopbackDoor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn bind_with_retry(addr: SocketAddr) -> Result<TcpListener, String> {
    let mut last_err = String::new();
    for attempt in 0..8 {
        match TcpListener::bind(addr) {
            Ok(l) => return Ok(l),
            Err(e) => {
                last_err = format!("не удалось занять {addr}: {e}");
                if attempt < 7 {
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
    Err(last_err)
}

fn forward_connection(
    client: TcpStream,
    host: &'static str,
    proxy_port: u16,
    opening: Arc<AtomicUsize>,
) {
    if opening.fetch_add(1, Ordering::SeqCst) >= MAX_OPENING {
        opening.fetch_sub(1, Ordering::SeqCst);
        warn!(host, "Loopback-шлюз: превышен лимит подключений ({MAX_OPENING})");
        return;
    }

    let upstream = open_proxy_tunnel(host, proxy_port);
    opening.fetch_sub(1, Ordering::SeqCst);

    match upstream {
        Ok(up) => {
            let _ = client.set_nonblocking(false);
            let _ = client.set_nodelay(true);
            let _ = client.set_read_timeout(None);
            let _ = client.set_write_timeout(None);
            let _ = up.set_read_timeout(None);
            let _ = up.set_write_timeout(None);
            pump_bidirectional(client, up);
        }
        Err(e) => {
            warn!(host, "Loopback-шлюз сбросил подключение: {e}");
        }
    }
}

fn open_proxy_tunnel(host: &str, proxy_port: u16) -> Result<TcpStream, String> {
    let proxy_addr: SocketAddr = format!("{LISTEN_IP}:{proxy_port}")
        .parse()
        .map_err(|e| format!("proxy addr: {e}"))?;
    let mut up = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(3))
        .map_err(|e| format!("нет связи с локальным прокси {proxy_addr}: {e}"))?;
    let _ = up.set_nodelay(true);
    let _ = up.set_read_timeout(Some(ROUTE_BUDGET));
    let _ = up.set_write_timeout(Some(Duration::from_secs(5)));

    let req = format!("CONNECT {host}:{GATE_PORT} HTTP/1.1\r\nHost: {host}:{GATE_PORT}\r\n\r\n");
    up.write_all(req.as_bytes())
        .map_err(|e| format!("запись CONNECT: {e}"))?;
    up.flush().map_err(|e| format!("flush CONNECT: {e}"))?;

    let mut head = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 4096 {
            return Err("слишком длинный ответ прокси".to_string());
        }
        match up.read(&mut b) {
            Ok(0) => return Err("прокси закрыл соединение до ответа".to_string()),
            Ok(_) => head.push(b[0]),
            Err(e) => return Err(format!("чтение ответа прокси: {e}")),
        }
    }

    if is_status_200(&head) {
        Ok(up)
    } else {
        let first = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("пустой ответ")
            .trim()
            .to_string();
        Err(format!("прокси отклонил CONNECT: {first}"))
    }
}

fn is_status_200(head: &[u8]) -> bool {
    let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    String::from_utf8_lossy(line).split_whitespace().nth(1) == Some("200")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_gate_host_to_unique_loopback_ip() {
        let ip1 = loopback_ip_for_host("cloudcode-pa.googleapis.com").unwrap();
        let ip2 = loopback_ip_for_host("daily-cloudcode-pa.googleapis.com.").unwrap();
        let ip3 = loopback_ip_for_host("AICODE.GOOGLEAPIS.COM").unwrap();
        assert!(ip1.is_loopback() && ip2.is_loopback() && ip3.is_loopback());
        assert_ne!(ip1, ip2);
        assert_ne!(ip2, ip3);
        assert_ne!(ip1, Ipv4Addr::LOCALHOST);
        assert_ne!(ip1, Ipv4Addr::new(127, 0, 0, 53));
        assert!(loopback_ip_for_host("oauth2.googleapis.com").is_none());
    }

    #[test]
    fn parses_connect_200_status_line() {
        assert!(is_status_200(b"HTTP/1.1 200 Connection Established\r\n\r\n"));
        assert!(!is_status_200(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"));
        assert!(!is_status_200(b""));
    }
}
