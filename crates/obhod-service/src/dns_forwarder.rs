use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use obhod_core::dns_wire::{
    build_a_response, build_empty_noerror_response, clamp_answer_ttls, parse_question,
    rewrite_tx_id, QTYPE_A, QTYPE_AAAA,
};
use obhod_core::net_pin::current_isp_pin_if_index;
use obhod_core::nrpt::LOCAL_DNS_IP;
use obhod_core::smart_dns::{query_udp_dns_pinned, PASSTHROUGH_TTL_CAP};
use tracing::{info, warn};

use crate::loopback_door::{loopback_ip_for_host, LOOPBACK_DOOR_TTL};
use crate::proxy_server::{DEFAULT_PROXY_PORT, LISTEN_IP};
use crate::route_table::RouteTable;

pub const LOCAL_DNS_PORT: u16 = 53;
const FALLBACK_UPSTREAM_DNS: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

/// Loopback-only UDP DNS forwarder (`127.0.0.53:53`) serving Windows NRPT rules strictly
/// for Antigravity gate hosts. Never listens on LAN.
pub struct DnsForwarder {
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl DnsForwarder {
    pub fn start(routes: RouteTable) -> Result<Self, String> {
        let bind_addr = format!("{LOCAL_DNS_IP}:{LOCAL_DNS_PORT}");
        let mut sock_opt = None;
        let mut last_err = String::new();
        for attempt in 0..10 {
            match UdpSocket::bind(&bind_addr) {
                Ok(s) => {
                    sock_opt = Some(s);
                    break;
                }
                Err(e) => {
                    last_err = format!("не удалось занять {bind_addr}: {e}");
                    if attempt < 9 {
                        thread::sleep(Duration::from_millis(250));
                    }
                }
            }
        }
        let sock = sock_opt.ok_or(last_err)?;
        sock.set_read_timeout(Some(Duration::from_millis(250)))
            .map_err(|e| format!("set_read_timeout: {e}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);

        info!(addr = %bind_addr, "Локальный DNS-форвардер Antigravity запущен");

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while !stop_clone.load(Ordering::SeqCst) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let query = buf[..n].to_vec();
                let routes_ref = routes.clone();
                let Ok(reply_sock) = sock.try_clone() else {
                    continue;
                };
                thread::spawn(move || {
                    if let Some(reply) = handle_dns_query(&query, &routes_ref) {
                        let _ = reply_sock.send_to(&reply, peer);
                    }
                });
            }
        });

        Ok(Self {
            stop_flag,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for DnsForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_dns_query(query: &[u8], routes: &RouteTable) -> Option<Vec<u8>> {
    let q = parse_question(query)?;

    if routes.is_gate_host(&q.qname) {
        if q.qtype == QTYPE_AAAA {
            // Keep Antigravity gate traffic on IPv4 so our loopback door / Smart-DNS A-record is always chosen.
            return build_empty_noerror_response(query);
        }
        if q.qtype == QTYPE_A {
            // 1. Prefer Loopback Door (`127.65.71.1-3`) when bound so all gate connections pass
            // through our route table even without `AG_LS_PROXY` / `HTTPS_PROXY` env vars.
            if routes.is_loopback_door_active() {
                if let Some(loop_ip) = loopback_ip_for_host(&q.qname) {
                    return build_a_response(query, loop_ip, LOOPBACK_DOOR_TTL);
                }
            }
            // 2. Fallback: verified substituted Smart-DNS IP directly (on-demand probe if cache empty)
            routes.ensure_host_ready(&q.qname);
            let candidates = routes.usable_smart_dns_ips(&q.qname);
            if let Some((_, ip, ttl, _)) = candidates.first() {
                return build_a_response(query, *ip, *ttl);
            }
        }
    }

    // Fallback passthrough to clean reference DNS (pinned to ISP if VPN is active) with short TTL cap.
    let pin = current_isp_pin_if_index();
    match query_udp_dns_pinned(FALLBACK_UPSTREAM_DNS, query, Duration::from_millis(1800), pin)
        .or_else(|_| query_udp_dns_pinned(FALLBACK_UPSTREAM_DNS, query, Duration::from_millis(1800), 0))
    {
        Ok(mut raw) => {
            rewrite_tx_id(&mut raw, q.tx_id);
            clamp_answer_ttls(&mut raw, PASSTHROUGH_TTL_CAP);
            Some(raw)
        }
        Err(e) => {
            warn!(host = %q.qname, "DNS fallback failed: {e}");
            None
        }
    }
}

/// Returns true if `127.0.0.53:53` is currently free.
pub fn is_local_dns_port_free() -> bool {
    let addr: SocketAddr = format!("{LOCAL_DNS_IP}:{LOCAL_DNS_PORT}")
        .parse()
        .expect("static loopback addr");
    UdpSocket::bind(addr).is_ok()
}

/// Returns true if `127.0.0.1:53129` is currently free.
pub fn is_local_proxy_port_free() -> bool {
    TcpListener::bind((LISTEN_IP, DEFAULT_PROXY_PORT)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use obhod_core::dns_wire::{build_a_query, extract_a_records};
    use obhod_core::smart_dns::SmartDnsPool;

    fn test_routes(loopback_on: bool) -> RouteTable {
        let pool = SmartDnsPool {
            version: 3,
            gate_hosts: vec![
                "cloudcode-pa.googleapis.com".to_string(),
                "daily-cloudcode-pa.googleapis.com".to_string(),
                "aicode.googleapis.com".to_string(),
            ],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let rt = RouteTable::new(pool, None, None);
        rt.set_loopback_door_active(loopback_on);
        rt
    }

    #[test]
    fn answers_gate_hosts_with_loopback_door_ipv4_when_active() {
        let routes = test_routes(true);
        let q = build_a_query(0x1234, "daily-cloudcode-pa.googleapis.com");
        let reply = handle_dns_query(&q, &routes).expect("A reply");
        let recs = extract_a_records(&reply);
        assert_eq!(recs, vec![(Ipv4Addr::new(127, 65, 71, 2), LOOPBACK_DOOR_TTL)]);
    }

    #[test]
    fn returns_empty_noerror_for_gate_host_aaaa_queries() {
        let routes = test_routes(true);
        let mut q = build_a_query(0x5678, "cloudcode-pa.googleapis.com");
        // Flip QTYPE from A (1) to AAAA (28) in the last 4 bytes [qtype_hi, qtype_lo, qclass_hi, qclass_lo]
        let len = q.len();
        q[len - 4] = 0;
        q[len - 3] = QTYPE_AAAA as u8;
        let reply = handle_dns_query(&q, &routes).expect("AAAA empty reply");
        assert!(extract_a_records(&reply).is_empty());
        // RCODE = 0 (NOERROR) and QR = 1 (Response)
        assert_eq!(reply[2] & 0x80, 0x80);
        assert_eq!(reply[3] & 0x0F, 0);
    }
}
