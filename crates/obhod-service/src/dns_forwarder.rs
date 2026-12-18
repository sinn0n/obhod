use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use obhod_core::dns_wire::{
    build_a_response, build_empty_noerror_response, clamp_answer_ttls, parse_question,
    rewrite_tx_id, QTYPE_A, QTYPE_AAAA,
};
use obhod_core::nrpt::LOCAL_DNS_IP;
use obhod_core::smart_dns::{query_udp_dns, PASSTHROUGH_TTL_CAP};
use tracing::{info, warn};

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
        let sock = UdpSocket::bind(&bind_addr)
            .map_err(|e| format!("не удалось занять {bind_addr}: {e}"))?;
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
            // Keep Antigravity gate traffic on IPv4 so our verified Smart-DNS A-record is always chosen.
            return build_empty_noerror_response(query);
        }
        if q.qtype == QTYPE_A {
            let candidates = routes.usable_smart_dns_ips(&q.qname);
            if let Some((_, ip, ttl)) = candidates.first() {
                return build_a_response(query, *ip, *ttl);
            }
        }
    }

    // Fallback passthrough to clean reference DNS with short TTL cap so nothing gets poisoned.
    match query_udp_dns(FALLBACK_UPSTREAM_DNS, query, Duration::from_millis(1800)) {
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

/// Quick helper to test whether `127.0.0.53:53` is currently free.
pub fn is_local_dns_port_free() -> bool {
    let addr: SocketAddr = format!("{LOCAL_DNS_IP}:{LOCAL_DNS_PORT}")
        .parse()
        .expect("static loopback addr");
    UdpSocket::bind(addr).is_ok()
}
