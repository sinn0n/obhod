use std::collections::HashSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::dns_wire::{build_a_query, clamp_answer_ttls, extract_a_records};
use crate::paths::ObhodPaths;
use crate::ping::probe_tls_sni_addr;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_millis(1800);
const TLS_VERIFY_TIMEOUT: Duration = Duration::from_millis(2500);
pub const PASSTHROUGH_TTL_CAP: u32 = 15;

#[derive(Debug, Error)]
pub enum SmartDnsError {
    #[error("ошибка чтения smart-dns-pool.json: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка формата smart-dns-pool.json: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDnsPool {
    pub version: u32,
    pub gate_hosts: Vec<String>,
    pub reference_resolvers: Vec<String>,
    pub providers: Vec<SmartDnsProvider>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDnsProvider {
    pub name: String,
    pub ipv4: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct VerifiedSmartDnsCandidate {
    pub provider_name: String,
    pub resolver_ip: Ipv4Addr,
    pub substituted_ip: Ipv4Addr,
    pub ttl: u32,
    pub tls_rtt_ms: u32,
    pub raw_reply: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubstitutionVerdict {
    Substituted,
    Passthrough,
    InvalidIp,
}

pub fn load_smart_dns_pool(paths: &ObhodPaths) -> Result<SmartDnsPool, SmartDnsError> {
    let raw = fs::read_to_string(paths.smart_dns_pool_path())?;
    Ok(serde_json::from_str(&raw)?)
}

/// Classifies an IP returned by an unblock DNS provider against the genuine reference set.
pub fn classify_candidate_ip(ip: Ipv4Addr, reference_ips: &HashSet<Ipv4Addr>) -> SubstitutionVerdict {
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_link_local()
    {
        return SubstitutionVerdict::InvalidIp;
    }
    if reference_ips.contains(&ip) {
        return SubstitutionVerdict::Passthrough;
    }
    SubstitutionVerdict::Substituted
}

/// Sends a single UDP:53 DNS query packet and returns raw response bytes.
pub fn query_udp_dns(server: Ipv4Addr, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("UDP bind: {e}"))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| format!("UDP timeout: {e}"))?;
    let target = SocketAddr::V4(SocketAddrV4::new(server, 53));
    sock.send_to(query, target)
        .map_err(|e| format!("DNS send {server}: {e}"))?;

    let mut buf = [0u8; 1500];
    let (n, _) = sock
        .recv_from(&mut buf)
        .map_err(|e| format!("DNS recv {server}: {e}"))?;
    Ok(buf[..n].to_vec())
}

/// Resolves `host` across all reference DNS servers to collect genuine Google IPs.
pub fn query_reference_ips(pool: &SmartDnsPool, host: &str) -> HashSet<Ipv4Addr> {
    let q = build_a_query(0x5245, host);
    let mut set = HashSet::new();
    let handles: Vec<_> = pool
        .reference_resolvers
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .map(|ip| {
            let query = q.clone();
            std::thread::spawn(move || {
                query_udp_dns(ip, &query, DNS_QUERY_TIMEOUT)
                    .ok()
                    .map(|raw| extract_a_records(&raw))
                    .unwrap_or_default()
            })
        })
        .collect();

    for h in handles {
        if let Ok(recs) = h.join() {
            for (ip, _) in recs {
                set.insert(ip);
            }
        }
    }
    set
}

/// Races all enabled Smart-DNS providers (plus optional `custom_dns` IPv4) against reference DNS,
/// filters for genuinely substituted IPs, verifies TLS ClientHello liveness, and returns them fastest-first.
pub fn probe_smart_dns_for_host(
    pool: &SmartDnsPool,
    host: &str,
    custom_dns: Option<&str>,
) -> Vec<VerifiedSmartDnsCandidate> {
    let reference_ips = query_reference_ips(pool, host);
    let mut candidates: Vec<(String, Ipv4Addr)> = Vec::new();

    if let Some(custom) = custom_dns {
        if let Ok(ip) = custom.trim().parse::<Ipv4Addr>() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                candidates.push(("свой DNS".to_string(), ip));
            }
        }
    }

    for p in &pool.providers {
        if !p.enabled {
            continue;
        }
        if let Ok(ip) = p.ipv4.trim().parse::<Ipv4Addr>() {
            candidates.push((p.name.clone(), ip));
        }
    }

    let host_owned = host.to_string();
    let handles: Vec<_> = candidates
        .into_iter()
        .map(|(name, resolver_ip)| {
            let h = host_owned.clone();
            let refs = reference_ips.clone();
            std::thread::spawn(move || {
                let query = build_a_query(0x4F42, &h);
                let mut raw = query_udp_dns(resolver_ip, &query, DNS_QUERY_TIMEOUT).ok()?;
                let recs = extract_a_records(&raw);
                let (ip, ttl) = recs.into_iter().next()?;
                if classify_candidate_ip(ip, &refs) != SubstitutionVerdict::Substituted {
                    clamp_answer_ttls(&mut raw, PASSTHROUGH_TTL_CAP);
                    return None;
                }
                let t0 = Instant::now();
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, 443));
                let tls_rtt_ms = probe_tls_sni_addr(addr, &h, TLS_VERIFY_TIMEOUT).ok()?;
                let _ = t0;
                Some(VerifiedSmartDnsCandidate {
                    provider_name: name,
                    resolver_ip,
                    substituted_ip: ip,
                    ttl: ttl.clamp(15, 120),
                    tls_rtt_ms,
                    raw_reply: raw,
                })
            })
        })
        .collect();

    let mut verified: Vec<VerifiedSmartDnsCandidate> = handles
        .into_iter()
        .filter_map(|h| h.join().ok().flatten())
        .collect();

    verified.sort_by_key(|c| c.tls_rtt_ms);
    verified
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_substituted_vs_passthrough_vs_private() {
        let mut refs = HashSet::new();
        refs.insert(Ipv4Addr::new(142, 250, 74, 10));

        assert_eq!(
            classify_candidate_ip(Ipv4Addr::new(142, 250, 74, 10), &refs),
            SubstitutionVerdict::Passthrough
        );
        assert_eq!(
            classify_candidate_ip(Ipv4Addr::new(45, 155, 204, 190), &refs),
            SubstitutionVerdict::Substituted
        );
        assert_eq!(
            classify_candidate_ip(Ipv4Addr::new(127, 0, 0, 1), &refs),
            SubstitutionVerdict::InvalidIp
        );
        assert_eq!(
            classify_candidate_ip(Ipv4Addr::new(192, 168, 1, 1), &refs),
            SubstitutionVerdict::InvalidIp
        );
    }
}
