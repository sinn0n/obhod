use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetOption, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, WINHTTP_PROTOCOL_FLAG_HTTP2,
};

use crate::dns_wire::{build_a_query, clamp_answer_ttls, extract_a_records};
use crate::doh_h2::{base64url_no_pad, query_doh_h2_ip};
use crate::net_pin::{bind_udp_v4_pinned, connect_tcp_pinned, current_isp_pin_if_index};
use crate::paths::ObhodPaths;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_millis(2000);
const DOH_H2_PINNED_TIMEOUT: Duration = Duration::from_millis(1600);
const DOH_H2_TIMEOUT: Duration = Duration::from_millis(2600);
const DOH_TIMEOUT_MS: i32 = 3500;
const TLS_PINNED_TIMEOUT: Duration = Duration::from_millis(1600);
const TLS_VERIFY_TIMEOUT: Duration = Duration::from_millis(2800);
pub const PASSTHROUGH_TTL_CAP: u32 = 15;

const DEFAULT_REFERENCE_RESOLVERS: [Ipv4Addr; 2] =
    [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)];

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
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub doh_url: Option<String>,
    /// Explicit IPv4/IPv6 addresses for DoH endpoints so we can connect directly via
    /// pinned `IP_UNICAST_IF` sockets even when system DNS is broken or behind a VPN.
    #[serde(default)]
    pub doh_ips: Vec<String>,
    #[serde(default)]
    pub endpoints_feed_url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
enum CandidateEndpoint {
    Udp(Ipv4Addr),
    Doh { url: String, ips: Vec<IpAddr> },
}

#[derive(Debug, Clone)]
pub struct VerifiedSmartDnsCandidate {
    pub provider_name: String,
    pub substituted_ip: Ipv4Addr,
    pub ttl: u32,
    pub tls_rtt_ms: u32,
    pub use_isp_pin: bool,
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

/// True if an IPv4 address is a genuine routable public internet address
/// (rejects loopback, RFC1918 private, CGNAT 100.64/10, TUN Fake-IP 198.18/15, link-local, multicast).
pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_fake_ip_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !is_cgnat
        && !is_fake_ip_benchmark
        && o[0] != 0
        && o[0] < 240
}

/// Classifies an IP returned by an unblock DNS provider against the genuine reference set.
pub fn classify_candidate_ip(ip: Ipv4Addr, reference_ips: &HashSet<Ipv4Addr>) -> SubstitutionVerdict {
    if !is_public_ipv4(ip) {
        return SubstitutionVerdict::InvalidIp;
    }
    if reference_ips.contains(&ip) {
        return SubstitutionVerdict::Passthrough;
    }
    SubstitutionVerdict::Substituted
}

/// Sends a single UDP:53 DNS query packet and returns raw response bytes.
pub fn query_udp_dns(server: Ipv4Addr, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    query_udp_dns_pinned(server, query, timeout, 0)
}

/// Sends a single UDP:53 DNS query packet optionally pinned to `pin_if_index` via `IP_UNICAST_IF`.
pub fn query_udp_dns_pinned(
    server: Ipv4Addr,
    query: &[u8],
    timeout: Duration,
    pin_if_index: u32,
) -> Result<Vec<u8>, String> {
    let sock = bind_udp_v4_pinned(pin_if_index).map_err(|e| format!("UDP bind: {e}"))?;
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

/// Resolves genuine public IPv4 addresses for `host` directly via reference DNS (`8.8.8.8`/`1.1.1.1`)
/// over the physical ISP link (`IP_UNICAST_IF` when VPN is active), bypassing local NRPT / Fake-IP.
pub fn resolve_genuine_ipv4(host: &str, timeout: Duration) -> Vec<Ipv4Addr> {
    let pin = current_isp_pin_if_index();
    resolve_genuine_ipv4_with_resolvers(host, &DEFAULT_REFERENCE_RESOLVERS, timeout, pin)
}

fn resolve_genuine_ipv4_with_resolvers(
    host: &str,
    resolvers: &[Ipv4Addr],
    timeout: Duration,
    pin: u32,
) -> Vec<Ipv4Addr> {
    let q = build_a_query(0x5245, host);
    let handles: Vec<_> = resolvers
        .iter()
        .copied()
        .map(|server| {
            let query = q.clone();
            std::thread::spawn(move || {
                // Try pinned first when VPN is up; fall back to unpinned if pinned interface cannot reach server.
                let raw = query_udp_dns_pinned(server, &query, timeout, pin)
                    .or_else(|_| {
                        if pin != 0 {
                            query_udp_dns_pinned(server, &query, timeout, 0)
                        } else {
                            Err("skip".to_string())
                        }
                    })
                    .ok()?;
                Some(extract_a_records(&raw))
            })
        })
        .collect();

    let mut out = Vec::new();
    for h in handles {
        if let Ok(Some(recs)) = h.join() {
            for (ip, _) in recs {
                if is_public_ipv4(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

/// Sends an RFC 8484 DNS-over-HTTPS query over our pinned HTTP/2 (`rustls` + `h2`) client
/// against direct IPs, falling back to Windows WinHTTP only when unpinned.
pub fn query_doh_pinned(
    doh_url: &str,
    explicit_ips: &[IpAddr],
    query: &[u8],
    pin_if_index: u32,
) -> Result<Vec<u8>, String> {
    let (host, port, base_path) = parse_https_url(doh_url)?;

    let mut target_ips: Vec<IpAddr> = explicit_ips.to_vec();
    if target_ips.is_empty() {
        // Resolve the DoH server's own public IPv4 via reference DNS (pinned to ISP if VPN is on).
        for ip in resolve_genuine_ipv4(&host, DNS_QUERY_TIMEOUT) {
            target_ips.push(IpAddr::V4(ip));
        }
        if target_ips.is_empty() {
            if let Ok(addrs) = (host.as_str(), port).to_socket_addrs() {
                for a in addrs {
                    if let IpAddr::V4(v4) = a.ip() {
                        if is_public_ipv4(v4) && !target_ips.contains(&IpAddr::V4(v4)) {
                            target_ips.push(IpAddr::V4(v4));
                        }
                    }
                }
            }
        }
    }

    // Race all explicit DoH IPs in parallel so one retired/slow node never blocks a healthy sibling.
    // When a VPN is active (`pin_if_index != 0`), try ISP-pinned first with a short budget,
    // and fall back to default route (`0`) if the VPN blocks direct ISP TCP via WFP/kill-switch.
    let mut attempts = vec![(pin_if_index, if pin_if_index != 0 { DOH_H2_PINNED_TIMEOUT } else { DOH_H2_TIMEOUT })];
    if pin_if_index != 0 {
        attempts.push((0, DOH_H2_TIMEOUT));
    }

    let mut last_err = String::from("нет адресов DoH-сервера");
    for (try_pin, budget) in attempts {
        let (tx, rx) = std::sync::mpsc::channel::<Result<Vec<u8>, String>>();
        let mut spawned = 0usize;
        for &ip in &target_ips {
            let tx_c = tx.clone();
            let h = host.clone();
            let bp = base_path.clone();
            let q = query.to_vec();
            spawned += 1;
            std::thread::spawn(move || {
                let res = query_doh_h2_ip(&h, port, &bp, ip, &q, budget, try_pin);
                let _ = tx_c.send(res);
            });
        }
        drop(tx);
        for _ in 0..spawned {
            match rx.recv_timeout(budget + Duration::from_millis(300)) {
                Ok(Ok(body)) => return Ok(body),
                Ok(Err(e)) => last_err = e,
                Err(_) => break,
            }
        }
    }

    if pin_if_index == 0 {
        return query_doh_winhttp(doh_url, query).map_err(|w| format!("{last_err}; winhttp: {w}"));
    }
    Err(last_err)
}

/// Native Windows WinHTTP HTTP/2 DoH fallback (used only when no VPN pinning is required).
pub fn query_doh_winhttp(doh_url: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let (host, port, base_path) = parse_https_url(doh_url)?;
    let b64 = base64url_no_pad(query);
    let full_path = if base_path.contains('?') {
        format!("{base_path}&dns={b64}")
    } else {
        format!("{base_path}?dns={b64}")
    };

    let ua = to_wide("Obhod-DoH/1.1");
    let host_w = to_wide(&host);
    let method_w = to_wide("GET");
    let path_w = to_wide(&full_path);
    let headers_w = to_wide("Accept: application/dns-message\r\n");

    unsafe {
        let session = WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen failed".to_string());
        }

        let http2_flag: u32 = WINHTTP_PROTOCOL_FLAG_HTTP2;
        WinHttpSetOption(
            session,
            WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
            (&http2_flag as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        WinHttpSetTimeouts(
            session,
            DOH_TIMEOUT_MS,
            DOH_TIMEOUT_MS,
            DOH_TIMEOUT_MS,
            DOH_TIMEOUT_MS,
        );

        let conn = WinHttpConnect(session, host_w.as_ptr(), port, 0);
        if conn.is_null() {
            WinHttpCloseHandle(session);
            return Err(format!("WinHttpConnect failed for {host}:{port}"));
        }

        let req = WinHttpOpenRequest(
            conn,
            method_w.as_ptr(),
            path_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest failed".to_string());
        }

        WinHttpAddRequestHeaders(
            req,
            headers_w.as_ptr(),
            u32::MAX,
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
        );

        let send_ok = WinHttpSendRequest(req, ptr::null(), 0, ptr::null(), 0, 0, 0);
        if send_ok == 0 {
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err(format!("WinHttpSendRequest failed for {doh_url}"));
        }

        if WinHttpReceiveResponse(req, ptr::null_mut()) == 0 {
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err(format!("WinHttpReceiveResponse failed for {doh_url}"));
        }

        let mut body = Vec::new();
        loop {
            let mut avail = 0u32;
            if WinHttpQueryDataAvailable(req, &mut avail) == 0 || avail == 0 {
                break;
            }
            let chunk_len = (avail as usize).min(4096);
            let mut chunk = vec![0u8; chunk_len];
            let mut read = 0u32;
            if WinHttpReadData(req, chunk.as_mut_ptr().cast(), chunk_len as u32, &mut read) == 0
                || read == 0
            {
                break;
            }
            body.extend_from_slice(&chunk[..read as usize]);
            if body.len() > 8192 {
                break;
            }
        }

        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);

        if body.len() < 12 {
            return Err(format!("DoH {doh_url} вернул пустой/не-DNS ответ"));
        }
        Ok(body)
    }
}

/// Resolves `host` across all reference DNS servers (pinned to ISP if VPN is active)
/// to collect genuine Google IPv4 addresses.
pub fn query_reference_ips(pool: &SmartDnsPool, host: &str) -> HashSet<Ipv4Addr> {
    let pin = current_isp_pin_if_index();
    let resolvers: Vec<Ipv4Addr> = pool
        .reference_resolvers
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .collect();
    let list = if resolvers.is_empty() {
        resolve_genuine_ipv4_with_resolvers(host, &DEFAULT_REFERENCE_RESOLVERS, DNS_QUERY_TIMEOUT, pin)
    } else {
        resolve_genuine_ipv4_with_resolvers(host, &resolvers, DNS_QUERY_TIMEOUT, pin)
    };
    list.into_iter().collect()
}

fn verify_tls_cert_cfg() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls ring protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

/// Performs a full TLS handshake against `addr` verifying that the peer presents a valid
/// trusted certificate matching `sni_host` (prevents retired/hijacked Smart-DNS IPs).
fn probe_verified_tls_pinned(
    addr: SocketAddr,
    sni_host: &str,
    timeout: Duration,
    pin_if_index: u32,
) -> Result<u32, String> {
    let start = Instant::now();
    let tcp = connect_tcp_pinned(addr, timeout, pin_if_index)
        .map_err(|e| format!("TCP {addr}: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let sni = ServerName::try_from(sni_host.to_string()).map_err(|e| e.to_string())?;
    let conn = ClientConnection::new(verify_tls_cert_cfg(), sni).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("TLS cert verify {sni_host}@{addr}: {e}"))?;
    }
    Ok(start.elapsed().as_millis() as u32)
}

/// Races all enabled Smart-DNS providers (pinned HTTP/2 DoH + UDP:53 + optional `custom_dns`)
/// against reference DNS, filters for genuinely substituted public IPv4s, verifies live TLS
/// ClientHello SNI liveness over the physical ISP link, and returns candidates fastest-first.
pub fn probe_smart_dns_for_host(
    pool: &SmartDnsPool,
    host: &str,
    custom_dns: Option<&str>,
) -> Vec<VerifiedSmartDnsCandidate> {
    let pin = current_isp_pin_if_index();
    let reference_ips = query_reference_ips(pool, host);
    let mut candidates: Vec<(String, CandidateEndpoint)> = Vec::new();

    if let Some(custom) = custom_dns {
        let trimmed = custom.trim();
        if trimmed.starts_with("https://") {
            candidates.push((
                "свой DoH".to_string(),
                CandidateEndpoint::Doh {
                    url: trimmed.to_string(),
                    ips: Vec::new(),
                },
            ));
        } else if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            if is_public_ipv4(ip) {
                candidates.push(("свой DNS".to_string(), CandidateEndpoint::Udp(ip)));
            }
        }
    }

    for p in &pool.providers {
        if !p.enabled {
            continue;
        }
        if let Some(ref url) = p.doh_url {
            if url.starts_with("https://") {
                let ips: Vec<IpAddr> = p
                    .doh_ips
                    .iter()
                    .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                    .collect();
                candidates.push((
                    p.name.clone(),
                    CandidateEndpoint::Doh {
                        url: url.clone(),
                        ips,
                    },
                ));
                continue;
            }
        }
        if let Some(ref ip_str) = p.ipv4 {
            if let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() {
                candidates.push((p.name.clone(), CandidateEndpoint::Udp(ip)));
            }
        }
    }

    let host_owned = host.to_string();
    let handles: Vec<_> = candidates
        .into_iter()
        .map(|(name, endpoint)| {
            let h = host_owned.clone();
            let refs = reference_ips.clone();
            std::thread::spawn(move || {
                let query = build_a_query(0x4F42, &h);
                let mut raw = match endpoint {
                    CandidateEndpoint::Udp(ip) => {
                        query_udp_dns_pinned(ip, &query, DNS_QUERY_TIMEOUT, pin).ok()?
                    }
                    CandidateEndpoint::Doh { ref url, ref ips } => {
                        query_doh_pinned(url, ips, &query, pin).ok()?
                    }
                };
                let recs = extract_a_records(&raw);
                for (ip, ttl) in recs {
                    if classify_candidate_ip(ip, &refs) != SubstitutionVerdict::Substituted {
                        continue;
                    }
                    let addr = SocketAddr::V4(SocketAddrV4::new(ip, 443));
                    let tls_res = if pin != 0 {
                        probe_verified_tls_pinned(addr, &h, TLS_PINNED_TIMEOUT, pin)
                            .map(|ms| (ms, true))
                            .or_else(|_| {
                                probe_verified_tls_pinned(addr, &h, TLS_VERIFY_TIMEOUT, 0)
                                    .map(|ms| (ms, false))
                            })
                    } else {
                        probe_verified_tls_pinned(addr, &h, TLS_VERIFY_TIMEOUT, 0)
                            .map(|ms| (ms, false))
                    };
                    if let Ok((tls_rtt_ms, use_isp_pin)) = tls_res {
                        return Some(VerifiedSmartDnsCandidate {
                            provider_name: name,
                            substituted_ip: ip,
                            ttl: ttl.clamp(15, 120),
                            tls_rtt_ms,
                            use_isp_pin,
                            raw_reply: raw,
                        });
                    }
                }
                clamp_answer_ttls(&mut raw, PASSTHROUGH_TTL_CAP);
                None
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

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| format!("ожидается https:// URL: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/dns-query"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(443)),
        None => (authority, 443),
    };
    if host.is_empty() {
        return Err(format!("пустой хост в URL: {url}"));
    }
    Ok((host.to_string(), port, path.to_string()))
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_substituted_vs_passthrough_vs_private_and_fake_ip() {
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
        // RFC 2544 TUN Fake-IP (e.g., Redflag VPN / Clash / Sing-box) must be rejected
        assert_eq!(
            classify_candidate_ip(Ipv4Addr::new(198, 18, 147, 120), &refs),
            SubstitutionVerdict::InvalidIp
        );
    }

    #[test]
    fn parses_doh_url_and_encodes_base64url() {
        let (h, p, path) = parse_https_url("https://dns.dns-ai.ru/dns-query").unwrap();
        assert_eq!(h, "dns.dns-ai.ru");
        assert_eq!(p, 443);
        assert_eq!(path, "/dns-query");
        assert_eq!(base64url_no_pad(b"foo"), "Zm9v");
        assert_eq!(base64url_no_pad(b"f"), "Zg");
    }
}
