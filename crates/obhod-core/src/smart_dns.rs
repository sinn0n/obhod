use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::time::Duration;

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
use crate::paths::ObhodPaths;
use crate::ping::probe_tls_sni_addr;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_millis(2000);
const DOH_TIMEOUT_MS: i32 = 3500;
const TLS_VERIFY_TIMEOUT: Duration = Duration::from_millis(2800);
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
    #[serde(default)]
    pub ipv4: Option<String>,
    #[serde(default)]
    pub doh_url: Option<String>,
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
    Doh(String),
}

#[derive(Debug, Clone)]
pub struct VerifiedSmartDnsCandidate {
    pub provider_name: String,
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

/// Sends an RFC 8484 DNS-over-HTTPS query over native Windows WinHTTP with **HTTP/2** enabled
/// (required by providers like `dns.dns-ai.ru`, which reject HTTP/1.1 with 505).
pub fn query_doh_winhttp(doh_url: &str, query: &[u8]) -> Result<Vec<u8>, String> {
    let (host, port, base_path) = parse_https_url(doh_url)?;
    let b64 = base64url_no_pad(query);
    let full_path = if base_path.contains('?') {
        format!("{base_path}&dns={b64}")
    } else {
        format!("{base_path}?dns={b64}")
    };

    let ua = to_wide("Obhod-DoH/1.0");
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

        // Enable HTTP/2 natively on the session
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

/// Races all enabled Smart-DNS providers (HTTP/2 DoH + UDP:53 + optional `custom_dns`) against
/// reference DNS, filters for genuinely substituted IPs, verifies TLS ClientHello liveness,
/// and returns candidates fastest-first.
pub fn probe_smart_dns_for_host(
    pool: &SmartDnsPool,
    host: &str,
    custom_dns: Option<&str>,
) -> Vec<VerifiedSmartDnsCandidate> {
    let reference_ips = query_reference_ips(pool, host);
    let mut candidates: Vec<(String, CandidateEndpoint)> = Vec::new();

    if let Some(custom) = custom_dns {
        let trimmed = custom.trim();
        if trimmed.starts_with("https://") {
            candidates.push(("свой DoH".to_string(), CandidateEndpoint::Doh(trimmed.to_string())));
        } else if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            if !ip.is_loopback() && !ip.is_unspecified() {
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
                candidates.push((p.name.clone(), CandidateEndpoint::Doh(url.clone())));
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
                        query_udp_dns(ip, &query, DNS_QUERY_TIMEOUT).ok()?
                    }
                    CandidateEndpoint::Doh(ref url) => query_doh_winhttp(url, &query).ok()?,
                };
                let recs = extract_a_records(&raw);
                let (ip, ttl) = recs.into_iter().next()?;
                if classify_candidate_ip(ip, &refs) != SubstitutionVerdict::Substituted {
                    clamp_answer_ttls(&mut raw, PASSTHROUGH_TTL_CAP);
                    return None;
                }
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, 443));
                let tls_rtt_ms = probe_tls_sni_addr(addr, &h, TLS_VERIFY_TIMEOUT).ok()?;
                Some(VerifiedSmartDnsCandidate {
                    provider_name: name,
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

fn base64url_no_pad(input: &[u8]) -> String {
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
