use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use obhod_core::smart_dns::{
    probe_smart_dns_for_host, SmartDnsPool, VerifiedSmartDnsCandidate,
};
use tracing::info;

const INITIAL_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_COOLDOWN: Duration = Duration::from_secs(600);
const SWITCH_MARGIN_PCT: u32 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamProxyKind {
    HttpConnect,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUpstreamProxy {
    pub kind: UpstreamProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Parses `http://[user:pass@]host:port` or `socks5://[user:pass@]host:port`.
pub fn parse_upstream_proxy(raw: &str) -> Result<ParsedUpstreamProxy, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("пустой адрес прокси".to_string());
    }
    let (kind, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (UpstreamProxyKind::HttpConnect, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (UpstreamProxyKind::HttpConnect, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5://") {
        (UpstreamProxyKind::Socks5, r)
    } else {
        (UpstreamProxyKind::HttpConnect, trimmed)
    };

    let rest = rest.trim_end_matches('/');
    let (creds, hostport) = match rest.rsplit_once('@') {
        Some((c, hp)) => (Some(c), hp),
        None => (None, rest),
    };

    let (username, password) = match creds {
        Some(c) => match c.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(c.to_string()), None),
        },
        None => (None, None),
    };

    let (host, port_str) = hostport
        .rsplit_once(':')
        .ok_or_else(|| format!("в адресе прокси не указан порт: '{trimmed}'"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("некорректный порт прокси: '{port_str}'"))?;
    if host.is_empty() || port == 0 {
        return Err(format!("некорректный адрес прокси: '{trimmed}'"));
    }

    Ok(ParsedUpstreamProxy {
        kind,
        host: host.to_string(),
        port,
        username,
        password,
    })
}

#[derive(Debug, Clone)]
struct CooldownEntry {
    fail_streak: u32,
    until: Instant,
}

#[derive(Debug, Clone)]
pub struct CachedHostCandidate {
    pub candidate: VerifiedSmartDnsCandidate,
    pub fetched_at: Instant,
}

#[derive(Default)]
struct InnerState {
    user_proxy: Option<ParsedUpstreamProxy>,
    custom_dns: Option<String>,
    host_candidates: HashMap<String, Vec<CachedHostCandidate>>,
    cooldowns: HashMap<String, CooldownEntry>,
    active_route_label: String,
}

/// Shared, thread-safe route selector for the Antigravity contour.
#[derive(Clone)]
pub struct RouteTable {
    pool: Arc<SmartDnsPool>,
    state: Arc<Mutex<InnerState>>,
}

impl RouteTable {
    pub fn new(
        pool: SmartDnsPool,
        custom_proxy: Option<&str>,
        custom_dns: Option<&str>,
    ) -> Self {
        let user_proxy = custom_proxy.and_then(|raw| parse_upstream_proxy(raw).ok());
        let label = if user_proxy.is_some() {
            "свой прокси".to_string()
        } else {
            "Smart-DNS (инициализация)".to_string()
        };

        Self {
            pool: Arc::new(pool),
            state: Arc::new(Mutex::new(InnerState {
                user_proxy,
                custom_dns: custom_dns.map(String::from),
                host_candidates: HashMap::new(),
                cooldowns: HashMap::new(),
                active_route_label: label,
            })),
        }
    }

    pub fn gate_hosts(&self) -> &[String] {
        &self.pool.gate_hosts
    }

    pub fn is_gate_host(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.pool
            .gate_hosts
            .iter()
            .any(|g| g.eq_ignore_ascii_case(&h))
    }

    pub fn active_route_label(&self) -> String {
        self.state
            .lock()
            .map(|g| g.active_route_label.clone())
            .unwrap_or_default()
    }

    pub fn user_proxy_if_ready(&self) -> Option<ParsedUpstreamProxy> {
        let g = self.state.lock().ok()?;
        let proxy = g.user_proxy.clone()?;
        let key = format!("proxy:{}:{}", proxy.host, proxy.port);
        if is_in_cooldown(&g.cooldowns, &key) {
            return None;
        }
        Some(proxy)
    }

    /// Probes all configured gate hosts against the Smart-DNS pool and refreshes cache.
    pub fn refresh_all_hosts(&self) {
        let custom_dns = self
            .state
            .lock()
            .ok()
            .and_then(|g| g.custom_dns.clone());

        for host in &self.pool.gate_hosts {
            let verified = probe_smart_dns_for_host(&self.pool, host, custom_dns.as_deref());
            let now = Instant::now();
            if let Ok(mut g) = self.state.lock() {
                if !verified.is_empty() {
                    let best = &verified[0];
                    // Apply 20% hysteresis margin if current winner is still valid & close in latency
                    let keep_existing = g
                        .host_candidates
                        .get(&host.to_ascii_lowercase())
                        .and_then(|prev| prev.first())
                        .is_some_and(|prev_best| {
                            verified.iter().any(|c| {
                                c.substituted_ip == prev_best.candidate.substituted_ip
                                    && c.tls_rtt_ms * 100
                                        <= best.tls_rtt_ms * (100 + SWITCH_MARGIN_PCT)
                            })
                        });

                    if !keep_existing {
                        info!(
                            host = %host,
                            provider = %best.provider_name,
                            rtt_ms = best.tls_rtt_ms,
                            count = verified.len(),
                            "Smart-DNS маршрут обновлён"
                        );
                        if g.user_proxy.is_none() {
                            g.active_route_label = format!(
                                "Smart-DNS ({}, {} мс)",
                                best.provider_name, best.tls_rtt_ms
                            );
                        }
                        let wrapped = verified
                            .into_iter()
                            .map(|c| CachedHostCandidate {
                                candidate: c,
                                fetched_at: now,
                            })
                            .collect();
                        g.host_candidates.insert(host.to_ascii_lowercase(), wrapped);
                    }
                }
            }
        }
    }

    /// Returns usable Smart-DNS candidates for `host` (excluding entries currently in cooldown).
    pub fn usable_smart_dns_ips(&self, host: &str) -> Vec<(String, Ipv4Addr, u32)> {
        let key = host.trim().to_ascii_lowercase();
        let Ok(g) = self.state.lock() else {
            return Vec::new();
        };
        let Some(list) = g.host_candidates.get(&key) else {
            return Vec::new();
        };
        list.iter()
            .filter_map(|item| {
                let cd_key = format!("ip:{}", item.candidate.substituted_ip);
                if is_in_cooldown(&g.cooldowns, &cd_key) {
                    return None;
                }
                let elapsed = item.fetched_at.elapsed().as_secs() as u32;
                let rem_ttl = item.candidate.ttl.saturating_sub(elapsed).max(15);
                Some((
                    item.candidate.provider_name.clone(),
                    item.candidate.substituted_ip,
                    rem_ttl,
                ))
            })
            .collect()
    }

    pub fn mark_failure(&self, route_key: &str) {
        if let Ok(mut g) = self.state.lock() {
            let entry = g
                .cooldowns
                .entry(route_key.to_string())
                .or_insert_with(|| CooldownEntry {
                    fail_streak: 0,
                    until: Instant::now(),
                });
            entry.fail_streak = entry.fail_streak.saturating_add(1);
            let mult = 1u32 << (entry.fail_streak.saturating_sub(1).min(4));
            let dur = INITIAL_COOLDOWN.saturating_mul(mult).min(MAX_COOLDOWN);
            entry.until = Instant::now() + dur;
        }
    }

    pub fn mark_success(&self, route_key: &str, label: &str) {
        if let Ok(mut g) = self.state.lock() {
            g.cooldowns.remove(route_key);
            g.active_route_label = label.to_string();
        }
    }
}

fn is_in_cooldown(map: &HashMap<String, CooldownEntry>, key: &str) -> bool {
    map.get(key).is_some_and(|e| Instant::now() < e.until)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_and_socks5_upstream_proxies() {
        let p1 = parse_upstream_proxy("http://alice:secret@1.2.3.4:8080").unwrap();
        assert_eq!(p1.kind, UpstreamProxyKind::HttpConnect);
        assert_eq!(p1.host, "1.2.3.4");
        assert_eq!(p1.port, 8080);
        assert_eq!(p1.username.as_deref(), Some("alice"));
        assert_eq!(p1.password.as_deref(), Some("secret"));

        let p2 = parse_upstream_proxy("socks5://proxy.example.com:1080").unwrap();
        assert_eq!(p2.kind, UpstreamProxyKind::Socks5);
        assert_eq!(p2.host, "proxy.example.com");
        assert_eq!(p2.port, 1080);
        assert!(p2.username.is_none());

        assert!(parse_upstream_proxy("invalid-no-port").is_err());
    }
}
