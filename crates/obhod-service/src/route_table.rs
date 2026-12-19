use std::collections::HashMap;
use std::net::{Ipv4Addr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use obhod_core::smart_dns::{
    probe_smart_dns_for_host, SmartDnsPool, VerifiedSmartDnsCandidate,
};
use tracing::{info, warn};

const INITIAL_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_COOLDOWN: Duration = Duration::from_secs(600);
const REGION_PENALTY_INITIAL: Duration = Duration::from_secs(10 * 60);
const REGION_PENALTY_MAX: Duration = Duration::from_secs(2 * 60 * 60);
const PROOF_PROTECTS_FOR: Duration = Duration::from_secs(90);
const PROOF_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const SWITCH_MARGIN_PCT: u32 = 20;
const ON_DEMAND_MIN_INTERVAL: Duration = Duration::from_secs(15);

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

struct ActiveGateTunnel {
    id: u64,
    host: String,
    route_ip: Option<Ipv4Addr>,
    client_ctrl: TcpStream,
    upstream_ctrl: TcpStream,
}

#[derive(Default)]
struct InnerState {
    user_proxy: Option<ParsedUpstreamProxy>,
    custom_dns: Option<String>,
    host_candidates: HashMap<String, Vec<CachedHostCandidate>>,
    last_probe_attempt: HashMap<String, Instant>,
    cooldowns: HashMap<String, CooldownEntry>,
    region_refused_ips: HashMap<Ipv4Addr, CooldownEntry>,
    proven_ips: HashMap<Ipv4Addr, Instant>,
    open_tunnels: Vec<ActiveGateTunnel>,
    last_used_ip: Option<(Ipv4Addr, Instant)>,
    last_used_ip_by_host: HashMap<String, (Ipv4Addr, Instant)>,
    active_route_label: String,
}

/// Shared, thread-safe route selector & active-tunnel controller for the Antigravity contour.
#[derive(Clone)]
pub struct RouteTable {
    pool: Arc<SmartDnsPool>,
    state: Arc<Mutex<InnerState>>,
    loopback_door_active: Arc<AtomicBool>,
    next_tunnel_id: Arc<AtomicU64>,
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
            "Smart-DNS (мульти-выход)".to_string()
        };

        Self {
            pool: Arc::new(pool),
            state: Arc::new(Mutex::new(InnerState {
                user_proxy,
                custom_dns: custom_dns.map(String::from),
                active_route_label: label,
                ..InnerState::default()
            })),
            loopback_door_active: Arc::new(AtomicBool::new(false)),
            next_tunnel_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn set_loopback_door_active(&self, active: bool) {
        self.loopback_door_active.store(active, Ordering::SeqCst);
    }

    pub fn is_loopback_door_active(&self) -> bool {
        self.loopback_door_active.load(Ordering::SeqCst)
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

    /// Probes all configured gate hosts in parallel (reusing pooled HTTP/2 sockets).
    pub fn refresh_all_hosts(&self) {
        std::thread::scope(|scope| {
            for host in &self.pool.gate_hosts {
                let this = self.clone();
                let h = host.clone();
                scope.spawn(move || {
                    this.refresh_host(&h);
                });
            }
        });
    }

    /// Ensures `host` has at least one non-benched Smart-DNS candidate (fast on-demand lookup on cold start).
    pub fn ensure_host_ready(&self, host: &str) {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let should_probe = self
            .state
            .lock()
            .map(|mut g| {
                let has_usable = g.host_candidates.get(&key).is_some_and(|list| {
                    list.iter().any(|item| {
                        let ip = item.candidate.substituted_ip;
                        !is_in_cooldown(&g.cooldowns, &format!("ip:{ip}"))
                            && !is_ip_region_refused(&g.region_refused_ips, ip)
                    })
                });
                if has_usable {
                    return false;
                }
                if g.last_probe_attempt
                    .get(&key)
                    .is_some_and(|at| at.elapsed() < ON_DEMAND_MIN_INTERVAL)
                {
                    return false;
                }
                g.last_probe_attempt.insert(key.clone(), Instant::now());
                true
            })
            .unwrap_or(false);

        if should_probe {
            self.refresh_host(&key);
        }
    }

    /// Probes a single gate host against the Smart-DNS pool and updates cached candidates.
    pub fn refresh_host(&self, host: &str) {
        let host_key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let custom_dns = self
            .state
            .lock()
            .ok()
            .and_then(|mut g| {
                g.last_probe_attempt.insert(host_key.clone(), Instant::now());
                g.custom_dns.clone()
            });

        let verified = probe_smart_dns_for_host(&self.pool, &host_key, custom_dns.as_deref());
        self.store_verified_candidates(&host_key, verified);
    }

    pub fn store_verified_candidates(
        &self,
        host: &str,
        verified: Vec<VerifiedSmartDnsCandidate>,
    ) {
        let host_key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let now = Instant::now();
        if let Ok(mut g) = self.state.lock() {
            if !verified.is_empty() {
                let best = &verified[0];
                let keep_existing = g
                    .host_candidates
                    .get(&host_key)
                    .and_then(|prev| prev.first())
                    .is_some_and(|prev_best| {
                        let prev_ip = prev_best.candidate.substituted_ip;
                        !is_ip_region_refused(&g.region_refused_ips, prev_ip)
                            && verified.len() == g.host_candidates.get(&host_key).map_or(0, Vec::len)
                            && verified.iter().any(|c| {
                                c.substituted_ip == prev_ip
                                    && c.priority_tier <= best.priority_tier
                                    && c.tls_rtt_ms * 100
                                        <= best.tls_rtt_ms * (100 + SWITCH_MARGIN_PCT)
                            })
                    });

                if !keep_existing {
                    info!(
                        host = %host_key,
                        provider = %best.provider_name,
                        ip = %best.substituted_ip,
                        rtt_ms = best.tls_rtt_ms,
                        count = verified.len(),
                        "Smart-DNS пул маршрутов обновлён"
                    );
                    if g.user_proxy.is_none() {
                        g.active_route_label = format!(
                            "Smart-DNS ({}, {} вых., {} мс)",
                            best.provider_name,
                            verified.len(),
                            best.tls_rtt_ms
                        );
                    }
                    let wrapped = verified
                        .into_iter()
                        .map(|c| CachedHostCandidate {
                            candidate: c,
                            fetched_at: now,
                        })
                        .collect();
                    g.host_candidates.insert(host_key, wrapped);
                }
            }
        }
    }

    /// Returns usable Smart-DNS candidates for `host` ordered by:
    /// 1. Model-proven exits (`proven_ips` within `PROOF_TTL`) first!
    /// 2. `priority_tier` (Amsterdam/non-RU exits ahead of Moscow default exits)
    /// 3. Measured TLS+HTTP RTT (`tls_rtt_ms`)
    ///
    /// Excludes any exit currently in connect cooldown or `region-400` bench!
    pub fn usable_smart_dns_ips(&self, host: &str) -> Vec<(String, Ipv4Addr, u32, bool)> {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let Ok(g) = self.state.lock() else {
            return Vec::new();
        };
        let Some(list) = g.host_candidates.get(&key) else {
            return Vec::new();
        };
        struct RankedExit {
            is_proven: bool,
            use_isp_pin: bool,
            tier: u8,
            rtt_ms: u32,
            provider: String,
            ip: Ipv4Addr,
            rem_ttl: u32,
        }

        let mut ranked: Vec<RankedExit> = list
            .iter()
            .filter_map(|item| {
                let ip = item.candidate.substituted_ip;
                let cd_key = format!("ip:{ip}");
                if is_in_cooldown(&g.cooldowns, &cd_key)
                    || is_ip_region_refused(&g.region_refused_ips, ip)
                {
                    return None;
                }
                let is_proven = g
                    .proven_ips
                    .get(&ip)
                    .is_some_and(|at| at.elapsed() < PROOF_TTL);
                let elapsed = item.fetched_at.elapsed().as_secs() as u32;
                let rem_ttl = item.candidate.ttl.saturating_sub(elapsed).max(15);
                Some(RankedExit {
                    is_proven,
                    use_isp_pin: item.candidate.use_isp_pin,
                    tier: item.candidate.priority_tier,
                    rtt_ms: item.candidate.tls_rtt_ms,
                    provider: item.candidate.provider_name.clone(),
                    ip,
                    rem_ttl,
                })
            })
            .collect();

        // Proven first, then physical ISP-direct (`use_isp_pin`) first, then tier, then RTT!
        ranked.sort_by_key(|r| (!r.is_proven, !r.use_isp_pin, r.tier, r.rtt_ms));
        ranked
            .into_iter()
            .map(|r| (r.provider, r.ip, r.rem_ttl, r.use_isp_pin))
            .collect()
    }

    #[cfg(test)]
    pub fn is_ip_proven(&self, ip: Ipv4Addr) -> bool {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.proven_ips.get(&ip).map(|at| at.elapsed() < PROOF_TTL))
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub fn is_ip_refused(&self, ip: Ipv4Addr) -> bool {
        self.state
            .lock()
            .ok()
            .map(|g| is_ip_region_refused(&g.region_refused_ips, ip))
            .unwrap_or(false)
    }

    pub fn register_gate_tunnel(
        &self,
        host: &str,
        route_ip: Option<Ipv4Addr>,
        client_ctrl: TcpStream,
        upstream_ctrl: TcpStream,
    ) -> u64 {
        let id = self.next_tunnel_id.fetch_add(1, Ordering::Relaxed);
        let host_norm = host.trim().to_ascii_lowercase();
        if let Ok(mut g) = self.state.lock() {
            if let Some(ip) = route_ip {
                let now = Instant::now();
                g.last_used_ip = Some((ip, now));
                g.last_used_ip_by_host.insert(host_norm.clone(), (ip, now));
            }
            g.open_tunnels.push(ActiveGateTunnel {
                id,
                host: host_norm,
                route_ip,
                client_ctrl,
                upstream_ctrl,
            });
        }
        id
    }

    pub fn unregister_gate_tunnel(&self, id: u64) {
        if let Ok(mut g) = self.state.lock() {
            g.open_tunnels.retain(|t| t.id != id);
        }
    }

    #[cfg(test)]
    pub fn open_gate_tunnel_count(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.open_tunnels.len())
            .unwrap_or(0)
    }

    /// Called by `ls_log_watch` the instant `language_server.log` logs a region-400 refusal!
    /// Benches the offending Smart-DNS exit IP, forcibly closes all open TCP tunnels using that IP
    /// on BOTH client & upstream sides (`Shutdown::Both`), and switches to the next healthy route!
    pub fn handle_log_refusal(&self, host_hint: Option<&str>) -> Option<Ipv4Addr> {
        let mut to_close: Vec<(TcpStream, TcpStream)> = Vec::new();
        let blamed_ip = {
            let Ok(mut g) = self.state.lock() else {
                return None;
            };
            let hint_norm = host_hint.map(|h| h.trim().to_ascii_lowercase());
            let target_ip = attribute_route_ip(&g, hint_norm.as_deref())?;

            // Collect all open gate tunnels using `target_ip` so we sever pooled HTTP/2 sockets immediately
            let mut remaining = Vec::with_capacity(g.open_tunnels.len());
            for t in g.open_tunnels.drain(..) {
                if t.route_ip == Some(target_ip) {
                    to_close.push((t.client_ctrl, t.upstream_ctrl));
                } else {
                    remaining.push(t);
                }
            }
            g.open_tunnels = remaining;

            let recently_proven = g
                .proven_ips
                .get(&target_ip)
                .is_some_and(|at| at.elapsed() < PROOF_PROTECTS_FOR);

            if !recently_proven {
                g.proven_ips.remove(&target_ip);
                let entry = g
                    .region_refused_ips
                    .entry(target_ip)
                    .or_insert_with(|| CooldownEntry {
                        fail_streak: 0,
                        until: Instant::now(),
                    });
                entry.fail_streak = entry.fail_streak.saturating_add(1);
                let mult = 1u32 << (entry.fail_streak.saturating_sub(1).min(3));
                let penalty = REGION_PENALTY_INITIAL
                    .saturating_mul(mult)
                    .min(REGION_PENALTY_MAX);
                entry.until = Instant::now() + penalty;

                // Update visible route label to the next usable exit
                let next_exit = g
                    .host_candidates
                    .get("daily-cloudcode-pa.googleapis.com")
                    .or_else(|| g.host_candidates.values().next())
                    .and_then(|list| {
                        list.iter().find(|c| {
                            let ip = c.candidate.substituted_ip;
                            !is_ip_region_refused(&g.region_refused_ips, ip)
                                && !is_in_cooldown(&g.cooldowns, &format!("ip:{ip}"))
                        })
                    });
                g.active_route_label = match next_exit {
                    Some(next) => format!(
                        "Smart-DNS ({} · резерв {}, {} мс)",
                        next.candidate.provider_name,
                        next.candidate.substituted_ip,
                        next.candidate.tls_rtt_ms
                    ),
                    None => "переключение маршрута (авто-обход region-400)".to_string(),
                };
            }
            target_ip
        };

        let cut_count = to_close.len();
        for (c, u) in to_close {
            let _ = c.shutdown(Shutdown::Both);
            let _ = u.shutdown(Shutdown::Both);
        }
        warn!(
            ip = %blamed_ip,
            closed_tunnels = cut_count,
            "Обнаружен отказ региона Google (HTTP 400) в language_server.log — узел отправлен в карантин, соединения переключены!"
        );
        Some(blamed_ip)
    }

    /// Called by `ls_log_watch` when `language_server.log` logs `streamGenerateContent ... ResponseID:`.
    /// Marks the active Smart-DNS exit IP as model-proven (`proven = true`), ranking it #1!
    pub fn handle_log_answer(&self, host_hint: Option<&str>) -> Option<Ipv4Addr> {
        let Ok(mut g) = self.state.lock() else {
            return None;
        };
        let hint_norm = host_hint.map(|h| h.trim().to_ascii_lowercase());
        let credited_ip = attribute_route_ip(&g, hint_norm.as_deref())?;

        g.proven_ips.insert(credited_ip, Instant::now());
        g.region_refused_ips.remove(&credited_ip);
        g.cooldowns.remove(&format!("ip:{credited_ip}"));
        if g.user_proxy.is_none() {
            g.active_route_label = format!("Smart-DNS ({credited_ip} · ✓ ответ модели)");
        }
        info!(
            ip = %credited_ip,
            "Маршрут Antigravity подтверждён реальным ответом модели Google!"
        );
        Some(credited_ip)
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

fn attribute_route_ip(g: &InnerState, host_hint: Option<&str>) -> Option<Ipv4Addr> {
    if let Some(hh) = host_hint {
        if let Some(ip) = g
            .open_tunnels
            .iter()
            .rev()
            .find(|t| t.route_ip.is_some() && t.host.eq_ignore_ascii_case(hh))
            .and_then(|t| t.route_ip)
        {
            return Some(ip);
        }
        if let Some(&(ip, at)) = g.last_used_ip_by_host.get(hh) {
            if at.elapsed() < Duration::from_secs(45) {
                return Some(ip);
            }
        }
    }
    g.open_tunnels
        .iter()
        .rev()
        .find_map(|t| t.route_ip)
        .or_else(|| {
            g.last_used_ip
                .filter(|(_, at)| at.elapsed() < Duration::from_secs(45))
                .map(|(ip, _)| ip)
        })
}

fn is_in_cooldown(map: &HashMap<String, CooldownEntry>, key: &str) -> bool {
    map.get(key).is_some_and(|e| Instant::now() < e.until)
}

fn is_ip_region_refused(map: &HashMap<Ipv4Addr, CooldownEntry>, ip: Ipv4Addr) -> bool {
    map.get(&ip).is_some_and(|e| Instant::now() < e.until)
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

    #[test]
    fn region_refusal_evicts_active_tunnel_and_promotes_fallback_exit() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let pool = SmartDnsPool {
            version: 4,
            gate_hosts: vec!["daily-cloudcode-pa.googleapis.com".to_string()],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let rt = RouteTable::new(pool, None, None);
        let bad_ip = Ipv4Addr::new(31, 31, 207, 68);
        let good_ip = Ipv4Addr::new(31, 58, 216, 201);

        rt.store_verified_candidates(
            "daily-cloudcode-pa.googleapis.com",
            vec![
                VerifiedSmartDnsCandidate {
                    provider_name: "dns-ai.ru".to_string(),
                    substituted_ip: bad_ip,
                    ttl: 90,
                    tls_rtt_ms: 150,
                    use_isp_pin: true,
                    priority_tier: 0,
                },
                VerifiedSmartDnsCandidate {
                    provider_name: "dns-ai.ru".to_string(),
                    substituted_ip: good_ip,
                    ttl: 90,
                    tls_rtt_ms: 240,
                    use_isp_pin: true,
                    priority_tier: 0,
                },
            ],
        );

        // Simulate an active pooled gate tunnel to `bad_ip`
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a1 = l1.local_addr().unwrap();
        let mut c_ext = TcpStream::connect(a1).unwrap();
        let (c_proxy, _) = l1.accept().unwrap();

        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let a2 = l2.local_addr().unwrap();
        let _u_ext = TcpStream::connect(a2).unwrap();
        let (u_proxy, _) = l2.accept().unwrap();

        let _tid = rt.register_gate_tunnel(
            "daily-cloudcode-pa.googleapis.com",
            Some(bad_ip),
            c_proxy,
            u_proxy,
        );
        assert_eq!(rt.open_gate_tunnel_count(), 1);

        // Trigger live region-400 refusal -> must sever `c_ext` immediately and bench `bad_ip`!
        let blamed = rt.handle_log_refusal(Some("daily-cloudcode-pa.googleapis.com"));
        assert_eq!(blamed, Some(bad_ip));
        assert!(rt.is_ip_refused(bad_ip));
        assert_eq!(rt.open_gate_tunnel_count(), 0);

        // Verify client socket was immediately closed (EOF / error on read, not hanging!)
        c_ext.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; 8];
        let _ = c_ext.write_all(b"ping");
        let read_res = c_ext.read(&mut buf);
        assert!(matches!(read_res, Ok(0) | Err(_)));

        // Next lookup returns ONLY `good_ip` (`31.58.216.201` Amsterdam)!
        let usable = rt.usable_smart_dns_ips("daily-cloudcode-pa.googleapis.com");
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].1, good_ip);
    }

    #[test]
    fn attributes_refusal_to_closed_host_instead_of_unrelated_open_tunnel() {
        use std::net::TcpListener;

        let pool = SmartDnsPool {
            version: 4,
            gate_hosts: vec![
                "daily-cloudcode-pa.googleapis.com".to_string(),
                "cloudcode-pa.googleapis.com".to_string(),
            ],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let rt = RouteTable::new(pool, None, None);
        let daily_ip = Ipv4Addr::new(191, 217, 212, 117);
        let cloud_ip = Ipv4Addr::new(31, 58, 216, 201);

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();

        // Short-lived `daily-cloudcode-pa` tunnel opens and closes
        let c1 = TcpStream::connect(addr).unwrap();
        let (s1, _) = l.accept().unwrap();
        let tid1 = rt.register_gate_tunnel(
            "daily-cloudcode-pa.googleapis.com",
            Some(daily_ip),
            c1,
            s1,
        );
        rt.unregister_gate_tunnel(tid1);

        // Unrelated `cloudcode-pa` tunnel stays open on a healthy NL IP
        let c2 = TcpStream::connect(addr).unwrap();
        let (s2, _) = l.accept().unwrap();
        let _tid2 =
            rt.register_gate_tunnel("cloudcode-pa.googleapis.com", Some(cloud_ip), c2, s2);

        let blamed = rt.handle_log_refusal(Some("daily-cloudcode-pa.googleapis.com"));
        assert_eq!(blamed, Some(daily_ip));
        assert!(rt.is_ip_refused(daily_ip));
        assert!(!rt.is_ip_refused(cloud_ip));
        assert_eq!(rt.open_gate_tunnel_count(), 1);
    }
}
