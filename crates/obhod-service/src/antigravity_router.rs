use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use obhod_core::diagnostics::is_external_ai_unlocker_running;
use obhod_core::nrpt::{install_nrpt_rules, remove_nrpt_rules, LOCAL_DNS_IP};
use obhod_core::paths::ObhodPaths;
use obhod_core::smart_dns::load_smart_dns_pool;
use obhod_ipc::AppSettings;
use tracing::{info, warn};

use crate::dns_forwarder::{is_local_dns_port_free, is_local_proxy_port_free, DnsForwarder};
use crate::loopback_door::LoopbackDoor;
use crate::ls_log_watch::LogScanner;
use crate::proxy_server::LocalConnectProxy;
use crate::route_table::RouteTable;
use crate::windivert::flush_dns_cache;

const WARM_REFRESH_INTERVAL: Duration = Duration::from_secs(10 * 60);
const LOG_WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// High-level controller for Plane B (Antigravity Selective Geo-Router):
/// NRPT + Loopback Door (`127.65.71.1-3:443`) + Loopback Smart-DNS Forwarder (`127.0.0.53:53`)
/// + Loopback HTTP CONNECT Proxy (`127.0.0.1:53129`) + clean AI Unlocker coexistence.
pub struct AntigravityRouter {
    active: bool,
    yielded_to_external: bool,
    nrpt_installed: bool,
    routes: Option<RouteTable>,
    loopback: Option<LoopbackDoor>,
    dns: Option<DnsForwarder>,
    proxy: Option<LocalConnectProxy>,
    warm_stop: Arc<AtomicBool>,
    warm_thread: Option<JoinHandle<()>>,
}

impl AntigravityRouter {
    pub fn start(paths: &ObhodPaths, settings: &AppSettings) -> Self {
        Self::start_inner(paths, settings, false)
    }

    /// Starts the router forcefully taking over local ports (used immediately after `StopConflicts`).
    pub fn start_takeover(paths: &ObhodPaths, settings: &AppSettings) -> Self {
        Self::start_inner(paths, settings, true)
    }

    fn start_inner(paths: &ObhodPaths, settings: &AppSettings, force_takeover: bool) -> Self {
        let warm_stop = Arc::new(AtomicBool::new(false));
        if !settings.antigravity.enabled {
            return Self::inactive();
        }

        // Respect external AI Unlocker automatically when NOT doing an explicit takeover
        if !force_takeover
            && settings.antigravity.yield_to_external_unlocker
            && (is_external_ai_unlocker_running()
                || (!is_local_dns_port_free() && !is_local_proxy_port_free()))
        {
            info!(
                "Обнаружен запущенный внешний AI Unlocker (заняты 127.0.0.53:53 / 127.0.0.1:53129) — \
                 контур Antigravity уступает ему порты без конфликта."
            );
            return Self {
                active: false,
                yielded_to_external: true,
                nrpt_installed: false,
                routes: None,
                loopback: None,
                dns: None,
                proxy: None,
                warm_stop,
                warm_thread: None,
            };
        }

        let pool = match load_smart_dns_pool(paths) {
            Ok(p) => p,
            Err(e) => {
                warn!("Не удалось загрузить smart-dns-pool.json: {e}");
                return Self::inactive();
            }
        };

        let routes = RouteTable::new(
            pool,
            settings.antigravity.custom_proxy.as_deref(),
            settings.antigravity.custom_dns.as_deref(),
        );

        let proxy = match LocalConnectProxy::start(routes.clone()) {
            Ok(p) => Some(p),
            Err(e) => {
                warn!("Локальный прокси Antigravity не запустился: {e}");
                None
            }
        };

        // Start Loopback Door (`127.65.71.1-3:443`) pointing into our LocalConnectProxy
        let loopback = match proxy.as_ref().map(LocalConnectProxy::port) {
            Some(proxy_port) => match LoopbackDoor::start(proxy_port) {
                Ok(door) => {
                    routes.set_loopback_door_active(true);
                    Some(door)
                }
                Err(e) => {
                    warn!("Loopback-шлюз Antigravity не занял 127.65.71.1-3:443 ({e}) — работаю через прямой Smart-DNS");
                    None
                }
            },
            None => None,
        };

        let dns = match DnsForwarder::start(routes.clone()) {
            Ok(d) => Some(d),
            Err(e) => {
                warn!("Локальный DNS-форвардер Antigravity не запустился: {e}");
                None
            }
        };

        let mut nrpt_installed = false;
        if dns.is_some() {
            match install_nrpt_rules(routes.gate_hosts(), LOCAL_DNS_IP) {
                Ok(n) => {
                    nrpt_installed = true;
                    info!(rules = n, "Правила Windows NRPT (OBHOD_NRPT_V1) установлены");
                    flush_dns_cache();
                }
                Err(e) => {
                    warn!("Не удалось установить правила NRPT: {e}");
                }
            }
        }

        // Warm-probe Smart-DNS pool asynchronously, refresh every 10 min, and watch
        // Antigravity's `language_server.log` every 2s for instant `region-400` auto-failover!
        let routes_bg = routes.clone();
        let stop_bg = Arc::clone(&warm_stop);
        let warm_thread = thread::spawn(move || {
            let mut log_scanner = LogScanner::new();
            // Record EOF of pre-existing logs right at boot so old historical errors are ignored
            log_scanner.poll_and_apply(&routes_bg);
            routes_bg.refresh_all_hosts();
            let mut last_refresh = Instant::now();
            let mut last_log_poll = Instant::now();
            while !stop_bg.load(Ordering::SeqCst) {
                if last_log_poll.elapsed() >= LOG_WATCH_INTERVAL {
                    log_scanner.poll_and_apply(&routes_bg);
                    last_log_poll = Instant::now();
                }
                if last_refresh.elapsed() >= WARM_REFRESH_INTERVAL {
                    routes_bg.refresh_all_hosts();
                    last_refresh = Instant::now();
                }
                thread::sleep(Duration::from_millis(400));
            }
        });

        let active = proxy.is_some() || dns.is_some();
        Self {
            active,
            yielded_to_external: false,
            nrpt_installed,
            routes: Some(routes),
            loopback,
            dns,
            proxy,
            warm_stop,
            warm_thread: Some(warm_thread),
        }
    }

    pub fn inactive() -> Self {
        Self {
            active: false,
            yielded_to_external: false,
            nrpt_installed: false,
            routes: None,
            loopback: None,
            dns: None,
            proxy: None,
            warm_stop: Arc::new(AtomicBool::new(true)),
            warm_thread: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn is_yielded(&self) -> bool {
        self.yielded_to_external
    }

    pub fn proxy_port(&self) -> Option<u16> {
        self.proxy.as_ref().map(LocalConnectProxy::port)
    }

    pub fn route_label(&self) -> Option<String> {
        if self.yielded_to_external {
            return Some("внешний AI Unlocker (совместимый режим)".to_string());
        }
        let base = self.routes.as_ref().map(RouteTable::active_route_label)?;
        if self.loopback.is_some() {
            Some(format!("{base} · Loopback"))
        } else {
            Some(base)
        }
    }

    pub fn stop(&mut self) {
        self.warm_stop.store(true, Ordering::SeqCst);
        if let Some(ref routes) = self.routes {
            routes.set_loopback_door_active(false);
        }
        if let Some(mut lb) = self.loopback.take() {
            lb.stop();
        }
        if let Some(mut d) = self.dns.take() {
            d.stop();
        }
        if let Some(mut p) = self.proxy.take() {
            p.stop();
        }
        if self.nrpt_installed {
            match remove_nrpt_rules() {
                Ok(n) => {
                    info!(removed = n, "Правила Windows NRPT (OBHOD_NRPT_V1) сняты");
                    flush_dns_cache();
                }
                Err(e) => warn!("Не удалось снять правила NRPT: {e}"),
            }
            self.nrpt_installed = false;
        }
        if let Some(h) = self.warm_thread.take() {
            let _ = h.join();
        }
        self.active = false;
        self.yielded_to_external = false;
    }
}

impl Drop for AntigravityRouter {
    fn drop(&mut self) {
        if self.active || self.nrpt_installed {
            self.stop();
        }
    }
}
