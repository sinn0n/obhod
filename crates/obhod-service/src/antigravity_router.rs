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

use crate::dns_forwarder::{is_local_dns_port_free, DnsForwarder};
use crate::proxy_server::LocalConnectProxy;
use crate::route_table::RouteTable;
use crate::windivert::flush_dns_cache;

const WARM_REFRESH_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// High-level controller for Plane B (Antigravity Selective Geo-Router):
/// NRPT + Loopback Smart-DNS Forwarder + Loopback HTTP CONNECT Proxy + AI Unlocker conflict yield.
pub struct AntigravityRouter {
    active: bool,
    yielded_to_external: bool,
    nrpt_installed: bool,
    routes: Option<RouteTable>,
    dns: Option<DnsForwarder>,
    proxy: Option<LocalConnectProxy>,
    warm_stop: Arc<AtomicBool>,
    warm_thread: Option<JoinHandle<()>>,
}

impl AntigravityRouter {
    pub fn start(paths: &ObhodPaths, settings: &AppSettings) -> Self {
        let warm_stop = Arc::new(AtomicBool::new(false));
        if !settings.antigravity.enabled {
            return Self {
                active: false,
                yielded_to_external: false,
                nrpt_installed: false,
                routes: None,
                dns: None,
                proxy: None,
                warm_stop,
                warm_thread: None,
            };
        }

        // Respect external AI Unlocker automatically to avoid port/NRPT conflicts
        if settings.antigravity.yield_to_external_unlocker
            && (is_external_ai_unlocker_running() || !is_local_dns_port_free())
        {
            info!(
                "Обнаружен запущенный внешний AI Unlocker (или занят 127.0.0.53:53) — \
                 контур Antigravity уступает ему порты без конфликта с Discord/Apex."
            );
            return Self {
                active: false,
                yielded_to_external: true,
                nrpt_installed: false,
                routes: None,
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

        // Warm-probe Smart-DNS pool asynchronously so startup never blocks
        let routes_bg = routes.clone();
        let stop_bg = Arc::clone(&warm_stop);
        let warm_thread = thread::spawn(move || {
            routes_bg.refresh_all_hosts();
            let mut last = Instant::now();
            while !stop_bg.load(Ordering::SeqCst) {
                if last.elapsed() >= WARM_REFRESH_INTERVAL {
                    routes_bg.refresh_all_hosts();
                    last = Instant::now();
                }
                thread::sleep(Duration::from_secs(1));
            }
        });

        let active = proxy.is_some() || dns.is_some();
        Self {
            active,
            yielded_to_external: false,
            nrpt_installed,
            routes: Some(routes),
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
            dns: None,
            proxy: None,
            warm_stop: Arc::new(AtomicBool::new(true)),
            warm_thread: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn proxy_port(&self) -> Option<u16> {
        self.proxy.as_ref().map(LocalConnectProxy::port)
    }

    pub fn route_label(&self) -> Option<String> {
        if self.yielded_to_external {
            return Some("внешний AI Unlocker (совместимый режим)".to_string());
        }
        self.routes.as_ref().map(RouteTable::active_route_label)
    }

    pub fn stop(&mut self) {
        self.warm_stop.store(true, Ordering::SeqCst);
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
    }
}

impl Drop for AntigravityRouter {
    fn drop(&mut self) {
        if self.active || self.nrpt_installed {
            self.stop();
        }
    }
}
