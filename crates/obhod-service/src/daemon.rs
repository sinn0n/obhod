use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use obhod_core::checksum::verify_zapret_bundle;
use obhod_core::config::{load_settings, save_settings};
use obhod_core::diagnostics::{
    clear_discord_cache, is_apex_running, is_external_ai_unlocker_running,
    list_process_remote_endpoints, load_user_lists, run_diagnostics, save_user_lists,
};
use obhod_core::hosts::{has_managed_block, remove_hosts_block, system_hosts_path};
use obhod_core::netif::{current_network_context, NetworkContext};
use obhod_core::nrpt::remove_nrpt_rules;
use obhod_core::paths::ObhodPaths;
use obhod_core::ping::measure_standard_pings;
use obhod_core::strategy::list_strategy_summaries;
use obhod_core::updater::{check_latest_release, update_configs_from_github};
use obhod_ipc::{AppSettings, DriverState, IpcRequest, IpcResponse, ServiceStatus};
use tracing::{error, info, warn};

use crate::antigravity_router::AntigravityRouter;
use crate::auto_tester::run_strategy_auto_test;
use crate::autofix::start_with_autofix;
use crate::conflicts::{detect_active_conflicts, stop_conflicting_software};
use crate::dns_forwarder::{is_local_dns_port_free, is_local_proxy_port_free};
use crate::windivert::{
    check_tcp_timestamps, clean_unload_windivert, find_winws_pids, flush_dns_cache, is_elevated,
    query_windivert_state,
};
use crate::zapret_runner::ZapretRunner;

struct RuntimeState {
    settings: AppSettings,
    runner: Option<ZapretRunner>,
    antigravity: Option<AntigravityRouter>,
    eac_paused: bool,
    last_autofix_summary: Option<String>,
    last_network_fp: String,
    deferred_strategy_switch: Option<String>,
    cached_net_ctx: (Instant, NetworkContext),
    cached_tcp_ts: (Instant, Option<bool>),
}

/// Thread-safe daemon orchestrator shared between Named Pipe IPC, Windows SCM, and background watchdog.
#[derive(Clone)]
pub struct ServiceDaemon {
    paths: Arc<ObhodPaths>,
    state: Arc<Mutex<RuntimeState>>,
    stop_flag: Arc<AtomicBool>,
}

impl ServiceDaemon {
    pub fn new(paths: ObhodPaths) -> Self {
        let settings = load_settings(&paths).unwrap_or_default();
        let net_ctx = current_network_context();
        let fp = net_ctx.fingerprint.clone();
        let tcp_ts = check_tcp_timestamps();
        let now = Instant::now();
        // Start Plane B (Antigravity router on 127.0.0.1:53129 + 127.0.0.53:53 + 127.65.71.1-3:443)
        // immediately on daemon startup (independent of winws2 DPI toggle), respecting external AI Unlocker.
        let initial_ag = if settings.antigravity.enabled {
            Some(AntigravityRouter::start(&paths, &settings))
        } else {
            None
        };
        Self {
            paths: Arc::new(paths),
            state: Arc::new(Mutex::new(RuntimeState {
                settings,
                runner: None,
                antigravity: initial_ag,
                eac_paused: false,
                last_autofix_summary: None,
                last_network_fp: fp,
                deferred_strategy_switch: None,
                cached_net_ctx: (now, net_ctx),
                cached_tcp_ts: (now, tcp_ts),
            })),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }

    /// Spawns background watchdog loop (crash recovery + Game-Safe Guard + network switch monitor).
    pub fn spawn_watchdog(&self) -> JoinHandle<()> {
        let daemon = self.clone();
        thread::spawn(move || {
            let mut last_net_check = Instant::now();
            while !daemon.stop_flag.load(Ordering::SeqCst) {
                daemon.watchdog_tick(&mut last_net_check);
                thread::sleep(Duration::from_secs(1));
            }
        })
    }

    fn watchdog_tick(&self, last_net_check: &mut Instant) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };

        // 1. Auto-recover crashed winws2.exe (unless paused for EAC or stopped)
        if !st.eac_paused {
            let died = st.runner.as_mut().is_some_and(|r| !r.is_alive());
            if died {
                let strat_id = st
                    .runner
                    .as_ref()
                    .map(|r| r.spec().strategy_id.clone())
                    .unwrap_or_else(|| st.settings.strategy_id.clone());
                warn!(strategy = %strat_id, "Watchdog: winws2.exe завершился — перезапускаю...");
                if let Some(mut old) = st.runner.take() {
                    old.stop(false);
                }
                match ZapretRunner::start(&self.paths, &st.settings, Some(&strat_id), false) {
                    Ok(restarted) => {
                        st.runner = Some(restarted);
                        st.last_autofix_summary = Some(format!(
                            "Watchdog перезапустил winws2 ({strat_id})"
                        ));
                    }
                    Err(e) => error!("Watchdog не смог перезапустить winws2: {e}"),
                }
            }
        }

        // 2. Network change detection every 12s with Apex Legends Game-Safe Guard
        if last_net_check.elapsed() >= Duration::from_secs(12) {
            *last_net_check = Instant::now();
            let fp = current_network_context().fingerprint;
            if fp != st.last_network_fp {
                st.last_network_fp = fp.clone();
                if let Some(saved) = st.settings.network_strategies.get(&fp).cloned() {
                    let active = st.runner.as_ref().map(|r| r.spec().strategy_id.clone());
                    if active.as_deref() != Some(saved.as_str()) && st.runner.is_some() {
                        st.deferred_strategy_switch = Some(saved);
                    }
                }
            }

            if let Some(target) = st.deferred_strategy_switch.clone() {
                if !is_apex_running() && st.runner.is_some() && !st.eac_paused {
                    st.deferred_strategy_switch = None;
                    info!(strategy = %target, "Watchdog: переключаю стратегию для новой сети");
                    if let Some(mut old) = st.runner.take() {
                        old.stop(false);
                    }
                    if let Ok(next) =
                        ZapretRunner::start(&self.paths, &st.settings, Some(&target), false)
                    {
                        st.settings.strategy_id = target.clone();
                        st.runner = Some(next);
                        st.last_autofix_summary =
                            Some(format!("Переключено на '{target}' после смены сети"));
                    }
                }
            }

            // 3. Auto-takeover Antigravity contour if external AI Unlocker was closed by the user
            // so `127.0.0.1:53129` (AG_LS_PROXY) never stays dead/refused.
            if st.settings.antigravity.enabled {
                let need_takeover = st
                    .antigravity
                    .as_ref()
                    .map(|ag| !ag.is_active() && ag.is_yielded())
                    .unwrap_or(true);
                if need_takeover
                    && !is_external_ai_unlocker_running()
                    && is_local_proxy_port_free()
                    && is_local_dns_port_free()
                {
                    info!("Watchdog: внешний AI Unlocker закрыт — поднимаю встроенный контур Antigravity Obhod");
                    let ag = AntigravityRouter::start(&self.paths, &st.settings);
                    st.antigravity = Some(ag);
                }
            }
        }
    }

    pub fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.stop_dpi_internal(true);
        self.stop_antigravity_internal();
    }

    /// Dispatches a single IPC request synchronously and returns a structured `IpcResponse`.
    pub fn handle_request(&self, req: IpcRequest) -> IpcResponse {
        match req {
            IpcRequest::GetStatus => IpcResponse::Status(self.build_status()),
            IpcRequest::GetSettings => match self.state.lock() {
                Ok(st) => IpcResponse::Settings(st.settings.clone()),
                Err(_) => IpcResponse::Error {
                    message: "внутренняя ошибка блокировки состояния".to_string(),
                },
            },
            IpcRequest::UpdateSettings(new_settings) => {
                if let Err(e) = save_settings(&self.paths, &new_settings) {
                    return IpcResponse::Error {
                        message: format!("не удалось сохранить settings.json: {e}"),
                    };
                }
                let (was_running, ag_changed, ag_settings) = if let Ok(mut st) = self.state.lock() {
                    let ag_diff = st.settings.antigravity != new_settings.antigravity;
                    st.settings = new_settings.clone();
                    (st.runner.is_some(), ag_diff, st.settings.clone())
                } else {
                    (false, false, new_settings)
                };
                if ag_changed {
                    self.stop_antigravity_internal();
                    if ag_settings.antigravity.enabled {
                        let ag = AntigravityRouter::start(&self.paths, &ag_settings);
                        if let Ok(mut st) = self.state.lock() {
                            st.antigravity = Some(ag);
                        }
                    }
                }
                if was_running {
                    self.stop_dpi_internal(false);
                    let _ = self.start_internal(None);
                }
                IpcResponse::Status(self.build_status())
            }
            IpcRequest::ListStrategies => match list_strategy_summaries(&self.paths) {
                Ok(list) => IpcResponse::Strategies(list),
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            IpcRequest::VerifyBundle => match verify_zapret_bundle(&self.paths) {
                Ok(rep) => IpcResponse::Integrity(rep),
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
            IpcRequest::Start { strategy_id } => match self.start_internal(strategy_id.as_deref()) {
                Ok(report) => IpcResponse::Autofix(report),
                Err(e) => IpcResponse::Error { message: e },
            },
            IpcRequest::Stop => {
                // Stop DPI winws2 cleanly, but keep Plane B (Antigravity router) alive so
                // an open Antigravity IDE does not lose 127.0.0.1:53129 when toggling DPI.
                self.stop_dpi_internal(true);
                IpcResponse::Status(self.build_status())
            }
            IpcRequest::PauseForEac => {
                if let Ok(mut st) = self.state.lock() {
                    if let Some(mut r) = st.runner.take() {
                        r.stop(false);
                    }
                    st.eac_paused = true;
                    st.last_autofix_summary =
                        Some("Пауза DPI (WinDivert выгружен для античита EAC)".to_string());
                }
                IpcResponse::Status(self.build_status())
            }
            IpcRequest::ResumeFromEac => {
                if let Ok(mut st) = self.state.lock() {
                    st.eac_paused = false;
                }
                match self.start_internal(None) {
                    Ok(rep) => IpcResponse::Autofix(rep),
                    Err(e) => IpcResponse::Error { message: e },
                }
            }
            IpcRequest::RollbackAll => {
                self.stop_dpi_internal(true);
                self.stop_antigravity_internal();
                let _ = clean_unload_windivert();
                let _ = remove_hosts_block(&system_hosts_path());
                let _ = remove_nrpt_rules();
                flush_dns_cache();
                IpcResponse::Message("Полный откат выполнен: WinDivert выгружен, hosts и NRPT очищены.".to_string())
            }
            IpcRequest::RunAutoTest => {
                self.stop_dpi_internal(false);
                let mut settings = self
                    .state
                    .lock()
                    .map(|s| s.settings.clone())
                    .unwrap_or_default();
                match run_strategy_auto_test(&self.paths, &mut settings, false) {
                    Ok((results, winner)) => {
                        if let Ok(mut st) = self.state.lock() {
                            st.settings = settings;
                            if let Some(ref w) = winner {
                                st.last_autofix_summary =
                                    Some(format!("Автоподбор выбрал стратегию '{w}'"));
                            }
                        }
                        if winner.is_some() {
                            let _ = self.start_internal(winner.as_deref());
                        }
                        IpcResponse::AutoTest(results)
                    }
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::RunDiagnostics => IpcResponse::Diagnostics(run_diagnostics(&self.paths)),
            IpcRequest::MeasurePing => IpcResponse::Pings(measure_standard_pings(&[])),
            IpcRequest::GetUserLists => match load_user_lists(&self.paths) {
                Ok(u) => IpcResponse::UserLists(u),
                Err(e) => IpcResponse::Error { message: e },
            },
            IpcRequest::SaveUserLists(lists) => match save_user_lists(&self.paths, &lists) {
                Ok(()) => {
                    let was_running = self
                        .state
                        .lock()
                        .map(|s| s.runner.is_some())
                        .unwrap_or(false);
                    if was_running {
                        self.stop_dpi_internal(false);
                        let _ = self.start_internal(None);
                    }
                    IpcResponse::Ok
                }
                Err(e) => IpcResponse::Error { message: e },
            },
            IpcRequest::ListProcessEndpoints => {
                IpcResponse::ProcessEndpoints(list_process_remote_endpoints())
            }
            IpcRequest::ClearDiscordCache => match clear_discord_cache() {
                Ok(n) => IpcResponse::Message(format!("Очищено папок кэша Discord: {n}")),
                Err(e) => IpcResponse::Error { message: e },
            },
            IpcRequest::StopConflicts {
                include_ai_unlocker,
            } => {
                let (own_pid, settings_snap) = self
                    .state
                    .lock()
                    .map(|st| {
                        (
                            st.runner.as_ref().and_then(ZapretRunner::pid),
                            st.settings.clone(),
                        )
                    })
                    .unwrap_or_else(|_| (None, AppSettings::default()));

                let mut report = stop_conflicting_software(own_pid, include_ai_unlocker);

                // Refresh cached network state immediately so VPN warnings clear right away.
                let fresh_net = current_network_context();
                if let Ok(mut st) = self.state.lock() {
                    st.cached_net_ctx = (Instant::now(), fresh_net);
                }

                // UNCONDITIONALLY start/restart our Antigravity contour if enabled (even if DPI winws2 is OFF!)
                // so `127.0.0.1:53129` (AG_LS_PROXY) + `127.0.0.53:53` + `127.65.71.1-3:443` take over immediately.
                if settings_snap.antigravity.enabled {
                    self.stop_antigravity_internal();
                    let new_ag = if include_ai_unlocker {
                        AntigravityRouter::start_takeover(&self.paths, &settings_snap)
                    } else {
                        AntigravityRouter::start(&self.paths, &settings_snap)
                    };
                    report.antigravity_restarted = new_ag.is_active();
                    if let Ok(mut st) = self.state.lock() {
                        st.antigravity = Some(new_ag);
                    }
                }

                IpcResponse::ConflictsStopped(report)
            }
            IpcRequest::CheckUpdates => {
                match check_latest_release(&self.paths, env!("CARGO_PKG_VERSION")) {
                    Ok(rep) => IpcResponse::ReleaseInfo(rep),
                    Err(e) => IpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
            IpcRequest::ApplyConfigUpdate => match update_configs_from_github(&self.paths, true) {
                Ok(rep) if rep.updated => {
                    let was_running = self
                        .state
                        .lock()
                        .map(|s| s.runner.is_some())
                        .unwrap_or(false);
                    if was_running {
                        self.stop_dpi_internal(false);
                        let _ = self.start_internal(None);
                    }
                    IpcResponse::Message(format!(
                        "Конфиги обновлены до {} ({} файлов, источник: {}).",
                        rep.remote_version,
                        rep.files_updated.len(),
                        rep.source
                    ))
                }
                Ok(rep) => IpcResponse::Message(format!(
                    "Конфиги уже актуальны ({}, источник: {}).",
                    rep.remote_version, rep.source
                )),
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            },
        }
    }

    fn start_internal(
        &self,
        strategy_override: Option<&str>,
    ) -> Result<obhod_ipc::AutofixReport, String> {
        self.stop_dpi_internal(false);

        let (mut settings, need_ag_start) = self
            .state
            .lock()
            .map(|s| {
                let ag_already_active = s.antigravity.as_ref().is_some_and(AntigravityRouter::is_active);
                (s.settings.clone(), s.settings.antigravity.enabled && !ag_already_active)
            })
            .unwrap_or_else(|_| (AppSettings::default(), true));

        let (runner, report) =
            start_with_autofix(&self.paths, &mut settings, strategy_override, true)
                .map_err(|e| e.to_string())?;
        let maybe_ag = if need_ag_start {
            Some(AntigravityRouter::start(&self.paths, &settings))
        } else {
            None
        };

        if let Ok(mut st) = self.state.lock() {
            st.settings = settings;
            st.runner = Some(runner);
            if let Some(ag) = maybe_ag {
                st.antigravity = Some(ag);
            }
            st.eac_paused = false;
            st.last_autofix_summary = report.applied_fixes.last().cloned();
        }
        Ok(report)
    }

    fn stop_dpi_internal(&self, rollback_hosts: bool) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(mut r) = st.runner.take() {
                r.stop(rollback_hosts);
            }
            st.eac_paused = false;
        }
    }

    fn stop_antigravity_internal(&self) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(mut ag) = st.antigravity.take() {
                ag.stop();
            }
        }
    }

    fn build_status(&self) -> ServiceStatus {
        let pids = find_winws_pids();
        let driver = query_windivert_state();
        let hosts_applied = has_managed_block(&system_hosts_path()).unwrap_or(false);
        let elevated = is_elevated();
        let apex_running = is_apex_running();

        // Reuse cached network context & TCP timestamps for 15s to avoid spawning ipconfig/netsh every few seconds.
        let (net_ctx, tcp_ts) = {
            let need_refresh = self
                .state
                .lock()
                .map(|st| {
                    st.cached_net_ctx.0.elapsed() >= Duration::from_secs(15)
                        || st.cached_tcp_ts.0.elapsed() >= Duration::from_secs(60)
                })
                .unwrap_or(true);
            if need_refresh {
                let fresh_net = current_network_context();
                let fresh_ts = check_tcp_timestamps();
                let now = Instant::now();
                if let Ok(mut st) = self.state.lock() {
                    st.cached_net_ctx = (now, fresh_net.clone());
                    st.cached_tcp_ts = (now, fresh_ts);
                }
                (fresh_net, fresh_ts)
            } else if let Ok(st) = self.state.lock() {
                (st.cached_net_ctx.1.clone(), st.cached_tcp_ts.1)
            } else {
                (current_network_context(), check_tcp_timestamps())
            }
        };

        let mut warnings = Vec::new();
        if driver == DriverState::StopPending {
            warnings.push("WinDivert застрял в STOP_PENDING".to_string());
        }
        if tcp_ts == Some(false) {
            warnings.push("TCP Timestamps отключены".to_string());
        }
        if let Some(ref vpn) = net_ctx.vpn_detected {
            warnings.push(format!("Активен системный VPN: {vpn}"));
        }

        let (
            active_strategy,
            eac_paused,
            last_autofix,
            ag_active,
            ag_route,
            ag_port,
            runner_pid,
            include_ai_unlocker,
        ) = if let Ok(st) = self.state.lock() {
            (
                st.runner
                    .as_ref()
                    .map(|r| r.spec().strategy_id.clone()),
                st.eac_paused,
                st.last_autofix_summary.clone(),
                st.antigravity.as_ref().is_some_and(AntigravityRouter::is_active),
                st.antigravity.as_ref().and_then(AntigravityRouter::route_label),
                st.antigravity.as_ref().and_then(AntigravityRouter::proxy_port),
                st.runner.as_ref().and_then(ZapretRunner::pid),
                st.settings.stop_ai_unlocker_with_conflicts,
            )
        } else {
            (None, false, None, false, None, None, None, true)
        };

        let winws_pid = runner_pid.or_else(|| pids.first().copied());
        let conflicts_detected = detect_active_conflicts(winws_pid, include_ai_unlocker);

        ServiceStatus {
            running: winws_pid.is_some(),
            elevated,
            winws_pid,
            windivert_state: driver,
            active_strategy,
            hosts_applied,
            tcp_timestamps_enabled: tcp_ts,
            apex_game_running: apex_running,
            eac_paused,
            network_fingerprint: net_ctx.fingerprint,
            last_autofix_summary: last_autofix,
            antigravity_active: ag_active,
            antigravity_route: ag_route,
            antigravity_proxy_port: ag_port,
            conflicts_detected,
            warnings,
        }
    }
}
