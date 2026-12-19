#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod antigravity_launch;
mod pipe_client;
mod theme;
mod tray;
mod win_helpers;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, TextureHandle, Vec2};
use obhod_core::paths::ObhodPaths;
use obhod_core::updater::{check_latest_release, download_and_verify_installer};
use obhod_ipc::{
    AppSettings, DiagnosticSeverity, DiagnosticsReport, GameFilterMode, IpcRequest, IpcResponse,
    IpsetMode, PingSample, ProcessEndpointInfo, ReleaseStatus, ServiceStatus, StrategySummary,
    StrategyTestResult, UserListsSnapshot, YoutubeWsMode,
};

use crate::antigravity_launch::launch_antigravity_with_proxy;
use crate::pipe_client::send_request;
use crate::theme::{
    accent_card, card_frame, load_logo_color_image, ping_sparkline, setup_fonts_and_theme,
    toggle_switch, ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_EMERALD, ACCENT_EMERALD_DARK,
    ACCENT_INDIGO, ACCENT_RED, ACCENT_ROSE, BG_CANVAS, BG_CARD, BG_SIDEBAR, BORDER_SUBTLE,
    TEXT_MUTED, TEXT_PRIMARY,
};
use crate::tray::{
    build_window_icon, TrayAction, TrayColorState, TrayController, EMBEDDED_LOGO_PNG,
};
use crate::win_helpers::{
    is_autostart_enabled, launch_service_elevated, launch_verified_installer, open_url_in_browser,
    set_autostart, SingleInstanceGuard,
};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Overview,
    Guide,
    CustomApps,
    Diagnostics,
    Settings,
}

enum WorkerTask {
    Ipc(IpcRequest),
    CheckAppUpdate { manual: bool },
    DownloadAndInstallUpdate(ReleaseStatus),
}

enum WorkerEvent {
    Status(ServiceStatus),
    Settings(AppSettings),
    Strategies(Vec<StrategySummary>),
    Pings(Vec<PingSample>),
    Diagnostics(DiagnosticsReport),
    AutoTest(Vec<StrategyTestResult>),
    UserLists(UserListsSnapshot),
    Processes(Vec<ProcessEndpointInfo>),
    ReleaseStatus { info: ReleaseStatus, manual: bool },
    UpdateReadyToLaunch(PathBuf),
    Banner(String, bool),
    ServiceOffline,
}

struct ObhodApp {
    tab: NavTab,
    service_online: bool,
    busy: bool,
    updating_app: bool,
    banner: Option<(String, bool)>,
    status: Option<ServiceStatus>,
    settings: AppSettings,
    strategies: Vec<StrategySummary>,
    pings: Vec<PingSample>,
    ping_history: VecDeque<u32>,
    diagnostics: Option<DiagnosticsReport>,
    auto_test_results: Vec<StrategyTestResult>,
    user_lists: UserListsSnapshot,
    user_domains_text: String,
    user_ipset_text: String,
    user_exclude_domains_text: String,
    user_exclude_ips_text: String,
    processes: Vec<ProcessEndpointInfo>,
    custom_proxy_input: String,
    custom_dns_input: String,
    autostart_enabled: bool,
    release_status: Option<ReleaseStatus>,
    guide_active_step: usize,
    guide_autotest_done: bool,
    guide_ping_done: bool,
    logo_texture: Option<TextureHandle>,
    last_poll: Instant,
    last_ping_poll: Instant,
    last_update_check: Instant,
    tray: Option<TrayController>,
    tx_task: Sender<WorkerTask>,
    rx_ev: Receiver<WorkerEvent>,
    window_visible: bool,
    allow_close: bool,
    _guard: SingleInstanceGuard,
}

impl ObhodApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        guard: SingleInstanceGuard,
        start_minimized: bool,
    ) -> Self {
        setup_fonts_and_theme(&cc.egui_ctx);

        let logo_texture = load_logo_color_image(EMBEDDED_LOGO_PNG).map(|img| {
            cc.egui_ctx
                .load_texture("obhod_logo", img, egui::TextureOptions::LINEAR)
        });

        let (tx_task, rx_task) = mpsc::channel::<WorkerTask>();
        let (tx_ev, rx_ev) = mpsc::channel::<WorkerEvent>();
        let ctx_clone = cc.egui_ctx.clone();

        thread::spawn(move || {
            while let Ok(task) = rx_task.recv() {
                let ev = match task {
                    WorkerTask::Ipc(req) => handle_ipc_task(req, &tx_ev),
                    WorkerTask::CheckAppUpdate { manual } => {
                        let paths = ObhodPaths::resolve(None, None).ok();
                        let res = match paths {
                            Some(p) => check_latest_release(&p, APP_VERSION),
                            None => {
                                let fallback = ObhodPaths {
                                    bundle_dir: PathBuf::from("."),
                                    data_dir: std::env::temp_dir().join("obhod-ui-cache"),
                                };
                                check_latest_release(&fallback, APP_VERSION)
                            }
                        };
                        match res {
                            Ok(info) => Some(WorkerEvent::ReleaseStatus { info, manual }),
                            Err(e) => {
                                if manual {
                                    Some(WorkerEvent::Banner(
                                        format!("Не удалось проверить обновления: {e}"),
                                        true,
                                    ))
                                } else {
                                    None
                                }
                            }
                        }
                    }
                    WorkerTask::DownloadAndInstallUpdate(info) => {
                        match download_and_verify_installer(&info) {
                            Ok(path) => Some(WorkerEvent::UpdateReadyToLaunch(path)),
                            Err(e) => Some(WorkerEvent::Banner(
                                format!("Ошибка загрузки обновления: {e}"),
                                true,
                            )),
                        }
                    }
                };
                if let Some(event) = ev {
                    let _ = tx_ev.send(event);
                    ctx_clone.request_repaint();
                }
            }
        });

        let tray = TrayController::create().ok();

        let app = Self {
            tab: NavTab::Overview,
            service_online: false,
            busy: false,
            updating_app: false,
            banner: None,
            status: None,
            settings: AppSettings::default(),
            strategies: Vec::new(),
            pings: Vec::new(),
            ping_history: VecDeque::with_capacity(24),
            diagnostics: None,
            auto_test_results: Vec::new(),
            user_lists: UserListsSnapshot::default(),
            user_domains_text: String::new(),
            user_ipset_text: String::new(),
            user_exclude_domains_text: String::new(),
            user_exclude_ips_text: String::new(),
            processes: Vec::new(),
            custom_proxy_input: String::new(),
            custom_dns_input: String::new(),
            autostart_enabled: is_autostart_enabled(),
            release_status: None,
            guide_active_step: 1,
            guide_autotest_done: false,
            guide_ping_done: false,
            logo_texture,
            last_poll: Instant::now() - Duration::from_secs(10),
            last_ping_poll: Instant::now() - Duration::from_secs(30),
            last_update_check: Instant::now(),
            tray,
            tx_task,
            rx_ev,
            window_visible: !start_minimized,
            allow_close: false,
            _guard: guard,
        };

        app.dispatch_ipc(IpcRequest::GetStatus);
        app.dispatch_ipc(IpcRequest::GetSettings);
        app.dispatch_ipc(IpcRequest::ListStrategies);
        app.dispatch_ipc(IpcRequest::GetUserLists);
        app.dispatch_ipc(IpcRequest::MeasurePing);
        let _ = app
            .tx_task
            .send(WorkerTask::CheckAppUpdate { manual: false });
        app
    }

    fn dispatch_ipc(&self, req: IpcRequest) {
        let _ = self.tx_task.send(WorkerTask::Ipc(req));
    }

    fn trigger_app_update_check(&mut self, manual: bool) {
        if manual {
            self.busy = true;
        }
        self.last_update_check = Instant::now();
        let _ = self.tx_task.send(WorkerTask::CheckAppUpdate { manual });
    }

    fn start_one_click_update(&mut self) {
        if let Some(info) = self.release_status.clone() {
            if info.installer_url.is_some() {
                self.updating_app = true;
                self.banner = Some((
                    format!(
                        "Скачиваю обновление {} и проверяю контрольную сумму SHA-256...",
                        info.latest_tag
                    ),
                    false,
                ));
                let _ = self
                    .tx_task
                    .send(WorkerTask::DownloadAndInstallUpdate(info));
            } else {
                open_url_in_browser(&info.html_url);
            }
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx_ev.try_recv() {
            match ev {
                WorkerEvent::Status(st) => {
                    let came_online = !self.service_online;
                    self.service_online = true;
                    self.busy = false;
                    self.status = Some(st);
                    if came_online {
                        self.dispatch_ipc(IpcRequest::GetSettings);
                        self.dispatch_ipc(IpcRequest::ListStrategies);
                        self.dispatch_ipc(IpcRequest::GetUserLists);
                    }
                }
                WorkerEvent::Settings(s) => {
                    self.service_online = true;
                    self.custom_proxy_input = s.antigravity.custom_proxy.clone().unwrap_or_default();
                    self.custom_dns_input = s.antigravity.custom_dns.clone().unwrap_or_default();
                    self.settings = s;
                }
                WorkerEvent::Strategies(list) => {
                    self.service_online = true;
                    self.strategies = list;
                }
                WorkerEvent::Pings(p) => {
                    self.busy = false;
                    self.guide_ping_done = true;
                    if let Some(ms) = p
                        .iter()
                        .find(|x| x.name.to_lowercase().contains("apex") && x.ok)
                        .or_else(|| p.iter().find(|x| x.ok))
                        .and_then(|x| x.rtt_ms)
                    {
                        if self.ping_history.len() >= 24 {
                            self.ping_history.pop_front();
                        }
                        self.ping_history.push_back(ms);
                    }
                    self.pings = p;
                }
                WorkerEvent::Diagnostics(d) => {
                    self.busy = false;
                    self.pings = d.pings.clone();
                    self.diagnostics = Some(d);
                }
                WorkerEvent::AutoTest(r) => {
                    self.busy = false;
                    self.guide_autotest_done = true;
                    let best = r.iter().max_by_key(|x| x.passed).map(|x| x.strategy_id.clone());
                    self.auto_test_results = r;
                    if let Some(b) = best {
                        self.banner = Some((
                            format!("Автоподбор завершён! Выбрана и сохранена стратегия: {b}"),
                            false,
                        ));
                    }
                    self.dispatch_ipc(IpcRequest::GetStatus);
                    self.dispatch_ipc(IpcRequest::GetSettings);
                }
                WorkerEvent::UserLists(u) => {
                    self.user_domains_text = u.domains.join("\n");
                    self.user_ipset_text = u.ipset.join("\n");
                    self.user_exclude_domains_text = u.exclude_domains.join("\n");
                    self.user_exclude_ips_text = u.exclude_ips.join("\n");
                    self.user_lists = u;
                }
                WorkerEvent::Processes(p) => {
                    self.busy = false;
                    self.processes = p;
                }
                WorkerEvent::ReleaseStatus { info, manual } => {
                    self.busy = false;
                    if manual {
                        if info.update_available {
                            self.banner = Some((
                                format!(
                                    "Найдена новая версия {} (у вас v{}). Нажмите «Обновить» выше!",
                                    info.latest_tag, info.current_version
                                ),
                                false,
                            ));
                        } else {
                            self.banner = Some((
                                format!("У вас установлена последняя версия Obhod v{APP_VERSION}."),
                                false,
                            ));
                        }
                    }
                    self.release_status = Some(info);
                }
                WorkerEvent::UpdateReadyToLaunch(installer_path) => {
                    self.updating_app = false;
                    match launch_verified_installer(&installer_path) {
                        Ok(()) => {
                            self.banner = Some((
                                "Установщик обновления проверен по SHA-256 и запущен — Obhod сейчас обновится!"
                                    .to_string(),
                                false,
                            ));
                            self.allow_close = true;
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        Err(e) => self.banner = Some((e, true)),
                    }
                }
                WorkerEvent::Banner(msg, is_err) => {
                    self.busy = false;
                    self.updating_app = false;
                    self.banner = Some((msg, is_err));
                }
                WorkerEvent::ServiceOffline => {
                    self.service_online = false;
                    self.busy = false;
                }
            }
        }
    }

    fn handle_tray(&mut self, ctx: &egui::Context) {
        let Some(ref mut tray) = self.tray else {
            return;
        };

        let (state, tip) = match &self.status {
            Some(st) if st.eac_paused => (TrayColorState::EacPaused, "Obhod — Пауза DPI (EAC)"),
            Some(st) if st.running => (TrayColorState::Active, "Obhod — Включено (+0 мс)"),
            _ => (TrayColorState::Off, "Obhod — Выключено"),
        };
        tray.update_state(state, tip);

        if let Some(action) = tray.poll_action() {
            match action {
                TrayAction::OpenWindow => {
                    self.window_visible = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    self.dispatch_ipc(IpcRequest::GetStatus);
                }
                TrayAction::ToggleMaster => {
                    if self.service_online {
                        let is_on = self.status.as_ref().is_some_and(|s| s.running);
                        self.busy = true;
                        if is_on {
                            self.dispatch_ipc(IpcRequest::Stop);
                        } else {
                            self.dispatch_ipc(IpcRequest::Start { strategy_id: None });
                        }
                    }
                }
                TrayAction::ToggleEacPause => {
                    if self.service_online {
                        let paused = self.status.as_ref().is_some_and(|s| s.eac_paused);
                        self.busy = true;
                        if paused {
                            self.dispatch_ipc(IpcRequest::ResumeFromEac);
                        } else {
                            self.dispatch_ipc(IpcRequest::PauseForEac);
                        }
                    }
                }
                TrayAction::Quit => {
                    self.allow_close = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    fn ping_for(&self, needle: &str) -> String {
        self.pings
            .iter()
            .find(|p| p.name.to_lowercase().contains(needle))
            .map(|p| match p.rtt_ms {
                Some(0) => "< 1 мс (через VPN-туннель)".to_string(),
                Some(ms) => format!("{ms} мс (±{} мс)", p.jitter_ms.unwrap_or(0)),
                None => "нет ответа".to_string(),
            })
            .unwrap_or_else(|| "—".to_string())
    }

    fn current_apex_rtt_label(&self) -> String {
        self.ping_history
            .back()
            .map(|&ms| {
                if ms == 0 {
                    "< 1 мс (активен VPN)".to_string()
                } else {
                    format!("{ms} мс (+0 мс)")
                }
            })
            .unwrap_or_else(|| "—".to_string())
    }

    fn dismiss_onboarding(&mut self) {
        self.settings.onboarding_completed = true;
        if self.service_online {
            self.dispatch_ipc(IpcRequest::UpdateSettings(self.settings.clone()));
        }
    }

    fn trigger_stop_conflicts(&mut self) {
        let include_ai = self.settings.stop_ai_unlocker_with_conflicts;
        if self.service_online {
            self.busy = true;
            self.banner = Some((
                "Останавливаю сторонние VPN, обходчики и очищаю кэш DNS...".to_string(),
                false,
            ));
            self.dispatch_ipc(IpcRequest::StopConflicts {
                include_ai_unlocker: include_ai,
            });
        } else {
            let cmd = if include_ai {
                "stop-conflicts"
            } else {
                "stop-conflicts --keep-ai-unlocker"
            };
            match launch_service_elevated(cmd) {
                Ok(m) => self.banner = Some((m, false)),
                Err(e) => self.banner = Some((e, true)),
            }
        }
    }
}

fn handle_ipc_task(req: IpcRequest, tx_ev: &Sender<WorkerEvent>) -> Option<WorkerEvent> {
    match send_request(&req) {
        Ok(IpcResponse::Status(st)) => Some(WorkerEvent::Status(st)),
        Ok(IpcResponse::Settings(s)) => Some(WorkerEvent::Settings(s)),
        Ok(IpcResponse::Strategies(list)) => Some(WorkerEvent::Strategies(list)),
        Ok(IpcResponse::Pings(p)) => Some(WorkerEvent::Pings(p)),
        Ok(IpcResponse::Diagnostics(d)) => Some(WorkerEvent::Diagnostics(d)),
        Ok(IpcResponse::AutoTest(r)) => Some(WorkerEvent::AutoTest(r)),
        Ok(IpcResponse::UserLists(u)) => Some(WorkerEvent::UserLists(u)),
        Ok(IpcResponse::ProcessEndpoints(p)) => Some(WorkerEvent::Processes(p)),
        Ok(IpcResponse::ConflictsStopped(rep)) => {
            let mut parts = Vec::new();
            if !rep.stopped_services.is_empty() {
                parts.push(format!("службы: {}", rep.stopped_services.join(", ")));
            }
            if !rep.stopped_processes.is_empty() {
                parts.push(format!("процессы: {}", rep.stopped_processes.join(", ")));
            }
            if rep.removed_external_nrpt > 0 {
                parts.push(format!("снято NRPT: {}", rep.removed_external_nrpt));
            }
            if rep.reset_winhttp_proxy {
                parts.push("сброшен WinHTTP-прокси".to_string());
            }
            let mut msg = if parts.is_empty() {
                "Мешающие сторонние VPN и обходчики не найдены — сеть уже чистая.".to_string()
            } else {
                format!("Отключено: {}.", parts.join(" · "))
            };
            if rep.antigravity_restarted {
                msg.push_str(" Контур Antigravity переведён на Obhod.");
            }
            let has_warn = !rep.warnings.is_empty();
            if has_warn {
                msg.push_str(&format!(" ({})", rep.warnings.join("; ")));
            }
            let _ = tx_ev.send(WorkerEvent::Banner(msg, has_warn));
            if let Ok(IpcResponse::Status(st)) = send_request(&IpcRequest::GetStatus) {
                let _ = tx_ev.send(WorkerEvent::Status(st));
            }
            if let Ok(IpcResponse::Pings(p)) = send_request(&IpcRequest::MeasurePing) {
                Some(WorkerEvent::Pings(p))
            } else {
                None
            }
        }
        Ok(IpcResponse::ReleaseInfo(info)) => {
            Some(WorkerEvent::ReleaseStatus { info, manual: true })
        }
        Ok(IpcResponse::Autofix(af)) => {
            let msg = if af.smoke_ok {
                format!(
                    "Обход включён ({}): проверка сервисов пройдена.",
                    af.active_strategy_id
                )
            } else {
                format!(
                    "Включено ({}), но часть проверок не прошла — попробуйте «Подобрать режим».",
                    af.active_strategy_id
                )
            };
            let _ = tx_ev.send(WorkerEvent::Banner(msg, !af.smoke_ok));
            if let Ok(IpcResponse::Status(st)) = send_request(&IpcRequest::GetStatus) {
                Some(WorkerEvent::Status(st))
            } else {
                None
            }
        }
        Ok(IpcResponse::Message(m)) => Some(WorkerEvent::Banner(m, false)),
        Ok(IpcResponse::Ok) => Some(WorkerEvent::Banner("Сохранено и применено.".to_string(), false)),
        Ok(IpcResponse::Integrity(i)) => Some(WorkerEvent::Banner(
            format!(
                "SHA-256: {} ({} файлов проверено)",
                if i.ok { "OK" } else { "Ошибка" },
                i.verified_count
            ),
            !i.ok,
        )),
        Ok(IpcResponse::Error { message }) => Some(WorkerEvent::Banner(message, true)),
        Err(_) => Some(WorkerEvent::ServiceOffline),
    }
}

impl eframe::App for ObhodApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && self.tray.is_some()
        {
            self.window_visible = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        self.drain_events(ctx);
        self.handle_tray(ctx);

        let poll_interval = if self.window_visible {
            Duration::from_secs(6)
        } else {
            Duration::from_secs(15)
        };
        if self.last_poll.elapsed() >= poll_interval {
            self.last_poll = Instant::now();
            self.dispatch_ipc(IpcRequest::GetStatus);
        }

        let apex_live = self.status.as_ref().is_some_and(|s| s.apex_game_running);
        // Never run background ping probes while hidden in tray or during an active Apex Legends match.
        if self.window_visible
            && self.service_online
            && !apex_live
            && self.last_ping_poll.elapsed() >= Duration::from_secs(30)
        {
            self.last_ping_poll = Instant::now();
            self.dispatch_ipc(IpcRequest::MeasurePing);
        }
        if self.last_update_check.elapsed() >= Duration::from_secs(6 * 3600) {
            self.trigger_app_update_check(false);
        }

        // Skip full UI layout & GPU rendering while minimized to system tray (~0% background CPU).
        if !self.window_visible {
            ctx.request_repaint_after(Duration::from_millis(800));
            return;
        }

        // Left Sidebar (Variant B — Discord / GearUP Gaming Dashboard)
        egui::SidePanel::left("obhod_sidebar")
            .resizable(false)
            .exact_width(214.0)
            .frame(
                egui::Frame::NONE
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(14.0),
            )
            .show(ctx, |ui| self.render_sidebar(ui));

        // Main Content Canvas
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(BG_CANVAS).inner_margin(18.0))
            .show(ctx, |ui| {
                // Global Update Notification Banner whenever a newer GitHub Release exists
                if let Some(info) = self.release_status.clone() {
                    if info.update_available {
                        self.render_update_banner(ui, &info);
                        ui.add_space(10.0);
                    }
                }

                // Service Offline Quick-Setup Banner
                if !self.service_online {
                    egui::Frame::NONE
                        .fill(Color32::from_rgb(66, 32, 6))
                        .stroke(Stroke::new(1.0_f32, ACCENT_AMBER))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.colored_label(
                                    Color32::from_rgb(253, 224, 71),
                                    "Служба ObhodService ещё не запущена. Нажмите большую кнопку «Установить и включить» ниже (1 раз).",
                                );
                            });
                        });
                    ui.add_space(10.0);
                }

                // Service Warnings & Active Conflicts Banner (VPN / DPI tools / AI Unlocker)
                let warnings = self
                    .status
                    .as_ref()
                    .map(|s| s.warnings.clone())
                    .unwrap_or_default();
                let conflicts = self
                    .status
                    .as_ref()
                    .map(|s| s.conflicts_detected.clone())
                    .unwrap_or_default();
                if !warnings.is_empty() || !conflicts.is_empty() {
                    egui::Frame::NONE
                        .fill(Color32::from_rgb(66, 32, 6))
                        .stroke(Stroke::new(1.0_f32, ACCENT_AMBER))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    for w in &warnings {
                                        ui.colored_label(
                                            Color32::from_rgb(253, 224, 71),
                                            RichText::new(format!("⚠ {w}")).size(12.5).strong(),
                                        );
                                    }
                                    if !conflicts.is_empty() {
                                        ui.label(
                                            RichText::new(format!(
                                                "Запущены сторонние подключения: {}. Они могут повышать пинг и мешать Obhod/Antigravity.",
                                                conflicts.join(", ")
                                            ))
                                            .size(12.0)
                                            .color(Color32::from_rgb(254, 240, 138)),
                                        );
                                    }
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let kill_btn = egui::Button::new(
                                            RichText::new("Отключить VPN и обходы")
                                                .size(12.5)
                                                .strong()
                                                .color(Color32::from_rgb(23, 23, 23)),
                                        )
                                        .fill(ACCENT_AMBER)
                                        .corner_radius(CornerRadius::same(8));
                                        if ui.add_enabled(!self.busy, kill_btn).clicked() {
                                            self.trigger_stop_conflicts();
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(10.0);
                }

                // Feedback / Error Banner
                if let Some((ref msg, is_err)) = self.banner.clone() {
                    let (bg, border, fg) = if is_err {
                        (
                            Color32::from_rgb(69, 10, 10),
                            ACCENT_RED,
                            Color32::from_rgb(254, 202, 202),
                        )
                    } else {
                        (
                            Color32::from_rgb(6, 78, 59),
                            ACCENT_EMERALD,
                            Color32::from_rgb(167, 243, 208),
                        )
                    };
                    egui::Frame::NONE
                        .fill(bg)
                        .stroke(Stroke::new(1.0_f32, border))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.colored_label(fg, msg);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("×").clicked() {
                                            self.banner = None;
                                        }
                                    },
                                );
                            });
                        });
                    ui.add_space(10.0);
                }

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.tab {
                        NavTab::Overview => self.render_overview(ui),
                        NavTab::Guide => self.render_guide(ui),
                        NavTab::CustomApps => self.render_custom_apps(ui),
                        NavTab::Diagnostics => self.render_diagnostics(ui),
                        NavTab::Settings => self.render_settings(ui),
                    });
            });

        let repaint_delay = if self.busy || self.updating_app {
            Duration::from_millis(120)
        } else {
            Duration::from_millis(600)
        };
        ctx.request_repaint_after(repaint_delay);
    }
}

impl ObhodApp {
    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        // Brand Header with Real Shield Logo
        ui.horizontal(|ui| {
            if let Some(ref tex) = self.logo_texture {
                ui.image((tex.id(), Vec2::new(36.0, 36.0)));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(RichText::new("Obhod").size(18.0).strong().color(TEXT_PRIMARY));
                ui.label(
                    RichText::new(format!("v{APP_VERSION} · Zero-Ping"))
                        .size(11.5)
                        .color(ACCENT_EMERALD),
                );
            });
        });

        ui.add_space(16.0);

        let nav_items: &[(NavTab, &str, bool)] = &[
            (NavTab::Overview, "Обзор и пинг", false),
            (
                NavTab::Guide,
                "Инструкция (4 шага)",
                !self.settings.onboarding_completed,
            ),
            (NavTab::CustomApps, "Мои игры и сайты", false),
            (NavTab::Diagnostics, "Диагностика", false),
            (NavTab::Settings, "Настройки", false),
        ];

        for &(tab, label, highlight_dot) in nav_items {
            let selected = self.tab == tab;
            let fill = if selected {
                Color32::from_rgba_unmultiplied(34, 197, 94, 34)
            } else {
                Color32::TRANSPARENT
            };
            let stroke = if selected {
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(34, 197, 94, 110))
            } else {
                Stroke::NONE
            };
            let text_col = if selected {
                Color32::from_rgb(134, 239, 172)
            } else {
                Color32::from_rgb(203, 213, 225)
            };

            let display = if highlight_dot {
                format!("{label}  ●")
            } else {
                label.to_string()
            };

            let btn = egui::Button::new(RichText::new(display).size(13.5).color(text_col))
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(10))
                .min_size(Vec2::new(ui.available_width(), 36.0));

            if ui.add(btn).clicked() {
                self.tab = tab;
                if tab == NavTab::Diagnostics && self.service_online {
                    self.busy = true;
                    self.dispatch_ipc(IpcRequest::RunDiagnostics);
                }
            }
        }

        // Push footer to bottom
        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            let has_update = self
                .release_status
                .as_ref()
                .is_some_and(|r| r.update_available);

            if has_update {
                let tag = self
                    .release_status
                    .as_ref()
                    .map(|r| r.latest_tag.clone())
                    .unwrap_or_default();
                let upd_btn = egui::Button::new(
                    RichText::new(if self.updating_app {
                        "Скачиваю обновление...".to_string()
                    } else {
                        format!("Обновить до {tag}")
                    })
                    .size(13.0)
                    .strong()
                    .color(Color32::WHITE),
                )
                .fill(Color32::from_rgb(2, 132, 199))
                .corner_radius(CornerRadius::same(10))
                .min_size(Vec2::new(ui.available_width(), 34.0));
                if ui.add_enabled(!self.updating_app, upd_btn).clicked() {
                    self.start_one_click_update();
                }
            } else {
                let chk_btn = egui::Button::new(
                    RichText::new("Проверить обновления")
                        .size(12.5)
                        .color(TEXT_PRIMARY),
                )
                .fill(Color32::from_rgb(30, 41, 59))
                .corner_radius(CornerRadius::same(10))
                .min_size(Vec2::new(ui.available_width(), 32.0));
                if ui.add_enabled(!self.busy, chk_btn).clicked() {
                    self.trigger_app_update_check(true);
                }
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Служба:").size(12.0).color(TEXT_MUTED));
                let (col, txt) = if self.service_online {
                    (ACCENT_EMERALD, "● Активна")
                } else {
                    (ACCENT_RED, "● Выкл")
                };
                ui.colored_label(col, RichText::new(txt).size(12.0).strong());
                if self.busy || self.updating_app {
                    ui.spinner();
                }
            });
            ui.separator();
        });
    }

    fn render_update_banner(&mut self, ui: &mut egui::Ui, info: &ReleaseStatus) {
        egui::Frame::NONE
            .fill(Color32::from_rgba_unmultiplied(14, 165, 233, 38))
            .stroke(Stroke::new(1.0_f32, ACCENT_CYAN))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        Color32::from_rgb(186, 230, 253),
                        RichText::new(format!(
                            "Доступна новая версия Obhod {} (у вас v{}) — рекомендуется обновиться!",
                            info.latest_tag, info.current_version
                        ))
                        .size(13.0)
                        .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let btn = egui::Button::new(
                            RichText::new(if self.updating_app {
                                "Загрузка..."
                            } else {
                                "Обновить в 1 клик"
                            })
                            .strong()
                            .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(2, 132, 199))
                        .corner_radius(CornerRadius::same(8));
                        if ui.add_enabled(!self.updating_app, btn).clicked() {
                            self.start_one_click_update();
                        }
                        if ui.button("Что нового").clicked() {
                            open_url_in_browser(&info.html_url);
                        }
                    });
                });
            });
    }

    fn render_overview(&mut self, ui: &mut egui::Ui) {
        let is_running = self.status.as_ref().is_some_and(|s| s.running);
        let eac_paused = self.status.as_ref().is_some_and(|s| s.eac_paused);
        let apex_live = self.status.as_ref().is_some_and(|s| s.apex_game_running);

        // First-Run Welcome Hint Strip
        if !self.settings.onboarding_completed {
            egui::Frame::NONE
                .fill(Color32::from_rgba_unmultiplied(30, 58, 138, 60))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(96, 165, 250, 120)))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(
                                "Впервые в Obhod? Открой пошаговую инструкцию — настройка под твой интернет займёт 30 секунд.",
                            )
                            .size(12.5)
                            .color(Color32::from_rgb(219, 234, 254)),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Скрыть").clicked() {
                                self.dismiss_onboarding();
                            }
                            let open_guide = egui::Button::new(
                                RichText::new("Открыть инструкцию").color(Color32::WHITE),
                            )
                            .fill(ACCENT_BLUE);
                            if ui.add(open_guide).clicked() {
                                self.tab = NavTab::Guide;
                            }
                        });
                    });
                });
            ui.add_space(10.0);
        }

        // Hero Status Card + Live Ping Sparkline
        let hero_border = if eac_paused {
            ACCENT_AMBER
        } else if is_running {
            Color32::from_rgba_unmultiplied(34, 197, 94, 150)
        } else {
            BORDER_SUBTLE
        };
        let hero_fill = if is_running {
            Color32::from_rgb(13, 30, 42)
        } else {
            BG_CARD
        };

        egui::Frame::NONE
            .fill(hero_fill)
            .stroke(Stroke::new(1.2_f32, hero_border))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(16.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Left half: live status + sparkline
                    ui.vertical(|ui| {
                        let (dot_col, headline) = if !self.service_online {
                            (ACCENT_AMBER, "Готово к первому запуску")
                        } else if eac_paused {
                            (ACCENT_AMBER, "Пауза DPI (WinDivert выгружен для EAC)")
                        } else if is_running {
                            (ACCENT_EMERALD, "Обход активен · Прямой маршрут")
                        } else {
                            (TEXT_MUTED, "Обход выключен")
                        };

                        ui.horizontal(|ui| {
                            ui.colored_label(dot_col, RichText::new("●").size(16.0));
                            ui.label(RichText::new(headline).size(16.5).strong().color(TEXT_PRIMARY));
                        });

                        let active_strat = self
                            .status
                            .as_ref()
                            .and_then(|s| s.active_strategy.as_deref())
                            .unwrap_or(self.settings.strategy_id.as_str());
                        ui.label(
                            RichText::new(format!(
                                "Стратегия: {active_strat}  ·  Сеть: {}  ·  Game-Safe: {}",
                                self.status
                                    .as_ref()
                                    .map(|s| s.network_fingerprint.as_str())
                                    .unwrap_or("—"),
                                if apex_live { "Apex в игре" } else { "готов" }
                            ))
                            .size(12.5)
                            .color(TEXT_MUTED),
                        );

                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ping_sparkline(ui, &self.ping_history, Vec2::new(165.0, 34.0));
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                ui.label(
                                    RichText::new(self.current_apex_rtt_label())
                                        .size(14.0)
                                        .strong()
                                        .color(ACCENT_EMERALD),
                                );
                                ui.label(
                                    RichText::new("Живой пинг EA / CF")
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                );
                            });
                        });
                    });

                    // Right half: primary power & auto-tune buttons
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.vertical(|ui| {
                            let (btn_txt, btn_fill) = if !self.service_online {
                                ("Установить и включить", ACCENT_BLUE)
                            } else if eac_paused {
                                ("Возобновить DPI", ACCENT_AMBER)
                            } else if is_running {
                                ("Выключить", ACCENT_EMERALD_DARK)
                            } else {
                                ("Включить обход", ACCENT_BLUE)
                            };

                            let power_btn = egui::Button::new(
                                RichText::new(btn_txt)
                                    .size(14.5)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(btn_fill)
                            .corner_radius(CornerRadius::same(10))
                            .min_size(Vec2::new(190.0, 40.0));

                            if ui.add_enabled(!self.busy, power_btn).clicked() {
                                self.handle_primary_power_click(is_running, eac_paused);
                            }

                            let tune_btn = egui::Button::new(
                                RichText::new("Подобрать режим (20 сек)")
                                    .size(12.5)
                                    .color(TEXT_PRIMARY),
                            )
                            .fill(Color32::from_rgb(30, 41, 59))
                            .corner_radius(CornerRadius::same(10))
                            .min_size(Vec2::new(190.0, 30.0));

                            if ui
                                .add_enabled(self.service_online && !self.busy, tune_btn)
                                .clicked()
                            {
                                self.busy = true;
                                self.banner = Some((
                                    "Идёт автоподбор стратегии под вашего провайдера (15–30 сек)..."
                                        .to_string(),
                                    false,
                                ));
                                self.dispatch_ipc(IpcRequest::RunAutoTest);
                            }

                            let has_conflicts = self
                                .status
                                .as_ref()
                                .is_some_and(|s| !s.conflicts_detected.is_empty());
                            let clean_btn = egui::Button::new(
                                RichText::new(if has_conflicts {
                                    "Отключить сторонние VPN (●)"
                                } else {
                                    "Отключить сторонние VPN / обходы"
                                })
                                .size(12.0)
                                .color(if has_conflicts {
                                    Color32::from_rgb(253, 224, 71)
                                } else {
                                    TEXT_MUTED
                                }),
                            )
                            .fill(if has_conflicts {
                                Color32::from_rgb(66, 32, 6)
                            } else {
                                Color32::from_rgb(20, 29, 46)
                            })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if has_conflicts {
                                    ACCENT_AMBER
                                } else {
                                    BORDER_SUBTLE
                                },
                            ))
                            .corner_radius(CornerRadius::same(10))
                            .min_size(Vec2::new(190.0, 28.0));

                            if ui.add_enabled(!self.busy, clean_btn).clicked() {
                                self.trigger_stop_conflicts();
                            }
                        });
                    });
                });
            });

        ui.add_space(14.0);

        // 2x2 Gaming Service Cards with colored left accent bars & pill toggles
        let mut settings_changed = false;
        let apex_ping = self.ping_for("apex");
        let discord_ping = self.ping_for("discord");
        let youtube_ping = self.ping_for("youtube");
        let telegram_ping = self.ping_for("telegram");
        let ag_route = self
            .status
            .as_ref()
            .and_then(|s| s.antigravity_route.clone())
            .unwrap_or_else(|| "Smart-DNS (мульти-выход HTTP/2 DoH)".to_string());
        let ag_port = self
            .status
            .as_ref()
            .and_then(|s| s.antigravity_proxy_port)
            .unwrap_or(53129);

        ui.columns(2, |cols| {
            // Card 1: Apex Legends
            accent_card(&mut cols[0], ACCENT_EMERALD, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Apex Legends").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if toggle_switch(ui, &mut self.settings.profiles.apex).changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(
                    RichText::new(format!("EA / Cloudflare: {apex_ping} · +0 мс"))
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            self.service_online && !self.busy,
                            egui::Button::new(if eac_paused {
                                "Вернуть DPI"
                            } else {
                                "Пауза для EAC"
                            }),
                        )
                        .clicked()
                    {
                        self.busy = true;
                        if eac_paused {
                            self.dispatch_ipc(IpcRequest::ResumeFromEac);
                        } else {
                            self.dispatch_ipc(IpcRequest::PauseForEac);
                        }
                    }
                    if ui
                        .add_enabled(self.service_online && !self.busy, egui::Button::new("Пинг"))
                        .clicked()
                    {
                        self.busy = true;
                        self.dispatch_ipc(IpcRequest::MeasurePing);
                    }
                });
            });

            cols[0].add_space(10.0);

            // Card 3: Google Antigravity
            accent_card(&mut cols[0], ACCENT_CYAN, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Google Antigravity").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if toggle_switch(ui, &mut self.settings.antigravity.enabled).changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(
                    RichText::new(format!("Маршрут: {ag_route}"))
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(2.0);
                if ui.button("Открыть Antigravity (через прокси)").clicked() {
                    match launch_antigravity_with_proxy(ag_port) {
                        Ok(m) => self.banner = Some((m, false)),
                        Err(e) => self.banner = Some((e, true)),
                    }
                }
            });

            // Card 2: Discord
            accent_card(&mut cols[1], ACCENT_INDIGO, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Discord").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if toggle_switch(ui, &mut self.settings.profiles.discord).changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(
                    RichText::new(format!("Чат + Голос UDP · Gateway: {discord_ping}"))
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(2.0);
                if ui
                    .add_enabled(
                        self.service_online && !self.busy,
                        egui::Button::new("Очистить кэш Discord"),
                    )
                    .clicked()
                {
                    self.busy = true;
                    self.dispatch_ipc(IpcRequest::ClearDiscordCache);
                }
            });

            cols[1].add_space(10.0);

            // Card 4: YouTube
            accent_card(&mut cols[1], ACCENT_ROSE, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("YouTube").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if toggle_switch(ui, &mut self.settings.profiles.youtube).changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(
                    RichText::new(format!("Видео 4K · RTT: {youtube_ping}"))
                        .size(12.5)
                        .color(TEXT_MUTED),
                );
                ui.add_space(2.0);
                egui::ComboBox::from_id_salt("yt_ws_mode")
                    .selected_text(format!("Профиль: {:?}", self.settings.profiles.youtube_ws_mode))
                    .show_ui(ui, |ui| {
                        for mode in [
                            YoutubeWsMode::WsDisorder,
                            YoutubeWsMode::WsDisorder2,
                            YoutubeWsMode::WsFake,
                            YoutubeWsMode::Disabled,
                        ] {
                            if ui
                                .selectable_value(
                                    &mut self.settings.profiles.youtube_ws_mode,
                                    mode,
                                    format!("{mode:?}"),
                                )
                                .changed()
                            {
                                settings_changed = true;
                            }
                        }
                    });
            });
        });

        ui.add_space(10.0);

        // Card 5: Telegram (Desktop + Web + Media & Voice Calls)
        let accent_telegram = Color32::from_rgb(42, 171, 238);
        accent_card(ui, accent_telegram, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Telegram").size(15.0).strong());
                ui.label(
                    RichText::new("Desktop · Web · Медиа и Звонки")
                        .size(12.0)
                        .color(accent_telegram),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if toggle_switch(ui, &mut self.settings.profiles.telegram).changed() {
                        settings_changed = true;
                    }
                });
            });
            ui.label(
                RichText::new(format!(
                    "Прямые DC1–DC5 + MTProto/TLS + STUN звонков · RTT: {telegram_ping} · Пинг в играх: +0 мс"
                ))
                .size(12.5)
                .color(TEXT_MUTED),
            );
        });

        if settings_changed && self.service_online {
            self.busy = true;
            self.dispatch_ipc(IpcRequest::UpdateSettings(self.settings.clone()));
        }

        if !self.auto_test_results.is_empty() {
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                ui.label(RichText::new("Результаты последнего автоподбора:").strong());
                for r in &self.auto_test_results {
                    ui.label(format!(
                        "• {} — {}/{}  |  Discord: {} · Apex: {} · YouTube: {}  |  ср. {:?} мс",
                        r.strategy_id,
                        r.passed,
                        r.total,
                        yes_no(r.discord_ok),
                        yes_no(r.apex_ok),
                        yes_no(r.youtube_ok),
                        r.avg_rtt_ms
                    ));
                }
            });
        }
    }

    fn handle_primary_power_click(&mut self, is_running: bool, eac_paused: bool) {
        if !self.service_online {
            match launch_service_elevated("install-service") {
                Ok(_) => {
                    let _ = set_autostart(true);
                    self.autostart_enabled = true;
                    self.banner = Some((
                        "Устанавливаю и запускаю службу ObhodService (подтвердите 1 раз окно Windows)..."
                            .to_string(),
                        false,
                    ));
                }
                Err(e) => self.banner = Some((e, true)),
            }
        } else {
            self.busy = true;
            if eac_paused {
                self.dispatch_ipc(IpcRequest::ResumeFromEac);
            } else if is_running {
                self.dispatch_ipc(IpcRequest::Stop);
            } else {
                self.dispatch_ipc(IpcRequest::Start { strategy_id: None });
            }
        }
    }

    /// Built-in Interactive 4-Step Guide with live checkmarks & working action buttons inside each step.
    fn render_guide(&mut self, ui: &mut egui::Ui) {
        let is_running = self.status.as_ref().is_some_and(|s| s.running);
        let eac_paused = self.status.as_ref().is_some_and(|s| s.eac_paused);
        let ag_port = self
            .status
            .as_ref()
            .and_then(|s| s.antigravity_proxy_port)
            .unwrap_or(53129);

        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Пошаговая инструкция Obhod")
                    .size(18.0)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !self.settings.onboarding_completed && ui.button("Отметить как изученную").clicked()
                {
                    self.dismiss_onboarding();
                }
            });
        });
        ui.label(
            RichText::new("Выполни 4 коротких шага — всё настраивается прямо отсюда, без консолей и ручных файлов.")
                .size(12.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(10.0);

        // Step 1
        let step1_done = self.service_online && is_running;
        self.render_guide_step(
            ui,
            1,
            step1_done,
            "Шаг 1. Включи фоновую службу и обход",
            "Служба ObhodService ставится 1 раз и работает в фоне без окон прав администратора. При включении сама проверяет WinDivert (SHA-256), TCP Timestamps и обновляет hosts.",
            |app, ui| {
                let label = if !app.service_online {
                    "Установить и включить (1 клик)"
                } else if is_running {
                    "Готово — обход уже работает ✓"
                } else {
                    "Включить обход сейчас"
                };
                if ui
                    .add_enabled(!app.busy && !step1_done, egui::Button::new(label))
                    .clicked()
                {
                    app.handle_primary_power_click(is_running, eac_paused);
                }
            },
        );

        ui.add_space(8.0);

        // Step 2
        let step2_done = self.guide_autotest_done || !self.settings.network_strategies.is_empty();
        self.render_guide_step(
            ui,
            2,
            step2_done,
            "Шаг 2. Подбери стратегию под своего провайдера",
            "У Ростелекома, МТС, Билайна и Дом.ру фильтры разные. Мастер за 20 секунд проверит 6 стратегий (Discord + Apex/Cloudflare + YouTube) и запомнит лучшую для вашей сети.",
            |app, ui| {
                if ui
                    .add_enabled(
                        app.service_online && !app.busy,
                        egui::Button::new("Запустить автоподбор (20 сек)"),
                    )
                    .clicked()
                {
                    app.busy = true;
                    app.banner = Some((
                        "Идёт автоподбор стратегии под вашего провайдера...".to_string(),
                        false,
                    ));
                    app.dispatch_ipc(IpcRequest::RunAutoTest);
                }
            },
        );

        ui.add_space(8.0);

        // Step 3
        self.render_guide_step(
            ui,
            3,
            self.guide_ping_done,
            "Шаг 3. Запусти Discord и Apex Legends (пинг +0 мс)",
            "Трафик игр и голоса идёт напрямую без VPN. Пока запущен Apex Legends, Game-Safe Guard защищает матч от случайных перезапусков сети.",
            |app, ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            app.service_online && !app.busy,
                            egui::Button::new("Проверить пинг"),
                        )
                        .clicked()
                    {
                        app.busy = true;
                        app.dispatch_ipc(IpcRequest::MeasurePing);
                    }
                    if ui
                        .add_enabled(
                            app.service_online && !app.busy,
                            egui::Button::new("Очистить кэш Discord"),
                        )
                        .clicked()
                    {
                        app.busy = true;
                        app.dispatch_ipc(IpcRequest::ClearDiscordCache);
                    }
                    if ui
                        .add_enabled(
                            app.service_online && !app.busy,
                            egui::Button::new("Пауза для античита (EAC)"),
                        )
                        .clicked()
                    {
                        app.busy = true;
                        app.dispatch_ipc(IpcRequest::PauseForEac);
                    }
                });
            },
        );

        ui.add_space(8.0);

        // Step 4
        let step4_done = self.status.as_ref().is_some_and(|s| s.antigravity_active);
        self.render_guide_step(
            ui,
            4,
            step4_done,
            "Шаг 4. Открой Google Antigravity",
            "Запросы Antigravity идут по отдельному маршруту (HTTP/2 DoH dns.dns-ai.ru), не затрагивая игры. Если Google выдаст 403 Not Eligible по региону аккаунта, используйте аккаунт с поддерживаемым регионом или внешний AI Unlocker (Obhod уступит ему порты сам).",
            |app, ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Открыть Antigravity через прокси").clicked() {
                        match launch_antigravity_with_proxy(ag_port) {
                            Ok(m) => app.banner = Some((m, false)),
                            Err(e) => app.banner = Some((e, true)),
                        }
                    }
                    if ui.button("Настроить свой прокси / DNS").clicked() {
                        app.tab = NavTab::Settings;
                    }
                });
            },
        );

        ui.add_space(12.0);
        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Шпаргалка «Если что-то пошло не так»").strong());
            ui.label(
                RichText::new("• Антивирус удалил WinDivert → нажмите кнопку ниже, чтобы добавить папку в исключения Windows Defender.\n• Закрытие окна крестиком (×) сворачивает Obhod в трей Windows (нажмите по щиту в трее, чтобы вернуть окно).\n• Когда выйдет новая версия — вверху появится синяя плашка «Обновить в 1 клик».")
                    .size(12.5)
                    .color(TEXT_MUTED),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Добавить папку в исключения Defender").clicked() {
                    match launch_service_elevated("add-defender-exclusion") {
                        Ok(m) => self.banner = Some((m, false)),
                        Err(e) => self.banner = Some((e, true)),
                    }
                }
                if ui.button("Открыть 7-точечную диагностику").clicked() {
                    self.tab = NavTab::Diagnostics;
                    if self.service_online {
                        self.busy = true;
                        self.dispatch_ipc(IpcRequest::RunDiagnostics);
                    }
                }
            });
        });
    }

    fn render_guide_step(
        &mut self,
        ui: &mut egui::Ui,
        num: usize,
        done: bool,
        title: &str,
        desc: &str,
        action_ui: impl FnOnce(&mut Self, &mut egui::Ui),
    ) {
        let accent = if done { ACCENT_EMERALD } else { ACCENT_CYAN };
        let selected = self.guide_active_step == num;
        let frame = egui::Frame::NONE
            .fill(if selected { BG_CARD } else { Color32::from_rgb(15, 22, 36) })
            .stroke(Stroke::new(
                1.0_f32,
                if selected { accent } else { BORDER_SUBTLE },
            ))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(12.0);

        frame.show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let badge = if done { "✓".to_string() } else { num.to_string() };
                let badge_btn = egui::Button::new(
                    RichText::new(badge).size(12.5).strong().color(Color32::WHITE),
                )
                .fill(if done { ACCENT_EMERALD_DARK } else { ACCENT_BLUE })
                .corner_radius(CornerRadius::same(14))
                .min_size(Vec2::new(26.0, 26.0));
                if ui.add(badge_btn).clicked() {
                    self.guide_active_step = num;
                }
                ui.vertical(|ui| {
                    if ui
                        .add(
                            egui::Label::new(RichText::new(title).size(14.0).strong())
                                .sense(egui::Sense::click()),
                        )
                        .clicked()
                    {
                        self.guide_active_step = num;
                    }
                    ui.label(RichText::new(desc).size(12.5).color(TEXT_MUTED));
                    ui.add_space(4.0);
                    action_ui(self, ui);
                });
            });
        });
    }

    fn render_custom_apps(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Мои игры и сайты").size(18.0).strong());
        ui.label(
            RichText::new("Добавьте свои домены, IP-подсети игр или исключения (по одной записи на строку):")
                .size(12.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(10.0);

        ui.columns(2, |cols| {
            cols[0].label(RichText::new("Мои домены (в обход)").strong());
            cols[0].add(
                egui::TextEdit::multiline(&mut self.user_domains_text)
                    .desired_rows(6)
                    .desired_width(f32::INFINITY),
            );
            cols[0].add_space(8.0);
            cols[0].label(RichText::new("Мои IP / CIDR (для игр)").strong());
            cols[0].add(
                egui::TextEdit::multiline(&mut self.user_ipset_text)
                    .desired_rows(6)
                    .desired_width(f32::INFINITY),
            );

            cols[1].label(RichText::new("Исключения: домены (не трогать)").strong());
            cols[1].add(
                egui::TextEdit::multiline(&mut self.user_exclude_domains_text)
                    .desired_rows(6)
                    .desired_width(f32::INFINITY),
            );
            cols[1].add_space(8.0);
            cols[1].label(RichText::new("Исключения: IP / CIDR (прямой пинг)").strong());
            cols[1].add(
                egui::TextEdit::multiline(&mut self.user_exclude_ips_text)
                    .desired_rows(6)
                    .desired_width(f32::INFINITY),
            );
        });

        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let save_btn = egui::Button::new(
                RichText::new("Сохранить и применить списки")
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(ACCENT_EMERALD_DARK);
            if ui
                .add_enabled(self.service_online && !self.busy, save_btn)
                .clicked()
            {
                let snap = UserListsSnapshot {
                    domains: split_lines(&self.user_domains_text),
                    ipset: split_lines(&self.user_ipset_text),
                    exclude_domains: split_lines(&self.user_exclude_domains_text),
                    exclude_ips: split_lines(&self.user_exclude_ips_text),
                };
                self.busy = true;
                self.dispatch_ipc(IpcRequest::SaveUserLists(snap));
            }
            if ui
                .add_enabled(
                    self.service_online && !self.busy,
                    egui::Button::new("Показать запущенные игры / процессы"),
                )
                .clicked()
            {
                self.busy = true;
                self.dispatch_ipc(IpcRequest::ListProcessEndpoints);
            }
        });

        if !self.processes.is_empty() {
            ui.add_space(10.0);
            card_frame().show(ui, |ui| {
                ui.label(RichText::new("Запущенные процессы с внешними IP:").strong());
                for p in &self.processes {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("{} (PID {}):", p.process_name, p.pid));
                        for ip in p.remote_ips.iter().take(4) {
                            let cidr = format!("{ip}/32");
                            if ui.small_button(format!("+ обход {ip}")).clicked() {
                                append_line(&mut self.user_ipset_text, &cidr);
                            }
                            if ui.small_button(format!("искл. {ip}")).clicked() {
                                append_line(&mut self.user_exclude_ips_text, &cidr);
                            }
                        }
                    });
                }
            });
        }
    }

    fn render_diagnostics(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Самодиагностика и восстановление").size(18.0).strong());
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            let run_btn = egui::Button::new(
                RichText::new("Запустить 7-точечную диагностику")
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(ACCENT_BLUE);
            if ui
                .add_enabled(self.service_online && !self.busy, run_btn)
                .clicked()
            {
                self.busy = true;
                self.dispatch_ipc(IpcRequest::RunDiagnostics);
            }
            if ui.button("Добавить папку в исключения Windows Defender").clicked() {
                match launch_service_elevated("add-defender-exclusion") {
                    Ok(m) => self.banner = Some((m, false)),
                    Err(e) => self.banner = Some((e, true)),
                }
            }
            if ui
                .add_enabled(
                    !self.busy,
                    egui::Button::new("Отключить сторонние VPN и обходы"),
                )
                .clicked()
            {
                self.trigger_stop_conflicts();
            }
            if ui
                .add_enabled(
                    self.service_online && !self.busy,
                    egui::Button::new("Полный откат всех правил"),
                )
                .clicked()
            {
                self.busy = true;
                self.dispatch_ipc(IpcRequest::RollbackAll);
            }
        });

        ui.add_space(10.0);
        if let Some(ref diag) = self.diagnostics {
            for item in &diag.items {
                let (badge, color) = match item.severity {
                    DiagnosticSeverity::Ok => ("OK", ACCENT_EMERALD),
                    DiagnosticSeverity::Warning => ("WARN", ACCENT_AMBER),
                    DiagnosticSeverity::Error => ("ERR", ACCENT_RED),
                };
                accent_card(ui, color, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(color, RichText::new(format!("[{badge}]")).strong());
                        ui.label(RichText::new(&item.title).strong());
                    });
                    ui.label(RichText::new(&item.detail).size(12.5).color(TEXT_MUTED));
                    if let Some(ref hint) = item.fix_hint {
                        ui.colored_label(ACCENT_CYAN, format!("Совет: {hint}"));
                    }
                });
                ui.add_space(6.0);
            }
        } else {
            card_frame().show(ui, |ui| {
                ui.label("Нажмите «Запустить 7-точечную диагностику», чтобы проверить драйвер WinDivert, антивирус, конфликты и пинг.");
            });
        }
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Настройки").size(18.0).strong());
        ui.add_space(8.0);

        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Стратегия DPI (Discord + Apex + YouTube)").strong());
            ui.add_space(4.0);
            egui::ComboBox::from_label("Активная стратегия")
                .selected_text(&self.settings.strategy_id)
                .show_ui(ui, |ui| {
                    for s in &self.strategies {
                        ui.selectable_value(
                            &mut self.settings.strategy_id,
                            s.id.clone(),
                            format!("{} — {}", s.name, s.description),
                        );
                    }
                });

            ui.checkbox(
                &mut self.settings.auto_fix_on_start,
                "Автофикс при включении (быстрая проверка + автопереключение при отказе)",
            );
            ui.checkbox(
                &mut self.settings.discord.manage_hosts,
                "Управлять блоком Discord CDN в файле hosts (безопасный откат)",
            );
            ui.checkbox(
                &mut self.settings.apex.eac_safe_mode,
                "Режим совместимости с Easy Anti-Cheat (чистая выгрузка WinDivert)",
            );

            ui.horizontal(|ui| {
                egui::ComboBox::from_label("GameFilter")
                    .selected_text(format!("{:?}", self.settings.apex.game_filter_mode))
                    .show_ui(ui, |ui| {
                        for m in [
                            GameFilterMode::All,
                            GameFilterMode::UdpOnly,
                            GameFilterMode::TcpOnly,
                            GameFilterMode::Disabled,
                        ] {
                            ui.selectable_value(
                                &mut self.settings.apex.game_filter_mode,
                                m,
                                format!("{m:?}"),
                            );
                        }
                    });

                egui::ComboBox::from_label("IPSet")
                    .selected_text(format!("{:?}", self.settings.apex.ipset_mode))
                    .show_ui(ui, |ui| {
                        for m in [IpsetMode::Loaded, IpsetMode::None, IpsetMode::Any] {
                            ui.selectable_value(
                                &mut self.settings.apex.ipset_mode,
                                m,
                                format!("{m:?}"),
                            );
                        }
                    });
            });

            ui.horizontal_wrapped(|ui| {
                ui.label("UDP порты игр:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.settings.apex.udp_ports)
                        .desired_width(130.0),
                );
                if ui.small_button("Apex Zero-Ping (37000-40000)").clicked() {
                    self.settings.apex.game_filter_mode = GameFilterMode::UdpOnly;
                    self.settings.apex.udp_ports = "37000-40000".to_string();
                }
                if ui.small_button("Все игры (1024-65535)").clicked() {
                    self.settings.apex.game_filter_mode = GameFilterMode::UdpOnly;
                    self.settings.apex.udp_ports = "1024-65535".to_string();
                }
            });
        });

        ui.add_space(10.0);

        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Маршрут Google Antigravity (изолирован от игр)").strong());
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Свой прокси (HTTP/SOCKS5):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom_proxy_input)
                        .hint_text("http://user:pass@host:port или socks5://host:1080"),
                );
            });
            ui.horizontal(|ui| {
                ui.label("Свой Smart-DNS / DoH:      ");
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom_dns_input)
                        .hint_text("https://dns.dns-ai.ru/dns-query или IPv4"),
                );
            });
            ui.checkbox(
                &mut self.settings.antigravity.yield_to_external_unlocker,
                "Автоматически уступать порты внешнему AI Unlocker (без конфликта)",
            );
            ui.checkbox(
                &mut self.settings.stop_ai_unlocker_with_conflicts,
                "По кнопке «Отключить сторонние VPN и обходы» также закрывать внешний AI Unlocker (передать Antigravity в Obhod)",
            );
        });

        ui.add_space(10.0);

        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Windows, служба и обновления").strong());
            if ui
                .checkbox(
                    &mut self.autostart_enabled,
                    "Запускать значок Obhod в трее при входе в Windows",
                )
                .changed()
            {
                match set_autostart(self.autostart_enabled) {
                    Ok(()) => {
                        self.banner = Some(("Настройка автозапуска обновлена.".to_string(), false))
                    }
                    Err(e) => self.banner = Some((e, true)),
                }
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button("Установить службу Windows").clicked() {
                    match launch_service_elevated("install-service") {
                        Ok(m) => self.banner = Some((m, false)),
                        Err(e) => self.banner = Some((e, true)),
                    }
                }
                if ui.button("Удалить службу Windows").clicked() {
                    match launch_service_elevated("uninstall-service") {
                        Ok(m) => self.banner = Some((m, false)),
                        Err(e) => self.banner = Some((e, true)),
                    }
                }
                if ui
                    .add_enabled(
                        self.service_online && !self.busy,
                        egui::Button::new("Обновить списки и стратегии с GitHub"),
                    )
                    .clicked()
                {
                    self.busy = true;
                    self.dispatch_ipc(IpcRequest::ApplyConfigUpdate);
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("Проверить версию программы"))
                    .clicked()
                {
                    self.trigger_app_update_check(true);
                }
            });
        });

        ui.add_space(10.0);
        let save_btn = egui::Button::new(
            RichText::new("Сохранить настройки")
                .strong()
                .color(Color32::WHITE),
        )
        .fill(ACCENT_EMERALD_DARK)
        .min_size(Vec2::new(190.0, 36.0));
        if ui
            .add_enabled(self.service_online && !self.busy, save_btn)
            .clicked()
        {
            self.settings.antigravity.custom_proxy = non_empty(&self.custom_proxy_input);
            self.settings.antigravity.custom_dns = non_empty(&self.custom_dns_input);
            self.busy = true;
            self.dispatch_ipc(IpcRequest::UpdateSettings(self.settings.clone()));
        }
    }
}

fn split_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

fn append_line(target: &mut String, line: &str) {
    if !target.lines().any(|l| l.trim() == line) {
        if !target.is_empty() && !target.ends_with('\n') {
            target.push('\n');
        }
        target.push_str(line);
    }
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "OK" } else { "NO" }
}

fn main() -> eframe::Result {
    let Some(guard) = SingleInstanceGuard::acquire() else {
        return Ok(());
    };

    let start_minimized = std::env::args().any(|a| a == "--minimized");
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Obhod — Discord · Apex Legends · Telegram · Antigravity")
        .with_inner_size([860.0, 620.0])
        .with_min_inner_size([740.0, 500.0])
        .with_visible(!start_minimized);
    if let Some(icon) = build_window_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Obhod",
        options,
        Box::new(move |cc| Ok(Box::new(ObhodApp::new(cc, guard, start_minimized)))),
    )
}
