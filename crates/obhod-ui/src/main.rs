#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod antigravity_launch;
mod pipe_client;
mod tray;
mod win_helpers;

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, CornerRadius, RichText, Vec2};
use obhod_ipc::{
    AppSettings, DiagnosticSeverity, DiagnosticsReport, GameFilterMode, IpcRequest, IpcResponse,
    IpsetMode, PingSample, ProcessEndpointInfo, ServiceStatus, StrategySummary,
    StrategyTestResult, UserListsSnapshot, YoutubeWsMode,
};

use crate::antigravity_launch::launch_antigravity_with_proxy;
use crate::pipe_client::send_request;
use crate::tray::{build_window_icon, TrayAction, TrayColorState, TrayController};
use crate::win_helpers::{
    is_autostart_enabled, launch_service_elevated, set_autostart, SingleInstanceGuard,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    CustomApps,
    Diagnostics,
    Settings,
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
    Banner(String, bool), // (message, is_error)
    ServiceOffline(String),
}

struct ObhodApp {
    tab: Tab,
    service_online: bool,
    busy: bool,
    banner: Option<(String, bool)>,
    status: Option<ServiceStatus>,
    settings: AppSettings,
    strategies: Vec<StrategySummary>,
    pings: Vec<PingSample>,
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
    last_poll: Instant,
    tray: Option<TrayController>,
    tx_req: Sender<IpcRequest>,
    rx_ev: Receiver<WorkerEvent>,
    allow_close: bool,
    _guard: SingleInstanceGuard,
}

impl ObhodApp {
    fn new(cc: &eframe::CreationContext<'_>, guard: SingleInstanceGuard) -> Self {
        configure_dark_theme(&cc.egui_ctx);

        let (tx_req, rx_req) = mpsc::channel::<IpcRequest>();
        let (tx_ev, rx_ev) = mpsc::channel::<WorkerEvent>();
        let ctx_clone = cc.egui_ctx.clone();

        thread::spawn(move || {
            while let Ok(req) = rx_req.recv() {
                let ev = match send_request(&req) {
                    Ok(IpcResponse::Status(st)) => WorkerEvent::Status(st),
                    Ok(IpcResponse::Settings(s)) => WorkerEvent::Settings(s),
                    Ok(IpcResponse::Strategies(list)) => WorkerEvent::Strategies(list),
                    Ok(IpcResponse::Pings(p)) => WorkerEvent::Pings(p),
                    Ok(IpcResponse::Diagnostics(d)) => WorkerEvent::Diagnostics(d),
                    Ok(IpcResponse::AutoTest(r)) => WorkerEvent::AutoTest(r),
                    Ok(IpcResponse::UserLists(u)) => WorkerEvent::UserLists(u),
                    Ok(IpcResponse::ProcessEndpoints(p)) => WorkerEvent::Processes(p),
                    Ok(IpcResponse::Autofix(af)) => {
                        let msg = if af.smoke_ok {
                            format!(
                                "Включено ({}): проверка пройдена. {}",
                                af.active_strategy_id,
                                af.applied_fixes.last().cloned().unwrap_or_default()
                            )
                        } else {
                            format!(
                                "Включено ({}), но часть проверок не прошла — попробуйте «Подобрать режим».",
                                af.active_strategy_id
                            )
                        };
                        let _ = tx_ev.send(WorkerEvent::Banner(msg, !af.smoke_ok));
                        if let Ok(IpcResponse::Status(st)) = send_request(&IpcRequest::GetStatus) {
                            WorkerEvent::Status(st)
                        } else {
                            continue;
                        }
                    }
                    Ok(IpcResponse::Message(m)) => WorkerEvent::Banner(m, false),
                    Ok(IpcResponse::Ok) => WorkerEvent::Banner("Сохранено и применено.".to_string(), false),
                    Ok(IpcResponse::Integrity(i)) => WorkerEvent::Banner(
                        format!("SHA-256: {} ({} файлов)", if i.ok { "OK" } else { "Ошибка" }, i.verified_count),
                        !i.ok,
                    ),
                    Ok(IpcResponse::Error { message }) => WorkerEvent::Banner(message, true),
                    Err(e) => WorkerEvent::ServiceOffline(e),
                };
                let _ = tx_ev.send(ev);
                ctx_clone.request_repaint();
            }
        });

        let tray = TrayController::create().ok();

        let app = Self {
            tab: Tab::Home,
            service_online: false,
            busy: false,
            banner: None,
            status: None,
            settings: AppSettings::default(),
            strategies: Vec::new(),
            pings: Vec::new(),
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
            last_poll: Instant::now() - Duration::from_secs(10),
            tray,
            tx_req,
            rx_ev,
            allow_close: false,
            _guard: guard,
        };

        app.dispatch(IpcRequest::GetStatus);
        app.dispatch(IpcRequest::GetSettings);
        app.dispatch(IpcRequest::ListStrategies);
        app.dispatch(IpcRequest::GetUserLists);
        app.dispatch(IpcRequest::MeasurePing);
        app
    }

    fn dispatch(&self, req: IpcRequest) {
        let _ = self.tx_req.send(req);
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.rx_ev.try_recv() {
            match ev {
                WorkerEvent::Status(st) => {
                    self.service_online = true;
                    self.busy = false;
                    self.status = Some(st);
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
                    self.pings = p;
                }
                WorkerEvent::Diagnostics(d) => {
                    self.busy = false;
                    self.pings = d.pings.clone();
                    self.diagnostics = Some(d);
                }
                WorkerEvent::AutoTest(r) => {
                    self.busy = false;
                    let best = r.iter().max_by_key(|x| x.passed).map(|x| x.strategy_id.clone());
                    self.auto_test_results = r;
                    if let Some(b) = best {
                        self.banner = Some((format!("Автоподбор завершён! Выбрана стратегия: {b}"), false));
                    }
                    self.dispatch(IpcRequest::GetStatus);
                    self.dispatch(IpcRequest::GetSettings);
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
                WorkerEvent::Banner(msg, is_err) => {
                    self.busy = false;
                    self.banner = Some((msg, is_err));
                }
                WorkerEvent::ServiceOffline(_msg) => {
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
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::ToggleMaster => {
                    let is_on = self.status.as_ref().is_some_and(|s| s.running);
                    self.busy = true;
                    if is_on {
                        self.dispatch(IpcRequest::Stop);
                    } else {
                        self.dispatch(IpcRequest::Start { strategy_id: None });
                    }
                }
                TrayAction::ToggleEacPause => {
                    let paused = self.status.as_ref().is_some_and(|s| s.eac_paused);
                    self.busy = true;
                    if paused {
                        self.dispatch(IpcRequest::ResumeFromEac);
                    } else {
                        self.dispatch(IpcRequest::PauseForEac);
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
                Some(ms) => format!("{ms} мс (±{} мс)", p.jitter_ms.unwrap_or(0)),
                None => "нет ответа".to_string(),
            })
            .unwrap_or_else(|| "—".to_string())
    }
}

impl eframe::App for ObhodApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Minimize to tray instead of exiting when user clicks window X
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && self.tray.is_some()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }

        self.drain_events();
        self.handle_tray(ctx);

        // Periodic light status refresh every 4 seconds
        if self.last_poll.elapsed() >= Duration::from_secs(4) {
            self.last_poll = Instant::now();
            self.dispatch(IpcRequest::GetStatus);
        }

        egui::TopBottomPanel::top("top_header")
            .frame(egui::Frame::NONE.fill(Color32::from_rgb(17, 24, 39)).inner_margin(12.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Obhod")
                            .size(20.0)
                            .strong()
                            .color(Color32::from_rgb(241, 245, 249)),
                    );
                    ui.add_space(8.0);
                    let (dot_color, label) = if self.service_online {
                        (Color32::from_rgb(34, 197, 94), "Служба активна")
                    } else {
                        (Color32::from_rgb(239, 68, 68), "Служба не запущена")
                    };
                    ui.colored_label(dot_color, format!("● {label}"));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Обновить").clicked() {
                            self.dispatch(IpcRequest::GetStatus);
                            self.dispatch(IpcRequest::MeasurePing);
                        }
                        if self.busy {
                            ui.spinner();
                        }
                    });
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.tab, Tab::Home, "Главная");
                    ui.selectable_value(&mut self.tab, Tab::CustomApps, "Мои игры и сайты");
                    ui.selectable_value(&mut self.tab, Tab::Diagnostics, "Диагностика");
                    ui.selectable_value(&mut self.tab, Tab::Settings, "Настройки");
                });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(Color32::from_rgb(15, 23, 42)).inner_margin(16.0))
            .show(ctx, |ui| {
                if !self.service_online {
                    egui::Frame::NONE
                        .fill(Color32::from_rgb(69, 26, 3))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.colored_label(
                                    Color32::from_rgb(253, 186, 116),
                                    "Фоновая служба ObhodService не запущена. Запустите службу один раз, чтобы пользоваться программой без окон UAC:",
                                );
                                if ui.button("Установить службу (1 раз)").clicked() {
                                    match launch_service_elevated("install-service") {
                                        Ok(m) => self.banner = Some((m, false)),
                                        Err(e) => self.banner = Some((e, true)),
                                    }
                                }
                                if ui.button("Запустить временно (daemon)").clicked() {
                                    match launch_service_elevated("daemon --autostart") {
                                        Ok(m) => self.banner = Some((m, false)),
                                        Err(e) => self.banner = Some((e, true)),
                                    }
                                }
                            });
                        });
                    ui.add_space(10.0);
                }

                if let Some((ref msg, is_err)) = self.banner {
                    let bg = if is_err {
                        Color32::from_rgb(69, 10, 10)
                    } else {
                        Color32::from_rgb(6, 78, 59)
                    };
                    let fg = if is_err {
                        Color32::from_rgb(252, 165, 165)
                    } else {
                        Color32::from_rgb(167, 243, 208)
                    };
                    egui::Frame::NONE
                        .fill(bg)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.colored_label(fg, msg);
                        });
                    ui.add_space(10.0);
                }

                egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                    Tab::Home => self.render_home(ui),
                    Tab::CustomApps => self.render_custom_apps(ui),
                    Tab::Diagnostics => self.render_diagnostics(ui),
                    Tab::Settings => self.render_settings(ui),
                });
            });

        ctx.request_repaint_after(Duration::from_millis(250));
    }
}

impl ObhodApp {
    fn render_home(&mut self, ui: &mut egui::Ui) {
        let is_running = self.status.as_ref().is_some_and(|s| s.running);
        let eac_paused = self.status.as_ref().is_some_and(|s| s.eac_paused);
        let apex_live = self.status.as_ref().is_some_and(|s| s.apex_game_running);

        ui.vertical_centered(|ui| {
            ui.add_space(6.0);
            let (btn_text, btn_color) = if !self.service_online {
                ("УСТАНОВИТЬ И ВКЛЮЧИТЬ (1 КЛИК)", Color32::from_rgb(37, 99, 235))
            } else if eac_paused {
                ("ПАУЗА ДЛЯ EAC — ВОЗОБНОВИТЬ", Color32::from_rgb(217, 119, 6))
            } else if is_running {
                ("●  ВКЛЮЧЕНО  (нажмите, чтобы выключить)", Color32::from_rgb(22, 163, 74))
            } else {
                ("ВКЛЮЧИТЬ ОБХОД", Color32::from_rgb(37, 99, 235))
            };

            let btn = egui::Button::new(RichText::new(btn_text).size(16.0).strong().color(Color32::WHITE))
                .fill(btn_color)
                .corner_radius(CornerRadius::same(12))
                .min_size(Vec2::new(360.0, 52.0));

            if ui.add_enabled(!self.busy, btn).clicked() {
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
                        self.dispatch(IpcRequest::ResumeFromEac);
                    } else if is_running {
                        self.dispatch(IpcRequest::Stop);
                    } else {
                        self.dispatch(IpcRequest::Start { strategy_id: None });
                    }
                }
            }

            ui.add_space(6.0);
            let active_strat = self
                .status
                .as_ref()
                .and_then(|s| s.active_strategy.as_deref())
                .unwrap_or(self.settings.strategy_id.as_str());
            ui.label(
                RichText::new(format!(
                    "Стратегия: {active_strat}  ·  Сеть: {}",
                    self.status
                        .as_ref()
                        .map(|s| s.network_fingerprint.as_str())
                        .unwrap_or("—")
                ))
                .color(Color32::from_rgb(148, 163, 184)),
            );
            if apex_live {
                ui.colored_label(
                    Color32::from_rgb(56, 189, 248),
                    "Game-Safe Guard активен: Apex Legends запущен, переключение стратегий заблокировано.",
                );
            }
            if let Some(summary) = self
                .status
                .as_ref()
                .and_then(|s| s.last_autofix_summary.as_deref())
            {
                ui.label(
                    RichText::new(format!("Автофикс: {summary}"))
                        .small()
                        .color(Color32::from_rgb(148, 163, 184)),
                );
            }
        });

        ui.add_space(16.0);

        let mut settings_changed = false;
        let apex_ping = self.ping_for("apex");
        let discord_ping = self.ping_for("discord");
        let youtube_ping = self.ping_for("youtube");
        let ag_route = self
            .status
            .as_ref()
            .and_then(|s| s.antigravity_route.clone())
            .unwrap_or_else(|| "Smart-DNS (ожидание)".to_string());
        let ag_port = self
            .status
            .as_ref()
            .and_then(|s| s.antigravity_proxy_port)
            .unwrap_or(53129);

        ui.columns(2, |cols| {
            // Card 1: Apex Legends
            card_frame().show(&mut cols[0], |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Apex Legends").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.checkbox(&mut self.settings.profiles.apex, "Вкл").changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(format!("Пинг EA: {apex_ping} (+0 мс прямой маршрут)"));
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
                            self.dispatch(IpcRequest::ResumeFromEac);
                        } else {
                            self.dispatch(IpcRequest::PauseForEac);
                        }
                    }
                });
            });

            cols[0].add_space(10.0);

            // Card 3: Antigravity
            card_frame().show(&mut cols[0], |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Google Antigravity").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.checkbox(&mut self.settings.antigravity.enabled, "Вкл").changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(format!("Маршрут: {ag_route}"));
                if ui.button("Запустить Antigravity (через прокси)").clicked() {
                    match launch_antigravity_with_proxy(ag_port) {
                        Ok(m) => self.banner = Some((m, false)),
                        Err(e) => self.banner = Some((e, true)),
                    }
                }
            });

            // Card 2: Discord
            card_frame().show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Discord").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.checkbox(&mut self.settings.profiles.discord, "Вкл").changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(format!("Чат + Голос UDP · Gateway: {discord_ping}"));
                if ui
                    .add_enabled(self.service_online && !self.busy, egui::Button::new("Очистить кэш Discord"))
                    .clicked()
                {
                    self.busy = true;
                    self.dispatch(IpcRequest::ClearDiscordCache);
                }
            });

            cols[1].add_space(10.0);

            // Card 4: YouTube
            card_frame().show(&mut cols[1], |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("YouTube").size(15.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.checkbox(&mut self.settings.profiles.youtube, "Вкл").changed() {
                            settings_changed = true;
                        }
                    });
                });
                ui.label(format!("Видео + WS-профиль · RTT: {youtube_ping}"));
                egui::ComboBox::from_id_salt("yt_ws_mode")
                    .selected_text(format!("WS: {:?}", self.settings.profiles.youtube_ws_mode))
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

        if settings_changed && self.service_online {
            self.busy = true;
            self.dispatch(IpcRequest::UpdateSettings(self.settings.clone()));
        }

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    self.service_online && !self.busy,
                    egui::Button::new("Подобрать режим под мой интернет"),
                )
                .clicked()
            {
                self.busy = true;
                self.banner = Some(("Идёт автоподбор стратегии под вашего провайдера (15–30 сек)...".to_string(), false));
                self.dispatch(IpcRequest::RunAutoTest);
            }
            if ui
                .add_enabled(self.service_online && !self.busy, egui::Button::new("Замерить пинг"))
                .clicked()
            {
                self.busy = true;
                self.dispatch(IpcRequest::MeasurePing);
            }
            if ui.button("Проверить проблемы").clicked() {
                self.tab = Tab::Diagnostics;
                if self.service_online {
                    self.busy = true;
                    self.dispatch(IpcRequest::RunDiagnostics);
                }
            }
        });

        if !self.auto_test_results.is_empty() {
            ui.add_space(10.0);
            card_frame().show(ui, |ui| {
                ui.label(RichText::new("Результаты последнего автоподбора:").strong());
                for r in &self.auto_test_results {
                    ui.label(format!(
                        "• {} — {}/{} (Discord: {}, Apex: {}, YouTube: {}, ср. {:?} мс)",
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

    fn render_custom_apps(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Добавьте свои игры, сайты или исключения (по одному значению на строку):")
                .color(Color32::from_rgb(203, 213, 225)),
        );
        ui.add_space(8.0);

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
            if ui
                .add_enabled(
                    self.service_online && !self.busy,
                    egui::Button::new("Сохранить и применить списки"),
                )
                .clicked()
            {
                let snap = UserListsSnapshot {
                    domains: split_lines(&self.user_domains_text),
                    ipset: split_lines(&self.user_ipset_text),
                    exclude_domains: split_lines(&self.user_exclude_domains_text),
                    exclude_ips: split_lines(&self.user_exclude_ips_text),
                };
                self.busy = true;
                self.dispatch(IpcRequest::SaveUserLists(snap));
            }
            if ui
                .add_enabled(
                    self.service_online && !self.busy,
                    egui::Button::new("Показать запущенные игры / процессы"),
                )
                .clicked()
            {
                self.busy = true;
                self.dispatch(IpcRequest::ListProcessEndpoints);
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
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.service_online && !self.busy,
                    egui::Button::new("Запустить 7-точечную диагностику"),
                )
                .clicked()
            {
                self.busy = true;
                self.dispatch(IpcRequest::RunDiagnostics);
            }
            if ui
                .button("Добавить папку в исключения Windows Defender")
                .clicked()
            {
                match launch_service_elevated("add-defender-exclusion") {
                    Ok(m) => self.banner = Some((m, false)),
                    Err(e) => self.banner = Some((e, true)),
                }
            }
            if ui
                .add_enabled(
                    self.service_online && !self.busy,
                    egui::Button::new("Полный откат всех правил (WinDivert + hosts + NRPT)"),
                )
                .clicked()
            {
                self.busy = true;
                self.dispatch(IpcRequest::RollbackAll);
            }
        });

        ui.add_space(10.0);
        if let Some(ref diag) = self.diagnostics {
            for item in &diag.items {
                let (badge, color) = match item.severity {
                    DiagnosticSeverity::Ok => ("OK", Color32::from_rgb(34, 197, 94)),
                    DiagnosticSeverity::Warning => ("WARN", Color32::from_rgb(245, 158, 11)),
                    DiagnosticSeverity::Error => ("ERR", Color32::from_rgb(239, 68, 68)),
                };
                card_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.colored_label(color, RichText::new(format!("[{badge}]")).strong());
                        ui.label(RichText::new(&item.title).strong());
                    });
                    ui.label(&item.detail);
                    if let Some(ref hint) = item.fix_hint {
                        ui.colored_label(Color32::from_rgb(147, 197, 253), format!("Совет: {hint}"));
                    }
                });
                ui.add_space(6.0);
            }
        } else {
            ui.label("Нажмите «Запустить 7-точечную диагностику», чтобы проверить драйвер, антивирус, конфликты и пинг.");
        }
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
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
                            ui.selectable_value(&mut self.settings.apex.game_filter_mode, m, format!("{m:?}"));
                        }
                    });

                egui::ComboBox::from_label("IPSet")
                    .selected_text(format!("{:?}", self.settings.apex.ipset_mode))
                    .show_ui(ui, |ui| {
                        for m in [IpsetMode::Loaded, IpsetMode::None, IpsetMode::Any] {
                            ui.selectable_value(&mut self.settings.apex.ipset_mode, m, format!("{m:?}"));
                        }
                    });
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
                ui.label("Свой Smart-DNS (IPv4):      ");
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom_dns_input)
                        .hint_text("например, 83.220.169.155"),
                );
            });
            ui.checkbox(
                &mut self.settings.antigravity.yield_to_external_unlocker,
                "Автоматически уступать порты внешнему AI Unlocker (без конфликта)",
            );
            ui.label(
                RichText::new(
                    "Примечание: Obhod не изменяет исполняемые файлы Antigravity. Если Google возвращает 403 Not Eligible по региону аккаунта, используйте отдельный аккаунт с поддерживаемым регионом или внешний AI Unlocker в совместимом режиме.",
                )
                .small()
                .color(Color32::from_rgb(148, 163, 184)),
            );
        });

        ui.add_space(10.0);

        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Windows и автозапуск").strong());
            if ui
                .checkbox(&mut self.autostart_enabled, "Запускать значок Obhod в трее при входе в Windows")
                .changed()
            {
                match set_autostart(self.autostart_enabled) {
                    Ok(()) => self.banner = Some(("Настройка автозапуска обновлена.".to_string(), false)),
                    Err(e) => self.banner = Some((e, true)),
                }
            }
            ui.horizontal(|ui| {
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
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.service_online && !self.busy,
                        egui::Button::new("Обновить конфиги с GitHub"),
                    )
                    .clicked()
                {
                    self.busy = true;
                    self.dispatch(IpcRequest::ApplyConfigUpdate);
                }
                if ui
                    .add_enabled(
                        self.service_online && !self.busy,
                        egui::Button::new("Проверить обновления программы"),
                    )
                    .clicked()
                {
                    self.busy = true;
                    self.dispatch(IpcRequest::CheckUpdates);
                }
            });
        });

        ui.add_space(10.0);
        if ui
            .add_enabled(self.service_online && !self.busy, egui::Button::new("Сохранить настройки"))
            .clicked()
        {
            self.settings.antigravity.custom_proxy = non_empty(&self.custom_proxy_input);
            self.settings.antigravity.custom_dns = non_empty(&self.custom_dns_input);
            self.busy = true;
            self.dispatch(IpcRequest::UpdateSettings(self.settings.clone()));
        }
    }
}

fn card_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(Color32::from_rgb(30, 41, 59))
        .stroke(egui::Stroke::new(1.0_f32, Color32::from_rgb(51, 65, 85)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(12.0)
}

fn configure_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);
    ctx.set_visuals(visuals);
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
        .with_title("Obhod — Discord · Apex Legends · Antigravity")
        .with_inner_size([720.0, 560.0])
        .with_min_inner_size([620.0, 480.0])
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
        Box::new(move |cc| Ok(Box::new(ObhodApp::new(cc, guard)))),
    )
}
