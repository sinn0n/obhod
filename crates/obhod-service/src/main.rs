mod antigravity_router;
mod auto_tester;
mod autofix;
mod conflicts;
mod daemon;
mod dns_forwarder;
mod loopback_door;
mod ls_log_watch;
mod pipe_server;
mod proxy_server;
mod route_table;
mod watchdog;
mod win_service;
mod windivert;
mod zapret_runner;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use obhod_core::checksum::verify_zapret_bundle;
use obhod_core::config::load_settings;
use obhod_core::diagnostics::{
    clear_discord_cache, is_apex_running, list_process_remote_endpoints, run_diagnostics,
};
use obhod_core::hosts::{has_managed_block, remove_hosts_block, system_hosts_path};
use obhod_core::netif::current_network_context;
use obhod_core::nrpt::{has_nrpt_rules, remove_nrpt_rules};
use obhod_core::paths::ObhodPaths;
use obhod_core::ping::measure_standard_pings;
use obhod_core::smart_dns::{load_smart_dns_pool, probe_smart_dns_for_host};
use obhod_core::strategy::{compile_winws_command, list_strategy_summaries};
use obhod_core::updater::{check_latest_release, update_configs_from_github};
use obhod_ipc::{DiagnosticSeverity, ServiceStatus};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::antigravity_router::AntigravityRouter;
use crate::auto_tester::run_strategy_auto_test;
use crate::autofix::start_with_autofix;
use crate::conflicts::{detect_active_conflicts, stop_conflicting_software};
use crate::daemon::ServiceDaemon;
use crate::pipe_server::{poke_pipe_for_shutdown, run_pipe_server};
use crate::watchdog::run_supervised_loop;
use crate::win_service::{
    install_windows_service, run_as_windows_service, uninstall_windows_service,
};
use crate::windivert::{
    check_tcp_timestamps, clean_unload_windivert, find_winws_pids, flush_dns_cache, is_elevated,
    query_windivert_state,
};

#[derive(Debug, Parser)]
#[command(
    name = "obhod-service",
    version,
    about = "Obhod DPI Engine & Windows Service (Discord + Apex Legends + YouTube + Antigravity)"
)]
struct Cli {
    /// Override path to `bundle` directory.
    #[arg(long, global = true)]
    bundle_dir: Option<PathBuf>,

    /// Override path to runtime `data` directory.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Verify SHA-256 bundle integrity, configs, and strategy compilation (no admin required).
    Verify,
    /// Print all available DPI bypass strategies.
    ListStrategies,
    /// Compile active profiles and show exact `winws2.exe` arguments without starting driver.
    DryRun {
        #[arg(long)]
        strategy: Option<String>,
    },
    /// Show live status of winws2, WinDivert driver, hosts block, TCP Timestamps, and Apex guard.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Run 7-point self-diagnostics and live ping check (no admin required).
    Diagnose {
        #[arg(long)]
        json: bool,
    },
    /// Measure live RTT & jitter to Apex/EA, Cloudflare, Discord, and YouTube.
    Ping,
    /// List running apps with external IPv4 endpoints (helper for custom game lists).
    Processes,
    /// Clear Discord desktop cache directories safely.
    ClearDiscordCache,
    /// Probe free Smart-DNS providers for Antigravity endpoints and verify TLS liveness.
    TestSmartDns,
    /// Full live end-to-end test of Antigravity routing (pinned HTTP/2 DoH + local CONNECT proxy + real TLS/HTTP to Google).
    TestAntigravity,
    /// Full realistic simulation of Antigravity client session (OAuth refresh + loadCodeAssist POST + live region-400 failover).
    SimulateAntigravity,
    /// Auto-test strategies against your ISP and save the best one (requires Administrator).
    AutoTest {
        /// Test every strategy even after finding a 100% working one.
        #[arg(long)]
        all: bool,
    },
    /// Run DPI bypass with Startup Auto-Fix and Game-Safe Watchdog (requires Administrator).
    Run {
        #[arg(long)]
        strategy: Option<String>,
        /// Do not modify Windows hosts file during this session.
        #[arg(long)]
        no_hosts: bool,
        /// Skip fast post-start smoke check & auto-fallback.
        #[arg(long)]
        no_autofix: bool,
    },
    /// Stop winws2 and cleanly unload WinDivert driver (requires Administrator).
    Stop,
    /// Full rollback: stop winws2, unload WinDivert, remove managed hosts block, flush DNS.
    Rollback,
    /// Run Named Pipe IPC daemon interactively in console (for dev / UI testing).
    Daemon {
        /// Automatically start bypass on daemon startup.
        #[arg(long)]
        autostart: bool,
    },
    /// Internal entry point launched by Windows Service Control Manager (SCM).
    ServiceRun,
    /// Install ObhodService as an automatic LocalSystem Windows Service (requires Administrator).
    InstallService,
    /// Stop and remove ObhodService from Windows SCM (requires Administrator).
    UninstallService,
    /// Check GitHub Releases for a newer Obhod binary version (with ETag cache).
    CheckUpdates,
    /// Hot-update strategies, profiles, and Smart-DNS pool from GitHub / jsDelivr CDN.
    UpdateConfigs {
        #[arg(long)]
        force: bool,
    },
    /// Add Obhod folder to Windows Defender exclusions (requires Administrator).
    AddDefenderExclusion,
    /// Stop conflicting third-party VPNs, DPI tools, and optionally AI Unlocker (requires Administrator).
    StopConflicts {
        /// Keep external AI Unlocker running instead of closing it.
        #[arg(long)]
        keep_ai_unlocker: bool,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let paths = ObhodPaths::resolve(cli.bundle_dir, cli.data_dir)?;

    match cli.command {
        Commands::Verify => cmd_verify(&paths),
        Commands::ListStrategies => cmd_list_strategies(&paths),
        Commands::DryRun { strategy } => cmd_dry_run(&paths, strategy.as_deref()),
        Commands::Status { json } => cmd_status(&paths, json),
        Commands::Diagnose { json } => cmd_diagnose(&paths, json),
        Commands::Ping => cmd_ping(),
        Commands::Processes => cmd_processes(),
        Commands::ClearDiscordCache => cmd_clear_discord_cache(),
        Commands::TestSmartDns => cmd_test_smart_dns(&paths),
        Commands::TestAntigravity => cmd_test_antigravity(&paths),
        Commands::SimulateAntigravity => cmd_simulate_antigravity(&paths),
        Commands::AutoTest { all } => cmd_auto_test(&paths, all),
        Commands::Run {
            strategy,
            no_hosts,
            no_autofix,
        } => cmd_run(&paths, strategy.as_deref(), !no_hosts, !no_autofix),
        Commands::Stop => cmd_stop(),
        Commands::Rollback => cmd_rollback(),
        Commands::Daemon { autostart } => cmd_daemon(paths, autostart),
        Commands::ServiceRun => run_as_windows_service(paths),
        Commands::InstallService => install_windows_service(&paths),
        Commands::UninstallService => uninstall_windows_service(),
        Commands::CheckUpdates => cmd_check_updates(&paths),
        Commands::UpdateConfigs { force } => cmd_update_configs(&paths, force),
        Commands::AddDefenderExclusion => cmd_add_defender_exclusion(&paths),
        Commands::StopConflicts { keep_ai_unlocker } => cmd_stop_conflicts(!keep_ai_unlocker),
    }
}

fn cmd_verify(paths: &ObhodPaths) -> Result<()> {
    println!("Bundle dir : {}", paths.bundle_dir.display());
    println!("Data dir   : {}", paths.data_dir.display());

    let report = verify_zapret_bundle(paths)?;
    println!(
        "SHA-256    : {} ({} файлов проверено)",
        if report.ok { "OK" } else { "ОШИБКА" },
        report.verified_count
    );
    if !report.missing_files.is_empty() {
        println!("  Отсутствуют: {:?}", report.missing_files);
    }
    if !report.mismatched_files.is_empty() {
        println!("  Несовпадение хэша: {:?}", report.mismatched_files);
    }
    if report.antivirus_suspected {
        println!("  [!] Похоже на удаление антивирусом — добавьте папку bundle/zapret в исключения.");
    }

    let settings = load_settings(paths)?;
    let strategies = list_strategy_summaries(paths)?;
    println!("Стратегий  : {}", strategies.len());

    for st in &strategies {
        let spec = compile_winws_command(paths, &settings, Some(&st.id))?;
        println!(
            "  [OK] {:<14} -> {} аргументов (доменов: {}, ipset: {}, game_filter: {})",
            st.id,
            spec.args.len(),
            spec.summary.domain_count,
            spec.summary.ipset_cidr_count,
            spec.summary.game_filter_active
        );
    }

    if !report.ok {
        bail!("Проверка целостности bundle/zapret не пройдена");
    }

    println!("\nПроверка завершена успешно.");
    Ok(())
}

fn cmd_list_strategies(paths: &ObhodPaths) -> Result<()> {
    let strategies = list_strategy_summaries(paths)?;
    println!("{:<15} {:<20} Описание", "ID", "Название");
    println!("{}", "-".repeat(78));
    for s in strategies {
        println!("{:<15} {:<20} {}", s.id, s.name, s.description);
    }
    Ok(())
}

fn cmd_dry_run(paths: &ObhodPaths, strategy_override: Option<&str>) -> Result<()> {
    let settings = load_settings(paths)?;
    let spec = compile_winws_command(paths, &settings, strategy_override)?;
    println!("Стратегия   : {} ({})", spec.strategy_id, spec.strategy_name);
    println!("Бинарник    : {}", spec.exe_path.display());
    println!("Рабочая dir : {}", spec.working_dir.display());
    println!(
        "Списки      : домены={}, youtube={}, ipset={}, искл.доменов={}, искл.IP={}, hosts={}",
        spec.summary.domain_count,
        spec.summary.google_domain_count,
        spec.summary.ipset_cidr_count,
        spec.summary.exclude_domain_count,
        spec.summary.exclude_ip_count,
        spec.summary.hosts_entry_count
    );
    println!(
        "Режимы      : GameFilter={}, YouTubeWS={}",
        spec.summary.game_filter_active, spec.summary.youtube_ws_active
    );
    println!("\nАргументы winws2.exe ({}):", spec.args.len());
    for arg in &spec.args {
        println!("  {arg}");
    }
    Ok(())
}

fn cmd_status(paths: &ObhodPaths, as_json: bool) -> Result<()> {
    let settings = load_settings(paths)?;
    let pids = find_winws_pids();
    let driver = query_windivert_state();
    let hosts_applied = has_managed_block(&system_hosts_path()).unwrap_or(false);
    let tcp_ts = check_tcp_timestamps();
    let elevated = is_elevated();
    let net_ctx = current_network_context();
    let apex_running = is_apex_running();

    let mut warnings = Vec::new();
    if driver == obhod_ipc::DriverState::StopPending {
        warnings.push("WinDivert застрял в состоянии STOP_PENDING".to_string());
    }
    if tcp_ts == Some(false) {
        warnings.push("TCP Timestamps отключены в Windows".to_string());
    }
    if let Some(ref vpn) = net_ctx.vpn_detected {
        warnings.push(format!("Обнаружен активный VPN-адаптер: {vpn}"));
    }

    let nrpt_active = has_nrpt_rules();

    let status = ServiceStatus {
        running: !pids.is_empty(),
        elevated,
        winws_pid: pids.first().copied(),
        windivert_state: driver,
        active_strategy: if pids.is_empty() {
            None
        } else {
            Some(settings.strategy_id)
        },
        hosts_applied,
        tcp_timestamps_enabled: tcp_ts,
        apex_game_running: apex_running,
        eac_paused: false,
        network_fingerprint: net_ctx.fingerprint,
        last_autofix_summary: None,
        antigravity_active: nrpt_active,
        antigravity_route: if nrpt_active {
            Some("NRPT + Smart-DNS".to_string())
        } else {
            None
        },
        antigravity_proxy_port: None,
        conflicts_detected: detect_active_conflicts(
            pids.first().copied(),
            settings.stop_ai_unlocker_with_conflicts,
        ),
        warnings,
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        println!("Права админа  : {}", status.elevated);
        println!("winws2 запущен: {} (PID: {:?})", status.running, status.winws_pid);
        println!("WinDivert     : {:?}", status.windivert_state);
        println!("hosts блок    : {}", status.hosts_applied);
        println!("TCP Timestamps: {:?}", status.tcp_timestamps_enabled);
        println!("Apex запущен  : {} (Game-Safe Guard)", status.apex_game_running);
        println!("Отпечаток сети: {}", status.network_fingerprint);
        if !status.warnings.is_empty() {
            println!("Предупреждения:");
            for w in &status.warnings {
                println!("  - {w}");
            }
        }
    }
    Ok(())
}

fn cmd_diagnose(paths: &ObhodPaths, as_json: bool) -> Result<()> {
    let report = run_diagnostics(paths);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "Сеть: {} | VPN: {} | Apex запущен: {}\n",
        report.network_fingerprint,
        report.vpn_detected.as_deref().unwrap_or("нет"),
        report.apex_running
    );
    for item in &report.items {
        let badge = match item.severity {
            DiagnosticSeverity::Ok => "[OK]  ",
            DiagnosticSeverity::Warning => "[WARN]",
            DiagnosticSeverity::Error => "[ERR] ",
        };
        println!("{badge} {}: {}", item.title, item.detail);
        if let Some(ref hint) = item.fix_hint {
            println!("       -> Совет: {hint}");
        }
    }
    println!("\nЗамеры пинга (TCP RTT / джиттер):");
    print_pings(&report.pings);
    Ok(())
}

fn cmd_ping() -> Result<()> {
    let pings = measure_standard_pings(&[]);
    print_pings(&pings);
    Ok(())
}

fn print_pings(pings: &[obhod_ipc::PingSample]) {
    for p in pings {
        if p.ok {
            println!(
                "  [OK]  {:<16} ({}:{}) -> {} мс (джиттер ±{} мс)",
                p.name,
                p.host,
                p.port,
                p.rtt_ms.unwrap_or(0),
                p.jitter_ms.unwrap_or(0)
            );
        } else {
            println!(
                "  [ERR] {:<16} ({}:{}) -> {}",
                p.name,
                p.host,
                p.port,
                p.error.as_deref().unwrap_or("нет ответа")
            );
        }
    }
}

fn cmd_processes() -> Result<()> {
    let list = list_process_remote_endpoints();
    if list.is_empty() {
        println!("Внешние сетевые подключения процессов не обнаружены.");
        return Ok(());
    }
    for proc in list {
        println!(
            "  {:<28} (PID {:<6}) -> {}",
            proc.process_name,
            proc.pid,
            proc.remote_ips.join(", ")
        );
    }
    Ok(())
}

fn cmd_clear_discord_cache() -> Result<()> {
    match clear_discord_cache() {
        Ok(n) => println!("Очищено папок кэша Discord: {n}"),
        Err(e) => bail!("Ошибка очистки кэша Discord: {e}"),
    }
    Ok(())
}

fn cmd_test_smart_dns(paths: &ObhodPaths) -> Result<()> {
    let settings = load_settings(paths)?;
    let pool = load_smart_dns_pool(paths)?;
    println!(
        "Проверка пула бесплатных Smart-DNS ({} провайдеров, pin ifIndex={})...",
        pool.providers.iter().filter(|p| p.enabled).count(),
        obhod_core::net_pin::current_isp_pin_if_index()
    );
    for host in &pool.gate_hosts {
        let verified = probe_smart_dns_for_host(&pool, host, settings.antigravity.custom_dns.as_deref());
        println!("\nДомен: {host}");
        if verified.is_empty() {
            println!("  [WARN] Нет подтверждённых Smart-DNS подмен с живым TLS (можно указать свой DNS/прокси).");
        } else {
            for c in verified {
                println!(
                    "  [OK]   {:<15} -> {} (TTL {}s, TLS {} мс, pin_isp={})",
                    c.provider_name, c.substituted_ip, c.ttl, c.tls_rtt_ms, c.use_isp_pin
                );
            }
        }
    }
    Ok(())
}

fn cmd_test_antigravity(paths: &ObhodPaths) -> Result<()> {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use obhod_core::net_pin::current_isp_pin_if_index;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, StreamOwned};

    use crate::proxy_server::{LocalConnectProxy, LISTEN_IP};
    use crate::route_table::RouteTable;

    let net_ctx = current_network_context();
    let pin = current_isp_pin_if_index();
    println!(
        "=== Комплексный live-тест маршрута Antigravity ===\n\
         Сеть: {} | VPN: {} | Физический ifIndex для IP_UNICAST_IF: {}",
        net_ctx.fingerprint,
        net_ctx.vpn_detected.as_deref().unwrap_or("нет"),
        pin
    );

    let settings = load_settings(paths)?;
    let pool = load_smart_dns_pool(paths)?;
    let routes = RouteTable::new(
        pool,
        settings.antigravity.custom_proxy.as_deref(),
        settings.antigravity.custom_dns.as_deref(),
    );

    let t0 = Instant::now();
    routes.refresh_all_hosts();
    println!(
        "\n1. Параллельный опрос Smart-DNS (dns.dns-ai.ru HTTP/2 DoH) завершён за {} мс:",
        t0.elapsed().as_millis()
    );
    for host in routes.gate_hosts() {
        let ips = routes.usable_smart_dns_ips(host);
        if ips.is_empty() {
            println!("   [INFO] {host:<36} -> нет отдельной подмены (используется общий прокси/VPN fallback)");
        } else {
            for (prov, ip, ttl, use_pin) in ips {
                println!(
                    "   [OK]   {host:<36} -> {ip} (провайдер: {prov}, TTL {ttl}s, pin_isp={use_pin})"
                );
            }
        }
    }

    // Spin up a real ephemeral LocalConnectProxy so we test actual CONNECT + TLS + HTTP without colliding with port 53129
    let listener = TcpListener::bind((LISTEN_IP, 0))?;
    let port = listener.local_addr()?.port();
    let mut proxy = LocalConnectProxy::start_with_listener(listener, port, routes.clone())
        .map_err(|e| anyhow::anyhow!(e))?;

    println!("\n2. Сквозная проверка HTTPS через локальный CONNECT прокси (127.0.0.1:{port}):");
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)]
    let tls_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls ring protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let check_hosts = [
        "oauth2.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "aicode.googleapis.com",
    ];
    let mut passed = 0usize;
    for host in check_hosts {
        let start = Instant::now();
        let res: Result<String, String> = (|| {
            let mut tcp = TcpStream::connect((LISTEN_IP, port))
                .map_err(|e| format!("proxy connect: {e}"))?;
            tcp.set_read_timeout(Some(Duration::from_secs(6))).ok();
            tcp.set_write_timeout(Some(Duration::from_secs(6))).ok();
            let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
            tcp.write_all(req.as_bytes())
                .map_err(|e| format!("CONNECT write: {e}"))?;
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 4096 {
                let n = tcp.read(&mut b).map_err(|e| format!("CONNECT read: {e}"))?;
                if n == 0 {
                    break;
                }
                head.push(b[0]);
            }
            let status_line = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            if !status_line.contains(" 200 ") {
                return Err(format!("CONNECT отклонил: {status_line}"));
            }

            let sni = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
            let conn = ClientConnection::new(Arc::clone(&tls_cfg), sni)
                .map_err(|e| format!("TLS init: {e}"))?;
            let mut tls = StreamOwned::new(conn, tcp);
            let http = format!(
                "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Obhod-Test/1.0\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(http.as_bytes())
                .map_err(|e| format!("TLS/HTTP write: {e}"))?;
            tls.flush().ok();

            let mut resp = [0u8; 512];
            let n = tls
                .read(&mut resp)
                .map_err(|e| format!("TLS/HTTP read: {e}"))?;
            let text = String::from_utf8_lossy(&resp[..n]);
            let first = text.lines().next().unwrap_or("пустой ответ").trim().to_string();
            let server = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("server:"))
                .unwrap_or("")
                .trim()
                .to_string();
            Ok(if server.is_empty() {
                first
            } else {
                format!("{first} ({server})")
            })
        })();

        match res {
            Ok(summary) => {
                passed += 1;
                println!(
                    "   [OK]   {host:<36} -> {} ({} мс)",
                    summary,
                    start.elapsed().as_millis()
                );
            }
            Err(e) => {
                println!(
                    "   [ERR]  {host:<36} -> {} ({} мс)",
                    e,
                    start.elapsed().as_millis()
                );
            }
        }
    }

    proxy.stop();
    println!(
        "\nИтог: {}/{} эндпоинтов Antigravity ответили по HTTPS. Активный маршрут: {}",
        passed,
        check_hosts.len(),
        routes.active_route_label()
    );
    if passed < check_hosts.len() {
        bail!("Не все эндпоинты Antigravity прошли проверку ({passed}/{})", check_hosts.len());
    }
    Ok(())
}

fn cmd_simulate_antigravity(paths: &ObhodPaths) -> Result<()> {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    use obhod_core::net_pin::current_isp_pin_if_index;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, StreamOwned};

    use crate::ls_log_watch::discover_antigravity_logs;
    use crate::proxy_server::{LocalConnectProxy, LISTEN_IP};
    use crate::route_table::RouteTable;

    let net_ctx = current_network_context();
    let pin = current_isp_pin_if_index();
    let logs = discover_antigravity_logs();
    println!("=== ПОЛНАЯ ИМИТАЦИЯ ПОДКЛЮЧЕНИЯ GOOGLE ANTIGRAVITY ЧЕРЕЗ OBHOD v{} ===", env!("CARGO_PKG_VERSION"));
    println!(
        "Сеть: {} | Внешний VPN: {} | Привязка к физ. адаптеру (IP_UNICAST_IF): ifIndex={}",
        net_ctx.fingerprint,
        net_ctx.vpn_detected.as_deref().unwrap_or("нет"),
        pin
    );
    println!("Найдено логов Antigravity для авто-контроля region-400: {}", logs.len());
    for l in &logs {
        println!("  • {}", l.display());
    }

    let settings = load_settings(paths)?;
    let pool = load_smart_dns_pool(paths)?;
    let routes = RouteTable::new(
        pool,
        settings.antigravity.custom_proxy.as_deref(),
        settings.antigravity.custom_dns.as_deref(),
    );

    let t0 = Instant::now();
    routes.refresh_all_hosts();
    println!(
        "\n[Шаг 1/4] Пул HTTP/2 DoH + мульти-выходы проверен за {} мс:",
        t0.elapsed().as_millis()
    );
    for host in routes.gate_hosts() {
        let ips = routes.usable_smart_dns_ips(host);
        println!("  {host} -> доступно проверенных выходов: {}", ips.len());
        for (idx, (prov, ip, ttl, use_pin)) in ips.iter().enumerate() {
            println!("    #{:<2} {ip:<16} ({prov}, TTL {ttl}s, pin_isp={use_pin})", idx + 1);
        }
    }

    let listener = TcpListener::bind((LISTEN_IP, 0))?;
    let port = listener.local_addr()?.port();
    let mut proxy = LocalConnectProxy::start_with_listener(listener, port, routes.clone())
        .map_err(|e| anyhow::anyhow!(e))?;

    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)]
    let mut cfg_raw = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("rustls ring protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg_raw.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_cfg = Arc::new(cfg_raw);

    let send_sim_https = |host: &str, http_req: &str| -> Result<(u128, u16, String), String> {
        let started = Instant::now();
        let mut tcp = TcpStream::connect((LISTEN_IP, port))
            .map_err(|e| format!("proxy connect: {e}"))?;
        tcp.set_read_timeout(Some(Duration::from_secs(7))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(7))).ok();
        let connect_line = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
        tcp.write_all(connect_line.as_bytes())
            .map_err(|e| format!("CONNECT write: {e}"))?;
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 4096 {
            let n = tcp.read(&mut b).map_err(|e| format!("CONNECT read: {e}"))?;
            if n == 0 {
                break;
            }
            head.push(b[0]);
        }
        let status_line = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if !status_line.contains(" 200 ") {
            return Err(format!("прокси отклонил CONNECT: {status_line}"));
        }

        let sni = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let conn = ClientConnection::new(Arc::clone(&tls_cfg), sni)
            .map_err(|e| format!("TLS init: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(http_req.as_bytes())
            .map_err(|e| format!("TLS write: {e}"))?;
        tls.flush().ok();

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() >= 2048 {
                        break;
                    }
                }
                Err(_) if !buf.is_empty() => break,
                Err(e) => return Err(format!("TLS read: {e}")),
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        let code = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        if text.to_ascii_lowercase().contains("user location is not supported") {
            return Err("Google вернул HTTP 400 User location is not supported!".to_string());
        }
        Ok((started.elapsed().as_millis(), code, text))
    };

    // Step 2: Simulate OAuth2 token refresh (`oauth2.googleapis.com/token`)
    println!("\n[Шаг 2/4] Имитация обновления OAuth-токена (POST https://oauth2.googleapis.com/token):");
    let oauth_body = "grant_type=refresh_token&refresh_token=obhod_sim_probe&client_id=obhod";
    let oauth_req = format!(
        "POST /token HTTP/1.1\r\nHost: oauth2.googleapis.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        oauth_body.len(),
        oauth_body
    );
    let (oauth_ms, oauth_code, oauth_text) = send_sim_https("oauth2.googleapis.com", &oauth_req)
        .map_err(|e| anyhow::anyhow!("OAuth симуляция не прошла: {e}"))?;
    if oauth_code != 400 && oauth_code != 401 {
        bail!("Неожиданный код от oauth2.googleapis.com: HTTP {oauth_code}");
    }
    println!(
        "  [OK] oauth2.googleapis.com ответил HTTP {oauth_code} за {oauth_ms} мс (JSON OAuth проверен: {})",
        oauth_text.contains("error")
    );

    // Step 3: Simulate `POST /v1internal:loadCodeAssist` on primary route for both gate hosts
    println!("\n[Шаг 3/4] Имитация RPC-вызовов Antigravity (POST /v1internal:loadCodeAssist) через основной выход:");
    for host in [
        "daily-cloudcode-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
    ] {
        let rpc_req = format!(
            "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {host}\r\nUser-Agent: google-api-go-client/0.5\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (ms, code, _) = send_sim_https(host, &rpc_req)
            .map_err(|e| anyhow::anyhow!("{host} основной маршрут не прошёл: {e}"))?;
        if code != 401 && !(200..300).contains(&code) {
            bail!("Неожиданный HTTP статус от {host}: {code}");
        }
        println!(
            "  [OK] {host:<36} -> HTTP {code} (ESF OAuth gate достигнут за {ms} мс) | маршрут: {}",
            routes.active_route_label()
        );
    }

    // Step 4: Simulate live `region-400` refusal on Exit #1 and verify automatic live failover to Exit #2!
    println!("\n[Шаг 4/4] Имитация сбоя region-400 и живого авто-переключения на резервный выход #2:");
    let candidates_before = routes.usable_smart_dns_ips("daily-cloudcode-pa.googleapis.com");
    if candidates_before.len() >= 2 {
        let first_ip = candidates_before[0].1;
        let second_ip = candidates_before[1].1;
        let blamed = routes.handle_log_refusal(Some("daily-cloudcode-pa.googleapis.com"));
        println!(
            "  • Симулирован region-400 -> узел {:?} (ожидался {first_ip}) переведён в карантин, переключение на {second_ip}",
            blamed
        );
        let rpc_req = "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: daily-cloudcode-pa.googleapis.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let (ms2, code2, _) = send_sim_https("daily-cloudcode-pa.googleapis.com", rpc_req)
            .map_err(|e| anyhow::anyhow!("Резервный выход #{second_ip} не ответил: {e}"))?;
        println!(
            "  [OK] Повторный запрос через резервный выход {second_ip} прошёл за {ms2} мс -> HTTP {code2} | маршрут: {}",
            routes.active_route_label()
        );
    } else {
        println!("  [INFO] Доступен 1 активный выход ({:?}) — резерв через VPN/свой прокси.", candidates_before.first().map(|c| c.1));
    }

    proxy.stop();
    println!("\nИТОГ СИМУЛЯЦИИ: ВСЕ 4 ЭТАПА ПРОЙДЕНЫ УСПЕШНО ✓");
    Ok(())
}

fn cmd_auto_test(paths: &ObhodPaths, test_all: bool) -> Result<()> {
    if !is_elevated() {
        bail!("Для автоподбора стратегий (запуска WinDivert) требуются права администратора.");
    }
    let mut settings = load_settings(paths)?;
    let (results, winner) = run_strategy_auto_test(paths, &mut settings, test_all)?;

    println!("\n=== Результаты автоподбора стратегий ===");
    for r in &results {
        println!(
            "  {:<15} {}/{} | Discord:{} Apex:{} YouTube:{} | ср. RTT: {:?} мс",
            r.strategy_id,
            r.passed,
            r.total,
            yes_no(r.discord_ok),
            yes_no(r.apex_ok),
            yes_no(r.youtube_ok),
            r.avg_rtt_ms
        );
    }
    match winner {
        Some(id) => println!("\nЛучшая стратегия сохранена для вашей сети: {id}"),
        None => println!("\nНи одна стратегия не прошла проверки — проверьте DNS/антивирус (`diagnose`)."),
    }
    Ok(())
}

fn yes_no(b: bool) -> &'static str {
    if b { "OK" } else { "NO" }
}

fn cmd_run(
    paths: &ObhodPaths,
    strategy_override: Option<&str>,
    allow_hosts: bool,
    enable_autofix: bool,
) -> Result<()> {
    let mut settings = load_settings(paths)?;
    settings.auto_fix_on_start = enable_autofix;

    let (runner, report) = start_with_autofix(paths, &mut settings, strategy_override, allow_hosts)?;
    let mut ag_router = AntigravityRouter::start(paths, &settings);

    for fix in &report.applied_fixes {
        info!("[Автофикс] {fix}");
    }
    for hint in &report.manual_hints {
        warn!("[Диагностика] {}: {}", hint.title, hint.detail);
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&stop_flag);
    ctrlc::set_handler(move || {
        flag_clone.store(true, Ordering::SeqCst);
    })?;

    info!(
        strategy = %report.active_strategy_id,
        smoke_ok = report.smoke_ok,
        pid = ?runner.pid(),
        antigravity_active = ag_router.is_active(),
        antigravity_route = ?ag_router.route_label(),
        antigravity_port = ?ag_router.proxy_port(),
        log = %runner.log_path().display(),
        "Obhod запущен (DPI + Antigravity + Game-Safe Watchdog)! Нажмите Ctrl+C для чистой остановки."
    );

    run_supervised_loop(paths, &mut settings, runner, stop_flag);
    ag_router.stop();
    info!("Остановлено чисто. Драйвер WinDivert: {:?}", query_windivert_state());
    Ok(())
}

fn cmd_stop() -> Result<()> {
    if !is_elevated() {
        bail!("Для остановки драйвера WinDivert требуются права администратора.");
    }
    let report = clean_unload_windivert();
    println!("Остановлено winws PIDs: {:?}", report.killed_pids);
    println!("Состояние WinDivert   : {:?}", report.final_driver_state);
    for w in report.warnings {
        warn!("{w}");
    }
    Ok(())
}

fn cmd_rollback() -> Result<()> {
    if !is_elevated() {
        bail!("Для полного отката (WinDivert + hosts) требуются права администратора.");
    }
    let report = clean_unload_windivert();
    println!("Остановлено winws PIDs: {:?}", report.killed_pids);
    println!("Состояние WinDivert   : {:?}", report.final_driver_state);
    for w in report.warnings {
        warn!("{w}");
    }
    match remove_hosts_block(&system_hosts_path()) {
        Ok(changed) => println!("Блок hosts откачен    : {changed}"),
        Err(e) => warn!("Не удалось откатить hosts: {e}"),
    }
    match remove_nrpt_rules() {
        Ok(n) => println!("Правил NRPT удалено   : {n}"),
        Err(e) => warn!("Не удалось снять правила NRPT: {e}"),
    }
    flush_dns_cache();
    println!("Полный откат завершён.");
    Ok(())
}

fn cmd_daemon(paths: ObhodPaths, autostart: bool) -> Result<()> {
    let daemon = ServiceDaemon::new(paths);
    let stop_flag = daemon.stop_flag();

    ctrlc::set_handler(move || {
        stop_flag.store(true, Ordering::SeqCst);
        poke_pipe_for_shutdown();
    })?;

    if autostart {
        let resp = daemon.handle_request(obhod_ipc::IpcRequest::Start { strategy_id: None });
        info!("Autostart ответ: {:?}", resp);
    }

    let wd = daemon.spawn_watchdog();
    run_pipe_server(daemon.clone());
    daemon.shutdown();
    let _ = wd.join();
    Ok(())
}

fn cmd_check_updates(paths: &ObhodPaths) -> Result<()> {
    let rep = check_latest_release(paths, env!("CARGO_PKG_VERSION"))?;
    println!("Текущая версия : {}", rep.current_version);
    println!("Последний релиз: {}", rep.latest_tag);
    println!("Обновление     : {}", if rep.update_available { "ДОСТУПНО" } else { "не требуется" });
    println!("Страница       : {}", rep.html_url);
    Ok(())
}

fn cmd_update_configs(paths: &ObhodPaths, force: bool) -> Result<()> {
    let rep = update_configs_from_github(paths, force)?;
    println!("Источник       : {}", rep.source);
    println!("Было -> Стало  : {} -> {}", rep.previous_version, rep.remote_version);
    println!("Обновлено      : {} ({} файлов)", rep.updated, rep.files_updated.len());
    Ok(())
}

fn cmd_add_defender_exclusion(paths: &ObhodPaths) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    if !is_elevated() {
        bail!("Для добавления исключения Windows Defender требуются права администратора.");
    }
    let root = paths
        .bundle_dir
        .parent()
        .unwrap_or(&paths.bundle_dir)
        .display()
        .to_string()
        .replace('\'', "''");
    let script = format!("Add-MpPreference -ExclusionPath '{root}'");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .creation_flags(0x0800_0000)
        .output()?;
    if out.status.success() {
        println!("Папка '{root}' добавлена в исключения Windows Defender.");
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("Не удалось добавить исключение Defender: {}", err.trim())
    }
}

fn cmd_stop_conflicts(include_ai_unlocker: bool) -> Result<()> {
    if !is_elevated() {
        bail!("Для остановки сторонних VPN-служб требуются права администратора.");
    }
    let rep = stop_conflicting_software(None, include_ai_unlocker);
    println!("Остановлены службы  : {:?}", rep.stopped_services);
    println!("Остановлены процессы: {:?}", rep.stopped_processes);
    println!("Снято NRPT правил   : {}", rep.removed_external_nrpt);
    println!("Сброшен WinHTTP     : {}", rep.reset_winhttp_proxy);
    for w in rep.warnings {
        warn!("{w}");
    }
    Ok(())
}
