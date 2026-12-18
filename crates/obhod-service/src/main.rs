mod windivert;
mod zapret_runner;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use obhod_core::checksum::verify_zapret_bundle;
use obhod_core::config::load_settings;
use obhod_core::hosts::{has_managed_block, remove_hosts_block, system_hosts_path};
use obhod_core::paths::ObhodPaths;
use obhod_core::strategy::{compile_winws_command, list_strategy_summaries};
use obhod_ipc::ServiceStatus;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::windivert::{
    check_tcp_timestamps, clean_unload_windivert, find_winws_pids, flush_dns_cache, is_elevated,
    query_windivert_state,
};
use crate::zapret_runner::ZapretRunner;

#[derive(Debug, Parser)]
#[command(
    name = "obhod-service",
    version,
    about = "Obhod DPI Engine & Windows Service (Этап 1: Discord + Apex Legends + YouTube)"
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
    /// Show live status of winws2, WinDivert driver, hosts block, and TCP timestamps.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Run DPI bypass in foreground console mode (requires Administrator; Ctrl+C cleanly unloads WinDivert).
    Run {
        #[arg(long)]
        strategy: Option<String>,
        /// Do not modify Windows hosts file during this session.
        #[arg(long)]
        no_hosts: bool,
    },
    /// Stop winws2 and cleanly unload WinDivert driver (requires Administrator).
    Stop,
    /// Full rollback: stop winws2, unload WinDivert, remove managed hosts block, flush DNS.
    Rollback,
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
        Commands::Run { strategy, no_hosts } => cmd_run(&paths, strategy.as_deref(), !no_hosts),
        Commands::Stop => cmd_stop(),
        Commands::Rollback => cmd_rollback(),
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

    // Verify every single bundled strategy compiles cleanly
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

    let mut warnings = Vec::new();
    if driver == obhod_ipc::DriverState::StopPending {
        warnings.push("WinDivert застрял в состоянии STOP_PENDING".to_string());
    }
    if tcp_ts == Some(false) {
        warnings.push("TCP Timestamps отключены в Windows".to_string());
    }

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
        if !status.warnings.is_empty() {
            println!("Предупреждения:");
            for w in &status.warnings {
                println!("  - {w}");
            }
        }
    }
    Ok(())
}

fn cmd_run(paths: &ObhodPaths, strategy_override: Option<&str>, allow_hosts: bool) -> Result<()> {
    let settings = load_settings(paths)?;
    let mut runner = ZapretRunner::start(paths, &settings, strategy_override, allow_hosts)?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&stop_flag);
    ctrlc::set_handler(move || {
        flag_clone.store(true, Ordering::SeqCst);
    })?;

    info!(
        strategy = %runner.spec().strategy_id,
        pid = ?runner.pid(),
        log = %runner.log_path().display(),
        "Obhod запущен! Нажмите Ctrl+C для чистой остановки и выгрузки WinDivert."
    );

    while !stop_flag.load(Ordering::SeqCst) {
        if !runner.is_alive() {
            error!(
                log = %runner.log_path().display(),
                "Процесс winws2.exe неожиданно завершился!"
            );
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }

    info!("Получен сигнал остановки — выгружаю WinDivert и откатываю hosts...");
    runner.stop(true);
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
    flush_dns_cache();
    println!("Полный откат завершён.");
    Ok(())
}
