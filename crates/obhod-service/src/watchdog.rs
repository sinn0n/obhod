use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use obhod_core::diagnostics::is_apex_running;
use obhod_core::netif::current_network_context;
use obhod_core::paths::ObhodPaths;
use obhod_ipc::AppSettings;
use tracing::{error, info, warn};

use crate::zapret_runner::ZapretRunner;

const POLL_INTERVAL: Duration = Duration::from_millis(500);
const NETWORK_CHECK_INTERVAL: Duration = Duration::from_secs(10);
const MAX_CRASHES_IN_WINDOW: usize = 5;
const CRASH_WINDOW: Duration = Duration::from_secs(60);

/// Supervises a running `ZapretRunner` with:
/// - Crash recovery for `winws2.exe` (with crash-loop backoff).
/// - **Game-Safe Guard**: while Apex Legends (`r5apex.exe` / `r5apex_dx12.exe`) is running,
///   blocks disruptive strategy/network switches so an active match cannot be dropped (`code:net`).
/// - Automatic network-change detection (switches to saved strategy once safe).
pub fn run_supervised_loop(
    paths: &ObhodPaths,
    settings: &mut AppSettings,
    mut runner: ZapretRunner,
    stop_flag: Arc<AtomicBool>,
) {
    let mut last_net_check = Instant::now();
    let mut last_fingerprint = current_network_context().fingerprint;
    let mut deferred_network_switch: Option<String> = None;
    let mut apex_was_running = is_apex_running();
    let mut crash_timestamps: VecDeque<Instant> = VecDeque::new();

    if apex_was_running {
        info!("Game-Safe Guard активен: обнаружен запущенный Apex Legends (переключения стратегий приостановлены на время матча).");
    }

    while !stop_flag.load(Ordering::SeqCst) {
        let apex_now = is_apex_running();
        if apex_now != apex_was_running {
            if apex_now {
                info!("Game-Safe Guard: Apex Legends запущен — фоновая смена стратегий заблокирована до выхода из игры.");
            } else {
                info!("Game-Safe Guard: Apex Legends закрыт — фоновый контроль восстановлен.");
            }
            apex_was_running = apex_now;
        }

        // 1. Process crash recovery (always recover if winws2 died unexpectedly, even during a game)
        if !runner.is_alive() {
            let now = Instant::now();
            while crash_timestamps
                .front()
                .is_some_and(|t| now.duration_since(*t) > CRASH_WINDOW)
            {
                crash_timestamps.pop_front();
            }
            crash_timestamps.push_back(now);

            if crash_timestamps.len() > MAX_CRASHES_IN_WINDOW {
                error!(
                    "winws2.exe падал более {} раз за минуту — пауза 15 сек перед повтором (см. {}).",
                    MAX_CRASHES_IN_WINDOW,
                    runner.log_path().display()
                );
                sleep_interruptible(Duration::from_secs(15), &stop_flag);
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
            } else {
                warn!("winws2.exe неожиданно завершился — перезапускаю автоматически...");
            }

            let active_id = runner.spec().strategy_id.clone();
            runner.stop(false);
            match ZapretRunner::start(paths, settings, Some(&active_id), false) {
                Ok(restarted) => {
                    info!(pid = ?restarted.pid(), strategy = %active_id, "winws2.exe успешно перезапущен Watchdog'ом");
                    runner = restarted;
                }
                Err(e) => {
                    error!("Не удалось перезапустить winws2.exe: {e}");
                    sleep_interruptible(Duration::from_secs(5), &stop_flag);
                }
            }
        }

        // 2. Network change detection (every 10s)
        if last_net_check.elapsed() >= NETWORK_CHECK_INTERVAL {
            last_net_check = Instant::now();
            let current_fp = current_network_context().fingerprint;
            if current_fp != last_fingerprint {
                info!(
                    old = %last_fingerprint,
                    new = %current_fp,
                    "Обнаружена смена сети"
                );
                last_fingerprint = current_fp.clone();
                if let Some(saved_strat) = settings.network_strategies.get(&current_fp).cloned() {
                    if saved_strat != runner.spec().strategy_id {
                        deferred_network_switch = Some(saved_strat);
                    }
                }
            }
        }

        // 3. Apply deferred network strategy switch ONLY when Apex Legends is NOT running
        if let Some(target_strat) = deferred_network_switch.as_ref() {
            if apex_now {
                // Keep waiting until the match/game closes!
            } else {
                let strat_id = target_strat.clone();
                deferred_network_switch = None;
                info!(strategy = %strat_id, "Применяю сохранённую стратегию для новой сети...");
                runner.stop(false);
                match ZapretRunner::start(paths, settings, Some(&strat_id), false) {
                    Ok(switched) => {
                        settings.strategy_id = strat_id;
                        runner = switched;
                    }
                    Err(e) => {
                        warn!("Не удалось переключиться на стратегию новой сети: {e}");
                    }
                }
            }
        }

        thread::sleep(POLL_INTERVAL);
    }

    info!("Получен сигнал остановки — выгружаю WinDivert и откатываю hosts...");
    runner.stop(true);
}

fn sleep_interruptible(duration: Duration, stop_flag: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline && !stop_flag.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(200));
    }
}
