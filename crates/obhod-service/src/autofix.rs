use anyhow::Result;
use obhod_core::config::save_settings;
use obhod_core::diagnostics::run_diagnostics;
use obhod_core::netif::current_network_context;
use obhod_core::paths::ObhodPaths;
use obhod_core::ping::run_service_probes;
use obhod_core::strategy::load_strategies_catalog;
use obhod_ipc::{AppSettings, AutofixReport, DiagnosticSeverity};
use tracing::{info, warn};

use crate::zapret_runner::ZapretRunner;

/// Starts the DPI engine with Tier 1 & Tier 3 Self-Healing (Auto-Fix on Start):
/// 1. Resolves remembered strategy for current network fingerprint (if no manual override).
/// 2. Collects actionable manual hints (conflicting bypasses, VPN, WinHTTP proxy).
/// 3. Starts `winws2.exe` (with SHA-256 verify, stale WinDivert cleanup, TCP Timestamps, hosts + DNS flush).
/// 4. Runs a fast 2–3s smoke check; if the active strategy fails, automatically rotates through
///    fallback strategies until one passes and persists the new winner for this network.
pub fn start_with_autofix(
    paths: &ObhodPaths,
    settings: &mut AppSettings,
    strategy_override: Option<&str>,
    allow_hosts: bool,
) -> Result<(ZapretRunner, AutofixReport)> {
    let mut applied_fixes = Vec::new();
    let net_ctx = current_network_context();

    // Pick initial strategy: explicit override > saved for this network > default settings.strategy_id
    let mut initial_strategy = if let Some(forced) = strategy_override {
        forced.to_string()
    } else if let Some(saved) = settings.network_strategies.get(&net_ctx.fingerprint) {
        if saved != &settings.strategy_id {
            applied_fixes.push(format!(
                "Для текущей сети ({}) выбрана сохранённая рабочая стратегия '{saved}'",
                net_ctx.fingerprint
            ));
        }
        saved.clone()
    } else {
        settings.strategy_id.clone()
    };

    // Collect non-blocking diagnostic warnings / 1-click fix hints
    let diag = run_diagnostics(paths);
    let manual_hints: Vec<_> = diag
        .items
        .into_iter()
        .filter(|i| i.severity != DiagnosticSeverity::Ok)
        .collect();

    // Launch initial strategy
    let mut runner = ZapretRunner::start(paths, settings, Some(&initial_strategy), allow_hosts)?;
    applied_fixes.push("Выполнена очистка WinDivert, проверка SHA-256, TCP Timestamps и сброс DNS-кэша".to_string());

    // Fast smoke check + automatic fallback if enabled and not explicitly pinned by CLI flag
    let mut probes = Vec::new();
    let mut smoke_ok = true;

    if settings.auto_fix_on_start {
        info!(strategy = %initial_strategy, "Запускаю быструю проверку после включения (Smoke Check)...");
        probes = run_service_probes(settings);
        let passed = probes.iter().filter(|p| p.ok).count();
        let total = probes.len();
        smoke_ok = total == 0 || passed == total;

        if !smoke_ok && strategy_override.is_none() {
            warn!(
                strategy = %initial_strategy,
                passed,
                total,
                "Текущая стратегия прошла не все проверки — включаю автоперебор резервных стратегий"
            );

            let catalog = load_strategies_catalog(paths)?;
            let mut best_passed = passed;
            let mut best_strategy = initial_strategy.clone();
            let mut best_probes = probes.clone();

            for candidate in &catalog.strategies {
                if candidate.id.eq_ignore_ascii_case(&initial_strategy) {
                    continue;
                }
                info!(candidate = %candidate.id, "Автофикс пробует резервную стратегию...");
                runner.stop(false);
                match ZapretRunner::start(paths, settings, Some(&candidate.id), false) {
                    Ok(next_runner) => {
                        runner = next_runner;
                        let cand_probes = run_service_probes(settings);
                        let cand_passed = cand_probes.iter().filter(|p| p.ok).count();
                        if cand_passed > best_passed {
                            best_passed = cand_passed;
                            best_strategy = candidate.id.clone();
                            best_probes = cand_probes;
                        }
                        if total > 0 && cand_passed == total {
                            smoke_ok = true;
                            break;
                        }
                    }
                    Err(e) => {
                        warn!(candidate = %candidate.id, "Резервная стратегия не стартовала: {e}");
                    }
                }
            }

            // Ensure the best strategy is the one running
            if runner.spec().strategy_id != best_strategy {
                runner.stop(false);
                runner = ZapretRunner::start(paths, settings, Some(&best_strategy), false)?;
            }

            if best_strategy != initial_strategy {
                applied_fixes.push(format!(
                    "Стратегия '{initial_strategy}' не пробила провайдера — автоматически переключился на '{best_strategy}' ({best_passed}/{total})"
                ));
                initial_strategy = best_strategy.clone();
                settings.strategy_id = best_strategy.clone();
                settings
                    .network_strategies
                    .insert(net_ctx.fingerprint, best_strategy);
                let _ = save_settings(paths, settings);
            }
            probes = best_probes;
        } else if smoke_ok {
            info!(
                strategy = %initial_strategy,
                passed,
                total,
                "Быстрая проверка пройдена успешно"
            );
            settings
                .network_strategies
                .insert(net_ctx.fingerprint, initial_strategy.clone());
            let _ = save_settings(paths, settings);
        }
    }

    let report = AutofixReport {
        active_strategy_id: initial_strategy,
        smoke_ok,
        applied_fixes,
        manual_hints,
        probes,
    };

    Ok((runner, report))
}
