use anyhow::Result;
use obhod_core::config::save_settings;
use obhod_core::netif::current_network_context;
use obhod_core::paths::ObhodPaths;
use obhod_core::ping::run_service_probes;
use obhod_core::strategy::load_strategies_catalog;
use obhod_ipc::{AppSettings, ProbeTargetResult, StrategyTestResult};
use tracing::{info, warn};

use crate::zapret_runner::ZapretRunner;

/// Summarizes raw target probes into a scored `StrategyTestResult`.
pub fn summarize_probes(
    strategy_id: &str,
    strategy_name: &str,
    probes: Vec<ProbeTargetResult>,
) -> StrategyTestResult {
    let total = probes.len();
    let passed = probes.iter().filter(|p| p.ok).count();

    let service_ok = |svc: &str| {
        let matching: Vec<_> = probes.iter().filter(|p| p.service == svc).collect();
        matching.is_empty() || matching.iter().all(|p| p.ok)
    };

    let rtts: Vec<u32> = probes.iter().filter_map(|p| p.rtt_ms).collect();
    let avg_rtt_ms = if rtts.is_empty() {
        None
    } else {
        Some((rtts.iter().map(|&v| v as u64).sum::<u64>() / rtts.len() as u64) as u32)
    };

    StrategyTestResult {
        strategy_id: strategy_id.to_string(),
        strategy_name: strategy_name.to_string(),
        passed,
        total,
        discord_ok: service_ok("discord"),
        apex_ok: service_ok("apex"),
        youtube_ok: service_ok("youtube"),
        avg_rtt_ms,
        probes,
    }
}

/// Evaluates strategies in priority order against enabled services (Discord, Apex/EA/CF, YouTube),
/// stops early on the first 100% pass, and persists the best strategy for the current network.
pub fn run_strategy_auto_test(
    paths: &ObhodPaths,
    settings: &mut AppSettings,
    test_all: bool,
) -> Result<(Vec<StrategyTestResult>, Option<String>)> {
    let catalog = load_strategies_catalog(paths)?;
    let net_ctx = current_network_context();
    let mut results = Vec::new();

    for (idx, strat) in catalog.strategies.iter().enumerate() {
        info!(
            strategy = %strat.id,
            step = idx + 1,
            total = catalog.strategies.len(),
            "Тестирую стратегию..."
        );

        let allow_hosts = idx == 0;
        let mut runner = match ZapretRunner::start(paths, settings, Some(&strat.id), allow_hosts) {
            Ok(r) => r,
            Err(e) => {
                warn!(strategy = %strat.id, "Не удалось запустить стратегию при автотесте: {e}");
                results.push(StrategyTestResult {
                    strategy_id: strat.id.clone(),
                    strategy_name: strat.name.clone(),
                    passed: 0,
                    total: 1,
                    discord_ok: false,
                    apex_ok: false,
                    youtube_ok: false,
                    avg_rtt_ms: None,
                    probes: vec![ProbeTargetResult {
                        service: "engine".to_string(),
                        target: "winws2".to_string(),
                        ok: false,
                        rtt_ms: None,
                        detail: Some(e.to_string()),
                    }],
                });
                continue;
            }
        };

        let probes = run_service_probes(settings);
        let summary = summarize_probes(&strat.id, &strat.name, probes);
        info!(
            strategy = %strat.id,
            passed = summary.passed,
            total = summary.total,
            avg_rtt = ?summary.avg_rtt_ms,
            "Результат теста"
        );

        let perfect = summary.total > 0 && summary.passed == summary.total;
        results.push(summary);

        // Keep hosts applied until the end, only stop winws2/WinDivert between tests
        runner.stop(false);

        if perfect && !test_all {
            info!(strategy = %strat.id, "Найдена полностью рабочая стратегия — останавливаю перебор.");
            break;
        }
    }

    let best = pick_best_strategy(&results).map(String::from);
    if let Some(ref winner) = best {
        settings.strategy_id = winner.clone();
        settings
            .network_strategies
            .insert(net_ctx.fingerprint, winner.clone());
        let _ = save_settings(paths, settings);
    }

    Ok((results, best))
}

/// Picks the best-scoring strategy (most passed checks, then Discord+Apex priority, then lowest RTT).
pub fn pick_best_strategy(results: &[StrategyTestResult]) -> Option<&str> {
    results
        .iter()
        .filter(|r| r.passed > 0)
        .max_by(|a, b| {
            a.passed
                .cmp(&b.passed)
                .then_with(|| (a.discord_ok && a.apex_ok).cmp(&(b.discord_ok && b.apex_ok)))
                .then_with(|| {
                    let ra = a.avg_rtt_ms.unwrap_or(u32::MAX);
                    let rb = b.avg_rtt_ms.unwrap_or(u32::MAX);
                    rb.cmp(&ra)
                })
        })
        .map(|r| r.strategy_id.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_highest_pass_then_lowest_rtt() {
        let r1 = StrategyTestResult {
            strategy_id: "general".into(),
            strategy_name: "General".into(),
            passed: 3,
            total: 4,
            discord_ok: true,
            apex_ok: false,
            youtube_ok: true,
            avg_rtt_ms: Some(40),
            probes: vec![],
        };
        let r2 = StrategyTestResult {
            strategy_id: "alt4".into(),
            strategy_name: "ALT4".into(),
            passed: 4,
            total: 4,
            discord_ok: true,
            apex_ok: true,
            youtube_ok: true,
            avg_rtt_ms: Some(55),
            probes: vec![],
        };
        let r3 = StrategyTestResult {
            strategy_id: "alt11".into(),
            strategy_name: "ALT11".into(),
            passed: 4,
            total: 4,
            discord_ok: true,
            apex_ok: true,
            youtube_ok: true,
            avg_rtt_ms: Some(38),
            probes: vec![],
        };
        assert_eq!(pick_best_strategy(&[r1, r2, r3]), Some("alt11"));
    }
}
