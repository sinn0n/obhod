use std::collections::BTreeSet;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::Duration;

use obhod_core::diagnostics::enumerate_processes;
use obhod_ipc::ConflictStopReport;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

use crate::dns_forwarder::{is_local_dns_port_free, is_local_proxy_port_free};
use crate::windivert::flush_dns_cache;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Strict allow-list of known third-party VPN & DPI bypass Windows services that interfere with Obhod.
/// System networking services, NIC drivers, browsers, games, and anti-cheats are NEVER touched.
const KNOWN_CONFLICT_SERVICES: &[&str] = &[
    "RedflagVpnService",
    "CloudflareWARP",
    "AmneziaVPN",
    "AmneziaWGTunnel",
    "OpenVPNService",
    "OpenVPNServiceInteractive",
    "OutlineService",
    "Tailscale",
    "HiddifyCli",
    "ProtonVPN Service",
    "nordvpn-service",
    "GoodbyeDPI",
    "zapret",
    "winws",
    "winws1",
];

/// Strict allow-list of known third-party VPN & DPI bypass executable names (lowercase).
const KNOWN_CONFLICT_PROCESSES: &[(&str, &str)] = &[
    // Third-party DPI tools
    ("goodbyedpi.exe", "GoodbyeDPI"),
    ("ciadpi.exe", "ByeDPI"),
    ("winws.exe", "Сторонний zapret (winws.exe)"),
    // VPN clients & TUN engines
    ("redflagvpnservice.exe", "Redflag VPN"),
    ("redflagvpn.exe", "Redflag VPN"),
    ("redflag.exe", "Redflag VPN"),
    ("hev-socks5-tunnel.exe", "TUN VPN (hev-socks5-tunnel)"),
    ("xray.exe", "Xray / VLESS VPN"),
    ("sing-box.exe", "Sing-box VPN"),
    ("hiddify.exe", "Hiddify VPN"),
    ("amneziavpn.exe", "AmneziaVPN"),
    ("clash-verge.exe", "Clash Verge VPN"),
    ("mihomo.exe", "Mihomo / Clash VPN"),
    ("nekoray.exe", "NekoRay VPN"),
    ("nekobox_core.exe", "NekoBox VPN"),
    ("v2ray.exe", "V2Ray VPN"),
    ("v2rayn.exe", "v2rayN VPN"),
    ("openvpn.exe", "OpenVPN"),
    ("wireguard.exe", "WireGuard"),
    ("outline.exe", "Outline VPN"),
    ("outlineclient.exe", "Outline VPN"),
    ("warp-svc.exe", "Cloudflare WARP"),
];

/// Parent supervisor/GUI executables killed FIRST so they cannot respawn child daemons (`ag_dns`, `xray`).
const SUPERVISOR_FIRST_EXES: &[&str] = &[
    "ag_unlocker.exe",
    "ai_unlocker.exe",
    "redflag.exe",
    "redflagvpn.exe",
    "hiddify.exe",
    "amneziavpn.exe",
    "clash-verge.exe",
    "nekoray.exe",
    "v2rayn.exe",
    "outline.exe",
    "outlineclient.exe",
];

const AI_UNLOCKER_PROCESSES: &[(&str, &str)] = &[
    ("ag_unlocker.exe", "AI Unlocker"),
    ("ai_unlocker.exe", "AI Unlocker"),
    ("ag_dns.exe", "AI Unlocker DNS"),
];

/// Fast in-memory check (no subprocesses spawned) returning human-readable names of active
/// third-party VPNs, DPI tools, and (optionally) AI Unlocker.
pub fn detect_active_conflicts(own_winws_pid: Option<u32>, include_ai_unlocker: bool) -> Vec<String> {
    let procs = enumerate_processes();
    classify_running_conflicts(&procs, own_winws_pid, include_ai_unlocker)
}

fn classify_running_conflicts(
    procs: &[(u32, String)],
    own_winws_pid: Option<u32>,
    include_ai_unlocker: bool,
) -> Vec<String> {
    let mut labels = BTreeSet::new();
    for (pid, name) in procs {
        let lower = name.to_ascii_lowercase();
        if lower == "winws2.exe" && Some(*pid) != own_winws_pid {
            labels.insert("Сторонний zapret2 (winws2.exe)".to_string());
            continue;
        }
        if let Some(label) = match_conflict_process(&lower, include_ai_unlocker) {
            labels.insert(label.to_string());
        }
    }
    labels.into_iter().collect()
}

fn match_conflict_process(lower_exe: &str, include_ai_unlocker: bool) -> Option<&'static str> {
    for &(exe, label) in KNOWN_CONFLICT_PROCESSES {
        if lower_exe == exe {
            return Some(label);
        }
    }
    if include_ai_unlocker {
        for &(exe, label) in AI_UNLOCKER_PROCESSES {
            if lower_exe == exe {
                return Some(label);
            }
        }
    }
    None
}

/// Safely stops conflicting third-party VPN services/processes, DPI tools, and optionally AI Unlocker.
/// Never touches physical network adapters, Windows core services, games, Discord, or Obhod itself.
pub fn stop_conflicting_software(
    own_winws_pid: Option<u32>,
    include_ai_unlocker: bool,
) -> ConflictStopReport {
    let mut report = ConflictStopReport::default();

    // 1. Discover & stop running known VPN / DPI Windows services first (prevents SCM auto-restart)
    let mut candidate_services: Vec<String> = KNOWN_CONFLICT_SERVICES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    candidate_services.extend(discover_wireguard_tunnel_services());

    for svc in candidate_services {
        if is_service_running(&svc) {
            info!(service = %svc, "Останавливаю стороннюю службу VPN/обхода...");
            if stop_windows_service(&svc) {
                report.stopped_services.push(svc);
            } else {
                report
                    .warnings
                    .push(format!("Не удалось штатно остановить службу {svc}"));
            }
        }
    }

    if !report.stopped_services.is_empty() {
        // Give stopped VPN services time to close TUN adapters and clean split routes cleanly.
        thread::sleep(Duration::from_millis(500));
    }

    // 2. Two-pass process termination: kill supervisor GUIs first (e.g. ag_unlocker, redflag)
    // so they cannot respawn child daemons (`ag_dns.exe`, `xray.exe`) before pass 2 runs.
    let mut terminated_names = BTreeSet::new();
    for pass in [true, false] {
        let procs = enumerate_processes();
        let mut killed_this_pass = false;
        for (pid, name) in procs {
            let lower = name.to_ascii_lowercase();
            let is_supervisor = SUPERVISOR_FIRST_EXES.contains(&lower.as_str());
            if pass != is_supervisor {
                continue;
            }
            let is_foreign_winws2 = lower == "winws2.exe" && Some(pid) != own_winws_pid;
            let is_listed = match_conflict_process(&lower, include_ai_unlocker).is_some();

            if is_foreign_winws2 || is_listed {
                if terminate_pid(pid) {
                    info!(pid, process = %name, "Остановлен мешающий процесс VPN/обхода");
                    terminated_names.insert(name);
                    killed_this_pass = true;
                } else {
                    warn!(pid, process = %name, "Не удалось завершить процесс");
                    report
                        .warnings
                        .push(format!("Не удалось завершить процесс {name} (PID {pid})"));
                }
            }
        }
        if killed_this_pass {
            thread::sleep(Duration::from_millis(300));
        }
    }
    report.stopped_processes = terminated_names.into_iter().collect();

    // Wait up to 2.5s for 127.0.0.53:53 and 127.0.0.1:53129 to finish releasing after stopping AI Unlocker.
    if include_ai_unlocker {
        for _ in 0..10 {
            if is_local_dns_port_free() && is_local_proxy_port_free() {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    // 3. If AI Unlocker was stopped, remove its stale AG_UNLOCKER_NRPT_* rules so Antigravity can use Obhod cleanly
    if include_ai_unlocker {
        match remove_ai_unlocker_nrpt_rules() {
            Ok(count) => {
                report.removed_external_nrpt = count;
                if count > 0 {
                    info!(count, "Сняты внешние правила NRPT от AI Unlocker");
                }
            }
            Err(e) => {
                warn!("Не удалось проверить/снять правила NRPT от AI Unlocker: {e}");
                report.warnings.push(e);
            }
        }
    }

    // 4. Reset dangling WinHTTP proxy if a third-party VPN left one configured
    if has_winhttp_proxy() && reset_winhttp_proxy() {
        report.reset_winhttp_proxy = true;
    }

    // 5. Flush DNS cache so stale Fake-IP (198.18.x.x / 127.65.71.x) records disappear immediately
    if !report.stopped_services.is_empty()
        || !report.stopped_processes.is_empty()
        || report.removed_external_nrpt > 0
        || report.reset_winhttp_proxy
    {
        flush_dns_cache();
    }

    report
}

fn is_service_running(service_name: &str) -> bool {
    let Ok(out) = Command::new("sc")
        .args(["query", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout).to_ascii_uppercase();
    text.contains("RUNNING") || text.contains("START_PENDING")
}

fn stop_windows_service(service_name: &str) -> bool {
    let Ok(out) = Command::new("sc")
        .args(["stop", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    out.status.success()
}

fn discover_wireguard_tunnel_services() -> Vec<String> {
    let Ok(out) = Command::new("sc")
        .args(["query", "type=", "service", "state=", "active"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut found = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((_, val)) = trimmed.split_once(':') {
            let name = val.trim();
            if name.starts_with("WireGuardTunnel$") || name.starts_with("AmneziaWGTunnel$") {
                found.push(name.to_string());
            }
        }
    }
    found
}

fn terminate_pid(pid: u32) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !handle.is_null() {
            let ok = TerminateProcess(handle, 0) != 0;
            CloseHandle(handle);
            if ok {
                return true;
            }
        }
    }
    // Fallback to taskkill for elevated/protected children
    Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn remove_ai_unlocker_nrpt_rules() -> Result<usize, String> {
    let script = r#"
$ErrorActionPreference = 'Stop'
$rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -like 'AG_UNLOCKER*' })
$count = 0
foreach ($r in $rules) {
  Remove-DnsClientNrptRule -Name $r.Name -Force -ErrorAction SilentlyContinue
  $count++
}
Write-Output $count
"#;
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("PowerShell NRPT cleanup: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("ошибка очистки NRPT AI Unlocker: {}", err.trim()));
    }
    let count = String::from_utf8_lossy(&out.stdout)
        .trim()
        .lines()
        .last()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    Ok(count)
}

fn has_winhttp_proxy() -> bool {
    let Ok(out) = Command::new("netsh")
        .args(["winhttp", "show", "proxy"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    let lower = String::from_utf8_lossy(&out.stdout).to_lowercase();
    !(lower.contains("direct access")
        || lower.contains("прямой доступ")
        || lower.contains("no proxy")
        || lower.contains("без прокси"))
}

fn reset_winhttp_proxy() -> bool {
    Command::new("netsh")
        .args(["winhttp", "reset", "proxy"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_list_matches_vpns_and_never_touches_games_or_obhod() {
        let procs = vec![
            (100, "r5apex.exe".to_string()),
            (101, "Discord.exe".to_string()),
            (102, "obhod-service.exe".to_string()),
            (103, "obhod-ui.exe".to_string()),
            (104, "winws2.exe".to_string()), // our own managed winws2
            (200, "RedflagVpnService.exe".to_string()),
            (201, "xray.exe".to_string()),
            (202, "hev-socks5-tunnel.exe".to_string()),
            (203, "ag_unlocker.exe".to_string()),
            (204, "ag_dns.exe".to_string()),
        ];

        let with_ag = classify_running_conflicts(&procs, Some(104), true);
        assert!(with_ag.contains(&"Redflag VPN".to_string()));
        assert!(with_ag.contains(&"Xray / VLESS VPN".to_string()));
        assert!(with_ag.contains(&"AI Unlocker".to_string()));
        assert!(!with_ag.iter().any(|x| x.contains("winws2")));

        let without_ag = classify_running_conflicts(&procs, Some(104), false);
        assert!(without_ag.contains(&"Redflag VPN".to_string()));
        assert!(!without_ag.iter().any(|x| x.contains("AI Unlocker")));

        // Foreign winws2 (different PID) IS flagged
        let foreign_winws = classify_running_conflicts(&procs, Some(999), false);
        assert!(foreign_winws.iter().any(|x| x.contains("winws2.exe")));
    }
}
