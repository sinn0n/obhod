use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use obhod_ipc::{
    DiagnosticItem, DiagnosticSeverity, DiagnosticsReport, ProcessEndpointInfo, UserListsSnapshot,
};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

use crate::checksum::verify_zapret_bundle;
use crate::config::{ensure_data_layout, write_atomic};
use crate::hosts::{has_managed_block, system_hosts_path};
use crate::netif::current_network_context;
use crate::paths::ObhodPaths;
use crate::ping::measure_standard_pings;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const APEX_PROCESS_NAMES: &[&str] = &[
    "r5apex.exe",
    "r5apex_dx12.exe",
    "r5apex_dx11.exe",
];

const CONFLICTING_PROCESS_NAMES: &[(&str, &str)] = &[
    ("goodbyedpi.exe", "GoodbyeDPI"),
    ("ciadpi.exe", "ByeDPI"),
    ("winws.exe", "Сторонний zapret (winws.exe)"),
    ("ag_unlocker.exe", "AI Unlocker (confeden/Antigravity)"),
];

/// Returns true if Apex Legends is currently running (used by Game-Safe Guard).
pub fn is_apex_running() -> bool {
    !find_processes_by_names(APEX_PROCESS_NAMES).is_empty()
}

/// Returns `(pid, image_name)` for every running process matching any of `targets` (case-insensitive).
pub fn find_processes_by_names(targets: &[&str]) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    for (pid, name) in enumerate_processes() {
        let lower = name.to_ascii_lowercase();
        if targets.iter().any(|&t| lower == t) {
            found.push((pid, name));
        }
    }
    found
}

/// Enumerates all running Windows processes `(pid, exe_name)`.
pub fn enumerate_processes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                out.push((entry.th32ProcessID, name));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

/// Checks if external `confeden/Antigravity` (AI Unlocker) appears active on this machine.
pub fn is_external_ai_unlocker_running() -> bool {
    !find_processes_by_names(&["ag_unlocker.exe", "ai_unlocker.exe"]).is_empty()
}

/// Runs the 7-point self-diagnostics suite and live ping probe.
pub fn run_diagnostics(paths: &ObhodPaths) -> DiagnosticsReport {
    let mut items = Vec::new();
    let net_ctx = current_network_context();
    let apex_running = is_apex_running();

    // 1. Bundle integrity & Antivirus check
    match verify_zapret_bundle(paths) {
        Ok(rep) if rep.ok => items.push(DiagnosticItem {
            id: "integrity".to_string(),
            title: "Целостность файлов zapret2 (SHA-256)".to_string(),
            severity: DiagnosticSeverity::Ok,
            detail: format!("Все {} файлов проверены и совпадают по SHA-256.", rep.verified_count),
            fix_hint: None,
        }),
        Ok(rep) => items.push(DiagnosticItem {
            id: "integrity".to_string(),
            title: "Файлы обхода повреждены или удалены".to_string(),
            severity: DiagnosticSeverity::Error,
            detail: format!(
                "Отсутствуют: {:?}, изменены: {}",
                rep.missing_files,
                rep.mismatched_files.len()
            ),
            fix_hint: Some(if rep.antivirus_suspected {
                format!(
                    "Добавьте папку '{}' в исключения Windows Defender и переустановите/обновите файлы.",
                    paths.zapret_dir().display()
                )
            } else {
                "Переустановите или обновите папку bundle/zapret из релиза.".to_string()
            }),
        }),
        Err(e) => items.push(DiagnosticItem {
            id: "integrity".to_string(),
            title: "Не удалось проверить файлы zapret2".to_string(),
            severity: DiagnosticSeverity::Error,
            detail: e.to_string(),
            fix_hint: Some("Проверьте наличие bundle/zapret/checksums.sha256.".to_string()),
        }),
    }

    // 2. Conflicting processes / bypass tools
    let all_procs = enumerate_processes();
    let mut conflicts = Vec::new();
    for (_, name) in &all_procs {
        let lower = name.to_ascii_lowercase();
        for &(img, label) in CONFLICTING_PROCESS_NAMES {
            if lower == img && !conflicts.contains(&label) {
                conflicts.push(label);
            }
        }
    }
    if conflicts.is_empty() {
        items.push(DiagnosticItem {
            id: "conflicts".to_string(),
            title: "Конфликтующие обходчики".to_string(),
            severity: DiagnosticSeverity::Ok,
            detail: "Сторонние процессы GoodbyeDPI / старый zapret не обнаружены.".to_string(),
            fix_hint: None,
        });
    } else {
        items.push(DiagnosticItem {
            id: "conflicts".to_string(),
            title: "Обнаружены сторонние сетевые утилиты".to_string(),
            severity: DiagnosticSeverity::Warning,
            detail: format!("Запущены: {}", conflicts.join(", ")),
            fix_hint: Some(
                "Закройте конфликтующий обходчик (GoodbyeDPI / другой zapret). С AI Unlocker Obhod умеет работать мирно, уступая порты Antigravity.".to_string(),
            ),
        });
    }

    // 3. VPN check
    if let Some(ref vpn) = net_ctx.vpn_detected {
        items.push(DiagnosticItem {
            id: "vpn".to_string(),
            title: "Обнаружен активный VPN-адаптер".to_string(),
            severity: DiagnosticSeverity::Warning,
            detail: format!("Активен адаптер: {vpn}. Системный VPN может повышать пинг в Apex Legends."),
            fix_hint: Some(
                "Выключите системный VPN во время игры в Apex Legends, чтобы сохранить +0 мс.".to_string(),
            ),
        });
    } else {
        items.push(DiagnosticItem {
            id: "vpn".to_string(),
            title: "Системный VPN".to_string(),
            severity: DiagnosticSeverity::Ok,
            detail: "Сторонний VPN-туннель не мешает прямому маршруту.".to_string(),
            fix_hint: None,
        });
    }

    // 4. WinHTTP proxy check
    if let Some(proxy_info) = check_winhttp_proxy() {
        items.push(DiagnosticItem {
            id: "winhttp_proxy".to_string(),
            title: "Системный прокси WinHTTP".to_string(),
            severity: DiagnosticSeverity::Warning,
            detail: format!("Обнаружен прокси: {proxy_info}"),
            fix_hint: Some("При проблемах выполните сброс: netsh winhttp reset proxy".to_string()),
        });
    } else {
        items.push(DiagnosticItem {
            id: "winhttp_proxy".to_string(),
            title: "Системный прокси WinHTTP".to_string(),
            severity: DiagnosticSeverity::Ok,
            detail: "Прямой доступ (без лишнего системного прокси).".to_string(),
            fix_hint: None,
        });
    }

    // 5. Hosts block state
    match has_managed_block(&system_hosts_path()) {
        Ok(true) => items.push(DiagnosticItem {
            id: "hosts".to_string(),
            title: "Файл hosts (Discord CDN)".to_string(),
            severity: DiagnosticSeverity::Ok,
            detail: "Управляемый блок Obhod активен в hosts.".to_string(),
            fix_hint: None,
        }),
        Ok(false) => items.push(DiagnosticItem {
            id: "hosts".to_string(),
            title: "Файл hosts (Discord CDN)".to_string(),
            severity: DiagnosticSeverity::Ok,
            detail: "Чистый (блок Obhod применится автоматически при запуске).".to_string(),
            fix_hint: None,
        }),
        Err(e) => items.push(DiagnosticItem {
            id: "hosts".to_string(),
            title: "Файл hosts".to_string(),
            severity: DiagnosticSeverity::Warning,
            detail: e.to_string(),
            fix_hint: Some("Проверьте права доступа или кодировку файла hosts.".to_string()),
        }),
    }

    // 6. Apex Legends Game-Safe status
    items.push(DiagnosticItem {
        id: "game_safe".to_string(),
        title: "Защита матча Apex Legends (Game-Safe Guard)".to_string(),
        severity: DiagnosticSeverity::Ok,
        detail: if apex_running {
            "Apex Legends запущен — фоновая смена стратегий заблокирована, чтобы не оборвать матч.".to_string()
        } else {
            "Готово к защите (Apex Legends сейчас не запущен).".to_string()
        },
        fix_hint: None,
    });

    // 7. Discord cache check
    let discord_dirs = discord_cache_dirs();
    items.push(DiagnosticItem {
        id: "discord_cache".to_string(),
        title: "Кэш Discord".to_string(),
        severity: DiagnosticSeverity::Ok,
        detail: if discord_dirs.is_empty() {
            "Папки кэша Discord не найдены (Discord не установлен или кэш чист).".to_string()
        } else {
            format!("Найдено папок кэша: {} (доступна очистка в 1 клик).", discord_dirs.len())
        },
        fix_hint: None,
    });

    let pings = measure_standard_pings(&[]);

    DiagnosticsReport {
        items,
        pings,
        network_fingerprint: net_ctx.fingerprint,
        vpn_detected: net_ctx.vpn_detected,
        apex_running,
    }
}

fn check_winhttp_proxy() -> Option<String> {
    let out = Command::new("netsh")
        .args(["winhttp", "show", "proxy"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let lower = text.to_lowercase();
    if lower.contains("direct access")
        || lower.contains("прямой доступ")
        || lower.contains("no proxy")
        || lower.contains("без прокси")
    {
        return None;
    }
    for line in text.lines() {
        let trimmed = line.trim();
        let tl = trimmed.to_lowercase();
        if tl.contains("proxy server") || tl.contains("прокси-сервер") {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Returns standard Discord cache directories under `%APPDATA%\Discord`.
pub fn discord_cache_dirs() -> Vec<PathBuf> {
    let Ok(appdata) = env::var("APPDATA") else {
        return Vec::new();
    };
    let base = PathBuf::from(appdata).join("Discord");
    ["Cache", "Code Cache", "GPUCache"]
        .into_iter()
        .map(|sub| base.join(sub))
        .filter(|p| p.is_dir())
        .collect()
}

/// Clears Discord cache directories safely (best-effort; reports how many folders were cleaned).
pub fn clear_discord_cache() -> Result<usize, String> {
    let dirs = discord_cache_dirs();
    if dirs.is_empty() {
        return Ok(0);
    }
    let mut cleaned = 0usize;
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

/// Loads user-editable domain/IP/exclusion lists from `data/user_lists/`.
pub fn load_user_lists(paths: &ObhodPaths) -> Result<UserListsSnapshot, String> {
    ensure_data_layout(paths).map_err(|e| e.to_string())?;
    Ok(UserListsSnapshot {
        domains: read_user_lines(&paths.user_domains_path()),
        exclude_domains: read_user_lines(&paths.user_exclude_domains_path()),
        ipset: read_user_lines(&paths.user_ipset_path()),
        exclude_ips: read_user_lines(&paths.user_exclude_ips_path()),
    })
}

/// Saves user-editable domain/IP/exclusion lists atomically.
pub fn save_user_lists(paths: &ObhodPaths, lists: &UserListsSnapshot) -> Result<(), String> {
    ensure_data_layout(paths).map_err(|e| e.to_string())?;
    write_user_lines(
        &paths.user_domains_path(),
        "# Пользовательские домены (по одному на строку)",
        &lists.domains,
        "domain.example.abc",
    )?;
    write_user_lines(
        &paths.user_exclude_domains_path(),
        "# Домены-исключения (никогда не обрабатываются DPI-фильтром)",
        &lists.exclude_domains,
        "domain.example.abc",
    )?;
    write_user_lines(
        &paths.user_ipset_path(),
        "# Пользовательские IP и CIDR-подсети для игр",
        &lists.ipset,
        "203.0.113.113/32",
    )?;
    write_user_lines(
        &paths.user_exclude_ips_path(),
        "# Исключённые IP и CIDR-подсети",
        &lists.exclude_ips,
        "203.0.113.113/32",
    )?;
    Ok(())
}

fn read_user_lines(path: &PathBuf) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with('#')
                && *l != "domain.example.abc"
                && *l != "203.0.113.113/32"
        })
        .map(String::from)
        .collect()
}

fn write_user_lines(
    path: &Path,
    header: &str,
    items: &[String],
    fallback: &str,
) -> Result<(), String> {
    let mut buf = format!("{header}\r\n");
    let mut written = 0usize;
    let mut seen = BTreeSet::new();
    for item in items {
        let clean = item.trim();
        if clean.is_empty() || clean.starts_with('#') {
            continue;
        }
        if seen.insert(clean.to_string()) {
            buf.push_str(clean);
            buf.push_str("\r\n");
            written += 1;
        }
    }
    if written == 0 {
        buf.push_str(fallback);
        buf.push_str("\r\n");
    }
    write_atomic(path, buf.as_bytes()).map_err(|e| e.to_string())
}

/// Inspects active external TCP/UDP endpoints grouped by running process (no admin needed).
/// Used by UI's «Выбрать запущенную игру» helper so users can add/exclude a game's remote IPs in 1 click.
pub fn list_process_remote_endpoints() -> Vec<ProcessEndpointInfo> {
    let proc_map: BTreeMap<u32, String> = enumerate_processes().into_iter().collect();
    let Ok(out) = Command::new("netstat")
        .args(["-ano"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut by_pid: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();

    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let proto = cols[0];
        if proto != "TCP" && proto != "UDP" {
            continue;
        }
        let remote = cols[2];
        let pid_str = cols.last().copied().unwrap_or("");
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == 0 || pid == 4 {
            continue;
        }
        if let Some(ip) = extract_external_ipv4(remote) {
            by_pid.entry(pid).or_default().insert(ip.to_string());
        }
    }

    let mut result: Vec<ProcessEndpointInfo> = by_pid
        .into_iter()
        .filter_map(|(pid, ips)| {
            let name = proc_map.get(&pid)?.clone();
            if ips.is_empty() {
                return None;
            }
            Some(ProcessEndpointInfo {
                pid,
                process_name: name,
                remote_ips: ips.into_iter().collect(),
            })
        })
        .collect();
    result.sort_by_key(|a| a.process_name.to_lowercase());
    result
}

fn extract_external_ipv4(endpoint: &str) -> Option<IpAddr> {
    let host = endpoint.rsplit_once(':')?.0.trim_matches(['[', ']']);
    let ip: IpAddr = host.parse().ok()?;
    match ip {
        IpAddr::V4(v4)
            if !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast() =>
        {
            Some(IpAddr::V4(v4))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn user_lists_roundtrip_deduplicates_and_strips_placeholders() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("obhod_ulists_{nanos}"));
        let paths = ObhodPaths {
            bundle_dir: root.join("bundle"),
            data_dir: root.join("data"),
        };

        let initial = load_user_lists(&paths).unwrap();
        assert!(initial.domains.is_empty());

        let updated = UserListsSnapshot {
            domains: vec!["example.org".into(), "example.org".into(), "test.net".into()],
            exclude_domains: vec!["mybank.ru".into()],
            ipset: vec!["1.2.3.0/24".into()],
            exclude_ips: vec!["5.6.7.8/32".into()],
        };
        save_user_lists(&paths, &updated).unwrap();

        let reloaded = load_user_lists(&paths).unwrap();
        assert_eq!(reloaded.domains, vec!["example.org", "test.net"]);
        assert_eq!(reloaded.exclude_domains, vec!["mybank.ru"]);
        assert_eq!(reloaded.ipset, vec!["1.2.3.0/24"]);
        assert_eq!(reloaded.exclude_ips, vec!["5.6.7.8/32"]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn extracts_only_external_ipv4() {
        assert!(extract_external_ipv4("127.0.0.1:443").is_none());
        assert!(extract_external_ipv4("192.168.1.5:80").is_none());
        assert!(extract_external_ipv4("0.0.0.0:0").is_none());
        assert_eq!(
            extract_external_ipv4("162.159.138.232:443").unwrap().to_string(),
            "162.159.138.232"
        );
    }
}
