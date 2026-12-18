use std::os::windows::process::CommandExt;
use std::process::Command;

use thiserror::Error;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Unique comment tag used to identify and clean up ONLY Obhod's own NRPT rules.
/// Never touches rules belonging to other tools (e.g. `AG_UNLOCKER_NRPT_V2`).
pub const OBHOD_NRPT_TAG: &str = "OBHOD_NRPT_V1";

/// Loopback IPv4 listener address for Obhod's selective DNS forwarder.
pub const LOCAL_DNS_IP: &str = "127.0.0.53";

/// Strictly scoped Antigravity API hostnames routed through NRPT.
/// Discord, Apex Legends, Steam, and general Google search are NEVER listed here.
pub const ANTIGRAVITY_GATE_HOSTS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
];

#[derive(Debug, Error)]
pub enum NrptError {
    #[error("не удалось запустить PowerShell для управления NRPT: {0}")]
    Spawn(#[from] std::io::Error),
    #[error("ошибка настройки Windows NRPT (требуются права администратора): {0}")]
    CommandFailed(String),
}

/// Installs tagged Windows NRPT rules pointing ONLY the Antigravity gate hosts to `dns_ip`.
pub fn install_nrpt_rules(hosts: &[String], dns_ip: &str) -> Result<usize, NrptError> {
    if hosts.is_empty() {
        return Ok(0);
    }

    // Remove stale OBHOD_NRPT_V1 rules first to stay idempotent
    let _ = remove_nrpt_rules();

    let mut script = String::from("$ErrorActionPreference = 'Stop'\n");
    for h in hosts {
        let clean = h.trim().to_ascii_lowercase();
        if !is_safe_hostname(&clean) {
            continue;
        }
        script.push_str(&format!(
            "Add-DnsClientNrptRule -Namespace '{}' -NameServers @('{}') -Comment '{}' | Out-Null\n",
            clean, dns_ip, OBHOD_NRPT_TAG
        ));
    }

    run_powershell(&script)?;
    Ok(hosts.len())
}

/// Removes ONLY rules bearing `OBHOD_NRPT_V1`, leaving all other system/third-party NRPT rules untouched.
pub fn remove_nrpt_rules() -> Result<usize, NrptError> {
    let script = format!(
        "$rules = Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{}' }}; \
         $count = ($rules | Measure-Object).Count; \
         if ($count -gt 0) {{ $rules | Remove-DnsClientNrptRule -Force }}; \
         Write-Output $count",
        OBHOD_NRPT_TAG
    );
    let out = run_powershell(&script)?;
    Ok(out.trim().parse::<usize>().unwrap_or(0))
}

/// Checks whether at least one `OBHOD_NRPT_V1` rule is currently registered in Windows.
pub fn has_nrpt_rules() -> bool {
    let script = format!(
        "(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Comment -eq '{}' }} | Measure-Object).Count",
        OBHOD_NRPT_TAG
    );
    run_powershell(&script)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|c| c > 0)
}

fn run_powershell(script: &str) -> Result<String, NrptError> {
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
        .output()?;

    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(NrptError::CommandFailed(if stderr.is_empty() {
            format!("код выхода {:?}", out.status.code())
        } else {
            stderr
        }))
    }
}

fn is_safe_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}
