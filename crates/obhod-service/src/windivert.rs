use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use obhod_ipc::DriverState;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_SERVICE_DOES_NOT_EXIST, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_STOP_PENDING,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, TerminateProcess, WaitForSingleObject,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DELETE_ACCESS: u32 = 0x0001_0000;
const DRIVER_SERVICE_NAMES: &[&str] = &["WinDivert", "WinDivert14"];
const WINWS_IMAGE_NAMES: &[&str] = &["winws2.exe", "winws.exe"];

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Checks whether the current process has Administrator privileges.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut out_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut out_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Lists PIDs of any currently running `winws2.exe` or `winws.exe` processes.
pub fn find_winws_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return pids;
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
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if WINWS_IMAGE_NAMES.iter().any(|&target| name == target) {
                    pids.push(entry.th32ProcessID);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    pids
}

/// Terminates a process by PID and waits up to 3 seconds for exit.
pub fn terminate_pid(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = TerminateProcess(h, 0) != 0;
        if ok {
            WaitForSingleObject(h, 3_000);
        }
        CloseHandle(h);
        ok
    }
}

/// Queries the primary `WinDivert` driver service state (works even without elevation).
pub fn query_windivert_state() -> DriverState {
    for &name in DRIVER_SERVICE_NAMES {
        let st = query_service_state(name);
        if st != DriverState::NotInstalled {
            return st;
        }
    }
    DriverState::NotInstalled
}

pub fn query_service_state(service_name: &str) -> DriverState {
    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return DriverState::Unknown;
        }
        let wide = to_wide(service_name);
        let svc = OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            return if err == ERROR_SERVICE_DOES_NOT_EXIST {
                DriverState::NotInstalled
            } else {
                DriverState::Unknown
            };
        }
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let state = if QueryServiceStatus(svc, &mut status) != 0 {
            map_win32_state(status.dwCurrentState)
        } else {
            DriverState::Unknown
        };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        state
    }
}

fn map_win32_state(code: u32) -> DriverState {
    match code {
        SERVICE_STOPPED => DriverState::Stopped,
        SERVICE_START_PENDING => DriverState::StartPending,
        SERVICE_RUNNING => DriverState::Running,
        SERVICE_STOP_PENDING => DriverState::StopPending,
        _ => DriverState::Unknown,
    }
}

#[derive(Debug, Clone)]
pub struct CleanupReport {
    pub killed_pids: Vec<u32>,
    pub final_driver_state: DriverState,
    pub warnings: Vec<String>,
}

/// Cleanly terminates all `winws*` processes and unloads/deletes `WinDivert` & `WinDivert14`
/// services so no stale kernel driver stays active (crucial for Easy Anti-Cheat compatibility).
pub fn clean_unload_windivert() -> CleanupReport {
    let mut warnings = Vec::new();
    let mut killed_pids = Vec::new();

    for pid in find_winws_pids() {
        info!(pid, "Останавливаю процесс winws");
        if terminate_pid(pid) {
            killed_pids.push(pid);
        } else {
            warnings.push(format!("Не удалось завершить процесс winws (PID {pid})"));
        }
    }

    // Give kernel handles a brief moment to release before stopping the driver.
    if !killed_pids.is_empty() {
        thread::sleep(Duration::from_millis(200));
    }

    for &svc_name in DRIVER_SERVICE_NAMES {
        if let Some(warn_msg) = stop_and_delete_driver_service(svc_name) {
            warn!("{warn_msg}");
            warnings.push(warn_msg);
        }
    }

    let final_driver_state = query_windivert_state();
    if final_driver_state == DriverState::StopPending {
        warnings.push(
            "Драйвер WinDivert застрял в состоянии STOP_PENDING (возможно, мешает другой обходчик или антивирус — при повторении перезагрузите ПК)."
                .to_string(),
        );
    }

    CleanupReport {
        killed_pids,
        final_driver_state,
        warnings,
    }
}

fn stop_and_delete_driver_service(service_name: &str) -> Option<String> {
    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Some(format!(
                "Нет доступа к SCM Windows для остановки службы {service_name}"
            ));
        }

        let wide = to_wide(service_name);
        let svc = OpenServiceW(
            scm,
            wide.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_ACCESS,
        );
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return None;
            }
            return Some(format!(
                "Не удалось открыть службу {service_name} (код Win32: {err}; требуются права администратора)"
            ));
        }

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        if QueryServiceStatus(svc, &mut status) != 0
            && status.dwCurrentState != SERVICE_STOPPED
            && status.dwCurrentState != SERVICE_STOP_PENDING
        {
            ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        }

        // Poll until the kernel driver fully unloads (up to 5 seconds)
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stopped = false;
        while Instant::now() < deadline {
            if QueryServiceStatus(svc, &mut status) != 0 && status.dwCurrentState == SERVICE_STOPPED
            {
                stopped = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }

        let delete_ok = DeleteService(svc) != 0;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);

        if !stopped {
            return Some(format!(
                "Служба {service_name} не успела полностью остановиться за 5 сек (возможен конфликт с другим процессом, держащим WinDivert)"
            ));
        }
        if !delete_ok {
            return Some(format!(
                "Служба {service_name} остановлена, но пометка на удаление не прошла (может уже быть помечена)"
            ));
        }
        info!(service = service_name, "Драйвер WinDivert чисто выгружен");
        None
    }
}

/// Checks whether TCP timestamps are enabled in Windows (`netsh interface tcp show global`).
pub fn check_tcp_timestamps() -> Option<bool> {
    let out = Command::new("netsh")
        .args(["interface", "tcp", "show", "global"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    for line in text.lines() {
        // Matches both English ("RFC 1323 Timestamps") and Russian ("Метки времени RFC 1323")
        if line.contains("1323") || line.contains("timestamps") {
            if line.contains("enabled") || line.contains("включено") {
                return Some(true);
            }
            if line.contains("disabled") || line.contains("отключено") {
                return Some(false);
            }
        }
    }
    None
}

/// Ensures Windows TCP timestamps are enabled (required by many zapret2 fake strategies).
pub fn ensure_tcp_timestamps_enabled() -> Result<bool, String> {
    if check_tcp_timestamps() == Some(true) {
        return Ok(false);
    }
    let out = Command::new("netsh")
        .args(["interface", "tcp", "set", "global", "timestamps=enabled"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("не удалось запустить netsh: {e}"))?;
    if out.status.success() {
        info!("Включены TCP Timestamps (RFC 1323)");
        Ok(true)
    } else {
        Err(format!(
            "не удалось включить TCP Timestamps (код {:?})",
            out.status.code()
        ))
    }
}

/// Flushes the Windows DNS client resolver cache (`ipconfig /flushdns`).
pub fn flush_dns_cache() {
    match Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => info!("Кэш DNS Windows сброшен"),
        Ok(o) => warn!(code = ?o.status.code(), "ipconfig /flushdns завершился с предупреждением"),
        Err(e) => warn!("Не удалось выполнить ipconfig /flushdns: {e}"),
    }
}
