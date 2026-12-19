use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
};
use windows_sys::Win32::System::Threading::CreateMutexW;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "ObhodUI";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Ensures only one `obhod-ui.exe` instance runs per user session.
pub struct SingleInstanceGuard(HANDLE);

impl SingleInstanceGuard {
    pub fn acquire() -> Option<Self> {
        unsafe {
            let name = to_wide("Local\\ObhodUI.SingleInstance");
            let h = CreateMutexW(ptr::null(), 0, name.as_ptr());
            if h.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                return None;
            }
            Some(Self(h))
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Checks whether `ObhodUI` is registered in HKCU Run autostart key.
pub fn is_autostart_enabled() -> bool {
    unsafe {
        let mut hkey: HKEY = ptr::null_mut();
        let sub = to_wide(RUN_SUBKEY);
        if RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let val = to_wide(AUTOSTART_VALUE_NAME);
        let mut size = 0u32;
        let exists = RegQueryValueExW(
            hkey,
            val.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut size,
        ) == 0;
        RegCloseKey(hkey);
        exists
    }
}

/// Enables or disables `obhod-ui.exe --minimized` at Windows user login (no UAC needed).
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    unsafe {
        let mut hkey: HKEY = ptr::null_mut();
        let sub = to_wide(RUN_SUBKEY);
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_WRITE, &mut hkey);
        if rc != 0 {
            return Err(format!("Не удалось открыть ключ реестра Run (Win32 {rc})"));
        }
        let val = to_wide(AUTOSTART_VALUE_NAME);
        let res = if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = format!("\"{}\" --minimized", exe.display());
            let data = to_wide(&cmd);
            let bytes_len = (data.len() * 2) as u32;
            let r = RegSetValueExW(
                hkey,
                val.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                bytes_len,
            );
            if r == 0 {
                Ok(())
            } else {
                Err(format!("RegSetValueExW failed (Win32 {r})"))
            }
        } else {
            let _ = RegDeleteValueW(hkey, val.as_ptr());
            Ok(())
        };
        RegCloseKey(hkey);
        res
    }
}

/// Finds `obhod-service.exe` beside `obhod-ui.exe`.
pub fn find_service_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let sibling = exe.parent()?.join("obhod-service.exe");
    sibling.is_file().then_some(sibling)
}

/// Launches `obhod-service.exe <args>` with UAC elevation (`Start-Process -Verb RunAs -Wait`),
/// passing explicit `--bundle-dir` and `--data-dir` and checking the elevated process exit code.
pub fn launch_service_elevated(args: &str) -> Result<String, String> {
    let Some(svc_exe) = find_service_exe() else {
        return Err("Не найден obhod-service.exe рядом с obhod-ui.exe".to_string());
    };
    let full_args = match obhod_core::paths::ObhodPaths::resolve(None, None) {
        Ok(p) => format!(
            "--bundle-dir \"{}\" --data-dir \"{}\" {args}",
            p.bundle_dir.display(),
            p.data_dir.display()
        ),
        Err(_) => args.to_string(),
    };
    let ps_cmd = format!(
        "$p = Start-Process -FilePath '{}' -ArgumentList '{}' -Verb RunAs -Wait -PassThru; if ($null -eq $p) {{ exit 1 }}; exit $p.ExitCode",
        svc_exe.display().to_string().replace('\'', "''"),
        full_args.replace('\'', "''")
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Не удалось запросить права администратора: {e}"))?;

    if out.status.success() {
        Ok(format!("Команда службы выполнена успешно: {args}"))
    } else {
        Err(format!(
            "Команда службы '{args}' завершилась ошибкой или запрос прав администратора был отменён."
        ))
    }
}

/// Launches a verified downloaded `Obhod_setup.exe` updater on the interactive desktop.
pub fn launch_verified_installer(installer_path: &std::path::Path) -> Result<(), String> {
    let ps_cmd = format!(
        "Start-Process -FilePath '{}' -Verb RunAs",
        installer_path.display().to_string().replace('\'', "''")
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Не удалось запустить установщик обновления: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err("Запуск установщика обновления был отменён.".to_string())
    }
}

/// Opens a URL in the user's default browser.
pub fn open_url_in_browser(url: &str) {
    let _ = Command::new("cmd.exe")
        .args(["/c", "start", "", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}
