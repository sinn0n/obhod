use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Result};
use obhod_core::paths::ObhodPaths;
use obhod_ipc::WINDOWS_SERVICE_NAME;
use tracing::{error, info};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_AUTO_START, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use crate::daemon::ServiceDaemon;
use crate::pipe_server::{poke_pipe_for_shutdown, run_pipe_server};
use crate::windivert::is_elevated;

const DELETE_ACCESS: u32 = 0x0001_0000;
const SERVICE_ALL: u32 = 0x000F_01FF;

static SERVICE_PATHS: OnceLock<ObhodPaths> = OnceLock::new();
static SERVICE_DAEMON: OnceLock<ServiceDaemon> = OnceLock::new();
static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Installs `ObhodService` as an automatic `LocalSystem` Windows Service.
pub fn install_windows_service(paths: &ObhodPaths) -> Result<()> {
    if !is_elevated() {
        bail!("Для установки службы Windows требуются права администратора.");
    }
    let exe = std::env::current_exe()?;
    let bin_cmd = format!(
        "\"{}\" --bundle-dir \"{}\" --data-dir \"{}\" service-run",
        exe.display(),
        paths.bundle_dir.display(),
        paths.data_dir.display()
    );

    // Reinstall cleanly if it already exists
    let _ = uninstall_windows_service();

    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            bail!("OpenSCManagerW failed (Win32 {})", GetLastError());
        }

        let name = to_wide(WINDOWS_SERVICE_NAME);
        let display = to_wide("Obhod Network Engine (DPI + Antigravity)");
        let bin_wide = to_wide(&bin_cmd);

        let svc = CreateServiceW(
            scm,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_wide.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        );
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            bail!("CreateServiceW failed (Win32 {err})");
        }

        let started = StartServiceW(svc, 0, ptr::null());
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);

        if started == 0 {
            info!("Служба {WINDOWS_SERVICE_NAME} установлена (запустите вручную или после перезагрузки).");
        } else {
            info!("Служба {WINDOWS_SERVICE_NAME} установлена и запущена.");
        }
    }
    Ok(())
}

/// Stops and removes `ObhodService` cleanly from Windows SCM.
pub fn uninstall_windows_service() -> Result<()> {
    if !is_elevated() {
        bail!("Для удаления службы Windows требуются права администратора.");
    }
    unsafe {
        let scm = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            bail!("OpenSCManagerW failed (Win32 {})", GetLastError());
        }

        let name = to_wide(WINDOWS_SERVICE_NAME);
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_STOP | DELETE_ACCESS | 0x0004);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(());
            }
            bail!("OpenServiceW failed (Win32 {err})");
        }

        let mut st: SERVICE_STATUS = std::mem::zeroed();
        ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
        for _ in 0..30 {
            if QueryServiceStatus(svc, &mut st) != 0 && st.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }

        DeleteService(svc);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    info!("Служба {WINDOWS_SERVICE_NAME} удалена.");
    Ok(())
}

/// Entry point invoked by Windows Service Control Manager (`obhod-service service-run`).
pub fn run_as_windows_service(paths: ObhodPaths) -> Result<()> {
    let _ = SERVICE_PATHS.set(paths);
    let mut name = to_wide(WINDOWS_SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    unsafe {
        if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
            bail!(
                "StartServiceCtrlDispatcherW failed (Win32 {}). Для интерактивного запуска используйте `obhod-service daemon`.",
                GetLastError()
            );
        }
    }
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = to_wide(WINDOWS_SERVICE_NAME);
    let handle = RegisterServiceCtrlHandlerExW(
        name.as_ptr(),
        Some(service_ctrl_handler),
        ptr::null_mut(),
    );
    if handle.is_null() {
        return;
    }
    let _ = STATUS_HANDLE.set(handle as usize);
    report_status(handle, SERVICE_START_PENDING, 0);

    let Some(paths) = SERVICE_PATHS.get().cloned() else {
        report_status(handle, SERVICE_STOPPED, 1);
        return;
    };

    let daemon = ServiceDaemon::new(paths);
    let _ = SERVICE_DAEMON.set(daemon.clone());

    // Auto-start protection if user left `enabled = true` in settings
    if let obhod_ipc::IpcResponse::Settings(s) =
        daemon.handle_request(obhod_ipc::IpcRequest::GetSettings)
    {
        if s.enabled {
            let _ = daemon.handle_request(obhod_ipc::IpcRequest::Start { strategy_id: None });
        }
    }

    let wd = daemon.spawn_watchdog();
    report_status(handle, SERVICE_RUNNING, 0);

    run_pipe_server(daemon.clone());

    report_status(handle, SERVICE_STOP_PENDING, 0);
    daemon.shutdown();
    let _ = wd.join();
    report_status(handle, SERVICE_STOPPED, 0);
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(h) = STATUS_HANDLE.get() {
                report_status(*h as SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, 0);
            }
            if let Some(d) = SERVICE_DAEMON.get() {
                d.stop_flag().store(true, Ordering::SeqCst);
                poke_pipe_for_shutdown();
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => {
            error!(control, "Unhandled SCM control code");
            120 // ERROR_CALL_NOT_IMPLEMENTED
        }
    }
}

unsafe fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 3000,
    };
    SetServiceStatus(handle, &status);
}
