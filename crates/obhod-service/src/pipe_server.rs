use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::ptr;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use obhod_ipc::{IpcRequest, IpcResponse, IPC_PIPE_NAME};
use tracing::{error, info, warn};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::daemon::ServiceDaemon;

const SDDL_REVISION_1: u32 = 1;
/// Allow LocalSystem (SY) & Administrators (BA) full access, and local Authenticated Users (AU)
/// read/write access so unprivileged `obhod-ui.exe` talks to `obhod-service` without UAC.
/// Combined with `PIPE_REJECT_REMOTE_CLIENTS`, no LAN/network client can ever connect.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Runs the blocking Named Pipe JSON-RPC server loop until `daemon.stop_flag()` becomes true.
pub fn run_pipe_server(daemon: ServiceDaemon) {
    let pipe_name = to_wide(IPC_PIPE_NAME);
    let stop_flag = daemon.stop_flag();
    info!(pipe = IPC_PIPE_NAME, "Named Pipe IPC сервер запущен");

    while !stop_flag.load(Ordering::SeqCst) {
        let pipe = match create_pipe_instance(&pipe_name) {
            Ok(h) => h,
            Err(e) => {
                error!("CreateNamedPipeW failed: {e}");
                thread::sleep(Duration::from_millis(500));
                continue;
            }
        };

        let connected = unsafe {
            let r = ConnectNamedPipe(pipe, ptr::null_mut());
            r != 0 || GetLastError() == ERROR_PIPE_CONNECTED
        };

        if !connected || stop_flag.load(Ordering::SeqCst) {
            unsafe {
                CloseHandle(pipe);
            }
            continue;
        }

        let d = daemon.clone();
        // SAFETY: wrap pipe handle as usize strictly to transfer ownership to worker thread.
        let raw_addr = pipe as usize;
        thread::spawn(move || {
            handle_pipe_connection(raw_addr as HANDLE, &d);
        });
    }

    info!("Named Pipe IPC сервер остановлен");
}

/// Sends a dummy wake-up connect to unblock `ConnectNamedPipe` on shutdown.
pub fn poke_pipe_for_shutdown() {
    let _ = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(IPC_PIPE_NAME);
}

fn create_pipe_instance(wide_name: &[u16]) -> Result<HANDLE, String> {
    unsafe {
        let sddl_wide = to_wide(PIPE_SDDL);
        let mut sd_ptr = ptr::null_mut();
        let sd_ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            ptr::null_mut(),
        );

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if sd_ok != 0 { sd_ptr } else { ptr::null_mut() },
            bInheritHandle: 0,
        };
        let sa_ptr = if sd_ok != 0 {
            &mut sa as *mut SECURITY_ATTRIBUTES
        } else {
            ptr::null_mut()
        };

        let handle = CreateNamedPipeW(
            wide_name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            sa_ptr,
        );

        if sd_ok != 0 && !sd_ptr.is_null() {
            LocalFree(sd_ptr);
        }

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(format!("код Win32: {}", GetLastError()));
        }
        Ok(handle)
    }
}

fn handle_pipe_connection(pipe: HANDLE, daemon: &ServiceDaemon) {
    // SAFETY: `pipe` is a valid exclusive Win32 pipe handle; `File` owns closing it.
    let file = unsafe { File::from_raw_handle(pipe) };
    let Ok(mut writer) = file.try_clone() else {
        unsafe {
            DisconnectNamedPipe(pipe);
        }
        return;
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();

    if let Ok(n) = reader.read_line(&mut line) {
        if n > 0 {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let response = match serde_json::from_str::<IpcRequest>(trimmed) {
                    Ok(req) => daemon.handle_request(req),
                    Err(e) => {
                        warn!("Некорректный JSON-RPC запрос: {e}");
                        IpcResponse::Error {
                            message: format!("ошибка JSON-RPC: {e}"),
                        }
                    }
                };
                if let Ok(encoded) = serde_json::to_string(&response) {
                    let _ = writer.write_all(encoded.as_bytes());
                    let _ = writer.write_all(b"\n");
                    let _ = writer.flush();
                    unsafe {
                        FlushFileBuffers(pipe);
                    }
                }
            }
        }
    }

    unsafe {
        DisconnectNamedPipe(pipe);
    }
}
