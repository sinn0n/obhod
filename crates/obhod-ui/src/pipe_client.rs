use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};

use obhod_ipc::{IpcRequest, IpcResponse, IPC_PIPE_NAME};

/// Sends a single JSON-RPC request to `obhod-service` over `\\.\pipe\obhod-ipc`.
pub fn send_request(req: &IpcRequest) -> Result<IpcResponse, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(IPC_PIPE_NAME)
        .map_err(|e| format!("Служба ObhodService не отвечает ({e})"))?;

    let payload = serde_json::to_string(req).map_err(|e| format!("JSON encode: {e}"))?;
    file.write_all(payload.as_bytes())
        .map_err(|e| format!("IPC write: {e}"))?;
    file.write_all(b"\n")
        .map_err(|e| format!("IPC write newline: {e}"))?;
    file.flush().map_err(|e| format!("IPC flush: {e}"))?;

    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("IPC read: {e}"))?;
    if n == 0 {
        return Err("Служба закрыла IPC-соединение без ответа".to_string());
    }

    serde_json::from_str::<IpcResponse>(line.trim())
        .map_err(|e| format!("Некорректный ответ службы: {e}"))
}
