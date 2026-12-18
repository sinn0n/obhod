use std::env;
use std::path::PathBuf;
use std::process::Command;

/// Locates the official Google Antigravity desktop executable in standard Windows install paths.
pub fn find_antigravity_exe() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(local) = env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local);
        candidates.push(base.join("Programs").join("Antigravity").join("Antigravity.exe"));
        candidates.push(base.join("Antigravity").join("Antigravity.exe"));
    }
    if let Ok(pf) = env::var("ProgramFiles") {
        let base = PathBuf::from(pf);
        candidates.push(base.join("Antigravity").join("Antigravity.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Launches Antigravity with a strictly scoped `HTTPS_PROXY` environment variable pointing
/// to Obhod's local zero-MITM CONNECT proxy, leaving Windows global proxy settings untouched.
pub fn launch_antigravity_with_proxy(proxy_port: u16) -> Result<String, String> {
    let Some(exe) = find_antigravity_exe() else {
        return Err(
            "Antigravity.exe не найден в стандартных папках (%LOCALAPPDATA%\\Programs\\Antigravity)."
                .to_string(),
        );
    };
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");
    Command::new(&exe)
        .env("HTTPS_PROXY", &proxy_url)
        .env("HTTP_PROXY", &proxy_url)
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .spawn()
        .map_err(|e| format!("Не удалось запустить {}: {e}", exe.display()))?;
    Ok(format!("Antigravity запущен через локальный прокси {proxy_url}"))
}
