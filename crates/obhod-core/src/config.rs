use std::fs;
use std::io;
use std::path::Path;

use obhod_ipc::{AppSettings, GameFilterMode};
use thiserror::Error;

use crate::paths::ObhodPaths;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("ошибка ввода-вывода при работе с настройками: {0}")]
    Io(#[from] io::Error),
    #[error("ошибка формата JSON в settings.json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Ensures data directories and non-empty user list files exist.
pub fn ensure_data_layout(paths: &ObhodPaths) -> io::Result<()> {
    fs::create_dir_all(&paths.data_dir)?;
    fs::create_dir_all(paths.user_lists_dir())?;
    fs::create_dir_all(paths.runtime_dir())?;
    fs::create_dir_all(paths.logs_dir())?;

    ensure_placeholder_file(
        &paths.user_domains_path(),
        "# Пользовательские домены (по одному на строку; поддомены учитываются автоматически)\r\ndomain.example.abc\r\n",
    )?;
    ensure_placeholder_file(
        &paths.user_exclude_domains_path(),
        "# Домены-исключения (никогда не обрабатываются DPI-фильтром)\r\ndomain.example.abc\r\n",
    )?;
    ensure_placeholder_file(
        &paths.user_ipset_path(),
        "# Пользовательские IP и CIDR-подсети для игр\r\n203.0.113.113/32\r\n",
    )?;
    ensure_placeholder_file(
        &paths.user_exclude_ips_path(),
        "# Исключённые IP и CIDR-подсети (например, серверы с лучшим прямым пингом)\r\n203.0.113.113/32\r\n",
    )?;

    Ok(())
}

fn ensure_placeholder_file(path: &Path, default_content: &str) -> io::Result<()> {
    if !path.exists() {
        write_atomic(path, default_content.as_bytes())?;
    }
    Ok(())
}

/// Loads `settings.json` or returns default settings if not created yet.
pub fn load_settings(paths: &ObhodPaths) -> Result<AppSettings, ConfigError> {
    ensure_data_layout(paths)?;
    let path = paths.settings_path();
    if !path.exists() {
        let defaults = AppSettings::default();
        save_settings(paths, &defaults)?;
        return Ok(defaults);
    }
    let raw = fs::read_to_string(&path)?;
    let mut settings: AppSettings = serde_json::from_str(&raw)?;
    // One-time v1.1.1 migration: switch legacy all-ports GameFilter (TCP+UDP 1024-65535)
    // to low-overhead Apex UDP-only range so local proxies (Antigravity) and game ping stay untouched.
    if settings.config_schema_version < 2 {
        if settings.apex.game_filter_mode == GameFilterMode::All
            && settings.apex.tcp_ports == "1024-65535"
            && settings.apex.udp_ports == "1024-65535"
        {
            settings.apex.game_filter_mode = GameFilterMode::UdpOnly;
            settings.apex.udp_ports = "37000-40000".to_string();
        }
        settings.config_schema_version = 2;
        let _ = save_settings(paths, &settings);
    }
    Ok(settings)
}

/// Saves `settings.json` atomically so crashes never leave a half-written file.
pub fn save_settings(paths: &ObhodPaths, settings: &AppSettings) -> Result<(), ConfigError> {
    ensure_data_layout(paths)?;
    let json = serde_json::to_string_pretty(settings)?;
    write_atomic(&paths.settings_path(), json.as_bytes())?;
    Ok(())
}

/// Atomic file replacement: write sibling `.tmp` then rename/replace target.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = path.with_file_name(format!(".{file_name}.{pid}.tmp"));
    fs::write(&tmp, bytes)?;

    // On Windows `fs::rename` fails if destination exists on some older FS configs;
    // remove + rename fallback handles normal NTFS files reliably.
    if let Err(err) = fs::rename(&tmp, path) {
        if path.exists() {
            fs::remove_file(path)?;
            if let Err(err2) = fs::rename(&tmp, path) {
                let _ = fs::remove_file(&tmp);
                return Err(err2);
            }
        } else {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_paths(tag: &str) -> ObhodPaths {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("obhod_cfg_{tag}_{nanos}"));
        ObhodPaths {
            bundle_dir: root.join("bundle"),
            data_dir: root.join("data"),
        }
    }

    #[test]
    fn settings_roundtrip_and_user_lists_created() {
        let paths = temp_paths("roundtrip");
        let loaded = load_settings(&paths).unwrap();
        assert_eq!(loaded, AppSettings::default());
        assert!(paths.user_domains_path().is_file());
        assert!(paths.user_exclude_ips_path().is_file());

        let mut modified = loaded;
        modified.strategy_id = "alt4".to_string();
        modified.profiles.youtube = false;
        save_settings(&paths, &modified).unwrap();

        let reloaded = load_settings(&paths).unwrap();
        assert_eq!(reloaded.strategy_id, "alt4");
        assert!(!reloaded.profiles.youtube);

        let _ = fs::remove_dir_all(paths.data_dir.parent().unwrap());
    }

    #[test]
    fn migrates_legacy_v1_settings_to_apex_udp_only() {
        let paths = temp_paths("migrate_v1");
        ensure_data_layout(&paths).unwrap();
        let legacy_json = r#"{
          "enabled": true,
          "strategy_id": "general",
          "apex": {
            "game_filter_mode": "all",
            "tcp_ports": "1024-65535",
            "udp_ports": "1024-65535",
            "ipset_mode": "loaded",
            "eac_safe_mode": true
          }
        }"#;
        write_atomic(&paths.settings_path(), legacy_json.as_bytes()).unwrap();

        let migrated = load_settings(&paths).unwrap();
        assert_eq!(migrated.config_schema_version, 2);
        assert_eq!(migrated.apex.game_filter_mode, GameFilterMode::UdpOnly);
        assert_eq!(migrated.apex.udp_ports, "37000-40000");

        let _ = fs::remove_dir_all(paths.data_dir.parent().unwrap());
    }
}
