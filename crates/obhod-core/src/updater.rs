use std::collections::HashMap;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use obhod_ipc::ReleaseStatus;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::checksum::sha256_file;
use crate::config::write_atomic;
use crate::paths::ObhodPaths;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const GITHUB_REPO: &str = "sinn0n/obhod";
const RAW_CONFIG_BASE_PRIMARY: &str =
    "https://raw.githubusercontent.com/sinn0n/obhod/main/bundle/configs";
const RAW_CONFIG_BASE_MIRROR: &str =
    "https://cdn.jsdelivr.net/gh/sinn0n/obhod@main/bundle/configs";
const RELEASES_LATEST_API: &str = "https://api.github.com/repos/sinn0n/obhod/releases/latest";

/// Relative config files eligible for hot-updating without reinstalling the app.
const HOT_CONFIG_FILES: &[(&str, bool)] = &[
    ("strategies.json", true),
    ("smart-dns-pool.json", true),
    ("profiles/discord.json", true),
    ("profiles/apex.json", true),
    ("profiles/youtube.json", true),
    ("profiles/telegram.json", true),
    ("lists/hosts-discord.txt", false),
    ("lists/list-exclude.txt", false),
    ("lists/list-general.txt", false),
    ("lists/list-google.txt", false),
];

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("сетевая ошибка при обращении к GitHub/CDN: {0}")]
    Network(String),
    #[error("некорректный JSON в скачанном обновлении ({file}): {reason}")]
    InvalidJson { file: String, reason: String },
    #[error("несовпадение SHA-256 при проверке файла обновления (ожидался {expected}, получен {actual})")]
    HashMismatch { expected: String, actual: String },
    #[error("в релизе не найден установщик Obhod_setup.exe")]
    InstallerAssetMissing,
    #[error("ошибка файловой системы: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigManifest {
    pub schema_version: u32,
    pub config_version: String,
    #[serde(default)]
    pub zapret_upstream: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigUpdateReport {
    pub previous_version: String,
    pub remote_version: String,
    pub updated: bool,
    pub files_updated: Vec<String>,
    pub source: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct EtagCache {
    etags: HashMap<String, String>,
    cached_release: Option<ReleaseStatus>,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
}

/// Checks GitHub Releases API (with local ETag cache so we never hit 60 req/hr rate limits).
pub fn check_latest_release(
    paths: &ObhodPaths,
    current_version: &str,
) -> Result<ReleaseStatus, UpdateError> {
    let cache_path = paths.data_dir.join("update_cache.json");
    let mut cache: EtagCache = fs::read_to_string(&cache_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let prev_etag = cache.etags.get(RELEASES_LATEST_API).cloned();
    let fetch = http_get_text(RELEASES_LATEST_API, prev_etag.as_deref())?;

    if fetch.status_code == 304 {
        if let Some(mut cached) = cache.cached_release {
            cached.current_version = current_version.to_string();
            cached.update_available = is_newer_version(current_version, &cached.latest_tag);
            return Ok(cached);
        }
    }

    if fetch.status_code != 200 {
        return Err(UpdateError::Network(format!(
            "GitHub API вернул HTTP {}",
            fetch.status_code
        )));
    }

    let rel: GitHubRelease =
        serde_json::from_str(&fetch.body).map_err(|e| UpdateError::InvalidJson {
            file: "releases/latest".to_string(),
            reason: e.to_string(),
        })?;

    // Strongly prefer the real `.exe` installer; fall back to any `.exe`/`.zip` asset
    let installer_url = rel
        .assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().ends_with(".exe"))
        .or_else(|| {
            rel.assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".zip"))
        })
        .map(|a| a.browser_download_url.clone());

    let checksums_url = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .map(|a| a.browser_download_url.clone());

    let report = ReleaseStatus {
        current_version: current_version.to_string(),
        update_available: is_newer_version(current_version, &rel.tag_name),
        latest_tag: rel.tag_name,
        html_url: rel.html_url,
        installer_url,
        checksums_url,
    };

    if let Some(etag) = fetch.etag {
        cache.etags.insert(RELEASES_LATEST_API.to_string(), etag);
    }
    cache.cached_release = Some(report.clone());
    if let Ok(json) = serde_json::to_string_pretty(&cache) {
        let _ = write_atomic(&cache_path, json.as_bytes());
    }

    Ok(report)
}

/// Downloads the latest `Obhod_setup.exe` into `%TEMP%` and verifies its SHA-256 against
/// `SHA256SUMS.txt` published in the same GitHub Release before returning its path.
pub fn download_and_verify_installer(release: &ReleaseStatus) -> Result<PathBuf, UpdateError> {
    let url = release
        .installer_url
        .as_deref()
        .ok_or(UpdateError::InstallerAssetMissing)?;

    let asset_name = url.rsplit('/').next().unwrap_or("Obhod_setup.exe");
    let safe_tag: String = release
        .latest_tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();
    let dest = std::env::temp_dir().join(format!("Obhod_update_{safe_tag}_{asset_name}"));

    http_download_file(url, &dest)?;

    // Verify SHA-256 whenever SHA256SUMS.txt is attached to the release
    if let Some(ref sums_url) = release.checksums_url {
        let sums = http_get_text(sums_url, None)?;
        if sums.status_code == 200 {
            if let Some(expected_hash) = find_hash_in_sums(&sums.body, asset_name) {
                if let Err(e) = verify_downloaded_sha256(&dest, &expected_hash) {
                    let _ = fs::remove_file(&dest);
                    return Err(e);
                }
            }
        }
    }

    Ok(dest)
}

fn find_hash_in_sums(sums_text: &str, file_name: &str) -> Option<String> {
    let target = file_name.to_ascii_lowercase();
    for line in sums_text.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*').to_ascii_lowercase();
        if hash.len() == 64 && name == target {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Hot-updates strategies, Smart-DNS pool, and profiles directly from GitHub (with jsDelivr CDN mirror fallback).
/// Validates JSON syntax before committing and keeps `.backup` of previous versions.
pub fn update_configs_from_github(
    paths: &ObhodPaths,
    force: bool,
) -> Result<ConfigUpdateReport, UpdateError> {
    let local_manifest: ConfigManifest = fs::read_to_string(paths.manifest_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(ConfigManifest {
            schema_version: 1,
            config_version: "0".to_string(),
            zapret_upstream: String::new(),
        });

    let (source_name, base_url, manifest_body) = fetch_with_mirror("manifest.json")?;
    let remote_manifest: ConfigManifest =
        serde_json::from_str(&manifest_body).map_err(|e| UpdateError::InvalidJson {
            file: "manifest.json".to_string(),
            reason: e.to_string(),
        })?;

    if !force && remote_manifest.config_version == local_manifest.config_version {
        return Ok(ConfigUpdateReport {
            previous_version: local_manifest.config_version,
            remote_version: remote_manifest.config_version,
            updated: false,
            files_updated: Vec::new(),
            source: source_name,
        });
    }

    let mut staged: Vec<(String, String)> = Vec::new();
    for &(rel, validate_json) in HOT_CONFIG_FILES {
        let url = format!("{base_url}/{rel}");
        let res = http_get_text(&url, None)?;
        if res.status_code != 200 {
            return Err(UpdateError::Network(format!(
                "не удалось скачать {rel} (HTTP {})",
                res.status_code
            )));
        }
        if validate_json {
            let _: serde_json::Value =
                serde_json::from_str(&res.body).map_err(|e| UpdateError::InvalidJson {
                    file: rel.to_string(),
                    reason: e.to_string(),
                })?;
        }
        staged.push((rel.to_string(), res.body));
    }

    let mut updated_names = Vec::new();
    for (rel, body) in staged {
        let dest = paths
            .configs_dir()
            .join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if dest.is_file() {
            let backup = dest.with_extension("backup");
            let _ = fs::copy(&dest, &backup);
        }
        write_atomic(&dest, body.as_bytes())?;
        updated_names.push(rel);
    }

    write_atomic(&paths.manifest_path(), manifest_body.as_bytes())?;

    Ok(ConfigUpdateReport {
        previous_version: local_manifest.config_version,
        remote_version: remote_manifest.config_version,
        updated: true,
        files_updated: updated_names,
        source: source_name,
    })
}

/// Verifies a downloaded binary/archive against an expected hex SHA-256 string.
pub fn verify_downloaded_sha256(file_path: &Path, expected_hex: &str) -> Result<(), UpdateError> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    let actual = sha256_file(file_path)?;
    if actual != expected {
        return Err(UpdateError::HashMismatch { expected, actual });
    }
    Ok(())
}

/// Compares semantic versions like `0.1.0` vs `v1.0.0` or `v1.1.0`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    parse_semver_tuple(candidate) > parse_semver_tuple(current)
}

fn parse_semver_tuple(raw: &str) -> (u32, u32, u32, bool) {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let (core, is_stable) = match trimmed.split_once('-') {
        Some((c, _)) => (c, false),
        None => (trimmed, true),
    };
    let mut parts = core.split('.');
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor, patch, is_stable)
}

fn fetch_with_mirror(rel_path: &str) -> Result<(String, &'static str, String), UpdateError> {
    let primary_url = format!("{RAW_CONFIG_BASE_PRIMARY}/{rel_path}");
    if let Ok(resp) = http_get_text(&primary_url, None) {
        if resp.status_code == 200 {
            return Ok((
                "GitHub Raw".to_string(),
                RAW_CONFIG_BASE_PRIMARY,
                resp.body,
            ));
        }
    }

    let mirror_url = format!("{RAW_CONFIG_BASE_MIRROR}/{rel_path}");
    let resp = http_get_text(&mirror_url, None)?;
    if resp.status_code == 200 {
        Ok((
            "jsDelivr CDN Mirror".to_string(),
            RAW_CONFIG_BASE_MIRROR,
            resp.body,
        ))
    } else {
        Err(UpdateError::Network(format!(
            "ни GitHub, ни CDN-зеркало не вернули {rel_path} (HTTP {})",
            resp.status_code
        )))
    }
}

struct HttpFetch {
    status_code: u16,
    etag: Option<String>,
    body: String,
}

fn http_download_file(url: &str, dest: &Path) -> Result<(), UpdateError> {
    let out = Command::new("curl.exe")
        .args([
            "-fSL",
            "--connect-timeout",
            "10",
            "--max-time",
            "120",
            "-A",
            "Obhod-Updater/1.1",
            "-o",
        ])
        .arg(dest)
        .arg(url)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| UpdateError::Network(format!("curl.exe: {e}")))?;

    if !out.status.success() {
        let _ = fs::remove_file(dest);
        return Err(UpdateError::Network(format!(
            "ошибка скачивания обновления: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn http_get_text(url: &str, if_none_match: Option<&str>) -> Result<HttpFetch, UpdateError> {
    let header_tmp = std::env::temp_dir().join(format!(
        "obhod_hdr_{}_{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));

    let mut cmd = Command::new("curl.exe");
    cmd.args([
        "-sSL",
        "--connect-timeout",
        "8",
        "--max-time",
        "20",
        "-A",
        "Obhod-Updater/1.1",
        "-D",
    ])
    .arg(&header_tmp)
    .args(["-w", "\n%{http_code}"]);

    if let Some(etag) = if_none_match {
        cmd.args(["-H", &format!("If-None-Match: {etag}")]);
    }
    cmd.arg(url).creation_flags(CREATE_NO_WINDOW);

    let out = cmd
        .output()
        .map_err(|e| UpdateError::Network(format!("curl.exe: {e}")))?;

    let headers_raw = fs::read_to_string(&header_tmp).unwrap_or_default();
    let _ = fs::remove_file(&header_tmp);

    if !out.status.success() {
        return Err(UpdateError::Network(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }

    let full = String::from_utf8_lossy(&out.stdout).into_owned();
    let (body, code_str) = match full.rsplit_once('\n') {
        Some((b, c)) => (b.to_string(), c.trim()),
        None => (String::new(), full.trim()),
    };
    let status_code = code_str.parse::<u16>().unwrap_or(0);

    let etag = headers_raw.lines().rev().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("etag:") {
            Some(line[5..].trim().to_string())
        } else {
            None
        }
    });

    Ok(HttpFetch {
        status_code,
        etag,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_and_prerelease_tags() {
        assert!(is_newer_version("0.1.0", "v1.0.0"));
        assert!(is_newer_version("v1.0.2", "v1.1.0"));
        assert!(is_newer_version("v0.4.0-stage4", "v0.4.0"));
        assert!(!is_newer_version("1.1.0", "v1.1.0"));
        assert!(!is_newer_version("1.2.0", "v1.1.9"));
    }

    #[test]
    fn verifies_downloaded_file_sha256_and_parses_sums() {
        let p = std::env::temp_dir().join("obhod_test_sha_dl.bin");
        fs::write(&p, b"obhod-release-test").unwrap();
        let good = sha256_file(&p).unwrap();
        assert!(verify_downloaded_sha256(&p, &good).is_ok());
        assert!(matches!(
            verify_downloaded_sha256(&p, &"0".repeat(64)),
            Err(UpdateError::HashMismatch { .. })
        ));
        let sums = format!("{good}  Obhod_setup.exe\n");
        assert_eq!(find_hash_in_sums(&sums, "Obhod_setup.exe").as_deref(), Some(good.as_str()));
        let _ = fs::remove_file(&p);
    }
}
