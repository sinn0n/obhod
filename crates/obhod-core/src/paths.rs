use std::env;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PathError {
    #[error("не найдена папка bundle (ожидается bundle/zapret/checksums.sha256)")]
    BundleNotFound,
}

/// Resolved filesystem layout for Obhod binaries, configs, and runtime state.
#[derive(Debug, Clone)]
pub struct ObhodPaths {
    pub bundle_dir: PathBuf,
    pub data_dir: PathBuf,
}

impl ObhodPaths {
    pub fn resolve(bundle_override: Option<PathBuf>, data_override: Option<PathBuf>) -> Result<Self, PathError> {
        let bundle_dir = match bundle_override {
            Some(p) => p,
            None => discover_bundle_dir()?,
        };

        let data_dir = match data_override {
            Some(p) => p,
            None => default_data_dir(&bundle_dir),
        };

        Ok(Self {
            bundle_dir,
            data_dir,
        })
    }

    pub fn zapret_dir(&self) -> PathBuf {
        self.bundle_dir.join("zapret")
    }

    pub fn zapret_bin_dir(&self) -> PathBuf {
        self.zapret_dir().join("bin")
    }

    pub fn zapret_lua_dir(&self) -> PathBuf {
        self.zapret_dir().join("lua")
    }

    pub fn zapret_checksums_path(&self) -> PathBuf {
        self.zapret_dir().join("checksums.sha256")
    }

    pub fn winws_exe_path(&self) -> PathBuf {
        self.zapret_bin_dir().join("winws2.exe")
    }

    pub fn configs_dir(&self) -> PathBuf {
        self.bundle_dir.join("configs")
    }

    pub fn strategies_path(&self) -> PathBuf {
        self.configs_dir().join("strategies.json")
    }

    pub fn smart_dns_pool_path(&self) -> PathBuf {
        self.configs_dir().join("smart-dns-pool.json")
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.configs_dir().join("manifest.json")
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.configs_dir().join("profiles")
    }

    pub fn base_lists_dir(&self) -> PathBuf {
        self.configs_dir().join("lists")
    }

    pub fn settings_path(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    pub fn user_lists_dir(&self) -> PathBuf {
        self.data_dir.join("user_lists")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.data_dir.join("runtime")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    pub fn user_domains_path(&self) -> PathBuf {
        self.user_lists_dir().join("user-domains.txt")
    }

    pub fn user_exclude_domains_path(&self) -> PathBuf {
        self.user_lists_dir().join("user-exclude-domains.txt")
    }

    pub fn user_ipset_path(&self) -> PathBuf {
        self.user_lists_dir().join("user-ipset.txt")
    }

    pub fn user_exclude_ips_path(&self) -> PathBuf {
        self.user_lists_dir().join("user-exclude-ips.txt")
    }
}

fn is_valid_bundle(dir: &Path) -> bool {
    dir.join("zapret").join("checksums.sha256").is_file()
        && dir.join("configs").join("strategies.json").is_file()
}

fn discover_bundle_dir() -> Result<PathBuf, PathError> {
    let mut roots = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            roots.push(parent.to_path_buf());
        }
    }

    for root in roots {
        let mut cur = Some(root.as_path());
        while let Some(dir) = cur {
            let candidate = dir.join("bundle");
            if is_valid_bundle(&candidate) {
                return Ok(candidate);
            }
            if is_valid_bundle(dir) {
                return Ok(dir.to_path_buf());
            }
            cur = dir.parent();
        }
    }

    Err(PathError::BundleNotFound)
}

fn default_data_dir(bundle_dir: &Path) -> PathBuf {
    // In a dev/portable workspace where `Cargo.toml` sits beside `bundle/`, keep `data/` locally.
    if let Some(parent) = bundle_dir.parent() {
        if parent.join("Cargo.toml").is_file() {
            return parent.join("data");
        }
    }
    if let Ok(program_data) = env::var("ProgramData") {
        if !program_data.trim().is_empty() {
            return PathBuf::from(program_data).join("Obhod");
        }
    }
    bundle_dir
        .parent()
        .unwrap_or(bundle_dir)
        .join("data")
}
