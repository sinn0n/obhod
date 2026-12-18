use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use obhod_core::checksum::verify_zapret_bundle;
use obhod_core::hosts::{apply_hosts_entries, remove_hosts_block, system_hosts_path};
use obhod_core::paths::ObhodPaths;
use obhod_core::strategy::{compile_winws_command, WinwsCommandSpec};
use obhod_ipc::AppSettings;
use tracing::{info, warn};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

use crate::windivert::{
    clean_unload_windivert, ensure_tcp_timestamps_enabled, flush_dns_cache, is_elevated,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// RAII wrapper around a Windows Job Object with `KILL_ON_JOB_CLOSE`.
/// Guarantees `winws2.exe` can never outlive `obhod-service.exe`.
struct KillOnCloseJob(HANDLE);

// SAFETY: A Win32 Job Object handle is an opaque kernel object handle that can be
// safely owned and closed from any thread once guarded by a Mutex.
unsafe impl Send for KillOnCloseJob {}

impl KillOnCloseJob {
    fn create() -> Result<Self> {
        unsafe {
            let job = CreateJobObjectW(ptr::null(), ptr::null());
            if job.is_null() {
                bail!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(job);
                bail!("SetInformationJobObject failed: {err}");
            }
            Ok(Self(job))
        }
    }

    fn assign(&self, child: &Child) -> Result<()> {
        unsafe {
            let proc_handle = child.as_raw_handle() as HANDLE;
            if AssignProcessToJobObject(self.0, proc_handle) == 0 {
                bail!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        Ok(())
    }
}

impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Manages a running `winws2.exe` instance, hosts block, and clean WinDivert teardown.
pub struct ZapretRunner {
    spec: WinwsCommandSpec,
    child: Option<Child>,
    job: Option<KillOnCloseJob>,
    hosts_applied_by_us: bool,
    log_path: PathBuf,
}

impl ZapretRunner {
    pub fn start(
        paths: &ObhodPaths,
        settings: &AppSettings,
        strategy_override: Option<&str>,
        allow_hosts_edit: bool,
    ) -> Result<Self> {
        if !is_elevated() {
            bail!(
                "Для запуска драйвера WinDivert требуются права администратора.\n\
                 Запустите терминал от имени администратора и повторите команду."
            );
        }

        // 1. Verify SHA-256 checksums of all bundled zapret2 files before execution
        let integrity = verify_zapret_bundle(paths)
            .context("не удалось проверить целостность bundle/zapret")?;
        if !integrity.ok {
            if integrity.antivirus_suspected {
                bail!(
                    "Не найдены файлы драйвера/обхода ({:?}). Вероятно, их удалил антивирус — добавьте папку '{}' в исключения Windows Defender.",
                    integrity.missing_files,
                    paths.zapret_dir().display()
                );
            }
            bail!(
                "Нарушена целостность bundle/zapret (отсутствуют: {:?}, несовпадение SHA-256: {:?})",
                integrity.missing_files,
                integrity
                    .mismatched_files
                    .iter()
                    .map(|m| m.path.as_str())
                    .collect::<Vec<_>>()
            );
        }
        info!(
            verified = integrity.verified_count,
            "Целостность bundle/zapret подтверждена (SHA-256 OK)"
        );

        // 2. Compile strategy & runtime lists
        let spec = compile_winws_command(paths, settings, strategy_override)
            .context("ошибка компиляции стратегии winws2")?;

        // 3. Pre-flight clean teardown of any stale winws/WinDivert
        let pre = clean_unload_windivert();
        for w in pre.warnings {
            warn!("Pre-flight предупреждение: {w}");
        }

        // 4. Ensure TCP Timestamps enabled
        if let Err(e) = ensure_tcp_timestamps_enabled() {
            warn!("TCP Timestamps: {e}");
        }

        // 5. Apply managed Discord hosts block (if enabled)
        let mut hosts_applied_by_us = false;
        if allow_hosts_edit && !spec.hosts_entries.is_empty() {
            let hosts_path = system_hosts_path();
            match apply_hosts_entries(&hosts_path, &spec.hosts_entries) {
                Ok(changed) => {
                    hosts_applied_by_us = true;
                    info!(
                        entries = spec.hosts_entries.len(),
                        changed, "Управляемый блок hosts применён"
                    );
                    flush_dns_cache();
                }
                Err(e) => {
                    warn!("Не удалось обновить hosts (продолжаем без hosts): {e}");
                }
            }
        }

        // 6. Prepare winws2 log file
        fs::create_dir_all(paths.logs_dir())?;
        let log_path = paths.logs_dir().join("winws2.log");
        let mut log_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)
            .with_context(|| format!("не удалось открыть лог {}", log_path.display()))?;
        writeln!(
            log_file,
            "=== Obhod winws2 start | strategy={} ({}) ===",
            spec.strategy_id, spec.strategy_name
        )?;
        let log_err = log_file.try_clone()?;

        // 7. Spawn winws2.exe attached to KillOnCloseJob
        let job = KillOnCloseJob::create()?;
        let mut cmd = Command::new(&spec.exe_path);
        cmd.current_dir(&spec.working_dir)
            .args(&spec.args)
            .envs(&spec.env)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("не удалось запустить {}", spec.exe_path.display()))?;

        if let Err(e) = job.assign(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }

        let pid = child.id();
        info!(
            pid,
            strategy = %spec.strategy_id,
            domains = spec.summary.domain_count,
            ipset = spec.summary.ipset_cidr_count,
            game_filter = spec.summary.game_filter_active,
            "Запущен winws2.exe"
        );

        // 8. Verify winws2 stayed alive past initial Lua & WinDivert initialization
        thread::sleep(Duration::from_millis(700));
        if let Some(status) = child.try_wait()? {
            let tail = read_log_tail(&log_path, 25);
            let _ = clean_unload_windivert();
            if hosts_applied_by_us {
                let _ = remove_hosts_block(&system_hosts_path());
                flush_dns_cache();
            }
            bail!(
                "winws2.exe сразу завершился с кодом {:?}.\nПоследние строки лога ({}):\n{}",
                status.code(),
                log_path.display(),
                tail
            );
        }

        Ok(Self {
            spec,
            child: Some(child),
            job: Some(job),
            hosts_applied_by_us,
            log_path,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    pub fn spec(&self) -> &WinwsCommandSpec {
        &self.spec
    }

    pub fn log_path(&self) -> &PathBuf {
        &self.log_path
    }

    /// Checks whether the child `winws2.exe` process is still running.
    pub fn is_alive(&mut self) -> bool {
        match self.child.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Stops `winws2.exe`, cleanly unloads `WinDivert`, and optionally rolls back `hosts`.
    pub fn stop(&mut self, rollback_hosts: bool) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // Dropping the Job Object also guarantees no child survives.
        let _ = self.job.take();

        let report = clean_unload_windivert();
        for w in report.warnings {
            warn!("Предупреждение при остановке: {w}");
        }

        if rollback_hosts && self.hosts_applied_by_us {
            match remove_hosts_block(&system_hosts_path()) {
                Ok(changed) => {
                    if changed {
                        info!("Управляемый блок hosts откачен");
                        flush_dns_cache();
                    }
                }
                Err(e) => warn!("Не удалось откатить hosts: {e}"),
            }
            self.hosts_applied_by_us = false;
        }
    }
}

impl Drop for ZapretRunner {
    fn drop(&mut self) {
        if self.child.is_some() || self.hosts_applied_by_us {
            self.stop(true);
        }
    }
}

fn read_log_tail(path: &PathBuf, max_lines: usize) -> String {
    let Ok(text) = fs::read_to_string(path) else {
        return "(лог недоступен)".to_string();
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}
