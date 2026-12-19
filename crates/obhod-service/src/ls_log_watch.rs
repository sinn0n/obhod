use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::route_table::RouteTable;

const MAX_READ_BYTES: u64 = 1024 * 1024;
const REGION_400_MARKER: &str = "user location is not supported";
const REGION_403_MARKER: &str = "\"reason\": \"unsupported_location\"";
const REGION_403_AICODE_MARKER: &str = "your location is not eligible for this service";
const ANSWER_CALL_MARKER: &str = "streamgeneratecontent";
const ANSWER_ID_MARKER: &str = "responseid:";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogTally {
    pub refusals: usize,
    pub refused_host: Option<String>,
    pub answers: usize,
    pub answered_host: Option<String>,
}

impl LogTally {
    pub fn is_empty(&self) -> bool {
        self.refusals == 0 && self.answers == 0
    }
}

/// Incremental log tailer for Antigravity's `language_server.log` and `ls-main.log`.
///
/// Works even when `ObhodService` runs under `LocalSystem` by scanning both `%APPDATA%`
/// and `C:\Users\*\AppData\Roaming\Antigravity*\logs`.
#[derive(Default)]
pub struct LogScanner {
    offsets: HashMap<PathBuf, u64>,
    last_host: HashMap<PathBuf, String>,
    first_pass_completed: bool,
}

impl LogScanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Polls all discovered Antigravity log files on the system and applies any newly appended
    /// `region-400` refusal or `ResponseID:` model answer directly to `routes`.
    pub fn poll_and_apply(&mut self, routes: &RouteTable) {
        let logs = discover_antigravity_logs();
        self.poll_paths_and_apply(&logs, routes);
    }

    pub fn poll_paths_and_apply(&mut self, paths: &[PathBuf], routes: &RouteTable) {
        let initial_pass = !self.first_pass_completed;
        self.first_pass_completed = true;

        for path in paths {
            let first_sight = !self.offsets.contains_key(path);
            // On service boot (`initial_pass == true`), skip pre-existing historical lines by positioning at EOF.
            // Any brand-new session file created *after* service boot (`initial_pass == false`) is read from byte 0!
            let tally = self.scan_file(path, initial_pass && first_sight);
            if tally.is_empty() {
                continue;
            }
            if tally.answers > 0 {
                routes.handle_log_answer(tally.answered_host.as_deref());
            } else if tally.refusals > 0 {
                routes.handle_log_refusal(tally.refused_host.as_deref());
            }
        }
    }

    /// Scans newly appended complete lines of `path`.
    pub fn scan_file(&mut self, path: &Path, skip_existing_to_eof: bool) -> LogTally {
        let Ok(len) = fs::metadata(path).map(|m| m.len()) else {
            return LogTally::default();
        };

        if skip_existing_to_eof {
            self.offsets.insert(path.to_path_buf(), len);
            return LogTally::default();
        }

        let mut from = self.offsets.get(path).copied().unwrap_or(0);
        // If log rotated or truncated on Antigravity restart, read from byte 0
        if len < from {
            from = 0;
            self.last_host.remove(path);
        }
        if len == from {
            self.offsets.insert(path.to_path_buf(), len);
            return LogTally::default();
        }
        if len - from > MAX_READ_BYTES {
            from = len - MAX_READ_BYTES;
        }

        let Ok(mut file) = File::open(path) else {
            return LogTally::default();
        };
        if file.seek(SeekFrom::Start(from)).is_err() {
            return LogTally::default();
        }

        let to_read = (len - from) as usize;
        let mut buf = vec![0u8; to_read];
        let Ok(n) = file.read(&mut buf) else {
            return LogTally::default();
        };
        buf.truncate(n);

        // Only consume up to the last complete `\n` so half-flushed lines wait for the next tick
        let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
            return LogTally::default();
        };
        let complete = &buf[..=last_nl];
        let next_offset = from + complete.len() as u64;
        self.offsets.insert(path.to_path_buf(), next_offset);

        let mut cur_host = self.last_host.get(path).cloned();
        let mut tally = LogTally::default();

        for raw_line in complete.split(|&b| b == b'\n') {
            if raw_line.is_empty() {
                continue;
            }
            let line = String::from_utf8_lossy(raw_line);
            let lower = line.to_ascii_lowercase();

            if let Some(h) = extract_logged_url_host(&lower) {
                cur_host = Some(h);
            }

            if lower.contains(ANSWER_CALL_MARKER) && lower.contains(ANSWER_ID_MARKER) {
                tally.answers += 1;
                tally.answered_host = extract_logged_url_host(&lower).or_else(|| cur_host.clone());
            } else if lower.contains(REGION_400_MARKER)
                || lower.contains(REGION_403_MARKER)
                || lower.contains(REGION_403_AICODE_MARKER)
            {
                tally.refusals += 1;
                tally.refused_host = cur_host.clone();
            }
        }

        if let Some(h) = cur_host {
            self.last_host.insert(path.to_path_buf(), h);
        }
        tally
    }
}

fn extract_logged_url_host(lower_line: &str) -> Option<String> {
    let idx = lower_line.find("url: https://")?;
    let rest = &lower_line[idx + "url: https://".len()..];
    let end = rest
        .find(|c: char| c == '/' || c == ':' || c.is_whitespace())
        .unwrap_or(rest.len());
    let host = rest[..end].trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Discovers `language_server.log` and newest session `ls-main.log` across all Windows user profiles
/// (`C:\Users\*\AppData\Roaming\Antigravity*\logs`) as well as current `%APPDATA%`.
pub fn discover_antigravity_logs() -> Vec<PathBuf> {
    let mut roaming_roots: Vec<PathBuf> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        let p = PathBuf::from(appdata);
        if p.is_dir() {
            roaming_roots.push(p);
        }
    }

    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let users_dir = PathBuf::from(format!("{system_drive}\\Users"));
    if let Ok(entries) = fs::read_dir(users_dir) {
        for entry in entries.flatten().take(16) {
            let roaming = entry.path().join("AppData").join("Roaming");
            if roaming.is_dir() && !roaming_roots.contains(&roaming) {
                roaming_roots.push(roaming);
            }
        }
    }

    let mut out: Vec<PathBuf> = Vec::new();
    for roaming in roaming_roots {
        let Ok(children) = fs::read_dir(&roaming) else {
            continue;
        };
        for child in children.flatten().take(64) {
            let name = child.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.to_ascii_lowercase().starts_with("antigravity") {
                continue;
            }
            let logs_dir = child.path().join("logs");
            if !logs_dir.is_dir() {
                continue;
            }

            let main_log = logs_dir.join("language_server.log");
            if main_log.is_file() && !out.contains(&main_log) {
                out.push(main_log);
            }

            // Also check the most recently modified session subfolder for `ls-main.log`
            if let Ok(sub_entries) = fs::read_dir(&logs_dir) {
                let newest_ls_main = sub_entries
                    .flatten()
                    .filter_map(|sub| {
                        let cand = sub.path().join("ls-main.log");
                        let mtime = fs::metadata(&cand).ok()?.modified().ok()?;
                        Some((mtime, cand))
                    })
                    .max_by_key(|(m, _)| *m)
                    .map(|(_, p)| p);
                if let Some(p) = newest_ls_main {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use obhod_core::smart_dns::{SmartDnsPool, VerifiedSmartDnsCandidate};

    #[test]
    fn skips_history_on_boot_then_detects_live_region_400_and_model_answer() {
        let tmp_dir = std::env::temp_dir().join(format!("obhod_ls_log_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let log_path = tmp_dir.join("language_server.log");

        // 1. Pre-existing historical region-400 before service startup
        {
            let mut f = File::create(&log_path).unwrap();
            writeln!(
                f,
                "I1219 13:00:00.000000 1 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"
            )
            .unwrap();
            writeln!(
                f,
                "E1219 13:00:01.000000 1 errorreport.go:287] FAILED_PRECONDITION (code 400): User location is not supported for the API use."
            )
            .unwrap();
        }

        let pool = SmartDnsPool {
            version: 4,
            gate_hosts: vec!["daily-cloudcode-pa.googleapis.com".to_string()],
            reference_resolvers: vec!["8.8.8.8".to_string()],
            providers: Vec::new(),
        };
        let routes = RouteTable::new(pool, None, None);
        let ip1 = Ipv4Addr::new(31, 31, 207, 68);
        let ip2 = Ipv4Addr::new(31, 58, 216, 201);
        routes.store_verified_candidates(
            "daily-cloudcode-pa.googleapis.com",
            vec![
                VerifiedSmartDnsCandidate {
                    provider_name: "dns-ai.ru".to_string(),
                    substituted_ip: ip1,
                    ttl: 90,
                    tls_rtt_ms: 120,
                    use_isp_pin: true,
                    priority_tier: 0,
                },
                VerifiedSmartDnsCandidate {
                    provider_name: "dns-ai.ru".to_string(),
                    substituted_ip: ip2,
                    ttl: 90,
                    tls_rtt_ms: 210,
                    use_isp_pin: true,
                    priority_tier: 0,
                },
            ],
        );

        let mut scanner = LogScanner::new();
        // Initial boot pass MUST ignore historical refusal!
        scanner.poll_paths_and_apply(std::slice::from_ref(&log_path), &routes);
        assert!(!routes.is_ip_refused(ip1));

        // 2. Open a simulated tunnel on `ip1` and append a NEW live region-400 refusal
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let c1 = TcpStream::connect(addr).unwrap();
        let (s1, _) = l.accept().unwrap();
        let _tid = routes.register_gate_tunnel("daily-cloudcode-pa.googleapis.com", Some(ip1), c1, s1);

        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(
                f,
                "I1219 13:34:25.000000 1 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"
            )
            .unwrap();
            writeln!(
                f,
                "E1219 13:34:26.663733 1828 errorreport.go:287] transport error (InvalidArgument, HTTP 400): User location is not supported for the API use."
            )
            .unwrap();
        }

        scanner.poll_paths_and_apply(std::slice::from_ref(&log_path), &routes);
        assert!(routes.is_ip_refused(ip1));
        assert_eq!(routes.usable_smart_dns_ips("daily-cloudcode-pa.googleapis.com")[0].1, ip2);

        // 3. Open tunnel on `ip2` (`31.58.216.201` NL) and append a real model answer (`ResponseID:`)
        let c2 = TcpStream::connect(addr).unwrap();
        let (s2, _) = l.accept().unwrap();
        let tid2 = routes.register_gate_tunnel("daily-cloudcode-pa.googleapis.com", Some(ip2), c2, s2);

        {
            let mut f = fs::OpenOptions::new().append(true).open(&log_path).unwrap();
            writeln!(
                f,
                "I1219 13:35:14.718736 2595 http_helpers.go:844] URL: https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse Trace: 0x92b1ff ResponseID: 310ma9nlE7qQi"
            )
            .unwrap();
        }

        scanner.poll_paths_and_apply(std::slice::from_ref(&log_path), &routes);
        assert!(routes.is_ip_proven(ip2));
        routes.unregister_gate_tunnel(tid2);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
