use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path};

use obhod_ipc::{HashMismatch, IntegrityReport};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::paths::ObhodPaths;

#[derive(Debug, Error)]
pub enum ChecksumError {
    #[error("не найден файл контрольных сумм: {0}")]
    ManifestMissing(String),
    #[error("ошибка чтения файла: {0}")]
    Io(#[from] io::Error),
    #[error("некорректная строка в checksums.sha256 (строка {line}): {content}")]
    InvalidLine { line: usize, content: String },
    #[error("небезопасный путь в checksums.sha256: {0}")]
    UnsafePath(String),
}

const ANTIVIRUS_SENSITIVE_FILES: &[&str] = &[
    "bin/windivert64.sys",
    "bin/windivert.dll",
    "bin/winws2.exe",
];

/// Verifies every file listed in `bundle/zapret/checksums.sha256`.
pub fn verify_zapret_bundle(paths: &ObhodPaths) -> Result<IntegrityReport, ChecksumError> {
    verify_manifest(&paths.zapret_dir(), &paths.zapret_checksums_path())
}

pub fn verify_manifest(root_dir: &Path, manifest_path: &Path) -> Result<IntegrityReport, ChecksumError> {
    if !manifest_path.is_file() {
        return Err(ChecksumError::ManifestMissing(
            manifest_path.display().to_string(),
        ));
    }

    let content = fs::read_to_string(manifest_path)?;
    let mut verified_count = 0usize;
    let mut missing_files = Vec::new();
    let mut mismatched_files = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let (expected_hash, rel_path) = parse_checksum_line(idx + 1, line)?;
        validate_relative_path(&rel_path)?;

        let full_path = root_dir.join(rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
        if !full_path.is_file() {
            missing_files.push(rel_path);
            continue;
        }

        let actual_hash = sha256_file(&full_path)?;
        if actual_hash != expected_hash {
            mismatched_files.push(HashMismatch {
                path: rel_path,
                expected: expected_hash,
                actual: actual_hash,
            });
        } else {
            verified_count += 1;
        }
    }

    let antivirus_suspected = missing_files.iter().any(|m| {
        let lower = m.to_ascii_lowercase();
        ANTIVIRUS_SENSITIVE_FILES.contains(&lower.as_str())
    });

    let ok = missing_files.is_empty() && mismatched_files.is_empty() && verified_count > 0;

    Ok(IntegrityReport {
        ok,
        verified_count,
        missing_files,
        mismatched_files,
        antivirus_suspected,
    })
}

fn parse_checksum_line(line_num: usize, line: &str) -> Result<(String, String), ChecksumError> {
    let mut parts = line.splitn(2, char::is_whitespace);
    let hash = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let rest = parts.next().unwrap_or("").trim().trim_start_matches('*');

    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || rest.is_empty() {
        return Err(ChecksumError::InvalidLine {
            line: line_num,
            content: line.to_string(),
        });
    }

    Ok((hash, rest.replace('\\', "/")))
}

fn validate_relative_path(rel: &str) -> Result<(), ChecksumError> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(ChecksumError::UnsafePath(rel.to_string()));
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ChecksumError::UnsafePath(rel.to_string()));
        }
    }
    Ok(())
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("obhod_sha_{tag}_{nanos}"));
        fs::create_dir_all(dir.join("bin")).unwrap();
        dir
    }

    #[test]
    fn verifies_ok_mismatch_and_av_missing() {
        let dir = temp_dir("verify");
        let file = dir.join("bin").join("winws2.exe");
        fs::write(&file, b"hello-winws2").unwrap();
        let hash = sha256_file(&file).unwrap();
        let manifest = dir.join("checksums.sha256");
        fs::write(&manifest, format!("{hash}  bin/winws2.exe\n")).unwrap();

        let rep = verify_manifest(&dir, &manifest).unwrap();
        assert!(rep.ok);
        assert_eq!(rep.verified_count, 1);
        assert!(!rep.antivirus_suspected);

        // Tamper file
        fs::write(&file, b"tampered").unwrap();
        let rep_bad = verify_manifest(&dir, &manifest).unwrap();
        assert!(!rep_bad.ok);
        assert_eq!(rep_bad.mismatched_files.len(), 1);

        // Delete AV-sensitive file
        fs::remove_file(&file).unwrap();
        let rep_missing = verify_manifest(&dir, &manifest).unwrap();
        assert!(!rep_missing.ok);
        assert!(rep_missing.antivirus_suspected);
        assert_eq!(rep_missing.missing_files, vec!["bin/winws2.exe"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_path_traversal_in_manifest() {
        let dir = temp_dir("traversal");
        let manifest = dir.join("checksums.sha256");
        let fake_hash = "0".repeat(64);
        fs::write(&manifest, format!("{fake_hash}  ../evil.exe\n")).unwrap();
        let err = verify_manifest(&dir, &manifest).unwrap_err();
        assert!(matches!(err, ChecksumError::UnsafePath(_)));
        let _ = fs::remove_dir_all(&dir);
    }
}
