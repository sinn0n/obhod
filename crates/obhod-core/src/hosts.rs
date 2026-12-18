use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use thiserror::Error;

const BEGIN_MARKER: &str = "# OBHOD_HOSTS_BEGIN";
const END_MARKER: &str = "# OBHOD_HOSTS_END";

#[derive(Debug, Error)]
pub enum HostsError {
    #[error("требуются права администратора для изменения файла hosts")]
    PermissionDenied,
    #[error("файл hosts имеет повреждённую или неподдерживаемую кодировку: {0}")]
    Encoding(String),
    #[error("ошибка ввода-вывода при работе с hosts: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    pub ip: IpAddr,
    pub hostname: String,
}

/// Returns the canonical Windows hosts file path (`%SystemRoot%\System32\drivers\etc\hosts`).
pub fn system_hosts_path() -> PathBuf {
    let root = env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

/// Parses a plain text hosts file (`<ip> <hostname>`) ignoring comments and blank lines.
pub fn parse_entries_text(raw: &str) -> Vec<HostEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(ip_str) = parts.next() else { continue };
        let Ok(ip) = ip_str.parse::<IpAddr>() else { continue };
        for host in parts {
            let clean = host.trim().to_ascii_lowercase();
            if is_valid_hostname(&clean) {
                let entry = HostEntry { ip, hostname: clean };
                if !out.contains(&entry) {
                    out.push(entry);
                }
            }
        }
    }
    out
}

fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn render_block(entries: &[HostEntry]) -> String {
    let mut out = String::new();
    out.push_str(BEGIN_MARKER);
    out.push_str("\r\n");
    for e in entries {
        out.push_str(&format!("{} {}\r\n", e.ip, e.hostname));
    }
    out.push_str(END_MARKER);
    out.push_str("\r\n");
    out
}

/// Checks if the hosts file currently contains our managed block.
pub fn has_managed_block(path: &Path) -> Result<bool, HostsError> {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(HostsError::PermissionDenied)
        }
        Err(e) => return Err(HostsError::Io(e)),
    };

    let decoded = decode_for_inspect(&raw)?;
    Ok(decoded
        .lines()
        .any(|line| line.trim_start().starts_with(BEGIN_MARKER)))
}

/// Writes or replaces our isolated `# OBHOD_HOSTS_BEGIN`..`# OBHOD_HOSTS_END` block,
/// preserving every byte outside our markers and retaining original encoding (UTF-8 / ANSI / UTF-16).
pub fn apply_hosts_entries(path: &Path, entries: &[HostEntry]) -> Result<bool, HostsError> {
    if entries.is_empty() {
        return remove_hosts_block(path);
    }
    let block = render_block(entries);
    rewrite_hosts(path, Some(&block))
}

/// Removes our managed block cleanly without touching user or third-party entries.
pub fn remove_hosts_block(path: &Path) -> Result<bool, HostsError> {
    rewrite_hosts(path, None)
}

fn rewrite_hosts(path: &Path, block: Option<&str>) -> Result<bool, HostsError> {
    let existing = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(HostsError::PermissionDenied)
        }
        Err(e) => return Err(HostsError::Io(e)),
    };

    let updated = update_hosts_bytes(&existing, block)?;
    if updated == existing {
        return Ok(false);
    }

    fs::write(path, &updated).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            HostsError::PermissionDenied
        } else {
            HostsError::Io(e)
        }
    })?;

    Ok(true)
}

fn decode_for_inspect(raw: &[u8]) -> Result<String, HostsError> {
    if raw.starts_with(&[0xFF, 0xFE]) {
        decode_utf16(&raw[2..], u16::from_le_bytes)
    } else if raw.starts_with(&[0xFE, 0xFF]) {
        decode_utf16(&raw[2..], u16::from_be_bytes)
    } else if raw.contains(&0) {
        Err(HostsError::Encoding("содержит нулевые байты".to_string()))
    } else {
        Ok(String::from_utf8_lossy(raw).into_owned())
    }
}

fn decode_utf16(payload: &[u8], from_bytes: fn([u8; 2]) -> u16) -> Result<String, HostsError> {
    if !payload.len().is_multiple_of(2) {
        return Err(HostsError::Encoding("нечётная длина UTF-16".to_string()));
    }
    let units: Vec<u16> = payload
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| from_bytes(c))
        .collect();
    String::from_utf16(&units).map_err(|_| HostsError::Encoding("невалидный UTF-16".to_string()))
}

fn update_hosts_bytes(raw: &[u8], block: Option<&str>) -> Result<Vec<u8>, HostsError> {
    if raw.starts_with(&[0xFF, 0xFE]) {
        return update_utf16(raw, [0xFF, 0xFE], u16::from_le_bytes, u16::to_le_bytes, block);
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        return update_utf16(raw, [0xFE, 0xFF], u16::from_be_bytes, u16::to_be_bytes, block);
    }
    if raw.contains(&0) {
        return Err(HostsError::Encoding(
            "файл содержит нулевые байты, запись отменена".to_string(),
        ));
    }
    Ok(replace_block_bytes(raw, block.map(str::as_bytes)))
}

fn update_utf16(
    raw: &[u8],
    bom: [u8; 2],
    from_bytes: fn([u8; 2]) -> u16,
    to_bytes: fn(u16) -> [u8; 2],
    block: Option<&str>,
) -> Result<Vec<u8>, HostsError> {
    let text = decode_utf16(&raw[2..], from_bytes)?;
    let updated_bytes = replace_block_bytes(text.as_bytes(), block.map(str::as_bytes));
    let updated = String::from_utf8(updated_bytes)
        .map_err(|_| HostsError::Encoding("ошибка конвертации UTF-8".to_string()))?;
    if updated == text {
        return Ok(raw.to_vec());
    }
    let mut out = Vec::with_capacity(2 + updated.len() * 2);
    out.extend_from_slice(&bom);
    for u in updated.encode_utf16() {
        out.extend_from_slice(&to_bytes(u));
    }
    Ok(out)
}

fn replace_block_bytes(existing: &[u8], block: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(existing.len() + block.map_or(0, |b| b.len() + 4));
    let mut inside = false;

    for line in existing.split_inclusive(|&b| b == b'\n') {
        let start = line
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t'))
            .unwrap_or(line.len());
        let trimmed = &line[start..];

        if trimmed.starts_with(BEGIN_MARKER.as_bytes()) {
            inside = true;
            continue;
        }
        if inside {
            if trimmed.starts_with(END_MARKER.as_bytes()) {
                inside = false;
            }
            continue;
        }
        out.extend_from_slice(line);
    }

    if let Some(b) = block {
        if !out.is_empty() && !out.ends_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_hosts(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("obhod_hosts_{tag}_{nanos}.txt"))
    }

    #[test]
    fn preserves_existing_utf8_and_cleanly_rolls_back() {
        let path = temp_hosts("utf8");
        let original = b"# System comment\r\n127.0.0.1 localhost\r\n# AG_UNLOCKER_HOSTS_BEGIN\r\n1.2.3.4 example.com\r\n# AG_UNLOCKER_HOSTS_END\r\n";
        fs::write(&path, original).unwrap();

        let entries = parse_entries_text("162.159.138.232 discord.com\n162.159.137.232 cdn.discordapp.com\n");
        assert!(apply_hosts_entries(&path, &entries).unwrap());
        assert!(has_managed_block(&path).unwrap());

        // Idempotent second call makes no changes
        assert!(!apply_hosts_entries(&path, &entries).unwrap());

        let with_block = fs::read_to_string(&path).unwrap();
        assert!(with_block.contains("AG_UNLOCKER_HOSTS_BEGIN"));
        assert!(with_block.contains("162.159.138.232 discord.com"));

        // Rollback restores exact original bytes
        assert!(remove_hosts_block(&path).unwrap());
        assert!(!has_managed_block(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), original);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn preserves_utf16le_bom_encoding() {
        let path = temp_hosts("utf16le");
        let original_text = "# UTF-16 hosts\r\n127.0.0.1 localhost\r\n";
        let mut raw = vec![0xFF, 0xFE];
        for u in original_text.encode_utf16() {
            raw.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&path, &raw).unwrap();

        let entries = parse_entries_text("162.159.138.232 discord.com\n");
        assert!(apply_hosts_entries(&path, &entries).unwrap());

        let after = fs::read(&path).unwrap();
        assert!(after.starts_with(&[0xFF, 0xFE]));
        assert!(has_managed_block(&path).unwrap());

        assert!(remove_hosts_block(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), raw);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn preserves_ansi_cp1251_bytes_outside_block() {
        let path = temp_hosts("ansi");
        // Windows-1251 bytes for "# Привет" + newline
        let original: Vec<u8> = vec![b'#', b' ', 0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2, b'\r', b'\n'];
        fs::write(&path, &original).unwrap();

        let entries = parse_entries_text("162.159.138.232 discord.com\n");
        assert!(apply_hosts_entries(&path, &entries).unwrap());
        assert!(remove_hosts_block(&path).unwrap());
        assert_eq!(fs::read(&path).unwrap(), original);

        let _ = fs::remove_file(&path);
    }
}
