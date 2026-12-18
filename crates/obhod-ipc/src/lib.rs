use serde::{Deserialize, Serialize};

/// Top-level user configuration persisted to `settings.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppSettings {
    /// Master toggle state saved between launches.
    pub enabled: bool,
    /// Active zapret2 strategy id (e.g. "general", "alt", "alt4", "alt11", "fake-tls-auto", "simple-fake").
    pub strategy_id: String,
    /// Enabled high-level service profiles.
    pub profiles: ServiceProfiles,
    /// Apex Legends / GameFilter tuning options.
    pub apex: ApexOptions,
    /// Discord tuning options.
    pub discord: DiscordOptions,
    /// Selective Geo-router options for Google Antigravity (used in Stage 3).
    pub antigravity: AntigravityOptions,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            strategy_id: "general".to_string(),
            profiles: ServiceProfiles::default(),
            apex: ApexOptions::default(),
            discord: DiscordOptions::default(),
            antigravity: AntigravityOptions::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServiceProfiles {
    pub discord: bool,
    pub apex: bool,
    pub youtube: bool,
    pub youtube_ws_mode: YoutubeWsMode,
    pub custom: bool,
}

impl Default for ServiceProfiles {
    fn default() -> Self {
        Self {
            discord: true,
            apex: true,
            youtube: true,
            youtube_ws_mode: YoutubeWsMode::WsDisorder,
            custom: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum YoutubeWsMode {
    Disabled,
    #[default]
    WsDisorder,
    WsDisorder2,
    WsFake,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GameFilterMode {
    Disabled,
    TcpOnly,
    UdpOnly,
    #[default]
    All,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum IpsetMode {
    /// Do not filter by IP sets (uses RFC 5737 dummy CIDR 203.0.113.113/32).
    None,
    /// Filter only curated Cloudflare/AWS/EA CIDR ranges (zero-ping recommended default).
    #[default]
    Loaded,
    /// Filter any non-excluded IP (debug fallback only; may slow unrelated sites).
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ApexOptions {
    pub game_filter_mode: GameFilterMode,
    /// Handshake TCP port range passed to winws2 GameFilter TCP.
    pub tcp_ports: String,
    /// Handshake UDP port range passed to winws2 GameFilter UDP.
    pub udp_ports: String,
    /// IPSet filtering mode; Loaded is default for Apex zero-ping operation.
    pub ipset_mode: IpsetMode,
    /// Enforces strict clean WinDivert teardown on stop and narrow filtering for EAC compatibility.
    pub eac_safe_mode: bool,
}

impl Default for ApexOptions {
    fn default() -> Self {
        Self {
            game_filter_mode: GameFilterMode::All,
            tcp_ports: "1024-65535".to_string(),
            udp_ports: "1024-65535".to_string(),
            ipset_mode: IpsetMode::Loaded,
            eac_safe_mode: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DiscordOptions {
    /// Manage Discord CDN/API entries in Windows hosts file inside isolated markers.
    pub manage_hosts: bool,
    /// Include Discord voice UDP/STUN desync rule.
    pub voice_udp_bypass: bool,
}

impl Default for DiscordOptions {
    fn default() -> Self {
        Self {
            manage_hosts: true,
            voice_udp_bypass: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AntigravityOptions {
    pub enabled: bool,
    /// Optional user HTTP/SOCKS5 proxy URL (highest priority when set).
    pub custom_proxy: Option<String>,
    /// Optional user DNS server (IPv4 / https://... / tls://...).
    pub custom_dns: Option<String>,
    /// Yield local DNS/proxy ports automatically if external AI Unlocker is already running.
    pub yield_to_external_unlocker: bool,
}

impl Default for AntigravityOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            custom_proxy: None,
            custom_dns: None,
            yield_to_external_unlocker: true,
        }
    }
}

/// Lifecycle state of the WinDivert kernel driver service.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DriverState {
    NotInstalled,
    Stopped,
    StartPending,
    Running,
    StopPending,
    Unknown,
}

/// Snapshot of runtime service health returned to UI / CLI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceStatus {
    pub running: bool,
    pub elevated: bool,
    pub winws_pid: Option<u32>,
    pub windivert_state: DriverState,
    pub active_strategy: Option<String>,
    pub hosts_applied: bool,
    pub tcp_timestamps_enabled: Option<bool>,
    pub warnings: Vec<String>,
}

/// Integrity verification summary for bundled zapret2 files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrityReport {
    pub ok: bool,
    pub verified_count: usize,
    pub missing_files: Vec<String>,
    pub mismatched_files: Vec<HashMismatch>,
    pub antivirus_suspected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HashMismatch {
    pub path: String,
    pub expected: String,
    pub actual: String,
}

/// Metadata for UI/CLI strategy picker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StrategySummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub priority: u32,
}

/// JSON-RPC request envelope exchanged over `\\.\pipe\obhod-ipc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    GetSettings,
    UpdateSettings(AppSettings),
    ListStrategies,
    VerifyBundle,
    Start { strategy_id: Option<String> },
    Stop,
    RollbackAll,
}

/// JSON-RPC response envelope exchanged over `\\.\pipe\obhod-ipc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Status(ServiceStatus),
    Settings(AppSettings),
    Strategies(Vec<StrategySummary>),
    Integrity(IntegrityReport),
    Error { message: String },
}
