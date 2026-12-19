use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Canonical local Windows Named Pipe endpoint shared by `obhod-service` and `obhod-ui`.
pub const IPC_PIPE_NAME: &str = r"\\.\pipe\obhod-ipc";
/// Windows Service Control Manager name.
pub const WINDOWS_SERVICE_NAME: &str = "ObhodService";

fn legacy_schema_version() -> u32 {
    1
}

/// Top-level user configuration persisted to `settings.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppSettings {
    /// Internal schema version for one-time safe defaults migration (v1.1.1 = 2).
    #[serde(default = "legacy_schema_version")]
    pub config_schema_version: u32,
    /// Master toggle state saved between launches.
    pub enabled: bool,
    /// Active zapret2 strategy id (e.g. "general", "alt", "alt4", "alt11", "fake-tls-auto", "simple-fake").
    pub strategy_id: String,
    /// Remembered winning strategy per network fingerprint (hashed gateway/interface).
    pub network_strategies: BTreeMap<String, String>,
    /// Run quick smoke check & automatic strategy fallback right after start.
    pub auto_fix_on_start: bool,
    /// Whether the user has already seen/dismissed the first-run quick guide banner.
    pub onboarding_completed: bool,
    /// When clicking "Stop conflicting VPN/bypasses", also close external AI Unlocker so Obhod handles Antigravity natively.
    pub stop_ai_unlocker_with_conflicts: bool,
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
            config_schema_version: 2,
            enabled: true,
            strategy_id: "general".to_string(),
            network_strategies: BTreeMap::new(),
            auto_fix_on_start: true,
            onboarding_completed: false,
            stop_ai_unlocker_with_conflicts: true,
            profiles: ServiceProfiles::default(),
            apex: ApexOptions::default(),
            discord: DiscordOptions::default(),
            antigravity: AntigravityOptions::default(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServiceProfiles {
    pub discord: bool,
    pub apex: bool,
    pub youtube: bool,
    #[serde(default = "default_true")]
    pub telegram: bool,
    pub youtube_ws_mode: YoutubeWsMode,
    pub custom: bool,
}

impl Default for ServiceProfiles {
    fn default() -> Self {
        Self {
            discord: true,
            apex: true,
            youtube: true,
            telegram: true,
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
    #[default]
    UdpOnly,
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
            // UdpOnly + Apex match range avoids diverting TCP 1024-65535 (local proxies, Antigravity, apps).
            game_filter_mode: GameFilterMode::UdpOnly,
            tcp_ports: "1024-65535".to_string(),
            udp_ports: "37000-40000".to_string(),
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
    pub apex_game_running: bool,
    pub eac_paused: bool,
    pub network_fingerprint: String,
    pub last_autofix_summary: Option<String>,
    pub antigravity_active: bool,
    pub antigravity_route: Option<String>,
    pub antigravity_proxy_port: Option<u16>,
    #[serde(default)]
    pub conflicts_detected: Vec<String>,
    pub warnings: Vec<String>,
}

/// Live latency/jitter probe for a single service endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingSample {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ok: bool,
    pub rtt_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
    pub baseline_ms: Option<u32>,
    pub delta_ms: Option<i32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeTargetResult {
    pub service: String,
    pub target: String,
    pub ok: bool,
    pub rtt_ms: Option<u32>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StrategyTestResult {
    pub strategy_id: String,
    pub strategy_name: String,
    pub passed: usize,
    pub total: usize,
    pub discord_ok: bool,
    pub apex_ok: bool,
    pub youtube_ok: bool,
    pub avg_rtt_ms: Option<u32>,
    pub probes: Vec<ProbeTargetResult>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DiagnosticSeverity {
    Ok,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticItem {
    pub id: String,
    pub title: String,
    pub severity: DiagnosticSeverity,
    pub detail: String,
    pub fix_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticsReport {
    pub items: Vec<DiagnosticItem>,
    pub pings: Vec<PingSample>,
    pub network_fingerprint: String,
    pub vpn_detected: Option<String>,
    pub apex_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutofixReport {
    pub active_strategy_id: String,
    pub smoke_ok: bool,
    pub applied_fixes: Vec<String>,
    pub manual_hints: Vec<DiagnosticItem>,
    pub probes: Vec<ProbeTargetResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserListsSnapshot {
    pub domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub ipset: Vec<String>,
    pub exclude_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessEndpointInfo {
    pub pid: u32,
    pub process_name: String,
    pub remote_ips: Vec<String>,
}

/// Result of stopping conflicting third-party VPNs, DPI bypass tools, and optionally AI Unlocker.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictStopReport {
    pub stopped_services: Vec<String>,
    pub stopped_processes: Vec<String>,
    pub removed_external_nrpt: usize,
    pub reset_winhttp_proxy: bool,
    pub antigravity_restarted: bool,
    pub warnings: Vec<String>,
}

/// Structured GitHub release check result used for the in-app update banner and 1-click updater.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseStatus {
    pub current_version: String,
    pub latest_tag: String,
    pub update_available: bool,
    pub html_url: String,
    pub installer_url: Option<String>,
    pub checksums_url: Option<String>,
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
    PauseForEac,
    ResumeFromEac,
    RollbackAll,
    RunAutoTest,
    RunDiagnostics,
    MeasurePing,
    GetUserLists,
    SaveUserLists(UserListsSnapshot),
    ListProcessEndpoints,
    ClearDiscordCache,
    StopConflicts { include_ai_unlocker: bool },
    CheckUpdates,
    ApplyConfigUpdate,
}

/// JSON-RPC response envelope exchanged over `\\.\pipe\obhod-ipc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Message(String),
    Status(ServiceStatus),
    Settings(AppSettings),
    Strategies(Vec<StrategySummary>),
    Integrity(IntegrityReport),
    Autofix(AutofixReport),
    AutoTest(Vec<StrategyTestResult>),
    Diagnostics(DiagnosticsReport),
    Pings(Vec<PingSample>),
    UserLists(UserListsSnapshot),
    ProcessEndpoints(Vec<ProcessEndpointInfo>),
    ConflictsStopped(ConflictStopReport),
    ReleaseInfo(ReleaseStatus),
    Error { message: String },
}
