use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use obhod_ipc::{
    AppSettings, GameFilterMode, IpsetMode, StrategySummary, YoutubeWsMode,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{ensure_data_layout, write_atomic};
use crate::hosts::{parse_entries_text, HostEntry};
use crate::paths::ObhodPaths;

const DUMMY_DOMAIN: &str = "domain.example.abc";
const DUMMY_CIDR: &str = "203.0.113.113/32";

#[derive(Debug, Error)]
pub enum StrategyError {
    #[error("ошибка чтения файла конфигурации: {0}")]
    Io(#[from] io::Error),
    #[error("ошибка JSON в конфигурации стратегий/профилей: {0}")]
    Json(#[from] serde_json::Error),
    #[error("стратегия '{0}' не найдена в strategies.json")]
    StrategyNotFound(String),
    #[error("некорректный диапазон портов '{0}'")]
    InvalidPortRange(String),
    #[error("не выбран ни один активный профиль (Discord / Apex / YouTube / Telegram / Свои)")]
    NoActiveProfiles,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategiesCatalog {
    pub version: u32,
    pub strategies: Vec<StrategySpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategySpec {
    pub id: String,
    pub name: String,
    pub description: String,
    pub priority: u32,
    /// Optional global `--blob=...` definitions (e.g. `zero4:0x00000000`).
    #[serde(default)]
    pub blobs: Vec<String>,
    /// Actions for `Domain Quic` (UDP 443, payload=quic_initial).
    pub domain_quic: Vec<String>,
    /// Actions for `Discord Voice` (UDP 19294-19344,50000-50100, payload=discord_ip_discovery,stun).
    pub discord_voice: Vec<String>,
    /// Actions for `Discord Media` (TCP 2053..8443, discord.media, payload=tls_client_hello).
    pub discord_media: Vec<String>,
    /// Actions for `Youtube` (TCP 443, list-google, payload=tls_client_hello).
    pub youtube: Vec<String>,
    /// Payload-action blocks for `Domain TLS` (TCP 80,443).
    pub domain_tls: Vec<PayloadActions>,
    /// Actions for `IP Quic` (UDP 443, ipset, payload=quic_initial).
    pub ip_quic: Vec<String>,
    /// Payload-action blocks for `IP TLS` (TCP 80,443,8443, ipset).
    pub ip_tls: Vec<PayloadActions>,
    /// GameFilter TCP rule configuration (handshake-only `--out-range`).
    pub game_tcp: GameRuleSpec,
    /// GameFilter UDP rule configuration (handshake-only `--out-range`).
    pub game_udp: GameRuleSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayloadActions {
    pub payload: String,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameRuleSpec {
    /// Strict packet cutoff so ongoing gameplay stream stays untouched (+0 ms ping).
    pub out_range: String,
    pub blocks: Vec<PayloadActions>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ServiceProfileSpec {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
    pub domain_list_files: Vec<String>,
    pub ipset_cidrs: Vec<String>,
    pub ipset_list_files: Vec<String>,
    pub hosts_files: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub exclude_ips: Vec<String>,
}

/// Fully compiled process launch specification for `winws2.exe`.
#[derive(Debug, Clone)]
pub struct WinwsCommandSpec {
    pub strategy_id: String,
    pub strategy_name: String,
    pub exe_path: PathBuf,
    pub working_dir: PathBuf,
    pub env: HashMap<String, String>,
    pub args: Vec<String>,
    pub hosts_entries: Vec<HostEntry>,
    pub summary: CompiledRuntimeSummary,
}

#[derive(Debug, Clone)]
pub struct CompiledRuntimeSummary {
    pub domain_count: usize,
    pub google_domain_count: usize,
    pub ipset_cidr_count: usize,
    pub exclude_domain_count: usize,
    pub exclude_ip_count: usize,
    pub hosts_entry_count: usize,
    pub game_filter_active: bool,
    pub youtube_ws_active: bool,
}

pub fn load_strategies_catalog(paths: &ObhodPaths) -> Result<StrategiesCatalog, StrategyError> {
    let raw = fs::read_to_string(paths.strategies_path())?;
    let mut catalog: StrategiesCatalog = serde_json::from_str(&raw)?;
    catalog.strategies.sort_by_key(|s| s.priority);
    Ok(catalog)
}

pub fn list_strategy_summaries(paths: &ObhodPaths) -> Result<Vec<StrategySummary>, StrategyError> {
    let catalog = load_strategies_catalog(paths)?;
    Ok(catalog
        .strategies
        .into_iter()
        .map(|s| StrategySummary {
            id: s.id,
            name: s.name,
            description: s.description,
            priority: s.priority,
        })
        .collect())
}

pub fn load_profile(paths: &ObhodPaths, name: &str) -> Result<ServiceProfileSpec, StrategyError> {
    let p = paths.profiles_dir().join(format!("{name}.json"));
    let raw = fs::read_to_string(p)?;
    Ok(serde_json::from_str(&raw)?)
}

/// Validates a zapret port specification like `1024-65535` or `37000-40000,45000`.
pub fn validate_port_spec(spec: &str) -> Result<String, StrategyError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(StrategyError::InvalidPortRange(spec.to_string()));
    }
    for part in trimmed.split(',') {
        let seg = part.trim();
        if seg.is_empty() {
            return Err(StrategyError::InvalidPortRange(spec.to_string()));
        }
        if let Some((a, b)) = seg.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| StrategyError::InvalidPortRange(spec.to_string()))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| StrategyError::InvalidPortRange(spec.to_string()))?;
            if start == 0 || start > end {
                return Err(StrategyError::InvalidPortRange(spec.to_string()));
            }
        } else {
            let p: u16 = seg
                .parse()
                .map_err(|_| StrategyError::InvalidPortRange(spec.to_string()))?;
            if p == 0 {
                return Err(StrategyError::InvalidPortRange(spec.to_string()));
            }
        }
    }
    Ok(trimmed.to_string())
}

/// Compiles settings + strategy + enabled profiles into runtime lists and `winws2.exe` argv.
pub fn compile_winws_command(
    paths: &ObhodPaths,
    settings: &AppSettings,
    strategy_override: Option<&str>,
) -> Result<WinwsCommandSpec, StrategyError> {
    ensure_data_layout(paths)?;

    let p = &settings.profiles;
    if !p.discord && !p.apex && !p.youtube && !p.telegram && !p.custom {
        return Err(StrategyError::NoActiveProfiles);
    }

    let catalog = load_strategies_catalog(paths)?;
    let chosen_id = strategy_override.unwrap_or(settings.strategy_id.as_str());
    let strategy = catalog
        .strategies
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(chosen_id))
        .ok_or_else(|| StrategyError::StrategyNotFound(chosen_id.to_string()))?;

    let mut active_domains = BTreeSet::new();
    let mut active_google = BTreeSet::new();
    let mut active_ipset = BTreeSet::new();
    let mut active_telegram_ipset = BTreeSet::new();
    let mut exclude_domains = BTreeSet::new();
    let mut exclude_ips = BTreeSet::new();
    let mut hosts_entries = Vec::new();

    // Base exclusions (always active: LAN/private subnets + Russian services & Steam downloads)
    read_lines_into(&paths.base_lists_dir().join("list-exclude.txt"), &mut exclude_domains)?;
    read_lines_into(&paths.base_lists_dir().join("ipset-exclude.txt"), &mut exclude_ips)?;
    read_lines_into(&paths.user_exclude_domains_path(), &mut exclude_domains)?;
    read_lines_into(&paths.user_exclude_ips_path(), &mut exclude_ips)?;

    // Hardcoded safety exclusions: never let winws2 DPI-desync Antigravity, Smart-DNS, or TUN/Fake-IP subnets
    for d in [
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "aicode.googleapis.com",
        "antigravity.google",
        "dns.dns-ai.ru",
        "dns.malw.link",
        "eu.geohide.ru",
        "accounts.google.com",
        "oauth2.googleapis.com",
    ] {
        exclude_domains.insert(d.to_string());
    }
    for cidr in [
        "198.18.0.0/15",
        "26.26.26.0/24",
        "46.29.165.153/32",
        "45.15.184.29/32",
        "31.58.216.201/32",
        "147.45.157.50/32",
        "31.31.207.68/32",
    ] {
        exclude_ips.insert(cidr.to_string());
    }

    if p.discord {
        let prof = load_profile(paths, "discord")?;
        merge_profile_into(
            paths,
            &prof,
            &mut active_domains,
            &mut active_ipset,
            &mut exclude_domains,
            &mut exclude_ips,
            if settings.discord.manage_hosts {
                Some(&mut hosts_entries)
            } else {
                None
            },
        )?;
    }

    if p.apex {
        let prof = load_profile(paths, "apex")?;
        merge_profile_into(
            paths,
            &prof,
            &mut active_domains,
            &mut active_ipset,
            &mut exclude_domains,
            &mut exclude_ips,
            None,
        )?;
    }

    if p.youtube {
        let prof = load_profile(paths, "youtube")?;
        merge_profile_into(
            paths,
            &prof,
            &mut active_google,
            &mut active_ipset,
            &mut exclude_domains,
            &mut exclude_ips,
            None,
        )?;
    }

    if p.telegram {
        let prof = load_profile(paths, "telegram")?;
        merge_profile_into(
            paths,
            &prof,
            &mut active_domains,
            &mut active_telegram_ipset,
            &mut exclude_domains,
            &mut exclude_ips,
            None,
        )?;
    }

    if p.custom {
        read_lines_into(&paths.user_domains_path(), &mut active_domains)?;
        read_lines_into(&paths.user_ipset_path(), &mut active_ipset)?;
    }

    // Write materialized runtime lists
    let runtime_dir = paths.runtime_dir();
    let active_domains_path = runtime_dir.join("active-domains.txt");
    let active_google_path = runtime_dir.join("active-google.txt");
    let active_ipset_path = runtime_dir.join("active-ipset.txt");
    let active_telegram_ipset_path = runtime_dir.join("active-telegram-ipset.txt");
    let active_exclude_domains_path = runtime_dir.join("active-exclude-domains.txt");
    let active_exclude_ips_path = runtime_dir.join("active-exclude-ips.txt");

    let domain_count = write_non_empty_set(&active_domains_path, &active_domains, DUMMY_DOMAIN)?;
    let google_domain_count = write_non_empty_set(&active_google_path, &active_google, DUMMY_DOMAIN)?;
    let telegram_ipset_count =
        write_non_empty_set(&active_telegram_ipset_path, &active_telegram_ipset, DUMMY_CIDR)?;
    let exclude_domain_count =
        write_non_empty_set(&active_exclude_domains_path, &exclude_domains, DUMMY_DOMAIN)?;
    let exclude_ip_count =
        write_non_empty_set(&active_exclude_ips_path, &exclude_ips, DUMMY_CIDR)?;

    // Determine effective IPSet content according to Apex/Custom + IpsetMode
    let ipset_enabled_by_profile = p.apex || p.custom;
    let effective_ipset_mode = if ipset_enabled_by_profile {
        settings.apex.ipset_mode
    } else {
        IpsetMode::None
    };

    let ipset_cidr_count = match effective_ipset_mode {
        IpsetMode::None => {
            write_atomic(&active_ipset_path, format!("{DUMMY_CIDR}\r\n").as_bytes())?;
            0
        }
        IpsetMode::Loaded => {
            write_non_empty_set(&active_ipset_path, &active_ipset, DUMMY_CIDR)?
        }
        IpsetMode::Any => {
            // Empty ipset file tells zapret2 to match any non-excluded IP
            write_atomic(&active_ipset_path, b"")?;
            0
        }
    };

    // Determine GameFilter ports
    let game_tcp_range = if p.apex
        && matches!(
            settings.apex.game_filter_mode,
            GameFilterMode::All | GameFilterMode::TcpOnly
        )
        && effective_ipset_mode != IpsetMode::None
    {
        Some(validate_port_spec(&settings.apex.tcp_ports)?)
    } else {
        None
    };

    let game_udp_range = if p.apex
        && matches!(
            settings.apex.game_filter_mode,
            GameFilterMode::All | GameFilterMode::UdpOnly
        )
        && effective_ipset_mode != IpsetMode::None
    {
        Some(validate_port_spec(&settings.apex.udp_ports)?)
    } else {
        None
    };

    let game_filter_active = game_tcp_range.is_some() || game_udp_range.is_some();

    // Build WinDivert top-level port filters strictly for enabled features
    let mut tcp_ports = vec!["80".to_string(), "443".to_string()];
    if p.discord {
        tcp_ports.extend(
            ["2053", "2083", "2087", "2096", "8443"]
                .into_iter()
                .map(String::from),
        );
    } else if effective_ipset_mode != IpsetMode::None || (p.telegram && telegram_ipset_count > 0) {
        tcp_ports.push("8443".to_string());
    }
    if p.telegram && telegram_ipset_count > 0 {
        tcp_ports.push("5222".to_string());
    }
    if let Some(ref r) = game_tcp_range {
        tcp_ports.push(r.clone());
    }

    let mut udp_ports = vec!["443".to_string()];
    if p.discord && settings.discord.voice_udp_bypass {
        udp_ports.push("19294-19344".to_string());
        udp_ports.push("50000-50100".to_string());
    }
    if p.telegram && telegram_ipset_count > 0 {
        udp_ports.push("596-599".to_string());
        udp_ports.push("1400".to_string());
    }
    if let Some(ref r) = game_udp_range {
        udp_ports.push(r.clone());
    }

    let lua_dir = paths.zapret_lua_dir();
    let youtube_ws_active = p.youtube && p.youtube_ws_mode != YoutubeWsMode::Disabled;

    let mut args: Vec<String> = Vec::with_capacity(128);
    args.push(format!("--wf-tcp-out={}", tcp_ports.join(",")));
    args.push(format!("--wf-udp-out={}", udp_ports.join(",")));

    if youtube_ws_active {
        args.push("--wf-tcp-empty=1".to_string());
        args.push("--ipcache-hostname=1".to_string());
        args.push(format!(
            "--lua-init=@{}",
            lua_dir.join("wssize-compensate.lua").display()
        ));
        args.push(format!(
            "--lua-init=@{}",
            lua_dir.join("wssize-retry.lua").display()
        ));
        if p.youtube_ws_mode == YoutubeWsMode::WsFake {
            args.push("--blob=gz:0x00000000".to_string());
        }
    }

    for blob in &strategy.blobs {
        args.push(format!("--blob={blob}"));
    }

    args.push(format!("--lua-init=@{}", lua_dir.join("blobs.lua").display()));
    args.push(format!(
        "--lua-init=@{}",
        lua_dir.join("zapret-lib.lua").display()
    ));
    args.push(format!(
        "--lua-init=@{}",
        lua_dir.join("zapret-antidpi.lua").display()
    ));

    // Build rule sections joined by `--new`
    let mut sections: Vec<Vec<String>> = Vec::new();

    // Template i: IP exclusions
    sections.push(vec![
        "--template=i".to_string(),
        format!("--ipset-exclude={}", active_exclude_ips_path.display()),
    ]);

    // Template h: domain exclusions + import i
    sections.push(vec![
        "--template=h".to_string(),
        format!(
            "--hostlist-exclude={}",
            active_exclude_domains_path.display()
        ),
        "--import=i".to_string(),
    ]);

    // Optional YouTube WS rule (Flowseal 2.0.0 / zapret2 compatible)
    if youtube_ws_active {
        let mut s = vec![
            "--name=GooglevideoWS".to_string(),
            "--filter-tcp=443".to_string(),
            "--hostlist-domains=googlevideo.com".to_string(),
            "--payload=all".to_string(),
            "--in-range=-s1".to_string(),
            "--lua-desync=wssize_first_retry".to_string(),
            "--lua-desync=wssize_compensate".to_string(),
            "--in-range=x".to_string(),
            "--lua-desync=wssize:wsize=1:scale=1".to_string(),
            "--payload=tls_client_hello".to_string(),
        ];
        match p.youtube_ws_mode {
            YoutubeWsMode::WsDisorder => {
                s.push("--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero".to_string());
            }
            YoutubeWsMode::WsDisorder2 => {
                s.push(
                    "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero"
                        .to_string(),
                );
            }
            YoutubeWsMode::WsFake => {
                s.push("--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5".to_string());
                s.push("--lua-desync=multidisorder:pos=1,midsld:ip_id=zero".to_string());
            }
            YoutubeWsMode::Disabled => {}
        }
        sections.push(s);
    }

    // Domain QUIC (Discord / Apex auth / Custom)
    if domain_count > 0 {
        let mut s = vec![
            "--name=Domain Quic".to_string(),
            "--filter-udp=443".to_string(),
            format!("--hostlist={}", active_domains_path.display()),
            "--import=h".to_string(),
            "--payload=quic_initial".to_string(),
        ];
        push_desync(&mut s, &strategy.domain_quic);
        sections.push(s);
    }

    // Discord Voice UDP
    if p.discord && settings.discord.voice_udp_bypass {
        let mut s = vec![
            "--name=Discord Voice".to_string(),
            "--filter-udp=19294-19344,50000-50100".to_string(),
            "--filter-l7=discord,stun".to_string(),
            "--payload=discord_ip_discovery,stun".to_string(),
        ];
        push_desync(&mut s, &strategy.discord_voice);
        sections.push(s);
    }

    // Discord Media TCP
    if p.discord {
        let mut s = vec![
            "--name=Discord Media".to_string(),
            "--filter-tcp=2053,2083,2087,2096,8443".to_string(),
            "--hostlist-domains=discord.media".to_string(),
            "--payload=tls_client_hello".to_string(),
        ];
        push_desync(&mut s, &strategy.discord_media);
        sections.push(s);
    }

    // YouTube TLS
    if p.youtube && google_domain_count > 0 {
        let mut s = vec![
            "--name=Youtube".to_string(),
            "--filter-tcp=443".to_string(),
            format!("--hostlist={}", active_google_path.display()),
            "--payload=tls_client_hello".to_string(),
        ];
        push_desync(&mut s, &strategy.youtube);
        sections.push(s);
    }

    // Domain TLS
    if domain_count > 0 {
        let mut s = vec![
            "--name=Domain TLS".to_string(),
            "--filter-tcp=80,443".to_string(),
            format!("--hostlist={}", active_domains_path.display()),
            "--import=h".to_string(),
        ];
        push_payload_blocks(&mut s, &strategy.domain_tls);
        sections.push(s);
    }

    // Telegram Data-Center direct MTProto/Fake-TLS & Voice STUN (handshake-only `--out-range=-d10`
    // strictly scoped to Telegram's official AS62041/AS62014 subnets — +0 ms game ping impact)
    if p.telegram && telegram_ipset_count > 0 {
        let mut s_tg_quic = vec![
            "--name=Telegram Quic".to_string(),
            "--filter-udp=443".to_string(),
            format!("--ipset={}", active_telegram_ipset_path.display()),
            "--import=i".to_string(),
            "--payload=quic_initial".to_string(),
        ];
        push_desync(&mut s_tg_quic, &strategy.ip_quic);
        sections.push(s_tg_quic);

        let mut s_tg_calls = vec![
            "--name=Telegram Calls".to_string(),
            "--filter-udp=596-599,1400".to_string(),
            format!("--ipset={}", active_telegram_ipset_path.display()),
            "--import=i".to_string(),
            "--payload=stun".to_string(),
        ];
        push_desync(&mut s_tg_calls, &strategy.discord_voice);
        sections.push(s_tg_calls);

        let mut s_tg_tls = vec![
            "--name=Telegram DC TLS".to_string(),
            "--filter-tcp=80,443,5222,8443".to_string(),
            format!("--ipset={}", active_telegram_ipset_path.display()),
            "--import=i".to_string(),
            "--out-range=-d10".to_string(),
        ];
        push_payload_blocks(&mut s_tg_tls, &strategy.ip_tls);
        sections.push(s_tg_tls);
    }

    // IP QUIC & IP TLS (Apex / Cloudflare / AWS / Custom IPSet)
    if effective_ipset_mode != IpsetMode::None {
        let mut s_quic = vec![
            "--name=IP Quic".to_string(),
            "--filter-udp=443".to_string(),
            format!("--ipset={}", active_ipset_path.display()),
            "--import=h".to_string(),
            "--payload=quic_initial".to_string(),
        ];
        push_desync(&mut s_quic, &strategy.ip_quic);
        sections.push(s_quic);

        let mut s_tls = vec![
            "--name=IP TLS".to_string(),
            "--filter-tcp=80,443,8443".to_string(),
            format!("--ipset={}", active_ipset_path.display()),
            "--import=h".to_string(),
        ];
        push_payload_blocks(&mut s_tls, &strategy.ip_tls);
        sections.push(s_tls);
    }

    // GameFilter TCP (handshake-only `--out-range` for zero ping impact)
    if let Some(ref tcp_range) = game_tcp_range {
        let mut s = vec![
            "--name=GameFilter TCP".to_string(),
            format!("--filter-tcp={tcp_range}"),
            format!("--ipset={}", active_ipset_path.display()),
            "--import=i".to_string(),
            format!("--out-range={}", strategy.game_tcp.out_range),
        ];
        push_payload_blocks(&mut s, &strategy.game_tcp.blocks);
        sections.push(s);
    }

    // GameFilter UDP (handshake-only `--out-range` for zero ping impact)
    if let Some(ref udp_range) = game_udp_range {
        let mut s = vec![
            "--name=GameFilter UDP".to_string(),
            format!("--filter-udp={udp_range}"),
            format!("--ipset={}", active_ipset_path.display()),
            "--import=i".to_string(),
            format!("--out-range={}", strategy.game_udp.out_range),
        ];
        push_payload_blocks(&mut s, &strategy.game_udp.blocks);
        sections.push(s);
    }

    // Flatten sections with `--new` between them (never trailing `--new`)
    for (idx, sec) in sections.into_iter().enumerate() {
        if idx > 0 {
            args.push("--new".to_string());
        }
        args.extend(sec);
    }

    let bin_dir = paths.zapret_bin_dir();
    let mut env = HashMap::new();
    env.insert("EXEDIR".to_string(), bin_dir.display().to_string());

    Ok(WinwsCommandSpec {
        strategy_id: strategy.id.clone(),
        strategy_name: strategy.name.clone(),
        exe_path: paths.winws_exe_path(),
        working_dir: bin_dir,
        env,
        args,
        summary: CompiledRuntimeSummary {
            domain_count,
            google_domain_count,
            ipset_cidr_count,
            exclude_domain_count,
            exclude_ip_count,
            hosts_entry_count: hosts_entries.len(),
            game_filter_active,
            youtube_ws_active,
        },
        hosts_entries,
    })
}

fn push_desync(out: &mut Vec<String>, actions: &[String]) {
    for a in actions {
        out.push(format!("--lua-desync={a}"));
    }
}

fn push_payload_blocks(out: &mut Vec<String>, blocks: &[PayloadActions]) {
    for b in blocks {
        out.push(format!("--payload={}", b.payload));
        push_desync(out, &b.actions);
    }
}

fn merge_profile_into(
    paths: &ObhodPaths,
    prof: &ServiceProfileSpec,
    domains: &mut BTreeSet<String>,
    ipset: &mut BTreeSet<String>,
    exclude_domains: &mut BTreeSet<String>,
    exclude_ips: &mut BTreeSet<String>,
    mut hosts_out: Option<&mut Vec<HostEntry>>,
) -> io::Result<()> {
    for d in &prof.domains {
        insert_clean_line(d, domains);
    }
    for f in &prof.domain_list_files {
        read_lines_into(&paths.base_lists_dir().join(f), domains)?;
    }
    for c in &prof.ipset_cidrs {
        insert_clean_line(c, ipset);
    }
    for f in &prof.ipset_list_files {
        read_lines_into(&paths.base_lists_dir().join(f), ipset)?;
    }
    for d in &prof.exclude_domains {
        insert_clean_line(d, exclude_domains);
    }
    for c in &prof.exclude_ips {
        insert_clean_line(c, exclude_ips);
    }
    if let Some(ref mut out) = hosts_out {
        for f in &prof.hosts_files {
            let p = paths.base_lists_dir().join(f);
            if p.is_file() {
                let raw = fs::read_to_string(&p)?;
                for entry in parse_entries_text(&raw) {
                    if !out.contains(&entry) {
                        out.push(entry);
                    }
                }
            }
        }
    }
    Ok(())
}

fn read_lines_into(path: &Path, set: &mut BTreeSet<String>) -> io::Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let content = fs::read_to_string(path)?;
    for line in content.lines() {
        insert_clean_line(line, set);
    }
    Ok(())
}

fn insert_clean_line(raw: &str, set: &mut BTreeSet<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed == DUMMY_DOMAIN
        || trimmed == DUMMY_CIDR
    {
        return;
    }
    set.insert(trimmed.to_string());
}

fn write_non_empty_set(
    path: &Path,
    set: &BTreeSet<String>,
    fallback: &str,
) -> io::Result<usize> {
    let count = set.len();
    let mut buf = String::new();
    if set.is_empty() {
        buf.push_str(fallback);
        buf.push_str("\r\n");
    } else {
        for item in set {
            buf.push_str(item);
            buf.push_str("\r\n");
        }
    }
    write_atomic(path, buf.as_bytes())?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn validates_port_ranges() {
        assert!(validate_port_spec("1024-65535").is_ok());
        assert!(validate_port_spec("37000-40000,45000").is_ok());
        assert!(validate_port_spec("0-100").is_err());
        assert!(validate_port_spec("5000-1000").is_err());
        assert!(validate_port_spec("1024-65535; calc.exe").is_err());
        assert!(validate_port_spec("").is_err());
    }

    #[test]
    fn compiles_all_bundled_strategies_and_respects_profile_toggles() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let bundle_dir = manifest_dir.parent().unwrap().parent().unwrap().join("bundle");
        if !bundle_dir.join("configs").join("strategies.json").is_file() {
            return;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!("obhod_strat_test_{nanos}"));
        let paths = ObhodPaths {
            bundle_dir,
            data_dir: data_dir.clone(),
        };

        let settings = AppSettings::default();
        let catalog = load_strategies_catalog(&paths).unwrap();
        assert!(catalog.strategies.len() >= 6);

        for st in &catalog.strategies {
            let spec = compile_winws_command(&paths, &settings, Some(&st.id)).unwrap();
            assert_ne!(spec.args.last().map(String::as_str), Some("--new"));
            assert!(spec.args.iter().any(|a| a == "--name=Discord Voice"));
            assert!(spec.args.iter().any(|a| a == "--name=GameFilter UDP"));
            assert!(spec.args.iter().any(|a| a.starts_with("--out-range=-n")));
            assert!(spec.summary.ipset_cidr_count > 10_000);
            assert!(spec.summary.hosts_entry_count > 0);
        }

        // Disable Apex -> GameFilter and high UDP/TCP ports disappear completely
        let mut no_apex = AppSettings::default();
        no_apex.profiles.apex = false;
        no_apex.profiles.custom = false;
        let spec_no_apex = compile_winws_command(&paths, &no_apex, Some("general")).unwrap();
        assert!(!spec_no_apex.summary.game_filter_active);
        assert!(!spec_no_apex.args.iter().any(|a| a == "--name=GameFilter UDP"));
        assert!(!spec_no_apex.args[0].contains("1024-65535"));
        assert!(!spec_no_apex.args[1].contains("37000-40000"));

        // Verify Antigravity domains, backup DoH hosts, and TUN/Fake-IP subnets are always excluded from winws2
        let excl_domains = fs::read_to_string(paths.runtime_dir().join("active-exclude-domains.txt")).unwrap();
        assert!(excl_domains.contains("cloudcode-pa.googleapis.com"));
        assert!(excl_domains.contains("dns.dns-ai.ru"));
        assert!(excl_domains.contains("dns.malw.link"));
        assert!(excl_domains.contains("eu.geohide.ru"));
        let excl_ips = fs::read_to_string(paths.runtime_dir().join("active-exclude-ips.txt")).unwrap();
        assert!(excl_ips.contains("198.18.0.0/15"));
        assert!(excl_ips.contains("31.58.216.201/32"));

        // Verify Telegram profile rules exist by default and disappear cleanly when disabled
        assert!(spec_no_apex.args.iter().any(|a| a == "--name=Telegram DC TLS"));
        assert!(spec_no_apex.args.iter().any(|a| a == "--name=Telegram Calls"));
        let tg_ipset = fs::read_to_string(paths.runtime_dir().join("active-telegram-ipset.txt")).unwrap();
        assert!(tg_ipset.contains("149.154.160.0/20"));
        assert!(tg_ipset.contains("91.108.4.0/22"));

        let mut no_tg = AppSettings::default();
        no_tg.profiles.telegram = false;
        let spec_no_tg = compile_winws_command(&paths, &no_tg, Some("general")).unwrap();
        assert!(!spec_no_tg.args.iter().any(|a| a == "--name=Telegram DC TLS"));
        assert!(!spec_no_tg.args.iter().any(|a| a == "--name=Telegram Calls"));
        assert!(!spec_no_tg.args[0].contains("5222"));

        // Disable Discord -> Discord Voice & hosts entries disappear
        let mut no_discord = AppSettings::default();
        no_discord.profiles.discord = false;
        let spec_no_discord = compile_winws_command(&paths, &no_discord, Some("general")).unwrap();
        assert!(!spec_no_discord.args.iter().any(|a| a == "--name=Discord Voice"));
        assert_eq!(spec_no_discord.summary.hosts_entry_count, 0);

        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn every_lua_desync_function_and_blob_exists_in_bundled_zapret_lua() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let bundle_dir = manifest_dir.parent().unwrap().parent().unwrap().join("bundle");
        if !bundle_dir.join("configs").join("strategies.json").is_file() {
            return;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!("obhod_lua_verify_{nanos}"));
        let paths = ObhodPaths {
            bundle_dir: bundle_dir.clone(),
            data_dir: data_dir.clone(),
        };

        // Parse all blob names declared in `blobs.lua`
        let blobs_lua = fs::read_to_string(paths.zapret_lua_dir().join("blobs.lua")).unwrap();
        let mut base_blobs: BTreeSet<String> = [
            "fake_default_tls",
            "fake_default_http",
            "fake_default_quic",
            "fake_default_dns",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        for line in blobs_lua.lines() {
            let trimmed = line.trim();
            if let Some((lhs, rhs)) = trimmed.split_once('=') {
                if rhs.contains(".bin") {
                    let key = lhs.trim();
                    if !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        base_blobs.insert(key.to_string());
                    }
                }
            }
        }

        let catalog = load_strategies_catalog(&paths).unwrap();
        let ws_modes = [
            YoutubeWsMode::Disabled,
            YoutubeWsMode::WsDisorder,
            YoutubeWsMode::WsDisorder2,
            YoutubeWsMode::WsFake,
        ];

        for st in &catalog.strategies {
            for &ws_mode in &ws_modes {
                let mut settings = AppSettings::default();
                settings.profiles.youtube_ws_mode = ws_mode;
                let spec = compile_winws_command(&paths, &settings, Some(&st.id)).unwrap();

                // Collect every global Lua function from ONLY the `--lua-init=@...` files loaded by this command
                let mut loaded_funcs = BTreeSet::new();
                let mut loaded_blobs = base_blobs.clone();
                for arg in &spec.args {
                    if let Some(lua_path) = arg.strip_prefix("--lua-init=@") {
                        let content = fs::read_to_string(lua_path).unwrap_or_else(|e| {
                            panic!("missing lua file {lua_path} for strategy {}: {e}", st.id)
                        });
                        for line in content.lines() {
                            if let Some(rest) = line.trim_start().strip_prefix("function ") {
                                if let Some((fname, _)) = rest.split_once('(') {
                                    loaded_funcs.insert(fname.trim().to_string());
                                }
                            }
                        }
                    } else if let Some(blob_def) = arg.strip_prefix("--blob=") {
                        if let Some((bname, _)) = blob_def.split_once(':') {
                            loaded_blobs.insert(bname.trim().to_string());
                        }
                    }
                }

                // Verify every `--lua-desync=` function and blob reference
                for arg in &spec.args {
                    if let Some(expr) = arg.strip_prefix("--lua-desync=") {
                        let mut parts = expr.split(':');
                        let fn_name = parts.next().unwrap();
                        assert!(
                            loaded_funcs.contains(fn_name),
                            "strategy '{}' (ws={ws_mode:?}) references missing Lua desync function '{fn_name}'",
                            st.id
                        );
                        for kv in parts {
                            for prefix in ["blob=", "seqovl_pattern=", "pattern="] {
                                if let Some(bname) = kv.strip_prefix(prefix) {
                                    assert!(
                                        loaded_blobs.contains(bname),
                                        "strategy '{}' (ws={ws_mode:?}) references unknown blob '{bname}' in '{arg}'",
                                        st.id
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        let _ = fs::remove_dir_all(&data_dir);
    }
}
