use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpForwardTable, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Summary of the machine's current IPv4 routing environment.
#[derive(Debug, Clone)]
pub struct NetworkContext {
    /// Interface index of the lowest-metric IPv4 default route.
    pub default_if_index: Option<u32>,
    /// Interface index of the preferred physical ISP interface (used for `IP_UNICAST_IF`).
    pub physical_if_index: Option<u32>,
    /// Default gateway IPv4 address.
    pub default_gateway: Option<Ipv4Addr>,
    /// Detected VPN product/adapter label if a tunnel appears to hold the default route.
    pub vpn_detected: Option<String>,
    /// Privacy-safe 12-char hex fingerprint of the current network.
    pub fingerprint: String,
}

#[derive(Debug, Clone)]
struct DefaultRouteRow {
    if_index: u32,
    next_hop: Ipv4Addr,
    metric: u32,
}

/// Inspects Windows IPv4 default routes and computes a stable network fingerprint.
pub fn current_network_context() -> NetworkContext {
    let mut routes = list_default_ipv4_routes();
    routes.sort_by_key(|r| r.metric);

    let default_row = routes.first().cloned();
    let default_if_index = default_row.as_ref().map(|r| r.if_index);
    let default_gateway = default_row.as_ref().map(|r| r.next_hop);

    // Detect VPN via adapter names, split-default routes (0.0.0.0/1 + 128.0.0.0/1), or VPN tunnel processes.
    let split_tunnel_active = has_split_default_vpn_route();
    let vpn_detected = detect_vpn_adapter_name()
        .or_else(detect_vpn_process_name)
        .or_else(|| {
            if split_tunnel_active {
                Some("VPN-туннель (перехват 0.0.0.0/1 + 128.0.0.0/1)".to_string())
            } else {
                None
            }
        });

    // If a VPN holds the lowest-metric default route, prefer the next physical default route for ISP socket pinning.
    let physical_if_index = if vpn_detected.is_some() && routes.len() > 1 {
        routes
            .iter()
            .skip(1)
            .find(|r| !is_tunnel_gateway(r.next_hop))
            .map(|r| r.if_index)
            .or(default_if_index)
    } else {
        default_if_index
    };

    let fingerprint = compute_fingerprint(default_gateway, physical_if_index);

    NetworkContext {
        default_if_index,
        physical_if_index,
        default_gateway,
        vpn_detected,
        fingerprint,
    }
}

fn is_tunnel_gateway(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0 on-link TUN route or CGNAT/WireGuard typical tunnel gateways
    ip.is_unspecified() || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn compute_fingerprint(gw: Option<Ipv4Addr>, if_idx: Option<u32>) -> String {
    let mut hasher = Sha256::new();
    match gw {
        Some(ip) => hasher.update(ip.octets()),
        None => hasher.update(b"no-gw"),
    }
    hasher.update(if_idx.unwrap_or(0).to_le_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..12].to_string()
}

fn list_default_ipv4_routes() -> Vec<DefaultRouteRow> {
    let mut out = Vec::new();
    unsafe {
        let mut size: u32 = 0;
        let first = GetIpForwardTable(ptr::null_mut(), &mut size, 1);
        if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
            return out;
        }
        if size == 0 {
            return out;
        }

        let mut buf = vec![0u8; size as usize];
        let table_ptr = buf.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>();
        if GetIpForwardTable(table_ptr, &mut size, 1) != 0 {
            return out;
        }

        let count = (*table_ptr).dwNumEntries as usize;
        let rows_ptr = (*table_ptr).table.as_ptr();
        for i in 0..count {
            let row: MIB_IPFORWARDROW = *rows_ptr.add(i);
            // Default route: dest == 0.0.0.0 && mask == 0.0.0.0
            if row.dwForwardDest == 0 && row.dwForwardMask == 0 {
                let next_hop = Ipv4Addr::from(u32::from_be(row.dwForwardNextHop));
                out.push(DefaultRouteRow {
                    if_index: row.dwForwardIfIndex,
                    next_hop,
                    metric: row.dwForwardMetric1,
                });
            }
        }
    }
    out
}

fn has_split_default_vpn_route() -> bool {
    let mut has_low_half = false;
    let mut has_high_half = false;
    unsafe {
        let mut size: u32 = 0;
        let first = GetIpForwardTable(ptr::null_mut(), &mut size, 1);
        if (first != ERROR_INSUFFICIENT_BUFFER && first != 0) || size == 0 {
            return false;
        }
        let mut buf = vec![0u8; size as usize];
        let table_ptr = buf.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>();
        if GetIpForwardTable(table_ptr, &mut size, 1) != 0 {
            return false;
        }
        let count = (*table_ptr).dwNumEntries as usize;
        let rows_ptr = (*table_ptr).table.as_ptr();
        for i in 0..count {
            let row: MIB_IPFORWARDROW = *rows_ptr.add(i);
            let dest = Ipv4Addr::from(u32::from_be(row.dwForwardDest));
            let mask = Ipv4Addr::from(u32::from_be(row.dwForwardMask));
            if mask == Ipv4Addr::new(128, 0, 0, 0) {
                if dest == Ipv4Addr::new(0, 0, 0, 0) {
                    has_low_half = true;
                } else if dest == Ipv4Addr::new(128, 0, 0, 0) {
                    has_high_half = true;
                }
            }
        }
    }
    has_low_half && has_high_half
}

fn detect_vpn_process_name() -> Option<String> {
    let vpn_procs = [
        ("redflagvpnservice.exe", "Redflag VPN"),
        ("hev-socks5-tunnel.exe", "TUN VPN (hev-socks5-tunnel)"),
        ("xray.exe", "Xray / VLESS VPN"),
        ("sing-box.exe", "Sing-box VPN"),
        ("hiddify.exe", "Hiddify VPN"),
        ("amneziavpn.exe", "AmneziaVPN"),
        ("clash-verge.exe", "Clash Verge VPN"),
        ("mihomo.exe", "Mihomo / Clash VPN"),
        ("nekoray.exe", "NekoRay VPN"),
    ];
    let running = crate::diagnostics::enumerate_processes();
    for (_, name) in running {
        let lower = name.to_ascii_lowercase();
        for &(exe, label) in &vpn_procs {
            if lower == exe {
                return Some(label.to_string());
            }
        }
    }
    None
}

fn detect_vpn_adapter_name() -> Option<String> {
    let out = Command::new("ipconfig")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let known_vpn_markers = [
        ("redflag", "Redflag VPN"),
        ("wintun", "Wintun / WireGuard / Sing-box"),
        ("wireguard", "WireGuard"),
        ("amnezia", "AmneziaVPN"),
        ("happ", "HAPP"),
        ("tap-windows", "OpenVPN TAP"),
        ("openvpn", "OpenVPN"),
        ("cloudflarewarp", "Cloudflare WARP"),
        ("warp", "Cloudflare WARP"),
        ("tailscale", "Tailscale"),
        ("outline", "Outline VPN"),
        ("v2ray", "V2Ray / Xray TUN"),
        ("xray", "Xray VPN"),
        ("sing-box", "Sing-box TUN"),
        ("singbox", "Sing-box TUN"),
        ("hiddify", "Hiddify VPN"),
        ("clash", "Clash VPN"),
        ("mihomo", "Mihomo VPN"),
        ("nekoray", "NekoRay / Sing-box"),
        ("-tun-", "VPN TUN-адаптер"),
        ("tun-v", "VPN TUN-адаптер"),
        ("tunnel", "VPN Tunnel"),
        ("vpn", "VPN-адаптер"),
    ];

    let mut current_adapter: Option<String> = None;
    let mut current_has_ipv4 = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && line.ends_with(':') {
            if let Some(ref name) = current_adapter {
                if current_has_ipv4 {
                    if let Some(label) = match_vpn_marker(name, &known_vpn_markers) {
                        return Some(label);
                    }
                }
            }
            current_adapter = Some(line.trim_end_matches(':').to_string());
            current_has_ipv4 = false;
        } else if line.contains("IPv4") || line.contains("IP-адрес") {
            current_has_ipv4 = true;
        }
    }
    if let Some(ref name) = current_adapter {
        if current_has_ipv4 {
            if let Some(label) = match_vpn_marker(name, &known_vpn_markers) {
                return Some(label);
            }
        }
    }
    None
}

fn match_vpn_marker(adapter_header: &str, markers: &[(&str, &str)]) -> Option<String> {
    let lower = adapter_header.to_ascii_lowercase();
    for &(needle, label) in markers {
        if lower.contains(needle) {
            return Some(label.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_12_hex_chars() {
        let f1 = compute_fingerprint(Some(Ipv4Addr::new(192, 168, 1, 1)), Some(7));
        let f2 = compute_fingerprint(Some(Ipv4Addr::new(192, 168, 1, 1)), Some(7));
        let f3 = compute_fingerprint(Some(Ipv4Addr::new(192, 168, 0, 1)), Some(7));
        assert_eq!(f1, f2);
        assert_ne!(f1, f3);
        assert_eq!(f1.len(), 12);
        assert!(f1.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn matches_redflag_and_tun_vpn_adapters() {
        let markers = [
            ("redflag", "Redflag VPN"),
            ("tun-v", "VPN TUN-адаптер"),
            ("wintun", "Wintun"),
        ];
        assert_eq!(
            match_vpn_marker("Неизвестный адаптер redflag-tun-v1", &markers).as_deref(),
            Some("Redflag VPN")
        );
        assert!(match_vpn_marker("Адаптер Ethernet Ethernet", &markers).is_none());
    }
}
