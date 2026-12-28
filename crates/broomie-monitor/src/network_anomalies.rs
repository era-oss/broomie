//! Read-only network anomaly detection & Silent/Focus mode suppression (`v0.13.0`).
//!
//! Detects:
//! - First-seen outbound binaries (`FirstSeenBinaryOutbound`)
//! - Wi-Fi Evil-Twin / security downgrades (`WifiEvilTwinOrDowngrade`)
//! - Newly discovered LAN ARP/neighbor devices (`NewLanDevice`)
//!
//! Includes cross-OS pure parsers (`parse_linux_iw_link`, `parse_nmcli_wifi`,
//! `parse_macos_system_profiler_wifi`, `parse_macos_airport`, `parse_windows_netsh_wlan`,
//! `parse_linux_proc_arp`, `parse_ip_neigh`, `parse_bsd_win_arp`) and `detect_silent_focus_mode`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use broomie_platform::ProcessInfo;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;
use crate::network::ProcessSocketSummary;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const ANOMALY_CMD_TIMEOUT: Duration = Duration::from_millis(1200);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const ANOMALY_CMD_MAX_BYTES: u64 = 512 * 1024;

const SILENT_MODE_PROCESS_NAMES: &[&str] = &[
    "zoom",
    "zoom.us",
    "teams",
    "ms-teams",
    "webex",
    "obs",
    "obs64",
    "obs-studio",
    "loom",
    "skype",
    "facetime",
    "keynote",
    "powerpnt",
    "impress",
    "soffice.bin",
    "vlc",
    "mpv",
    "screenstudio",
];

/// Severity level assigned to a [`NetworkAnomalyAlert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

/// Classification of detected local/LAN/Wi-Fi network anomalies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAnomalyKind {
    FirstSeenBinaryOutbound,
    WifiEvilTwinOrDowngrade,
    NewLanDevice,
}

/// Alert emitted when a network anomaly is detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAnomalyAlert {
    /// Deterministic alert identifier.
    pub id: String,
    /// Anomaly kind.
    pub kind: NetworkAnomalyKind,
    /// Alert severity.
    pub severity: AlertSeverity,
    /// UTC detection timestamp.
    pub detected_at: DateTime<Utc>,
    /// Concise human-readable title.
    pub title: String,
    /// Detailed explanation.
    pub detail: String,
    /// `true` when Silent/Focus mode was active so UI toast notifications should be suppressed.
    pub suppressed_by_silent_mode: bool,
    /// Binary path when `kind == FirstSeenBinaryOutbound`.
    pub binary_path: Option<PathBuf>,
    /// Remote endpoint (`ip:port`) when applicable.
    pub remote_endpoint: Option<String>,
    /// Wi-Fi SSID when `kind == WifiEvilTwinOrDowngrade`.
    pub ssid: Option<String>,
    /// Wi-Fi BSSID (AP MAC) when `kind == WifiEvilTwinOrDowngrade`.
    pub bssid: Option<String>,
    /// LAN device MAC address when `kind == NewLanDevice`.
    pub mac_addr: Option<String>,
}

/// Parsed Wi-Fi link or scan observation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiConnectionObservation {
    /// Network SSID.
    pub ssid: String,
    /// Access point BSSID (normalized lowercase MAC if available).
    pub bssid: Option<String>,
    /// Reported security string (`"WPA3"`, `"WPA2"`, `"WPA"`, `"WEP"`, `"Open"`, etc.).
    pub security: Option<String>,
    /// Signal strength in dBm, if reported.
    pub signal_dbm: Option<i32>,
    /// Noise floor in dBm, if reported.
    #[serde(default)]
    pub noise_dbm: Option<i32>,
    /// Signal-to-noise ratio in dB (`signal_dbm - noise_dbm`), if both are reported.
    #[serde(default)]
    pub snr_db: Option<i32>,
    /// Wireless channel or frequency MHz, if reported.
    pub channel: Option<u32>,
    /// Wireless interface name, if reported.
    pub interface: Option<String>,
    /// `true` when this entry represents the currently active/connected AP.
    pub is_connected: bool,
}

/// Parsed LAN ARP / neighbor table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanNeighborEntry {
    /// Neighbor IPv4/IPv6 address.
    pub ip: String,
    /// Normalized lowercase MAC address (`aa:bb:cc:dd:ee:ff`).
    pub mac: String,
    /// Network interface name, if available.
    pub interface: Option<String>,
    /// Neighbor state (`REACHABLE`, `STALE`, `complete`, etc.).
    pub state: Option<String>,
}

/// Default public anycast TCP endpoints used for lightweight latency probes.
pub const DEFAULT_LATENCY_TARGETS: &[(&str, u16)] = &[("1.1.1.1", 443), ("8.8.8.8", 443)];
const MIN_LATENCY_TIMEOUT: Duration = Duration::from_millis(250);
const MAX_LATENCY_TIMEOUT: Duration = Duration::from_millis(3000);

/// Live local network interface summary (IPv4/IPv6, default gateway, DNS servers, link speed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterfaceSummary {
    /// OS interface name (`en0`, `eth0`, `wlan0`, `Ethernet`).
    pub name: String,
    /// Primary IPv4 address assigned to the interface.
    pub ipv4: Option<String>,
    /// Primary non-loopback IPv6 address assigned to the interface.
    pub ipv6: Option<String>,
    /// Default gateway IP associated with this interface, when applicable.
    pub gateway: Option<String>,
    /// Configured DNS resolver IP addresses visible to the host/interface.
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// Link speed in Mbps, if reported.
    pub link_speed_mbps: Option<u64>,
    /// Whether the link/carrier is currently up.
    pub is_up: bool,
    /// Whether this interface is a wireless Wi-Fi adapter.
    pub is_wifi: bool,
    /// Normalized lowercase MAC address (`aa:bb:cc:dd:ee:ff`), if reported.
    #[serde(default)]
    pub mac_address: Option<String>,
    /// Whether this interface is a virtual, tunnel, loopback, or OS-internal adapter.
    #[serde(default)]
    pub is_virtual: bool,
    /// Cumulative received bytes reported by OS interface counters.
    #[serde(default)]
    pub rx_bytes: u64,
    /// Cumulative transmitted bytes reported by OS interface counters.
    #[serde(default)]
    pub tx_bytes: u64,
}

/// Result of a lightweight unprivileged TCP connect latency probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkLatencySnapshot {
    /// Probed endpoint label (for example `1.1.1.1:443`).
    pub target: String,
    /// Measured TCP handshake RTT in milliseconds when reachable.
    pub rtt_ms: Option<f32>,
    /// `true` when at least one target accepted a TCP connection within the timeout.
    pub reachable: bool,
    /// UTC timestamp when the probe ran.
    pub sampled_at: DateTime<Utc>,
}

/// Returns `true` for common virtual, tunnel, loopback, bridge, or OS-internal interface names.
#[must_use]
pub fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "lo" || lower == "lo0" || lower.starts_with("lo:") || lower.starts_with("loopback")
    {
        return true;
    }
    if lower.starts_with("zt")
        && lower.len() >= 10
        && lower[2..].bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    const STRICT_SHORT_PREFIXES: &[&str] = &["ap", "wg", "zt"];
    if STRICT_SHORT_PREFIXES.iter().any(|p| {
        lower.strip_prefix(p).is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit() || matches!(c, '-' | '_'))
        })
    }) {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "awdl",
        "llw",
        "bridge",
        "docker",
        "veth",
        "virbr",
        "anpi",
        "tailscale",
        "vmnet",
        "vboxnet",
        "vethernet",
        "br-",
        "cni",
        "flannel",
        "podman",
        "kube-",
        "cali",
        "cilium_",
        "gif",
        "stf",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_non_global_ipv6(ip: Ipv6Addr) -> bool {
    ip.is_unicast_link_local()
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip
            .to_ipv4_mapped()
            .is_some_and(|v4| v4.is_link_local() || v4.is_loopback() || v4.is_unspecified())
}

fn is_link_local_ipv6(addr: &str) -> bool {
    let clean = addr.trim().split('%').next().unwrap_or("").trim();
    clean.parse::<Ipv6Addr>().is_ok_and(is_non_global_ipv6)
}

fn prefer_ipv6(current: &mut Option<String>, candidate: &str) {
    let clean = candidate.trim().split('%').next().unwrap_or("").trim();
    let Ok(ip) = clean.parse::<Ipv6Addr>() else {
        return;
    };
    if is_non_global_ipv6(ip) {
        if current.is_none() {
            *current = Some(clean.to_string());
        }
    } else if current.is_none() || current.as_deref().is_some_and(is_link_local_ipv6) {
        *current = Some(clean.to_string());
    }
}

fn interface_sort_rank(iface: &NetworkInterfaceSummary) -> u8 {
    match (iface.is_up, iface.is_virtual, iface.gateway.is_some()) {
        (true, false, true) => 0,
        (true, false, false) => 1,
        (true, true, _) => 2,
        (false, _, _) => 3,
    }
}

fn sort_network_interfaces(interfaces: &mut [NetworkInterfaceSummary]) {
    interfaces.sort_by(|a, b| {
        interface_sort_rank(a)
            .cmp(&interface_sort_rank(b))
            .then_with(|| a.is_virtual.cmp(&b.is_virtual))
            .then_with(|| b.gateway.is_some().cmp(&a.gateway.is_some()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn enrich_interfaces_with_counters_inner(
    interfaces: &mut [NetworkInterfaceSummary],
    counters: &[(String, u64, u64)],
    case_insensitive: bool,
) {
    for iface in interfaces.iter_mut() {
        if let Some((_, rx, tx)) = counters.iter().find(|(name, _, _)| {
            if case_insensitive {
                name.eq_ignore_ascii_case(&iface.name)
            } else {
                name == &iface.name
            }
        }) {
            iface.rx_bytes = *rx;
            iface.tx_bytes = *tx;
        }
    }
}

/// Enriches parsed interface summaries with OS `(name, rx_bytes, tx_bytes)` counters.
///
/// Matches names case-insensitively on Windows and exactly on POSIX platforms.
pub fn enrich_interfaces_with_counters(
    interfaces: &mut [NetworkInterfaceSummary],
    counters: &[(String, u64, u64)],
) {
    enrich_interfaces_with_counters_inner(interfaces, counters, cfg!(windows));
}

fn format_latency_target(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Performs an unprivileged TCP connect latency probe against `targets` (or
/// [`DEFAULT_LATENCY_TARGETS`] if empty), clamping `timeout` to `250ms..=3000ms` and checking
/// `is_cancelled()` before each target/address attempt.
///
/// Hostname DNS resolution is synchronous and not bounded by `timeout` (IP literals avoid DNS).
///
/// Returns `None` if cancelled before completing.
#[must_use]
pub fn probe_network_latency_with_cancel<C>(
    targets: &[(&str, u16)],
    timeout: Duration,
    is_cancelled: C,
) -> Option<NetworkLatencySnapshot>
where
    C: Fn() -> bool,
{
    let clamped = timeout.clamp(MIN_LATENCY_TIMEOUT, MAX_LATENCY_TIMEOUT);
    let effective = if targets.is_empty() {
        DEFAULT_LATENCY_TARGETS
    } else {
        targets
    };
    let sampled_at = Utc::now();
    let mut last_target = String::new();
    for &(host, port) in effective {
        if is_cancelled() {
            return None;
        }
        let label = format_latency_target(host, port);
        let deadline = Instant::now() + clamped;
        let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            label
                .to_socket_addrs()
                .map(|iter| iter.collect())
                .unwrap_or_default()
        };
        for sock_addr in addrs {
            if is_cancelled() {
                return None;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let start = Instant::now();
            if TcpStream::connect_timeout(&sock_addr, remaining).is_ok() {
                let rtt_ms = start.elapsed().as_secs_f32() * 1000.0;
                if rtt_ms.is_finite() && rtt_ms >= 0.0 {
                    return Some(NetworkLatencySnapshot {
                        target: label,
                        rtt_ms: Some(rtt_ms),
                        reachable: true,
                        sampled_at,
                    });
                }
            }
        }
        last_target = label;
    }
    Some(NetworkLatencySnapshot {
        target: last_target,
        rtt_ms: None,
        reachable: false,
        sampled_at,
    })
}

/// Performs an unprivileged TCP connect latency probe against `targets` (or
/// [`DEFAULT_LATENCY_TARGETS`] if empty), clamping `timeout` to `250ms..=3000ms`.
#[must_use]
pub fn probe_network_latency(targets: &[(&str, u16)], timeout: Duration) -> NetworkLatencySnapshot {
    probe_network_latency_with_cancel(targets, timeout, || false).unwrap_or_else(|| {
        let effective = if targets.is_empty() {
            DEFAULT_LATENCY_TARGETS
        } else {
            targets
        };
        let last_target = effective
            .last()
            .map(|&(h, p)| format_latency_target(h, p))
            .unwrap_or_default();
        NetworkLatencySnapshot {
            target: last_target,
            rtt_ms: None,
            reachable: false,
            sampled_at: Utc::now(),
        }
    })
}

/// Testable helper for [`probe_network_latency`] that delegates each connection attempt to
/// `connect_fn(host, port, clamped_timeout)`.
pub fn probe_network_latency_with<F>(
    targets: &[(&str, u16)],
    timeout: Duration,
    mut connect_fn: F,
) -> NetworkLatencySnapshot
where
    F: FnMut(&str, u16, Duration) -> Option<f32>,
{
    let clamped = timeout.clamp(MIN_LATENCY_TIMEOUT, MAX_LATENCY_TIMEOUT);
    let effective = if targets.is_empty() {
        DEFAULT_LATENCY_TARGETS
    } else {
        targets
    };
    let sampled_at = Utc::now();
    let mut last_target = String::new();
    for &(host, port) in effective {
        let label = format_latency_target(host, port);
        if let Some(rtt_ms) = connect_fn(host, port, clamped)
            && rtt_ms.is_finite()
            && rtt_ms >= 0.0
        {
            return NetworkLatencySnapshot {
                target: label,
                rtt_ms: Some(rtt_ms),
                reachable: true,
                sampled_at,
            };
        }
        last_target = label;
    }
    NetworkLatencySnapshot {
        target: last_target,
        rtt_ms: None,
        reachable: false,
        sampled_at,
    }
}

/// Returns `true` when manual silent mode is enabled or a known presentation/meeting/media
/// fullscreen application is actively running.
pub fn detect_silent_focus_mode(procs: &[ProcessInfo], manual_silent: bool) -> bool {
    if manual_silent {
        return true;
    }
    procs.iter().any(|p| {
        let lower = p.name.to_ascii_lowercase();
        let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
        SILENT_MODE_PROCESS_NAMES.contains(&stem)
    })
}

fn normalize_mac(raw: &str) -> Option<String> {
    let cleaned = raw.trim().replace('-', ":").to_ascii_lowercase();
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut normalized = Vec::with_capacity(6);
    for part in parts {
        if part.is_empty() || part.len() > 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        normalized.push(format!("{part:0>2}"));
    }
    let mac = normalized.join(":");
    if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(mac)
}

fn wifi_security_rank(sec: Option<&str>) -> u8 {
    let Some(s) = sec.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    let lower = s.to_ascii_lowercase();
    if lower == "--"
        || lower == "none"
        || lower == "open"
        || lower == "spairport_security_mode_none"
    {
        0
    } else if lower.contains("wep") {
        1
    } else if lower.contains("wpa3") || lower.contains("sae") {
        4
    } else if lower.contains("wpa2") || lower.contains("rsn") || lower.contains("ccmp") {
        3
    } else {
        2
    }
}

/// Parses Linux `iw dev <iface> link` output into a [`WifiConnectionObservation`].
pub fn parse_linux_iw_link(raw: &str) -> Option<WifiConnectionObservation> {
    if raw.contains("Not connected.") {
        return None;
    }
    let mut bssid = None;
    let mut ssid = None;
    let mut signal_dbm = None;
    let mut freq = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Connected to ") {
            let tok = rest.split_whitespace().next().unwrap_or("");
            bssid = normalize_mac(tok);
        } else if let Some(rest) = trimmed.strip_prefix("SSID:") {
            let val = rest.trim();
            if !val.is_empty() {
                ssid = Some(val.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("signal:") {
            signal_dbm = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<i32>().ok());
        } else if let Some(rest) = trimmed.strip_prefix("freq:") {
            freq = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u32>().ok());
        }
    }

    let ssid = ssid?;
    Some(WifiConnectionObservation {
        ssid,
        bssid,
        security: None,
        signal_dbm,
        channel: freq,
        interface: None,
        is_connected: true,
        ..Default::default()
    })
}

/// Parses `nmcli -t -f ACTIVE,SSID,BSSID,SECURITY,SIGNAL dev wifi list` output.
///
/// Escaped colons (`\:`) inside BSSIDs or SSIDs are decoded properly.
pub fn parse_nmcli_wifi(raw: &str) -> Vec<WifiConnectionObservation> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields = split_nmcli_terse_fields(trimmed);
        if fields.len() < 4 {
            continue;
        }
        let active = fields[0].eq_ignore_ascii_case("yes") || fields[0] == "*";
        let ssid = fields[1].trim();
        if ssid.is_empty() {
            continue;
        }
        let bssid = normalize_mac(&fields[2]);
        let sec_raw = fields[3].trim();
        let security = if sec_raw.is_empty() {
            None
        } else {
            Some(sec_raw.to_string())
        };
        let signal_dbm = fields.get(4).and_then(|s| s.trim().parse::<i32>().ok());

        out.push(WifiConnectionObservation {
            ssid: ssid.to_string(),
            bssid,
            security,
            signal_dbm,
            channel: None,
            interface: None,
            is_connected: active,
            ..Default::default()
        });
    }
    out
}

fn split_nmcli_terse_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    fields.push(cur);
    fields
}

/// Parses macOS `airport -I` key-value output into a [`WifiConnectionObservation`].
pub fn parse_macos_airport(raw: &str) -> Option<WifiConnectionObservation> {
    let mut ssid = None;
    let mut bssid = None;
    let mut security = None;
    let mut signal_dbm = None;
    let mut noise_dbm = None;
    let mut channel = None;

    for line in raw.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "ssid" if !val.is_empty() => ssid = Some(val.to_string()),
            "bssid" => bssid = normalize_mac(val),
            "link auth" if !val.is_empty() => security = Some(val.to_string()),
            "agrctlrssi" => signal_dbm = val.parse::<i32>().ok(),
            "agrctlnoise" => noise_dbm = val.parse::<i32>().ok(),
            "channel" => {
                channel = val
                    .split(',')
                    .next()
                    .and_then(|c| c.trim().parse::<u32>().ok());
            }
            _ => {}
        }
    }

    let snr_db = signal_dbm
        .zip(noise_dbm)
        .map(|(sig, noise)| sig.saturating_sub(noise));
    Some(WifiConnectionObservation {
        ssid: ssid?,
        bssid,
        security,
        signal_dbm,
        noise_dbm,
        snr_db,
        channel,
        interface: None,
        is_connected: true,
    })
}

fn normalize_macos_security_mode(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("<redacted>") {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "--"
        || lower == "none"
        || lower == "open"
        || lower == "spairport_security_mode_none"
    {
        return Some("Open".to_string());
    }
    if let Some(rest) = lower.strip_prefix("spairport_security_mode_") {
        let mapped = match rest {
            "wep" => "WEP".to_string(),
            "wpa_personal" => "WPA Personal".to_string(),
            "wpa_enterprise" => "WPA Enterprise".to_string(),
            "wpa2_personal" => "WPA2 Personal".to_string(),
            "wpa2_enterprise" => "WPA2 Enterprise".to_string(),
            "wpa3_personal" => "WPA3 Personal".to_string(),
            "wpa3_enterprise" => "WPA3 Enterprise".to_string(),
            "wpa3_transition" => "WPA3/WPA2 Transition".to_string(),
            "wpa2_wpa3_personal" | "wpa2_personal_wpa3_personal" => {
                "WPA3/WPA2 Personal".to_string()
            }
            other => other.replace('_', " "),
        };
        return Some(mapped);
    }
    Some(trimmed.to_string())
}

fn parse_signal_and_noise_dbm(val: &serde_json::Value) -> (Option<i32>, Option<i32>) {
    if let Some(n) = val.as_i64() {
        return (i32::try_from(n).ok(), None);
    }
    let Some(raw) = val.as_str().map(str::trim) else {
        return (None, None);
    };
    let mut parts = raw.splitn(2, '/');
    let parse_dbm = |segment: &str| -> Option<i32> {
        let tok = segment
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches(|c: char| c.is_ascii_alphabetic());
        tok.parse::<i32>().ok()
    };
    let signal = parts.next().and_then(parse_dbm);
    let noise = parts.next().and_then(parse_dbm);
    (signal, noise)
}

fn parse_leading_u32(val: &serde_json::Value) -> Option<u32> {
    if let Some(n) = val.as_u64() {
        return u32::try_from(n).ok();
    }
    let raw = val.as_str()?.trim();
    let tok = raw
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())?;
    tok.parse::<u32>().ok()
}

fn parse_macos_sp_network_entry(
    entry: &serde_json::Value,
    interface: Option<String>,
    is_connected: bool,
) -> Option<WifiConnectionObservation> {
    let ssid = entry
        .get("_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("<redacted>"))?
        .to_string();
    let bssid = entry
        .get("spairport_network_bssid")
        .and_then(|v| v.as_str())
        .and_then(normalize_mac);
    let security = entry
        .get("spairport_security_mode")
        .and_then(|v| v.as_str())
        .and_then(normalize_macos_security_mode);
    let (signal_dbm, noise_dbm) = entry
        .get("spairport_signal_noise")
        .map(parse_signal_and_noise_dbm)
        .unwrap_or((None, None));
    let snr_db = signal_dbm
        .zip(noise_dbm)
        .map(|(sig, noise)| sig.saturating_sub(noise));
    let channel = entry
        .get("spairport_network_channel")
        .and_then(parse_leading_u32);

    Some(WifiConnectionObservation {
        ssid,
        bssid,
        security,
        signal_dbm,
        noise_dbm,
        snr_db,
        channel,
        interface,
        is_connected,
    })
}

/// Parses macOS `system_profiler SPAirPortDataType -json` output into [`WifiConnectionObservation`] items.
///
/// Works on macOS 14.4+/Sequoia (where Apple removed the private `airport` CLI), including
/// privacy-redacted `<redacted>` or missing BSSIDs and `<redacted>` SSIDs.
#[must_use]
pub fn parse_macos_system_profiler_wifi(raw: &str) -> Vec<WifiConnectionObservation> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
        return Vec::new();
    };
    let Some(data_entries) = root.get("SPAirPortDataType").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for data_entry in data_entries {
        let Some(ifaces) = data_entry
            .get("spairport_airport_interfaces")
            .and_then(|v| v.as_array())
        else {
            continue;
        };
        for iface in ifaces {
            let iface_name = iface
                .get("_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let status_str = iface
                .get("spairport_status_information")
                .and_then(|v| v.as_str())
                .map(str::trim);
            let is_iface_connected = status_str.is_none_or(|s| {
                s == "spairport_status_connected" || s.eq_ignore_ascii_case("connected")
            });

            let mut connected_key: Option<(String, String)> = None;
            if is_iface_connected
                && let Some(cur) = iface.get("spairport_current_network_information")
                && let Some(obs) = parse_macos_sp_network_entry(cur, iface_name.clone(), true)
            {
                if let Some(ref b) = obs.bssid {
                    connected_key = Some((obs.ssid.clone(), b.clone()));
                }
                out.push(obs);
            }

            if let Some(others) = iface
                .get("spairport_airport_other_local_wireless_networks")
                .and_then(|v| v.as_array())
            {
                for net in others {
                    if let Some(obs) = parse_macos_sp_network_entry(net, iface_name.clone(), false)
                    {
                        if let (Some((c_ssid, c_bssid)), Some(bssid)) =
                            (&connected_key, obs.bssid.as_ref())
                            && c_ssid == &obs.ssid
                            && c_bssid == bssid
                        {
                            continue;
                        }
                        out.push(obs);
                    }
                }
            }
        }
    }
    out
}

/// Parses Windows `netsh wlan show interfaces` output into a [`WifiConnectionObservation`].
pub fn parse_windows_netsh_wlan(raw: &str) -> Option<WifiConnectionObservation> {
    let mut ssid = None;
    let mut bssid = None;
    let mut security = None;
    let mut channel = None;
    let mut iface = None;
    let mut connected = false;

    for line in raw.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if key == "name" && !val.is_empty() {
            iface = Some(val.to_string());
        } else if key == "state" {
            connected = val.eq_ignore_ascii_case("connected");
        } else if key == "ssid" && !val.is_empty() {
            ssid = Some(val.to_string());
        } else if key == "bssid" || key == "ap bssid" {
            bssid = normalize_mac(val);
        } else if key == "authentication" && !val.is_empty() {
            security = Some(val.to_string());
        } else if key == "channel" {
            channel = val.parse::<u32>().ok();
        }
    }

    let ssid = ssid?;
    if !connected && bssid.is_none() {
        return None;
    }

    Some(WifiConnectionObservation {
        ssid,
        bssid,
        security,
        signal_dbm: None,
        channel,
        interface: iface,
        is_connected: connected,
        ..Default::default()
    })
}

/// Parses Linux `/proc/net/arp` lines into [`LanNeighborEntry`] items.
pub fn parse_linux_proc_arp(raw: &str) -> Vec<LanNeighborEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || cols[0].eq_ignore_ascii_case("IP") {
            continue;
        }
        let ip = cols[0].trim();
        let Some(mac) = normalize_mac(cols[3]) else {
            continue;
        };
        let iface = cols[5].trim();
        out.push(LanNeighborEntry {
            ip: ip.to_string(),
            mac,
            interface: (!iface.is_empty()).then(|| iface.to_string()),
            state: Some(cols[2].to_string()),
        });
    }
    out
}

/// Parses Linux `ip neigh show` output into [`LanNeighborEntry`] items.
pub fn parse_ip_neigh(raw: &str) -> Vec<LanNeighborEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let ip = cols[0].trim();
        let mut iface = None;
        let mut mac = None;
        let mut idx = 1;
        while idx < cols.len() {
            if cols[idx] == "dev" && idx + 1 < cols.len() {
                iface = Some(cols[idx + 1].to_string());
                idx += 2;
            } else if cols[idx] == "lladdr" && idx + 1 < cols.len() {
                mac = normalize_mac(cols[idx + 1]);
                idx += 2;
            } else {
                idx += 1;
            }
        }
        let Some(mac) = mac else {
            continue;
        };
        let state = cols.last().map(|s| (*s).to_string());
        out.push(LanNeighborEntry {
            ip: ip.to_string(),
            mac,
            interface: iface,
            state,
        });
    }
    out
}

/// Parses macOS/BSD `arp -an` or Windows `arp -a` output into [`LanNeighborEntry`] items.
pub fn parse_bsd_win_arp(raw: &str) -> Vec<LanNeighborEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // BSD/macOS: `? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]`
        if let Some(after_paren) = trimmed.strip_prefix("? (")
            && let Some((ip, rest)) = after_paren.split_once(')')
        {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            let mac = tokens
                .windows(2)
                .find(|w| w[0] == "at")
                .and_then(|w| normalize_mac(w[1]));
            let iface = tokens
                .windows(2)
                .find(|w| w[0] == "on")
                .map(|w| w[1].to_string());
            if let Some(mac) = mac {
                out.push(LanNeighborEntry {
                    ip: ip.trim().to_string(),
                    mac,
                    interface: iface,
                    state: None,
                });
            }
            continue;
        }

        // Windows: `  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic`
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() >= 3
            && cols[0].parse::<std::net::IpAddr>().is_ok()
            && let Some(mac) = normalize_mac(cols[1])
        {
            out.push(LanNeighborEntry {
                ip: cols[0].to_string(),
                mac,
                interface: None,
                state: Some(cols[2].to_string()),
            });
        }
    }
    out
}

#[derive(Debug, Clone)]
struct WifiBaseline {
    known_bssids: HashSet<String>,
    max_security_rank: u8,
    last_security_label: Option<String>,
}

/// Stateful anomaly detector tracking baseline outbound binaries, Wi-Fi APs, and LAN MACs.
#[derive(Debug, Default)]
pub struct NetworkAnomalyDetector {
    binaries_initialized: bool,
    known_binaries: HashSet<String>,
    wifi_baselines: HashMap<String, WifiBaseline>,
    lan_initialized: bool,
    known_lan_macs: HashMap<String, String>,
}

impl NetworkAnomalyDetector {
    /// Creates an empty [`NetworkAnomalyDetector`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks binary baseline as initialized and seeds a known executable path or name.
    pub fn seed_known_binary(&mut self, binary_key: &str) {
        self.binaries_initialized = true;
        let norm = binary_key.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            self.known_binaries.insert(norm);
        }
    }

    /// Marks LAN baseline as initialized and seeds a known MAC address.
    pub fn seed_lan_mac(&mut self, mac: &str, ip: &str) {
        self.lan_initialized = true;
        if let Some(norm) = normalize_mac(mac) {
            self.known_lan_macs.insert(norm, ip.to_string());
        }
    }

    /// Detects previously unseen binaries opening outbound remote endpoints.
    ///
    /// On the very first call (when no baseline was seeded yet), records current outbound
    /// binaries cleanly as the baseline with zero false startup alerts.
    pub fn detect_first_seen_binaries(
        &mut self,
        procs: &[ProcessInfo],
        sockets: &[ProcessSocketSummary],
        silent_mode: bool,
        now: DateTime<Utc>,
    ) -> Vec<NetworkAnomalyAlert> {
        let proc_by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        let mut observed: Vec<(String, Option<PathBuf>, String)> = Vec::new();

        for sock in sockets {
            if sock.remote_endpoints.is_empty() {
                continue;
            }
            let proc_info = proc_by_pid.get(&sock.pid).copied();
            let exe_path = proc_info.and_then(|p| p.exe.clone());
            let key = exe_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_else(|| sock.process_name.to_ascii_lowercase());
            if key.is_empty() {
                continue;
            }
            observed.push((key, exe_path, sock.remote_endpoints[0].clone()));
        }

        if !self.binaries_initialized {
            for (key, _, _) in observed {
                self.known_binaries.insert(key);
            }
            self.binaries_initialized = true;
            return Vec::new();
        }

        let mut alerts = Vec::new();
        for (key, exe_path, endpoint) in observed {
            if self.known_binaries.insert(key.clone()) {
                let display = exe_path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or(&key)
                    .to_string();
                alerts.push(NetworkAnomalyAlert {
                    id: format!("first-seen:{display}:{}", now.timestamp_millis()),
                    kind: NetworkAnomalyKind::FirstSeenBinaryOutbound,
                    severity: AlertSeverity::Info,
                    detected_at: now,
                    title: format!("First-seen outbound binary: {display}"),
                    detail: format!(
                        "Binary '{key}' initiated an outbound connection to {endpoint}."
                    ),
                    suppressed_by_silent_mode: silent_mode,
                    binary_path: exe_path,
                    remote_endpoint: Some(endpoint),
                    ssid: None,
                    bssid: None,
                    mac_addr: None,
                });
            }
        }
        alerts
    }

    /// Evaluates Wi-Fi link/scan observations for Evil-Twin APs or security downgrades.
    pub fn evaluate_wifi_observations(
        &mut self,
        observations: &[WifiConnectionObservation],
        silent_mode: bool,
        now: DateTime<Utc>,
    ) -> Vec<NetworkAnomalyAlert> {
        let mut alerts = Vec::new();

        // Check simultaneous multi-AP conflict within a single scan (e.g. WPA2/WPA3 vs Open).
        let mut by_ssid: HashMap<&str, Vec<&WifiConnectionObservation>> = HashMap::new();
        for obs in observations {
            by_ssid.entry(obs.ssid.as_str()).or_default().push(obs);
        }
        let mut flagged_ssids: HashSet<String> = HashSet::new();
        for (ssid, group) in &by_ssid {
            let max_rank = group
                .iter()
                .map(|o| wifi_security_rank(o.security.as_deref()))
                .max()
                .unwrap_or(0);
            let min_rank = group
                .iter()
                .map(|o| wifi_security_rank(o.security.as_deref()))
                .min()
                .unwrap_or(0);
            if max_rank >= 3 && min_rank <= 1 {
                let weak = group
                    .iter()
                    .find(|o| wifi_security_rank(o.security.as_deref()) == min_rank);
                flagged_ssids.insert((*ssid).to_string());
                alerts.push(NetworkAnomalyAlert {
                    id: format!("wifi-evil-twin:{ssid}:{}", now.timestamp_millis()),
                    kind: NetworkAnomalyKind::WifiEvilTwinOrDowngrade,
                    severity: AlertSeverity::Critical,
                    detected_at: now,
                    title: format!("Potential Wi-Fi Evil Twin for '{ssid}'"),
                    detail: format!(
                        "Detected weaker/open AP ({}) advertising the same SSID '{ssid}' alongside WPA2/WPA3.",
                        weak.and_then(|w| w.security.as_deref()).unwrap_or("Open")
                    ),
                    suppressed_by_silent_mode: silent_mode,
                    binary_path: None,
                    remote_endpoint: None,
                    ssid: Some((*ssid).to_string()),
                    bssid: weak.and_then(|w| w.bssid.clone()),
                    mac_addr: None,
                });
            }
        }

        for obs in observations {
            let sec_rank = wifi_security_rank(obs.security.as_deref());
            match self.wifi_baselines.get_mut(&obs.ssid) {
                None => {
                    if obs.is_connected {
                        let mut bssids = HashSet::new();
                        if let Some(ref b) = obs.bssid {
                            bssids.insert(b.clone());
                        }
                        self.wifi_baselines.insert(
                            obs.ssid.clone(),
                            WifiBaseline {
                                known_bssids: bssids,
                                max_security_rank: sec_rank,
                                last_security_label: obs.security.clone(),
                            },
                        );
                    }
                }
                Some(base) => {
                    let downgraded =
                        base.max_security_rank >= 3 && sec_rank < base.max_security_rank;
                    let new_bssid = obs.bssid.as_ref().is_some_and(|b| {
                        !base.known_bssids.is_empty() && !base.known_bssids.contains(b)
                    });
                    let is_anomaly = downgraded || (new_bssid && sec_rank <= 1);

                    if is_anomaly {
                        if flagged_ssids.insert(obs.ssid.clone()) {
                            alerts.push(NetworkAnomalyAlert {
                                id: format!(
                                    "wifi-downgrade:{}:{}",
                                    obs.ssid,
                                    now.timestamp_millis()
                                ),
                                kind: NetworkAnomalyKind::WifiEvilTwinOrDowngrade,
                                severity: AlertSeverity::Critical,
                                detected_at: now,
                                title: format!("Wi-Fi security downgrade on '{}'", obs.ssid),
                                detail: format!(
                                    "Security changed from {} to {} (BSSID {}).",
                                    base.last_security_label.as_deref().unwrap_or("WPA2/WPA3"),
                                    obs.security.as_deref().unwrap_or("Open/Unknown"),
                                    obs.bssid.as_deref().unwrap_or("unknown")
                                ),
                                suppressed_by_silent_mode: silent_mode,
                                binary_path: None,
                                remote_endpoint: None,
                                ssid: Some(obs.ssid.clone()),
                                bssid: obs.bssid.clone(),
                                mac_addr: None,
                            });
                        }
                        // Never poison baseline known_bssids or last_security_label on Evil Twin / downgrade!
                    } else if obs.is_connected {
                        if let Some(ref b) = obs.bssid {
                            base.known_bssids.insert(b.clone());
                        }
                        if sec_rank > base.max_security_rank {
                            base.max_security_rank = sec_rank;
                        }
                        if obs.security.is_some() {
                            base.last_security_label = obs.security.clone();
                        }
                    }
                }
            }
        }

        alerts
    }

    /// Evaluates LAN ARP/neighbor entries for newly observed hardware MAC addresses.
    pub fn evaluate_lan_neighbors(
        &mut self,
        entries: &[LanNeighborEntry],
        silent_mode: bool,
        now: DateTime<Utc>,
    ) -> Vec<NetworkAnomalyAlert> {
        if !self.lan_initialized {
            for e in entries {
                self.known_lan_macs.insert(e.mac.clone(), e.ip.clone());
            }
            self.lan_initialized = true;
            return Vec::new();
        }

        let mut alerts = Vec::new();
        for entry in entries {
            if !self.known_lan_macs.contains_key(&entry.mac) {
                self.known_lan_macs
                    .insert(entry.mac.clone(), entry.ip.clone());
                alerts.push(NetworkAnomalyAlert {
                    id: format!("lan-device:{}:{}", entry.mac, now.timestamp_millis()),
                    kind: NetworkAnomalyKind::NewLanDevice,
                    severity: AlertSeverity::Warning,
                    detected_at: now,
                    title: format!("New LAN device discovered ({})", entry.ip),
                    detail: format!(
                        "Observed new LAN neighbor {} at MAC {}{}.",
                        entry.ip,
                        entry.mac,
                        entry
                            .interface
                            .as_deref()
                            .map(|i| format!(" on {i}"))
                            .unwrap_or_default()
                    ),
                    suppressed_by_silent_mode: silent_mode,
                    binary_path: None,
                    remote_endpoint: None,
                    ssid: None,
                    bssid: None,
                    mac_addr: Some(entry.mac.clone()),
                });
            }
        }
        alerts
    }
}

/// Samples current Wi-Fi link/scan state using read-only bounded OS queries.
pub fn sample_wifi_observations() -> Vec<WifiConnectionObservation> {
    #[cfg(target_os = "linux")]
    {
        if let Some(raw) = run_command_bounded(
            "nmcli",
            &[
                "-t",
                "-f",
                "ACTIVE,SSID,BSSID,SECURITY,SIGNAL",
                "dev",
                "wifi",
                "list",
                "--rescan",
                "no",
            ],
            ANOMALY_CMD_TIMEOUT,
            ANOMALY_CMD_MAX_BYTES,
        ) {
            let parsed = parse_nmcli_wifi(&raw);
            if !parsed.is_empty() {
                return parsed;
            }
        }
        if let Some(raw) =
            run_command_bounded("iw", &["dev"], ANOMALY_CMD_TIMEOUT, ANOMALY_CMD_MAX_BYTES)
        {
            let mut out = Vec::new();
            for line in raw.lines() {
                if let Some(iface) = line.trim().strip_prefix("Interface ")
                    && let Some(link_raw) = run_command_bounded(
                        "iw",
                        &["dev", iface.trim(), "link"],
                        ANOMALY_CMD_TIMEOUT,
                        ANOMALY_CMD_MAX_BYTES,
                    )
                    && let Some(mut obs) = parse_linux_iw_link(&link_raw)
                {
                    obs.interface = Some(iface.trim().to_string());
                    out.push(obs);
                }
            }
            return out;
        }
        Vec::new()
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(raw) = run_command_bounded(
            "system_profiler",
            &["SPAirPortDataType", "-json"],
            Duration::from_millis(4000),
            ANOMALY_CMD_MAX_BYTES,
        ) {
            return parse_macos_system_profiler_wifi(&raw);
        }
        Vec::new()
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(raw) = run_command_bounded(
            "netsh",
            &["wlan", "show", "interfaces"],
            ANOMALY_CMD_TIMEOUT,
            ANOMALY_CMD_MAX_BYTES,
        ) && let Some(obs) = parse_windows_netsh_wlan(&raw)
        {
            return vec![obs];
        }
        Vec::new()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Samples local LAN ARP/neighbor table entries using read-only OS interfaces.
pub fn sample_lan_neighbors() -> Vec<LanNeighborEntry> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/net/arp") {
            let entries = parse_linux_proc_arp(&raw);
            if !entries.is_empty() {
                return entries;
            }
        }
        if let Some(raw) = run_command_bounded(
            "ip",
            &["neigh", "show"],
            ANOMALY_CMD_TIMEOUT,
            ANOMALY_CMD_MAX_BYTES,
        ) {
            return parse_ip_neigh(&raw);
        }
        Vec::new()
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(raw) =
            run_command_bounded("arp", &["-an"], ANOMALY_CMD_TIMEOUT, ANOMALY_CMD_MAX_BYTES)
        {
            return parse_bsd_win_arp(&raw);
        }
        Vec::new()
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(raw) =
            run_command_bounded("arp", &["-a"], ANOMALY_CMD_TIMEOUT, ANOMALY_CMD_MAX_BYTES)
        {
            return parse_bsd_win_arp(&raw);
        }
        Vec::new()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Parses `/etc/resolv.conf` `nameserver` entries cleanly.
#[must_use]
pub fn parse_resolv_conf_dns(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let stripped = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = stripped.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(ip) = parts.next()
            && !ip.is_empty()
            && !out.iter().any(|s| s == ip)
        {
            out.push(ip.to_string());
        }
    }
    out
}

/// Parses Linux `ip -j addr show` + `ip -j route show default` JSON outputs into [`NetworkInterfaceSummary`].
#[must_use]
pub fn parse_linux_ip_addr_and_route(
    addr_json: &str,
    route_json: &str,
    dns_servers: &[String],
    speeds_mbps: &HashMap<String, u64>,
    wifi_ifaces: &HashSet<String>,
) -> Vec<NetworkInterfaceSummary> {
    let mut gateways: HashMap<String, String> = HashMap::new();
    if let Ok(routes) = serde_json::from_str::<Vec<serde_json::Value>>(route_json.trim()) {
        for r in routes {
            let dst = r.get("dst").and_then(|v| v.as_str()).unwrap_or("");
            if dst != "default" && !dst.is_empty() {
                continue;
            }
            if let (Some(dev), Some(gw)) = (
                r.get("dev").and_then(|v| v.as_str()),
                r.get("gateway").and_then(|v| v.as_str()),
            ) {
                gateways
                    .entry(dev.to_string())
                    .or_insert_with(|| gw.to_string());
            }
        }
    }

    let Ok(ifaces) = serde_json::from_str::<Vec<serde_json::Value>>(addr_json.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in ifaces {
        let Some(name) = item.get("ifname").and_then(|v| v.as_str()) else {
            continue;
        };
        if name == "lo" || name.starts_with("lo:") {
            continue;
        }
        let oper = item.get("operstate").and_then(|v| v.as_str()).unwrap_or("");
        let is_up = oper.eq_ignore_ascii_case("UP");
        let mac_address = item
            .get("address")
            .and_then(|v| v.as_str())
            .and_then(normalize_mac);
        let mut ipv4 = None;
        let mut ipv6 = None;
        if let Some(infos) = item.get("addr_info").and_then(|v| v.as_array()) {
            for info in infos {
                let family = info.get("family").and_then(|v| v.as_str()).unwrap_or("");
                let local = info.get("local").and_then(|v| v.as_str()).unwrap_or("");
                let scope = info.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                if family == "inet" && ipv4.is_none() && !local.is_empty() {
                    ipv4 = Some(local.to_string());
                } else if family == "inet6"
                    && !local.is_empty()
                    && !scope.eq_ignore_ascii_case("host")
                {
                    prefer_ipv6(&mut ipv6, local);
                }
            }
        }
        if !is_up && ipv4.is_none() && ipv6.is_none() {
            continue;
        }
        let gateway = gateways.get(name).cloned();
        let iface_dns = if gateway.is_some() || is_up {
            dns_servers.to_vec()
        } else {
            Vec::new()
        };
        out.push(NetworkInterfaceSummary {
            name: name.to_string(),
            ipv4,
            ipv6,
            gateway,
            dns_servers: iface_dns,
            link_speed_mbps: speeds_mbps.get(name).copied(),
            is_up,
            is_wifi: wifi_ifaces.contains(name),
            mac_address,
            is_virtual: is_virtual_interface_name(name),
            rx_bytes: 0,
            tx_bytes: 0,
        });
    }
    sort_network_interfaces(&mut out);
    out
}

/// Parses macOS `route -n get default` output into `(interface, gateway)`.
#[must_use]
pub fn parse_macos_route_default(raw: &str) -> Option<(String, String)> {
    let mut iface = None;
    let mut gw = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("interface:") {
            iface = Some(val.trim().to_string());
        } else if let Some(val) = trimmed.strip_prefix("gateway:") {
            gw = Some(val.trim().to_string());
        }
    }
    Some((iface?, gw?))
}

/// Parses macOS `scutil --dns` output into unique nameserver IPs.
#[must_use]
pub fn parse_macos_scutil_dns(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("nameserver[")
            && let Some((_, ip)) = trimmed.split_once(':')
        {
            let clean = ip.trim();
            if !clean.is_empty() && !out.iter().any(|s| s == clean) {
                out.push(clean.to_string());
            }
        }
    }
    out
}

/// Parses macOS `ifconfig` output into active non-loopback [`NetworkInterfaceSummary`] entries.
#[must_use]
pub fn parse_macos_ifconfig(
    raw: &str,
    default_gateway: Option<(&str, &str)>,
    dns_servers: &[String],
    wifi_ifaces: &HashSet<String>,
) -> Vec<NetworkInterfaceSummary> {
    let mut out = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut is_up = false;
    let mut active_status = false;
    let mut ipv4: Option<String> = None;
    let mut ipv6: Option<String> = None;
    let mut speed_mbps: Option<u64> = None;
    let mut mac_address: Option<String> = None;

    let flush = |out: &mut Vec<NetworkInterfaceSummary>,
                 name_opt: &mut Option<String>,
                 up: bool,
                 active: bool,
                 v4: &mut Option<String>,
                 v6: &mut Option<String>,
                 spd: &mut Option<u64>,
                 mac: &mut Option<String>| {
        let Some(name) = name_opt.take() else {
            return;
        };
        let ip4 = v4.take();
        let ip6 = v6.take();
        let sp = spd.take();
        let mac_addr = mac.take();
        if name == "lo"
            || name == "lo0"
            || name.starts_with("lo:")
            || (ip4.is_none() && ip6.is_none() && !active)
        {
            return;
        }
        let gw =
            default_gateway.and_then(|(iface, addr)| (iface == name).then(|| addr.to_string()));
        let up_flag = active || (up && (ip4.is_some() || ip6.is_some()));
        let dns = if gw.is_some() || up_flag {
            dns_servers.to_vec()
        } else {
            Vec::new()
        };
        let is_virtual = is_virtual_interface_name(&name);
        out.push(NetworkInterfaceSummary {
            is_wifi: wifi_ifaces.contains(&name),
            name,
            ipv4: ip4,
            ipv6: ip6,
            gateway: gw,
            dns_servers: dns,
            link_speed_mbps: sp,
            is_up: up_flag,
            mac_address: mac_addr,
            is_virtual,
            rx_bytes: 0,
            tx_bytes: 0,
        });
    };

    for line in raw.lines() {
        if !line.starts_with([' ', '\t']) && !line.trim().is_empty() {
            flush(
                &mut out,
                &mut cur_name,
                is_up,
                active_status,
                &mut ipv4,
                &mut ipv6,
                &mut speed_mbps,
                &mut mac_address,
            );
            is_up = line.contains("<UP,") || line.contains(",UP,") || line.contains(",UP>");
            active_status = false;
            if let Some((iface, _)) = line.split_once(':') {
                cur_name = Some(iface.trim().to_string());
            }
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if ipv4.is_none() {
                ipv4 = rest.split_whitespace().next().map(|s| s.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
            let raw_ip = rest.split_whitespace().next().unwrap_or("");
            prefer_ipv6(&mut ipv6, raw_ip);
        } else if let Some(rest) = trimmed.strip_prefix("ether ") {
            if mac_address.is_none() {
                mac_address = rest.split_whitespace().next().and_then(normalize_mac);
            }
        } else if trimmed == "status: active" {
            active_status = true;
        } else if trimmed.starts_with("media:") && speed_mbps.is_none() {
            if trimmed.contains("10Gbase") || trimmed.contains("10000") {
                speed_mbps = Some(10_000);
            } else if trimmed.contains("2500base") {
                speed_mbps = Some(2_500);
            } else if trimmed.contains("1000base") {
                speed_mbps = Some(1_000);
            } else if trimmed.contains("100base") {
                speed_mbps = Some(100);
            }
        }
    }
    flush(
        &mut out,
        &mut cur_name,
        is_up,
        active_status,
        &mut ipv4,
        &mut ipv6,
        &mut speed_mbps,
        &mut mac_address,
    );
    sort_network_interfaces(&mut out);
    out
}

/// Parses Windows PowerShell JSON interface summaries into [`NetworkInterfaceSummary`].
#[must_use]
pub fn parse_windows_net_ip_config_json(
    raw: &str,
    wifi_ifaces: &HashSet<String>,
) -> Vec<NetworkInterfaceSummary> {
    let val = match serde_json::from_str::<serde_json::Value>(raw.trim()) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        obj @ serde_json::Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    for item in items {
        let Some(name) = item.get("InterfaceAlias").and_then(|v| v.as_str()) else {
            continue;
        };
        let ipv4 = item
            .get("IPv4Address")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let mut ipv6 = None;
        if let Some(val) = item.get("IPv6Address") {
            if let Some(s) = val.as_str() {
                prefer_ipv6(&mut ipv6, s);
            } else if let Some(arr) = val.as_array() {
                for entry in arr {
                    if let Some(s) = entry.as_str() {
                        prefer_ipv6(&mut ipv6, s);
                    }
                }
            }
        }
        let mac_address = item
            .get("MacAddress")
            .and_then(|v| v.as_str())
            .and_then(normalize_mac);
        let gateway = item
            .get("NextHop")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let dns_servers = item
            .get("DNS")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::trim))
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let link_speed_mbps = item.get("LinkSpeedMbps").and_then(|v| v.as_u64());
        let is_up = item
            .get("Status")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("Up"))
            || ipv4.is_some();
        let is_wifi = wifi_ifaces.contains(name)
            || name.to_ascii_lowercase().contains("wi-fi")
            || name.to_ascii_lowercase().contains("wlan");
        out.push(NetworkInterfaceSummary {
            name: name.to_string(),
            ipv4,
            ipv6,
            gateway,
            dns_servers,
            link_speed_mbps,
            is_up,
            is_wifi,
            mac_address,
            is_virtual: is_virtual_interface_name(name),
            rx_bytes: 0,
            tx_bytes: 0,
        });
    }
    sort_network_interfaces(&mut out);
    out
}

fn collect_sysinfo_network_counters() -> Vec<(String, u64, u64)> {
    let Ok(networks) = sysinfo::Networks::new_with_refreshed_list() else {
        return Vec::new();
    };
    networks
        .iter()
        .map(|(name, data)| {
            (
                name.to_string_lossy().into_owned(),
                data.total_received(),
                data.total_transmitted(),
            )
        })
        .collect()
}

/// Samples active host network interfaces (IPv4/IPv6, gateway, DNS, link speed, counters) on demand.
pub fn sample_network_interfaces(
    wifi: &[WifiConnectionObservation],
) -> Vec<NetworkInterfaceSummary> {
    let wifi_ifaces: HashSet<String> = wifi.iter().filter_map(|w| w.interface.clone()).collect();

    let mut interfaces = {
        #[cfg(target_os = "linux")]
        {
            let addr_json = run_command_bounded(
                "ip",
                &["-j", "addr", "show"],
                ANOMALY_CMD_TIMEOUT,
                ANOMALY_CMD_MAX_BYTES,
            )
            .unwrap_or_default();
            let route_json = run_command_bounded(
                "ip",
                &["-j", "route", "show", "default"],
                ANOMALY_CMD_TIMEOUT,
                ANOMALY_CMD_MAX_BYTES,
            )
            .unwrap_or_default();
            let dns = std::fs::read_to_string("/etc/resolv.conf")
                .map(|s| parse_resolv_conf_dns(&s))
                .unwrap_or_default();
            let mut speeds = HashMap::new();
            let mut all_wifi = wifi_ifaces;
            if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if entry.path().join("wireless").exists() {
                        all_wifi.insert(name.clone());
                    }
                    if let Ok(sp_raw) = std::fs::read_to_string(entry.path().join("speed"))
                        && let Ok(sp) = sp_raw.trim().parse::<i64>()
                        && sp > 0
                    {
                        speeds.insert(name, sp as u64);
                    }
                }
            }
            parse_linux_ip_addr_and_route(&addr_json, &route_json, &dns, &speeds, &all_wifi)
        }

        #[cfg(target_os = "macos")]
        {
            let ifconfig_raw = run_command_bounded(
                "ifconfig",
                &["-a"],
                ANOMALY_CMD_TIMEOUT,
                ANOMALY_CMD_MAX_BYTES,
            )
            .unwrap_or_default();
            let route_raw = run_command_bounded(
                "route",
                &["-n", "get", "default"],
                ANOMALY_CMD_TIMEOUT,
                ANOMALY_CMD_MAX_BYTES,
            )
            .unwrap_or_default();
            let scutil_raw = run_command_bounded(
                "scutil",
                &["--dns"],
                ANOMALY_CMD_TIMEOUT,
                ANOMALY_CMD_MAX_BYTES,
            )
            .unwrap_or_default();
            let default_gw = parse_macos_route_default(&route_raw);
            let dns = parse_macos_scutil_dns(&scutil_raw);
            parse_macos_ifconfig(
                &ifconfig_raw,
                default_gw.as_ref().map(|(i, g)| (i.as_str(), g.as_str())),
                &dns,
                &wifi_ifaces,
            )
        }

        #[cfg(target_os = "windows")]
        {
            let ps = concat!(
                "@(Get-NetIPConfiguration -ErrorAction SilentlyContinue | ForEach-Object {",
                "  $adp = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue;",
                "  [PSCustomObject]@{",
                "    InterfaceAlias = $_.InterfaceAlias;",
                "    IPv4Address = ($_.IPv4Address | Select-Object -First 1 -ExpandProperty IPAddress);",
                "    IPv6Address = @($_.IPv6Address | Select-Object -ExpandProperty IPAddress);",
                "    NextHop = ($_.IPv4DefaultGateway | Select-Object -First 1 -ExpandProperty NextHop);",
                "    DNS = @($_.DNSServer.ServerAddresses | Select-Object -First 3);",
                "    LinkSpeedMbps = if ($adp -and $adp.TransmitLinkSpeed -gt 0 -and $adp.TransmitLinkSpeed -lt [uint64]::MaxValue) { [uint64]([math]::Round([double]$adp.TransmitLinkSpeed / 1000000)) } elseif ($adp -and $adp.ReceiveLinkSpeed -gt 0 -and $adp.ReceiveLinkSpeed -lt [uint64]::MaxValue) { [uint64]([math]::Round([double]$adp.ReceiveLinkSpeed / 1000000)) } else { $null };",
                "    MacAddress = $adp.MacAddress;",
                "    Status = \"$($adp.Status)\"",
                "  }",
                "}) | ConvertTo-Json -Compress -Depth 3"
            );
            run_command_bounded(
                "powershell",
                &["-NoProfile", "-NonInteractive", "-Command", ps],
                ANOMALY_CMD_TIMEOUT,
                ANOMALY_CMD_MAX_BYTES,
            )
            .map(|out| parse_windows_net_ip_config_json(&out, &wifi_ifaces))
            .unwrap_or_default()
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = wifi_ifaces;
            Vec::new()
        }
    };

    if !interfaces.is_empty() {
        let counters = collect_sysinfo_network_counters();
        enrich_interfaces_with_counters(&mut interfaces, &counters);
    }
    interfaces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers_cover_linux_macos_and_windows_wifi_and_arp() {
        let iw = "\
Connected to aa:bb:cc:dd:ee:ff (on wlan0)
\tSSID: HomeNet
\tfreq: 5180
\tsignal: -54 dBm
";
        let obs = parse_linux_iw_link(iw).expect("iw link");
        assert_eq!(obs.ssid, "HomeNet");
        assert_eq!(obs.bssid.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(obs.signal_dbm, Some(-54));

        let nmcli = "yes:CorpWiFi:11\\:22\\:33\\:44\\:55\\:66:WPA2:78\nno:CorpWiFi:aa\\:bb\\:cc\\:dd\\:ee\\:00:--:90\n";
        let list = parse_nmcli_wifi(nmcli);
        assert_eq!(list.len(), 2);
        assert!(list[0].is_connected);
        assert_eq!(list[0].bssid.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(list[1].security.as_deref(), Some("--"));

        let airport = "     agrCtlRSSI: -48\n     link auth: wpa2-psk\n     BSSID: aa:bb:cc:11:22:33\n     SSID: Studio\n     channel: 36,1\n";
        let mac = parse_macos_airport(airport).expect("airport");
        assert_eq!(mac.ssid, "Studio");
        assert_eq!(mac.security.as_deref(), Some("wpa2-psk"));

        let netsh = "    Name                   : Wi-Fi\n    State                  : connected\n    SSID                   : Office\n    BSSID                  : 00:11:22:33:44:55\n    Authentication         : WPA3-Personal\n    Channel                : 149\n";
        let win = parse_windows_netsh_wlan(netsh).expect("netsh");
        assert_eq!(win.ssid, "Office");
        assert_eq!(win.security.as_deref(), Some("WPA3-Personal"));

        let proc_arp = "IP address HW type Flags HW address Mask Device\n192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n192.168.1.2 0x1 0x0 00:00:00:00:00:00 * eth0\n";
        assert_eq!(parse_linux_proc_arp(proc_arp).len(), 1);

        let ip_n = "192.168.1.50 dev wlan0 lladdr 10:20:30:40:50:60 REACHABLE\n";
        assert_eq!(parse_ip_neigh(ip_n)[0].mac, "10:20:30:40:50:60");

        let bsd_win = "? (192.168.1.1) at aa:bb:cc:dd:ee:01 on en0 ifscope [ethernet]\n  192.168.1.2           aa-bb-cc-dd-ee-02     dynamic\n";
        assert_eq!(parse_bsd_win_arp(bsd_win).len(), 2);
    }

    #[test]
    fn mon09_evil_twin_does_not_poison_baseline_and_catches_unconnected_rogue() {
        let mut detector = NetworkAnomalyDetector::new();
        let now = Utc::now();
        let legit = WifiConnectionObservation {
            ssid: "OfficeSecure".into(),
            bssid: Some("11:22:33:44:55:66".into()),
            security: Some("WPA3-Personal".into()),
            signal_dbm: Some(-50),
            channel: None,
            interface: None,
            is_connected: true,
            ..Default::default()
        };
        assert!(
            detector
                .evaluate_wifi_observations(&[legit], false, now)
                .is_empty()
        );

        // Standalone unconnected Evil Twin while legit AP is out of range.
        let rogue_unconnected = WifiConnectionObservation {
            ssid: "OfficeSecure".into(),
            bssid: Some("de:ad:be:ef:00:01".into()),
            security: Some("Open".into()),
            signal_dbm: Some(-35),
            channel: None,
            interface: None,
            is_connected: false,
            ..Default::default()
        };
        let a1 = detector.evaluate_wifi_observations(
            std::slice::from_ref(&rogue_unconnected),
            false,
            now,
        );
        assert_eq!(a1.len(), 1);
        assert_eq!(a1[0].kind, NetworkAnomalyKind::WifiEvilTwinOrDowngrade);

        // Even if the client later connects to the attacker's downgraded AP twice, baseline must
        // keep alerting (`WPA3-Personal` label & `known_bssids` untouched).
        let rogue_connected = WifiConnectionObservation {
            is_connected: true,
            ..rogue_unconnected
        };
        let a2 =
            detector.evaluate_wifi_observations(std::slice::from_ref(&rogue_connected), false, now);
        let a3 = detector.evaluate_wifi_observations(&[rogue_connected], false, now);
        assert_eq!(a2.len(), 1);
        assert_eq!(a3.len(), 1);
        assert!(a3[0].detail.contains("WPA3-Personal"));
    }

    #[test]
    fn phase4_network_interface_parsers_cover_linux_macos_and_windows() {
        let mut wifi_set = HashSet::new();
        wifi_set.insert("wlan0".to_string());
        wifi_set.insert("en0".to_string());
        wifi_set.insert("Wi-Fi".to_string());

        let ip_addr_json = r#"[
          {"ifname":"lo","operstate":"UNKNOWN","addr_info":[{"family":"inet","local":"127.0.0.1"}]},
          {"ifname":"wlan0","operstate":"UP","link_type":"ether","addr_info":[
            {"family":"inet","local":"192.168.1.42","prefixlen":24},
            {"family":"inet6","local":"fd00::42","scope":"global"}
          ]}
        ]"#;
        let ip_route_json = r#"[{"dst":"default","gateway":"192.168.1.1","dev":"wlan0"}]"#;
        let dns = parse_resolv_conf_dns("# comment\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n");
        let mut speeds = HashMap::new();
        speeds.insert("wlan0".to_string(), 866u64);
        let lin_if =
            parse_linux_ip_addr_and_route(ip_addr_json, ip_route_json, &dns, &speeds, &wifi_set);
        assert_eq!(lin_if.len(), 1);
        assert_eq!(lin_if[0].name, "wlan0");
        assert_eq!(lin_if[0].ipv4.as_deref(), Some("192.168.1.42"));
        assert_eq!(lin_if[0].ipv6.as_deref(), Some("fd00::42"));
        assert_eq!(lin_if[0].gateway.as_deref(), Some("192.168.1.1"));
        assert_eq!(lin_if[0].dns_servers, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(lin_if[0].link_speed_mbps, Some(866));
        assert!(lin_if[0].is_up && lin_if[0].is_wifi);

        let route_mac = parse_macos_route_default("   gateway: 10.0.0.1\n interface: en0\n");
        assert_eq!(route_mac, Some(("en0".to_string(), "10.0.0.1".to_string())));
        let dns_mac = parse_macos_scutil_dns(
            "resolver #1\n  nameserver[0] : 8.8.8.8\n  nameserver[1] : 1.1.1.1\n",
        );
        assert_eq!(dns_mac, vec!["8.8.8.8", "1.1.1.1"]);
        let ifconfig_mac = concat!(
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n",
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n",
            "\tstatus: active\n\tinet 10.0.0.25 netmask 0xffffff00 broadcast 10.0.0.255\n",
            "\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x6\n",
            "\tmedia: autoselect (1000baseT <full-duplex>)\n",
        );
        let mac_if = parse_macos_ifconfig(
            ifconfig_mac,
            route_mac.as_ref().map(|(i, g)| (i.as_str(), g.as_str())),
            &dns_mac,
            &wifi_set,
        );
        assert_eq!(mac_if.len(), 1);
        assert_eq!(mac_if[0].name, "en0");
        assert_eq!(mac_if[0].ipv4.as_deref(), Some("10.0.0.25"));
        assert_eq!(mac_if[0].gateway.as_deref(), Some("10.0.0.1"));
        assert_eq!(mac_if[0].link_speed_mbps, Some(1000));
        assert!(mac_if[0].is_wifi);

        let win_json = r#"[{"InterfaceAlias":"Wi-Fi","IPv4Address":"192.168.50.10","IPv6Address":null,"NextHop":"192.168.50.1","DNS":["1.1.1.1"],"LinkSpeedMbps":1200,"Status":"Up"}]"#;
        let win_if = parse_windows_net_ip_config_json(win_json, &wifi_set);
        assert_eq!(win_if.len(), 1);
        assert_eq!(win_if[0].ipv4.as_deref(), Some("192.168.50.10"));
        assert_eq!(win_if[0].gateway.as_deref(), Some("192.168.50.1"));
        assert_eq!(win_if[0].link_speed_mbps, Some(1200));
        assert!(win_if[0].is_up && win_if[0].is_wifi);
    }

    #[test]
    fn macos_sequoia_system_profiler_parses_normal_and_redacted_wifi_json() {
        let sequoia_json = serde_json::json!({
            "SPAirPortDataType": [{
                "spairport_airport_interfaces": [{
                    "_name": "en0",
                    "spairport_status_information": "spairport_status_connected",
                    "spairport_current_network_information": {
                        "_name": "Studio5G",
                        "spairport_network_bssid": "AA:BB:CC:11:22:33",
                        "spairport_security_mode": "spairport_security_mode_wpa3_personal",
                        "spairport_signal_noise": "-48 dBm / -92 dBm",
                        "spairport_network_channel": "36 (5GHz, 80MHz)"
                    },
                    "spairport_airport_other_local_wireless_networks": [
                        {
                            "_name": "Studio5G",
                            "spairport_network_bssid": "de:ad:be:ef:00:99",
                            "spairport_security_mode": "spairport_security_mode_none",
                            "spairport_signal_noise": "-38 dBm / -92 dBm",
                            "spairport_network_channel": "36 (5GHz, 20MHz)"
                        },
                        {
                            "_name": "<redacted>",
                            "spairport_network_bssid": "<redacted>",
                            "spairport_security_mode": "spairport_security_mode_none"
                        }
                    ]
                }]
            }]
        })
        .to_string();

        let obs = parse_macos_system_profiler_wifi(&sequoia_json);
        assert_eq!(obs.len(), 2, "redacted SSID must be ignored cleanly");
        assert!(obs[0].is_connected);
        assert_eq!(obs[0].ssid, "Studio5G");
        assert_eq!(obs[0].bssid.as_deref(), Some("aa:bb:cc:11:22:33"));
        assert_eq!(obs[0].security.as_deref(), Some("WPA3 Personal"));
        assert_eq!(obs[0].signal_dbm, Some(-48));
        assert_eq!(obs[0].noise_dbm, Some(-92));
        assert_eq!(obs[0].snr_db, Some(44));
        assert_eq!(obs[0].channel, Some(36));
        assert_eq!(obs[0].interface.as_deref(), Some("en0"));

        assert!(!obs[1].is_connected);
        assert_eq!(obs[1].security.as_deref(), Some("Open"));
        assert_eq!(obs[1].signal_dbm, Some(-38));
        assert_eq!(obs[1].noise_dbm, Some(-92));
        assert_eq!(obs[1].snr_db, Some(54));

        // Evil-Twin check fires cleanly when rogue Open AP shares SSID alongside WPA3 AP.
        let mut detector = NetworkAnomalyDetector::new();
        let alerts = detector.evaluate_wifi_observations(&obs, false, Utc::now());
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, NetworkAnomalyKind::WifiEvilTwinOrDowngrade);

        // Redacted or omitted BSSID on Sequoia still produces observation & catches downgrade.
        let redacted_bssid_wpa3 = serde_json::json!({
            "SPAirPortDataType": [{
                "spairport_airport_interfaces": [{
                    "_name": "en0",
                    "spairport_status_information": "spairport_status_connected",
                    "spairport_current_network_information": {
                        "_name": "CorpNet",
                        "spairport_network_bssid": "<redacted>",
                        "spairport_security_mode": "spairport_security_mode_wpa3_transition",
                        "spairport_signal_noise": "-52 dBm / -95 dBm",
                        "spairport_network_channel": "149 (5GHz, 80MHz)"
                    }
                }]
            }]
        })
        .to_string();
        let base_obs = parse_macos_system_profiler_wifi(&redacted_bssid_wpa3);
        assert_eq!(base_obs.len(), 1);
        assert!(base_obs[0].bssid.is_none());
        assert_eq!(
            base_obs[0].security.as_deref(),
            Some("WPA3/WPA2 Transition")
        );

        let mut d2 = NetworkAnomalyDetector::new();
        assert!(
            d2.evaluate_wifi_observations(&base_obs, false, Utc::now())
                .is_empty()
        );

        let missing_bssid_open = serde_json::json!({
            "SPAirPortDataType": [{
                "spairport_airport_interfaces": [{
                    "_name": "en0",
                    "spairport_status_information": "spairport_status_connected",
                    "spairport_current_network_information": {
                        "_name": "CorpNet",
                        "spairport_security_mode": "spairport_security_mode_none"
                    }
                }]
            }]
        })
        .to_string();
        let downgraded_obs = parse_macos_system_profiler_wifi(&missing_bssid_open);
        assert_eq!(downgraded_obs.len(), 1);
        assert!(downgraded_obs[0].bssid.is_none());
        let downgrade_alerts = d2.evaluate_wifi_observations(&downgraded_obs, false, Utc::now());
        assert_eq!(downgrade_alerts.len(), 1);
        assert_eq!(
            downgrade_alerts[0].kind,
            NetworkAnomalyKind::WifiEvilTwinOrDowngrade
        );

        // Disconnected interface emits no connected observation, malformed JSON emits empty.
        let disconnected = serde_json::json!({
            "SPAirPortDataType": [{
                "spairport_airport_interfaces": [{
                    "_name": "en0",
                    "spairport_status_information": "spairport_status_not_connected",
                    "spairport_current_network_information": {
                        "_name": "OldNet",
                        "spairport_security_mode": "spairport_security_mode_wpa2_personal"
                    }
                }]
            }]
        })
        .to_string();
        assert!(parse_macos_system_profiler_wifi(&disconnected).is_empty());
        assert!(parse_macos_system_profiler_wifi("{invalid").is_empty());

        let airport = concat!(
            "     agrCtlRSSI: -54\n",
            "    agrCtlNoise: -91\n",
            "           SSID: OfficeWiFi\n",
            "          BSSID: aa:bb:cc:dd:ee:ff\n",
            "        channel: 149,80\n",
            "      link auth: wpa2-psk\n",
        );
        let ap = parse_macos_airport(airport).expect("airport parse");
        assert_eq!(ap.signal_dbm, Some(-54));
        assert_eq!(ap.noise_dbm, Some(-91));
        assert_eq!(ap.snr_db, Some(37));
        assert_eq!(ap.channel, Some(149));
    }

    #[test]
    fn virtual_interface_and_link_local_helpers_classify_accurately() {
        for name in [
            "lo",
            "lo0",
            "lo:0",
            "utun3",
            "tun0",
            "tap1",
            "awdl0",
            "llw0",
            "bridge0",
            "docker0",
            "veth1234",
            "virbr0",
            "ap1",
            "anpi0",
            "wg0",
            "tailscale0",
            "vmnet8",
            "vboxnet0",
            "vEthernet (WSL)",
            "br-abcdef",
            "cni0",
            "flannel.1",
            "zt12345",
            "ztrta24abc",
            "ZTRTA24ABC",
            "gif0",
            "stf0",
            "podman0",
            "kube-ipvs0",
            "cali1234",
            "cilium_host",
            "Loopback Pseudo-Interface 1",
            "wg-mullvad",
            "zt_0",
        ] {
            assert!(
                is_virtual_interface_name(name),
                "expected '{name}' to be classified as virtual"
            );
        }
        for name in [
            "en0", "eth0", "wlan0", "wlp3s0", "Wi-Fi", "Ethernet", "app0", "wgx0", "ztest0",
        ] {
            assert!(
                !is_virtual_interface_name(name),
                "expected '{name}' to be classified as physical"
            );
        }

        assert!(is_link_local_ipv6("fe80::1"));
        assert!(is_link_local_ipv6("fe80::1%en0"));
        assert!(is_link_local_ipv6("FE80::abcd:1234%12"));
        assert!(is_link_local_ipv6("::1"));
        assert!(is_link_local_ipv6("::"));
        assert!(is_link_local_ipv6("::ffff:127.0.0.1"));
        assert!(is_link_local_ipv6("::ffff:169.254.1.2"));
        assert!(is_link_local_ipv6("::ffff:0.0.0.0"));
        assert!(!is_link_local_ipv6("::ffff:8.8.8.8"));
        assert!(!is_link_local_ipv6("2001:db8::42"));
        assert!(!is_link_local_ipv6("fd00::1234"));
        assert!(!is_link_local_ipv6("not-an-ip"));

        let mut preferred = None;
        prefer_ipv6(&mut preferred, "not-an-ip");
        assert!(preferred.is_none());
        prefer_ipv6(&mut preferred, "::ffff:127.0.0.1");
        assert_eq!(preferred.as_deref(), Some("::ffff:127.0.0.1"));
        prefer_ipv6(&mut preferred, "2001:db8::9");
        assert_eq!(preferred.as_deref(), Some("2001:db8::9"));
    }

    #[test]
    fn parsers_populate_mac_virtual_prefer_global_ipv6_and_sort_order() {
        let mut wifi_set = HashSet::new();
        wifi_set.insert("en0".to_string());
        wifi_set.insert("wlan0".to_string());

        // Linux: link-local precedes global IPv6, plus docker0 virtual + invalid broadcast MAC + down eth1
        let linux_addr = serde_json::json!([
            {
                "ifname": "docker0",
                "operstate": "UP",
                "address": "02:42:ac:11:00:01",
                "addr_info": [
                    {"family": "inet", "local": "172.17.0.1", "scope": "global"}
                ]
            },
            {
                "ifname": "eth1",
                "operstate": "DOWN",
                "address": "ff:ff:ff:ff:ff:ff",
                "addr_info": [
                    {"family": "inet", "local": "10.0.2.15", "scope": "global"}
                ]
            },
            {
                "ifname": "eth0",
                "operstate": "UP",
                "address": "AA:BB:CC:DD:EE:10",
                "addr_info": [
                    {"family": "inet", "local": "192.168.10.5", "scope": "global"}
                ]
            },
            {
                "ifname": "wlan0",
                "operstate": "UP",
                "address": "00:11:22:33:44:55",
                "addr_info": [
                    {"family": "inet", "local": "192.168.1.42", "scope": "global"},
                    {"family": "inet6", "local": "fe80::1234", "scope": "link"},
                    {"family": "inet6", "local": "2001:db8::99", "scope": "global"}
                ]
            }
        ])
        .to_string();
        let linux_route = serde_json::json!([
            {"dst": "default", "gateway": "192.168.1.1", "dev": "wlan0"}
        ])
        .to_string();
        let lin_if = parse_linux_ip_addr_and_route(
            &linux_addr,
            &linux_route,
            &[],
            &HashMap::new(),
            &wifi_set,
        );
        let names: Vec<&str> = lin_if.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["wlan0", "eth0", "docker0", "eth1"]);
        assert_eq!(lin_if[0].ipv6.as_deref(), Some("2001:db8::99"));
        assert_eq!(lin_if[0].mac_address.as_deref(), Some("00:11:22:33:44:55"));
        assert!(!lin_if[0].is_virtual);
        assert_eq!(lin_if[1].mac_address.as_deref(), Some("aa:bb:cc:dd:ee:10"));
        assert!(!lin_if[1].is_virtual);
        assert!(lin_if[2].is_virtual);
        assert!(lin_if[3].mac_address.is_none());

        // macOS: en0 has both fe80::1%en0 and 2001:db8::42, plus ether mac, and utun3 virtual up
        let ifconfig_mac = concat!(
            "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n",
            "\tinet 100.64.0.1 --> 100.64.0.2 netmask 0xffffffff\n",
            "\tinet6 fe80::cafe%utun3 prefixlen 64 scopeid 0x9\n",
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n",
            "\tether AA:BB:CC:DD:EE:FF\n",
            "\tstatus: active\n",
            "\tinet 10.0.0.25 netmask 0xffffff00 broadcast 10.0.0.255\n",
            "\tinet6 fe80::1%en0 prefixlen 64 scopeid 0x6\n",
            "\tinet6 2001:db8::42 prefixlen 64\n",
            "\tmedia: autoselect (1000baseT <full-duplex>)\n",
        );
        let mac_if = parse_macos_ifconfig(ifconfig_mac, Some(("en0", "10.0.0.1")), &[], &wifi_set);
        assert_eq!(mac_if.len(), 2);
        assert_eq!(mac_if[0].name, "en0");
        assert_eq!(mac_if[0].ipv6.as_deref(), Some("2001:db8::42"));
        assert_eq!(mac_if[0].mac_address.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert!(!mac_if[0].is_virtual);
        assert_eq!(mac_if[1].name, "utun3");
        assert!(mac_if[1].is_virtual);
        assert_eq!(mac_if[1].ipv6.as_deref(), Some("fe80::cafe"));

        // Windows: MacAddress hyphen-normalized, IPv6 prefers global over link-local, virtual sorted after physical
        let win_json = serde_json::json!([
            {
                "InterfaceAlias": "vEthernet (WSL)",
                "IPv4Address": "172.24.0.1",
                "IPv6Address": "fe80::1%20",
                "MacAddress": "00-15-5D-01-02-03",
                "Status": "Up"
            },
            {
                "InterfaceAlias": "Wi-Fi",
                "IPv4Address": "192.168.50.10",
                "IPv6Address": ["fe80::abc%8", "2001:db8::50"],
                "NextHop": "192.168.50.1",
                "DNS": ["1.1.1.1"],
                "LinkSpeedMbps": 1200,
                "MacAddress": "12-34-56-78-9A-BC",
                "Status": "Up"
            }
        ])
        .to_string();
        let win_if = parse_windows_net_ip_config_json(&win_json, &wifi_set);
        assert_eq!(win_if.len(), 2);
        assert_eq!(win_if[0].name, "Wi-Fi");
        assert_eq!(win_if[0].ipv6.as_deref(), Some("2001:db8::50"));
        assert_eq!(win_if[0].mac_address.as_deref(), Some("12:34:56:78:9a:bc"));
        assert!(!win_if[0].is_virtual);
        assert_eq!(win_if[1].name, "vEthernet (WSL)");
        assert!(win_if[1].is_virtual);
    }

    #[test]
    fn enrich_interfaces_with_counters_supports_exact_and_case_insensitive_matching() {
        let make_iface = |name: &str| NetworkInterfaceSummary {
            name: name.to_string(),
            ipv4: None,
            ipv6: None,
            gateway: None,
            dns_servers: Vec::new(),
            link_speed_mbps: None,
            is_up: true,
            is_wifi: false,
            mac_address: None,
            is_virtual: false,
            rx_bytes: 0,
            tx_bytes: 0,
        };
        let counters = vec![("wi-fi".to_string(), 1024, 2048)];

        let mut posix = vec![make_iface("Wi-Fi")];
        enrich_interfaces_with_counters_inner(&mut posix, &counters, false);
        assert_eq!(posix[0].rx_bytes, 0);
        assert_eq!(posix[0].tx_bytes, 0);

        let mut win = vec![make_iface("Wi-Fi")];
        enrich_interfaces_with_counters_inner(&mut win, &counters, true);
        assert_eq!(win[0].rx_bytes, 1024);
        assert_eq!(win[0].tx_bytes, 2048);
    }

    #[test]
    fn latency_probe_with_mock_clamps_timeout_and_falls_back() {
        let mut seen_timeouts = Vec::new();
        let mut attempts = Vec::new();
        let snap = probe_network_latency_with(
            &[("1.1.1.1", 443), ("8.8.8.8", 443)],
            Duration::from_millis(10),
            |host, port, t| {
                seen_timeouts.push(t);
                attempts.push(format!("{host}:{port}"));
                if host == "8.8.8.8" { Some(18.5) } else { None }
            },
        );
        assert_eq!(
            seen_timeouts,
            vec![MIN_LATENCY_TIMEOUT, MIN_LATENCY_TIMEOUT]
        );
        assert_eq!(attempts, vec!["1.1.1.1:443", "8.8.8.8:443"]);
        assert!(snap.reachable);
        assert_eq!(snap.target, "8.8.8.8:443");
        assert_eq!(snap.rtt_ms, Some(18.5));

        let mut seen_max = None;
        let down = probe_network_latency_with(
            &[("2001:db8::1", 443)],
            Duration::from_secs(30),
            |_, _, t| {
                seen_max = Some(t);
                None
            },
        );
        assert_eq!(seen_max, Some(MAX_LATENCY_TIMEOUT));
        assert!(!down.reachable);
        assert_eq!(down.rtt_ms, None);
        assert_eq!(down.target, "[2001:db8::1]:443");

        let cancelled = probe_network_latency_with_cancel(
            &[("1.1.1.1", 443)],
            Duration::from_millis(250),
            || true,
        );
        assert!(cancelled.is_none());
    }

    #[test]
    fn macos_ifconfig_handles_lo_prefixed_names_and_ipv6_only_up() {
        let ifconfig_mac = concat!(
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n",
            "local0: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n",
            "\tinet6 2001:db8::77 prefixlen 64\n",
        );
        let parsed = parse_macos_ifconfig(ifconfig_mac, None, &[], &HashSet::new());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "local0");
        assert!(parsed[0].is_up);
        assert_eq!(parsed[0].ipv6.as_deref(), Some("2001:db8::77"));
    }

    #[test]
    fn interface_summary_serde_backwards_compatible_with_legacy_json() {
        let legacy = serde_json::json!({
            "name": "eth0",
            "ipv4": "192.168.1.10",
            "ipv6": null,
            "gateway": "192.168.1.1",
            "link_speed_mbps": 1000,
            "is_up": true,
            "is_wifi": false
        })
        .to_string();
        let parsed: NetworkInterfaceSummary =
            serde_json::from_str(&legacy).expect("legacy NetworkInterfaceSummary");
        assert_eq!(parsed.mac_address, None);
        assert!(!parsed.is_virtual);
        assert_eq!(parsed.rx_bytes, 0);
        assert_eq!(parsed.tx_bytes, 0);
    }
}
