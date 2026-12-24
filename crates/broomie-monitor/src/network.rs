//! Read-only per-process network connection and socket attribution telemetry.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::time::Duration;
use std::time::Instant;

use broomie_platform::{ProcessInfo, ProcessInspector};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;
use crate::mmdb::{MmdbReader, parse_and_lookup_ip};
use crate::network_intel::ServicePortCatalog;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const NETWORK_CMD_TIMEOUT: Duration = Duration::from_millis(1400);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const MAX_NET_CMD_BYTES: u64 = 2 * 1024 * 1024;

/// Transport protocol of a parsed socket table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketProtocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
}

/// Normalized socket state decoded from `/proc/net/*` or OS tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketState {
    /// Connected socket (`01` / `ESTABLISHED`).
    Established,
    /// Passive listening socket (`0A` / `LISTEN`).
    Listen,
    /// Any other socket state (e.g. `TIME_WAIT`, `CLOSE`, `SYN_SENT`).
    Other,
}

/// Decoded row from Linux `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcSocketEntry {
    /// Transport protocol (`Tcp` or `Udp`).
    pub protocol: SocketProtocol,
    /// Whether the row came from an IPv6 table (`tcp6` / `udp6`).
    pub is_ipv6: bool,
    /// Decoded local IP address string.
    pub local_addr: String,
    /// Local port number.
    pub local_port: u16,
    /// Decoded remote IP address string.
    pub remote_addr: String,
    /// Remote port number.
    pub remote_port: u16,
    /// Normalized socket state.
    pub state: SocketState,
    /// Uppercase two-digit hex state code from column `st`.
    pub state_hex: String,
    /// Kernel socket inode used to attribute sockets via `/proc/<pid>/fd`.
    pub inode: u64,
}

/// Aggregated network socket summary attributed to a single process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSocketSummary {
    /// Process identifier.
    pub pid: u32,
    /// Process executable name.
    pub process_name: String,
    /// Count of established TCP connections.
    pub tcp_established: usize,
    /// Count of listening TCP sockets.
    pub tcp_listen: usize,
    /// Count of UDP sockets.
    pub udp_sockets: usize,
    /// Sorted, deduplicated local bound/ephemeral ports (`> 0`).
    pub local_ports: Vec<u16>,
    /// Sorted, deduplicated remote `ip:port` endpoints.
    pub remote_endpoints: Vec<String>,
    /// Service-port and offline GeoIP/ASN enrichments for `remote_endpoints`.
    #[serde(default)]
    pub enriched_remotes: Vec<EnrichedRemoteEndpoint>,
}

/// Active listening port discovered on localhost or LAN interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPortEntry {
    /// Bound port number (`> 0`).
    pub port: u16,
    /// Protocol label (`"TCP"` or `"UDP"`).
    pub protocol: String,
    /// Bound local IP address (`127.0.0.1`, `0.0.0.0`, `::1`, `::`, `*`, etc.).
    pub bind_addr: String,
    /// Owning process ID.
    pub pid: u32,
    /// Owning process name.
    pub process_name: String,
    /// Recognized service name from embedded catalog, if known (`"HTTP"`, `"PostgreSQL"`, etc.).
    #[serde(default)]
    pub service: Option<String>,
    /// `true` when bound strictly to loopback (`127.0.0.1`, `::1`, `localhost`).
    pub is_loopback: bool,
}

/// Enriched per-socket connection/listener row for Active Socket Inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketConnectionRow {
    /// Owning process ID.
    pub pid: u32,
    /// Owning process name.
    pub process_name: String,
    /// Transport protocol (`"TCP"` or `"UDP"`).
    pub protocol: String,
    /// Normalized socket state (`"LISTEN"`, `"ESTABLISHED"`, `"UDP"`, `"OTHER"`).
    pub state: String,
    /// Local bound address.
    pub local_addr: String,
    /// Local port number.
    pub local_port: u16,
    /// Remote peer IP address, if connected.
    #[serde(default)]
    pub remote_addr: Option<String>,
    /// Remote port number, if connected.
    #[serde(default)]
    pub remote_port: Option<u16>,
    /// Recognized service name (`HTTPS`, `PostgreSQL`, etc.).
    #[serde(default)]
    pub service: Option<String>,
    /// ISO 3166-1 alpha-2 country code from opt-in GeoIP `.mmdb`.
    #[serde(default)]
    pub country_code: Option<String>,
    /// Autonomous System organization name from opt-in ASN `.mmdb`.
    #[serde(default)]
    pub asn_org: Option<String>,
}

/// Combined live socket connections and deduplicated listening ports snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketInspectionSnapshot {
    /// Enriched live sockets (`LISTEN`, `ESTABLISHED`, `UDP`, etc.).
    pub connections: Vec<SocketConnectionRow>,
    /// Deduplicated listening TCP/UDP dev ports ranked cleanly by port ascending.
    pub listening_ports: Vec<ListeningPortEntry>,
}

#[derive(Default)]
struct ProcessAcc {
    process_name: String,
    tcp_established: usize,
    tcp_listen: usize,
    udp_sockets: usize,
    local_ports: BTreeSet<u16>,
    remote_endpoints: BTreeSet<String>,
}

impl ProcessAcc {
    fn into_summary(self, pid: u32) -> ProcessSocketSummary {
        ProcessSocketSummary {
            pid,
            process_name: self.process_name,
            tcp_established: self.tcp_established,
            tcp_listen: self.tcp_listen,
            udp_sockets: self.udp_sockets,
            local_ports: self.local_ports.into_iter().collect(),
            remote_endpoints: self.remote_endpoints.into_iter().collect(),
            enriched_remotes: Vec::new(),
        }
    }
}

fn sort_summaries(summaries: &mut [ProcessSocketSummary]) {
    summaries.sort_by(|a, b| {
        let total_a = a.tcp_established + a.tcp_listen + a.udp_sockets;
        let total_b = b.tcp_established + b.tcp_listen + b.udp_sockets;
        total_b
            .cmp(&total_a)
            .then_with(|| b.tcp_established.cmp(&a.tcp_established))
            .then_with(|| a.pid.cmp(&b.pid))
    });
}

fn decode_proc_ip_port_addr(field: &str, is_ipv6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = field.rsplit_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_ipv6 {
        if addr_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(addr_hex, 16).ok()?;
        let ip = Ipv4Addr::from(word.to_ne_bytes());
        return Some((IpAddr::V4(ip), port));
    }

    if addr_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    let (chunks, remainder) = addr_hex.as_bytes().as_chunks::<8>();
    if !remainder.is_empty() || chunks.len() != 4 {
        return None;
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        let chunk_str = std::str::from_utf8(chunk).ok()?;
        let word = u32::from_str_radix(chunk_str, 16).ok()?;
        let ne = word.to_ne_bytes();
        let offset = idx * 4;
        bytes[offset..offset + 4].copy_from_slice(&ne);
    }
    let ip = Ipv6Addr::from(bytes);
    Some((IpAddr::V6(ip), port))
}

fn decode_proc_ip_port(field: &str, is_ipv6: bool) -> Option<(String, u16)> {
    decode_proc_ip_port_addr(field, is_ipv6).map(|(ip, port)| (ip.to_string(), port))
}

/// Decodes Linux `/proc/net/{tcp,tcp6,udp,udp6}` table text into [`ProcSocketEntry`] rows.
pub fn parse_proc_net_table(raw: &str, is_ipv6: bool, is_udp: bool) -> Vec<ProcSocketEntry> {
    let protocol = if is_udp {
        SocketProtocol::Udp
    } else {
        SocketProtocol::Tcp
    };
    let mut out = Vec::new();

    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let Some(_sl) = cols.next() else {
            continue;
        };
        let Some(local_field) = cols.next() else {
            continue;
        };
        let Some(remote_field) = cols.next() else {
            continue;
        };
        let Some(state_field) = cols.next() else {
            continue;
        };
        // Skip tx_queue:rx_queue (4), tr:tm->when (5), retrnsmt (6), uid (7), timeout (8) -> inode (9).
        let Some(inode_field) = cols.nth(5) else {
            continue;
        };

        let Some((local_addr, local_port)) = decode_proc_ip_port(local_field, is_ipv6) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = decode_proc_ip_port(remote_field, is_ipv6) else {
            continue;
        };
        let Ok(inode) = inode_field.parse::<u64>() else {
            continue;
        };

        let state_hex = state_field.to_ascii_uppercase();
        let state = match state_hex.as_str() {
            "01" => SocketState::Established,
            "0A" => SocketState::Listen,
            _ => SocketState::Other,
        };

        out.push(ProcSocketEntry {
            protocol,
            is_ipv6,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            state_hex,
            inode,
        });
    }

    out
}

fn extract_port_from_endpoint(endpoint: &str) -> Option<u16> {
    let trimmed = endpoint.trim();
    if let Some((_, port_str)) = trimmed.rsplit_once("]:") {
        return port_str.parse::<u16>().ok();
    }
    if trimmed.matches(':').count() == 1 {
        let (_, port_str) = trimmed.split_once(':')?;
        return port_str.parse::<u16>().ok();
    }
    None
}

fn is_unspecified_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    trimmed.is_empty()
        || trimmed == "*:*"
        || trimmed.ends_with(":0")
        || trimmed.eq_ignore_ascii_case("0.0.0.0:0")
        || trimmed.eq_ignore_ascii_case("[::]:0")
}

struct PendingLsofSocket {
    name: String,
    proto_hint: Option<SocketProtocol>,
    tcp_state: Option<String>,
}

fn flush_lsof_socket(
    acc_map: &mut HashMap<u32, ProcessAcc>,
    pid: Option<u32>,
    pending: &mut Option<PendingLsofSocket>,
) {
    let Some(sock) = pending.take() else {
        return;
    };
    let Some(pid) = pid else {
        return;
    };

    let acc = acc_map.entry(pid).or_default();

    let is_tcp = sock.tcp_state.is_some() || sock.proto_hint == Some(SocketProtocol::Tcp);
    if is_tcp {
        match sock.tcp_state.as_deref() {
            Some("LISTEN") => acc.tcp_listen += 1,
            Some("ESTABLISHED") => acc.tcp_established += 1,
            _ => {}
        }
    } else {
        acc.udp_sockets += 1;
    }

    if let Some((local_part, remote_part)) = sock.name.split_once("->") {
        if let Some(port) = extract_port_from_endpoint(local_part)
            && port > 0
        {
            acc.local_ports.insert(port);
        }
        let remote_trimmed = remote_part.trim();
        if !is_unspecified_endpoint(remote_trimmed) {
            acc.remote_endpoints.insert(remote_trimmed.to_string());
        }
    } else if let Some(port) = extract_port_from_endpoint(&sock.name)
        && port > 0
    {
        acc.local_ports.insert(port);
    }
}

/// Parses `lsof -nP -iTCP -iUDP -F pcnPT` field output into [`ProcessSocketSummary`] entries.
pub fn parse_lsof_network_output(raw: &str) -> Vec<ProcessSocketSummary> {
    let mut acc_map: HashMap<u32, ProcessAcc> = HashMap::new();
    let mut current_pid: Option<u32> = None;
    let mut pending: Option<PendingLsofSocket> = None;
    let mut pending_proto: Option<SocketProtocol> = None;

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let mut chars = trimmed.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let value = chars.as_str();

        match tag {
            'p' => {
                flush_lsof_socket(&mut acc_map, current_pid, &mut pending);
                pending_proto = None;
                current_pid = value.trim().parse::<u32>().ok();
                if let Some(pid) = current_pid {
                    acc_map.entry(pid).or_default();
                }
            }
            'c' => {
                if let Some(pid) = current_pid {
                    let name = value.trim();
                    if !name.is_empty() {
                        acc_map.entry(pid).or_default().process_name = name.to_string();
                    }
                }
            }
            'f' => {
                flush_lsof_socket(&mut acc_map, current_pid, &mut pending);
                pending_proto = None;
            }
            'P' => {
                flush_lsof_socket(&mut acc_map, current_pid, &mut pending);
                let proto_upper = value.trim().to_ascii_uppercase();
                pending_proto = match proto_upper.as_str() {
                    "TCP" => Some(SocketProtocol::Tcp),
                    "UDP" => Some(SocketProtocol::Udp),
                    _ => None,
                };
            }
            'n' => {
                flush_lsof_socket(&mut acc_map, current_pid, &mut pending);
                pending = Some(PendingLsofSocket {
                    name: value.trim().to_string(),
                    proto_hint: pending_proto.take(),
                    tcp_state: None,
                });
            }
            'T' => {
                if let Some(ref mut sock) = pending
                    && let Some(st) = value.strip_prefix("ST=")
                {
                    sock.tcp_state = Some(st.trim().to_ascii_uppercase());
                }
            }
            _ => {}
        }
    }

    flush_lsof_socket(&mut acc_map, current_pid, &mut pending);

    let mut summaries: Vec<ProcessSocketSummary> = acc_map
        .into_iter()
        .filter(|(_, acc)| {
            acc.tcp_established > 0
                || acc.tcp_listen > 0
                || acc.udp_sockets > 0
                || !acc.local_ports.is_empty()
        })
        .map(|(pid, acc)| acc.into_summary(pid))
        .collect();

    sort_summaries(&mut summaries);
    summaries
}

/// Parses Windows `netstat -ano` TCP and UDP rows grouped by PID into [`ProcessSocketSummary`] entries.
pub fn parse_windows_netstat_ano(raw: &str) -> Vec<ProcessSocketSummary> {
    let mut acc_map: HashMap<u32, ProcessAcc> = HashMap::new();

    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let Some(proto) = cols.next() else {
            continue;
        };
        let Some(local_ep) = cols.next() else {
            continue;
        };
        let Some(remote_ep) = cols.next() else {
            continue;
        };
        let Some(fourth) = cols.next() else {
            continue;
        };

        if proto.eq_ignore_ascii_case("TCP") || proto.eq_ignore_ascii_case("TCPv6") {
            let Some(pid_col) = cols.next() else {
                continue;
            };
            let Ok(pid) = pid_col.parse::<u32>() else {
                continue;
            };
            let acc = acc_map.entry(pid).or_default();
            if fourth.eq_ignore_ascii_case("LISTENING") {
                acc.tcp_listen += 1;
            } else if fourth.eq_ignore_ascii_case("ESTABLISHED") {
                acc.tcp_established += 1;
            }
            if let Some(port) = extract_port_from_endpoint(local_ep)
                && port > 0
            {
                acc.local_ports.insert(port);
            }
            if !is_unspecified_endpoint(remote_ep) {
                acc.remote_endpoints.insert(remote_ep.to_string());
            }
        } else if proto.eq_ignore_ascii_case("UDP") || proto.eq_ignore_ascii_case("UDPv6") {
            let Ok(pid) = fourth.parse::<u32>() else {
                continue;
            };
            let acc = acc_map.entry(pid).or_default();
            acc.udp_sockets += 1;
            if let Some(port) = extract_port_from_endpoint(local_ep)
                && port > 0
            {
                acc.local_ports.insert(port);
            }
            if !is_unspecified_endpoint(remote_ep) {
                acc.remote_endpoints.insert(remote_ep.to_string());
            }
        }
    }

    let mut summaries: Vec<ProcessSocketSummary> = acc_map
        .into_iter()
        .filter(|(_, acc)| {
            acc.tcp_established > 0
                || acc.tcp_listen > 0
                || acc.udp_sockets > 0
                || !acc.local_ports.is_empty()
        })
        .map(|(pid, acc)| acc.into_summary(pid))
        .collect();

    sort_summaries(&mut summaries);
    summaries
}

/// Samples live per-process network connections/sockets ONLY for `target_pids`,
/// reusing the caller-provided `processes` list without re-listing OS processes or truncating.
///
/// Strictly read-only and degrades gracefully on `EPERM` or unsupported environments.
pub fn sample_process_network_for_pids(
    processes: &[ProcessInfo],
    target_pids: &[u32],
) -> Vec<ProcessSocketSummary> {
    if target_pids.is_empty() || processes.is_empty() {
        return Vec::new();
    }

    let targets: HashSet<u32> = target_pids.iter().copied().collect();
    let mut pid_to_name: HashMap<u32, String> = HashMap::with_capacity(targets.len());
    for proc_info in processes {
        if targets.contains(&proc_info.pid) {
            pid_to_name.insert(proc_info.pid, proc_info.name.clone());
        }
    }
    for &pid in &targets {
        pid_to_name
            .entry(pid)
            .or_insert_with(|| format!("pid-{pid}"));
    }

    sample_sockets_for_pid_map(&pid_to_name)
}

fn sample_sockets_for_pid_map(pid_to_name: &HashMap<u32, String>) -> Vec<ProcessSocketSummary> {
    if pid_to_name.is_empty() {
        return Vec::new();
    }

    #[cfg(target_os = "linux")]
    let mut summaries = sample_linux_sockets(pid_to_name);

    #[cfg(target_os = "macos")]
    let mut summaries = sample_macos_sockets(pid_to_name);

    #[cfg(target_os = "windows")]
    let mut summaries = sample_windows_sockets(pid_to_name);

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let mut summaries: Vec<ProcessSocketSummary> = {
        let _ = pid_to_name;
        Vec::new()
    };

    sort_summaries(&mut summaries);
    summaries
}

/// Samples live per-process network connections/sockets using a caller-provided process list
/// and returns the top `top` processes ranked by `tcp_established + tcp_listen + udp_sockets`
/// descending.
///
/// Reuses `processes` directly without invoking [`ProcessInspector::list_processes`] again.
/// Strictly read-only and degrades gracefully on `EPERM` or unsupported environments.
pub fn sample_process_network_connections_with_processes(
    processes: &[ProcessInfo],
    top: usize,
) -> Vec<ProcessSocketSummary> {
    if top == 0 || processes.is_empty() {
        return Vec::new();
    }

    let pid_to_name: HashMap<u32, String> = processes
        .iter()
        .map(|proc_info| (proc_info.pid, proc_info.name.clone()))
        .collect();
    let mut summaries = sample_sockets_for_pid_map(&pid_to_name);
    summaries.truncate(top);
    summaries
}

/// Samples live per-process network connections/sockets and returns the top `top` processes
/// ranked by `tcp_established + tcp_listen + udp_sockets` descending.
///
/// Strictly read-only and degrades gracefully on `EPERM` or unsupported environments.
pub fn sample_process_network_connections(
    inspector: &dyn ProcessInspector,
    top: usize,
) -> Vec<ProcessSocketSummary> {
    if top == 0 {
        return Vec::new();
    }

    let Ok(processes) = inspector.list_processes_light() else {
        return Vec::new();
    };

    sample_process_network_connections_with_processes(&processes, top)
}

/// Returns `true` when a socket bind address is bound strictly to loopback (`127.*`, `::1`, `localhost`).
#[must_use]
pub fn is_loopback_bind(addr: &str) -> bool {
    let trimmed = addr.trim().trim_matches(['[', ']']);
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed == "::1"
        || trimmed == "127.0.0.1"
        || trimmed.starts_with("127.")
}

fn split_endpoint_host_port(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim();
    if let Some(port) = extract_port_from_endpoint(trimmed) {
        let host = if trimmed.starts_with('[')
            && let Some((h, _)) = trimmed[1..].split_once(']')
        {
            h.to_string()
        } else if let Some((h, _)) = trimmed.rsplit_once(':') {
            h.to_string()
        } else {
            trimmed.to_string()
        };
        (host, Some(port))
    } else {
        (trimmed.to_string(), None)
    }
}

/// Derives sorted deduplicated [`ListeningPortEntry`] rows from enriched [`SocketConnectionRow`] items.
#[must_use]
pub fn build_listening_port_entries(rows: &[SocketConnectionRow]) -> Vec<ListeningPortEntry> {
    let mut seen: BTreeSet<(u16, String, u32, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for r in rows {
        let is_listen = r.state == "LISTEN"
            || (r.protocol == "UDP" && r.remote_addr.is_none() && r.local_port > 0);
        if !is_listen || r.local_port == 0 {
            continue;
        }
        let bind = if r.local_addr.trim().is_empty() {
            "*".to_string()
        } else {
            r.local_addr.clone()
        };
        let key = (r.local_port, r.protocol.clone(), r.pid, bind.clone());
        if !seen.insert(key) {
            continue;
        }
        out.push(ListeningPortEntry {
            port: r.local_port,
            protocol: r.protocol.clone(),
            is_loopback: is_loopback_bind(&bind),
            bind_addr: bind,
            pid: r.pid,
            process_name: r.process_name.clone(),
            service: r.service.clone(),
        });
    }
    out.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    out
}

/// Parses `lsof -nP -iTCP -iUDP -F pcnPT` output directly into [`SocketConnectionRow`] items.
#[must_use]
pub fn parse_lsof_socket_rows(
    raw: &str,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<SocketConnectionRow> {
    let mut out = Vec::new();
    let mut current_pid: Option<u32> = None;
    let mut current_cmd = String::new();
    let mut pending: Option<PendingLsofSocket> = None;
    let mut pending_proto: Option<SocketProtocol> = None;

    let flush_row = |out: &mut Vec<SocketConnectionRow>,
                     pid_opt: Option<u32>,
                     cmd: &str,
                     sock_opt: &mut Option<PendingLsofSocket>| {
        let Some(sock) = sock_opt.take() else {
            return;
        };
        let Some(pid) = pid_opt else {
            return;
        };
        let proc_name = pid_to_name
            .get(&pid)
            .cloned()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| cmd.to_string());
        let is_tcp = sock.tcp_state.is_some() || sock.proto_hint == Some(SocketProtocol::Tcp);
        let protocol = if is_tcp { "TCP" } else { "UDP" }.to_string();
        let state = if is_tcp {
            match sock.tcp_state.as_deref() {
                Some("LISTEN") => "LISTEN",
                Some("ESTABLISHED") => "ESTABLISHED",
                Some(other) => other,
                None => "OTHER",
            }
            .to_string()
        } else {
            "UDP".to_string()
        };
        let (local_raw, remote_opt) = match sock.name.split_once("->") {
            Some((l, r)) => (l, Some(r.trim())),
            None => (sock.name.as_str(), None),
        };
        let (local_addr, local_port_opt) = split_endpoint_host_port(local_raw);
        let local_port = local_port_opt.unwrap_or(0);
        let (remote_addr, remote_port) = match remote_opt {
            Some(r) if !is_unspecified_endpoint(r) => {
                let (h, p) = split_endpoint_host_port(r);
                (Some(h), p)
            }
            _ => (None, None),
        };
        if local_port > 0 || remote_port.is_some() {
            out.push(SocketConnectionRow {
                pid,
                process_name: proc_name,
                protocol,
                state,
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                service: None,
                country_code: None,
                asn_org: None,
            });
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        let mut chars = trimmed.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let value = chars.as_str();
        match tag {
            'p' => {
                flush_row(&mut out, current_pid, &current_cmd, &mut pending);
                pending_proto = None;
                current_pid = value.trim().parse::<u32>().ok();
                current_cmd.clear();
            }
            'c' => {
                current_cmd = value.trim().to_string();
            }
            'f' => {
                flush_row(&mut out, current_pid, &current_cmd, &mut pending);
                pending_proto = None;
            }
            'P' => {
                flush_row(&mut out, current_pid, &current_cmd, &mut pending);
                let u = value.trim().to_ascii_uppercase();
                pending_proto = match u.as_str() {
                    "TCP" => Some(SocketProtocol::Tcp),
                    "UDP" => Some(SocketProtocol::Udp),
                    _ => None,
                };
            }
            'n' => {
                flush_row(&mut out, current_pid, &current_cmd, &mut pending);
                pending = Some(PendingLsofSocket {
                    name: value.trim().to_string(),
                    proto_hint: pending_proto.take(),
                    tcp_state: None,
                });
            }
            'T' => {
                if let Some(ref mut sock) = pending
                    && let Some(st) = value.strip_prefix("ST=")
                {
                    sock.tcp_state = Some(st.trim().to_ascii_uppercase());
                }
            }
            _ => {}
        }
    }
    flush_row(&mut out, current_pid, &current_cmd, &mut pending);
    out
}

/// Parses Windows `netstat -ano` output into [`SocketConnectionRow`] items.
#[must_use]
pub fn parse_windows_netstat_ano_rows(
    raw: &str,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<SocketConnectionRow> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let Some(proto) = cols.next() else { continue };
        let Some(local_ep) = cols.next() else {
            continue;
        };
        let Some(remote_ep) = cols.next() else {
            continue;
        };
        let Some(fourth) = cols.next() else { continue };

        let is_tcp = proto.eq_ignore_ascii_case("TCP") || proto.eq_ignore_ascii_case("TCPv6");
        let is_udp = proto.eq_ignore_ascii_case("UDP") || proto.eq_ignore_ascii_case("UDPv6");
        if !is_tcp && !is_udp {
            continue;
        }
        let pid_opt = if is_tcp {
            cols.next().and_then(|c| c.parse::<u32>().ok())
        } else {
            fourth.parse::<u32>().ok()
        };
        let Some(pid) = pid_opt else { continue };
        let proc_name = pid_to_name
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| format!("pid-{pid}"));
        let state = if is_tcp {
            if fourth.eq_ignore_ascii_case("LISTENING") {
                "LISTEN"
            } else if fourth.eq_ignore_ascii_case("ESTABLISHED") {
                "ESTABLISHED"
            } else {
                fourth
            }
            .to_string()
        } else {
            "UDP".to_string()
        };
        let (local_addr, local_port_opt) = split_endpoint_host_port(local_ep);
        let (remote_addr, remote_port) = if !is_unspecified_endpoint(remote_ep) {
            let (h, p) = split_endpoint_host_port(remote_ep);
            (Some(h), p)
        } else {
            (None, None)
        };
        out.push(SocketConnectionRow {
            pid,
            process_name: proc_name,
            protocol: if is_tcp { "TCP" } else { "UDP" }.to_string(),
            state,
            local_addr,
            local_port: local_port_opt.unwrap_or(0),
            remote_addr,
            remote_port,
            service: None,
            country_code: None,
            asn_org: None,
        });
    }
    out
}

/// Converts Windows `GetExtendedTcpTable` + `GetExtendedUdpTable` rows into [`SocketConnectionRow`] items.
#[must_use]
pub fn summarize_windows_socket_connections(
    tcp_rows: &[WindowsTcpTableRow],
    udp_rows: &[WindowsUdpTableRow],
    pid_to_name: &HashMap<u32, String>,
) -> Vec<SocketConnectionRow> {
    let mut out = Vec::new();
    for row in tcp_rows {
        let Some(proc_name) = pid_to_name.get(&row.pid) else {
            continue;
        };
        let state = match row.state {
            SocketState::Listen => "LISTEN",
            SocketState::Established => "ESTABLISHED",
            SocketState::Other => "OTHER",
        }
        .to_string();
        let (remote_addr, remote_port) =
            if !is_unspecified_remote_host(&row.remote_addr) && row.remote_port > 0 {
                (Some(row.remote_addr.clone()), Some(row.remote_port))
            } else {
                (None, None)
            };
        out.push(SocketConnectionRow {
            pid: row.pid,
            process_name: proc_name.clone(),
            protocol: "TCP".to_string(),
            state,
            local_addr: row.local_addr.clone(),
            local_port: row.local_port,
            remote_addr,
            remote_port,
            service: None,
            country_code: None,
            asn_org: None,
        });
    }
    for row in udp_rows {
        let Some(proc_name) = pid_to_name.get(&row.pid) else {
            continue;
        };
        if row.local_port == 0 {
            continue;
        }
        out.push(SocketConnectionRow {
            pid: row.pid,
            process_name: proc_name.clone(),
            protocol: "UDP".to_string(),
            state: "UDP".to_string(),
            local_addr: if row.is_ipv6 { "::" } else { "0.0.0.0" }.to_string(),
            local_port: row.local_port,
            remote_addr: None,
            remote_port: None,
            service: None,
            country_code: None,
            asn_org: None,
        });
    }
    out
}

/// Samples active enriched socket connections and deduplicated dev listening ports using `inspector`.
pub fn sample_socket_inspection(
    inspector: &dyn ProcessInspector,
    catalog: Option<&ServicePortCatalog>,
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
) -> SocketInspectionSnapshot {
    let Ok(processes) = inspector.list_processes_light() else {
        return SocketInspectionSnapshot::default();
    };
    sample_socket_inspection_with_processes(&processes, catalog, country_db, asn_db)
}

/// Samples active enriched socket connections and deduplicated dev listening ports cleanly.
pub fn sample_socket_inspection_with_processes(
    processes: &[ProcessInfo],
    catalog: Option<&ServicePortCatalog>,
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
) -> SocketInspectionSnapshot {
    if processes.is_empty() {
        return SocketInspectionSnapshot::default();
    }
    let pid_to_name: HashMap<u32, String> =
        processes.iter().map(|p| (p.pid, p.name.clone())).collect();

    #[cfg(target_os = "linux")]
    let mut connections = sample_linux_socket_rows(&pid_to_name);

    #[cfg(target_os = "macos")]
    let mut connections = sample_macos_socket_rows(&pid_to_name);

    #[cfg(target_os = "windows")]
    let mut connections = sample_windows_socket_rows(&pid_to_name);

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let mut connections: Vec<SocketConnectionRow> = {
        let _ = pid_to_name;
        Vec::new()
    };

    for row in &mut connections {
        let proto_lc = row.protocol.to_ascii_lowercase();
        if row.service.is_none()
            && let Some(cat) = catalog
        {
            if row.state == "LISTEN" || row.remote_port.is_none() {
                if row.local_port > 0 {
                    row.service = cat
                        .lookup(row.local_port, &proto_lc)
                        .map(|s| s.service.clone());
                }
            } else if let Some(rp) = row.remote_port {
                row.service = cat.lookup(rp, &proto_lc).map(|s| s.service.clone());
            }
            if row.service.is_none() && row.local_port > 0 {
                row.service = cat
                    .lookup(row.local_port, &proto_lc)
                    .map(|s| s.service.clone());
            }
        }
        if let Some(ref r_ip) = row.remote_addr {
            let enriched = enrich_remote_endpoint(
                r_ip,
                row.remote_port,
                &proto_lc,
                catalog,
                country_db,
                asn_db,
            );
            if row.service.is_none() {
                row.service = enriched.service_name;
            }
            row.country_code = enriched.country_code;
            row.asn_org = enriched
                .asn_org
                .or_else(|| enriched.asn.map(|a| format!("AS{a}")));
        }
    }

    connections.sort_by(|a, b| {
        let rank = |st: &str| match st {
            "LISTEN" => 0u8,
            "ESTABLISHED" => 1,
            "UDP" => 2,
            _ => 3,
        };
        rank(&a.state)
            .cmp(&rank(&b.state))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    let listening_ports = build_listening_port_entries(&connections);
    connections.truncate(250);
    SocketInspectionSnapshot {
        connections,
        listening_ports,
    }
}

#[cfg(target_os = "linux")]
fn read_socket_inode_from_fd_entry(
    fd_dir: &str,
    file_name: &std::ffi::OsStr,
    path_buf: &mut Vec<u8>,
) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;

    path_buf.clear();
    path_buf.extend_from_slice(fd_dir.as_bytes());
    path_buf.push(b'/');
    path_buf.extend_from_slice(file_name.as_bytes());
    path_buf.push(0);

    // Avoid heap allocations for regular files/pipes/memfds: socket targets are `socket:[<u64>]`.
    let mut target_buf = [0u8; 64];
    // SAFETY: `path_buf` is NUL-terminated and `target_buf` is valid writable stack storage of
    // length `target_buf.len()`.
    let n = unsafe {
        libc::readlink(
            path_buf.as_ptr().cast::<libc::c_char>(),
            target_buf.as_mut_ptr().cast::<libc::c_char>(),
            target_buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    let bytes = &target_buf[..usize::try_from(n).ok()?];
    let rest = bytes.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    let mut inode = 0u64;
    if rest.is_empty() {
        return None;
    }
    for &b in rest {
        if !b.is_ascii_digit() {
            return None;
        }
        inode = inode.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(inode)
}

#[cfg(target_os = "linux")]
fn sample_linux_socket_rows(pid_to_name: &HashMap<u32, String>) -> Vec<SocketConnectionRow> {
    use std::collections::HashSet;
    use std::fmt::Write as _;
    use std::fs;

    if let Some(entries) = query_linux_netlink_all_inet_sockets() {
        let target_inodes: HashSet<u64> = entries
            .iter()
            .filter_map(|e| (e.inode > 0).then_some(e.inode))
            .collect();
        let inode_to_pids = map_linux_proc_fd_inodes_multi(pid_to_name, &target_inodes);
        return build_socket_rows_from_netlink_entries(&entries, &inode_to_pids, pid_to_name);
    }

    let mut inode_map: HashMap<u64, ProcSocketEntry> = HashMap::new();
    for (path, is_ipv6, is_udp) in [
        ("/proc/net/tcp", false, false),
        ("/proc/net/tcp6", true, false),
        ("/proc/net/udp", false, true),
        ("/proc/net/udp6", true, true),
    ] {
        if let Ok(raw) = fs::read_to_string(path) {
            for entry in parse_proc_net_table(&raw, is_ipv6, is_udp) {
                inode_map.entry(entry.inode).or_insert(entry);
            }
        }
    }
    if inode_map.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen_inodes = HashSet::new();
    let mut fd_dir = String::with_capacity(32);
    let mut path_buf = Vec::with_capacity(64);

    for (&pid, proc_name) in pid_to_name {
        fd_dir.clear();
        if write!(&mut fd_dir, "/proc/{pid}/fd").is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            continue;
        };
        seen_inodes.clear();
        for entry in entries.flatten() {
            let Some(inode) =
                read_socket_inode_from_fd_entry(&fd_dir, &entry.file_name(), &mut path_buf)
            else {
                continue;
            };
            if !seen_inodes.insert(inode) {
                continue;
            }
            let Some(sock) = inode_map.get(&inode) else {
                continue;
            };
            let protocol = match sock.protocol {
                SocketProtocol::Tcp => "TCP",
                SocketProtocol::Udp => "UDP",
            }
            .to_string();
            let state = match sock.protocol {
                SocketProtocol::Udp => "UDP",
                SocketProtocol::Tcp => match sock.state {
                    SocketState::Listen => "LISTEN",
                    SocketState::Established => "ESTABLISHED",
                    SocketState::Other => "OTHER",
                },
            }
            .to_string();
            let (remote_addr, remote_port) =
                if sock.remote_port > 0 && !is_unspecified_remote_host(&sock.remote_addr) {
                    (Some(sock.remote_addr.clone()), Some(sock.remote_port))
                } else {
                    (None, None)
                };
            out.push(SocketConnectionRow {
                pid,
                process_name: proc_name.clone(),
                protocol,
                state,
                local_addr: sock.local_addr.clone(),
                local_port: sock.local_port,
                remote_addr,
                remote_port,
                service: None,
                country_code: None,
                asn_org: None,
            });
        }
    }
    out
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn resolve_native_or_fallback_socket_rows<F>(
    native: Option<Vec<SocketConnectionRow>>,
    fallback: F,
) -> Vec<SocketConnectionRow>
where
    F: FnOnce() -> Vec<SocketConnectionRow>,
{
    match native {
        Some(rows) => rows,
        None => fallback(),
    }
}

#[cfg(target_os = "macos")]
fn sample_macos_socket_rows(pid_to_name: &HashMap<u32, String>) -> Vec<SocketConnectionRow> {
    resolve_native_or_fallback_socket_rows(
        collect_macos_libproc_socket_rows_checked(pid_to_name),
        || {
            let Some(raw) = run_command_bounded(
                "lsof",
                &["-nP", "-iTCP", "-iUDP", "-F", "pcnPT"],
                NETWORK_CMD_TIMEOUT,
                MAX_NET_CMD_BYTES,
            ) else {
                return Vec::new();
            };
            parse_lsof_socket_rows(&raw, pid_to_name)
        },
    )
}

#[cfg(any(target_os = "windows", test))]
fn combine_windows_native_tables<T, U>(
    tcp4: Option<Vec<T>>,
    tcp6: Option<Vec<T>>,
    udp4: Option<Vec<U>>,
    udp6: Option<Vec<U>>,
) -> Option<(Vec<T>, Vec<U>)> {
    if tcp4.is_none() && tcp6.is_none() && udp4.is_none() && udp6.is_none() {
        return None;
    }
    let mut tcp_rows = tcp4.unwrap_or_default();
    if let Some(v6) = tcp6 {
        tcp_rows.extend(v6);
    }
    let mut udp_rows = udp4.unwrap_or_default();
    if let Some(v6) = udp6 {
        udp_rows.extend(v6);
    }
    Some((tcp_rows, udp_rows))
}

#[cfg(target_os = "windows")]
fn sample_windows_socket_rows(pid_to_name: &HashMap<u32, String>) -> Vec<SocketConnectionRow> {
    let native = combine_windows_native_tables(
        query_windows_extended_tcp_table(false),
        query_windows_extended_tcp_table(true),
        query_windows_extended_udp_table(false),
        query_windows_extended_udp_table(true),
    )
    .map(|(tcp_rows, udp_rows)| {
        if tcp_rows.is_empty() && udp_rows.is_empty() {
            Vec::new()
        } else {
            summarize_windows_socket_connections(&tcp_rows, &udp_rows, pid_to_name)
        }
    });

    resolve_native_or_fallback_socket_rows(native, || {
        run_command_bounded("netstat", &["-ano"], NETWORK_CMD_TIMEOUT, MAX_NET_CMD_BYTES)
            .map(|out| parse_windows_netstat_ano_rows(&out, pid_to_name))
            .unwrap_or_default()
    })
}

/// Samples `(listening_ports, remote_endpoints)` for a single process `pid` on demand.
///
/// Strictly read-only, bounded to the single target PID, and degrades gracefully on `EPERM` or
/// unsupported platforms.
pub fn sample_single_process_endpoints(pid: u32, process_name: &str) -> (Vec<u16>, Vec<String>) {
    if pid == 0 {
        return (Vec::new(), Vec::new());
    }

    #[cfg(target_os = "linux")]
    {
        use std::collections::HashSet;
        use std::fs;

        let _ = process_name;
        let mut inode_map: HashMap<u64, CompactProcSocket> = HashMap::new();
        for (path, is_ipv6, is_udp) in [
            ("/proc/net/tcp", false, false),
            ("/proc/net/tcp6", true, false),
            ("/proc/net/udp", false, true),
            ("/proc/net/udp6", true, true),
        ] {
            if let Ok(raw) = fs::read_to_string(path) {
                parse_proc_net_inodes(&raw, is_ipv6, is_udp, &mut inode_map);
            }
        }
        if inode_map.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            return (Vec::new(), Vec::new());
        };
        let mut seen_inodes = HashSet::new();
        let mut listening = BTreeSet::new();
        let mut remotes = BTreeSet::new();
        let mut path_buf = Vec::with_capacity(64);
        for entry in entries.flatten() {
            let Some(inode) =
                read_socket_inode_from_fd_entry(&fd_dir, &entry.file_name(), &mut path_buf)
            else {
                continue;
            };
            if !seen_inodes.insert(inode) {
                continue;
            }
            let Some(sock) = inode_map.get(&inode) else {
                continue;
            };
            if sock.protocol == SocketProtocol::Tcp
                && sock.state == SocketState::Listen
                && sock.local_port > 0
            {
                listening.insert(sock.local_port);
            }
            if let Some((remote_ip, remote_port)) = sock.remote_addr {
                remotes.insert(std::net::SocketAddr::new(remote_ip, remote_port).to_string());
            }
        }
        (
            listening.into_iter().collect(),
            remotes.into_iter().collect(),
        )
    }

    #[cfg(target_os = "macos")]
    {
        let mut single_map = HashMap::with_capacity(1);
        single_map.insert(pid, process_name.to_string());
        let libproc_endpoints = collect_macos_libproc_endpoints(&single_map);
        if let Some(eps) = libproc_endpoints.get(&pid) {
            let mut listening = BTreeSet::new();
            let mut remotes = BTreeSet::new();
            for ep in eps {
                if ep.protocol == SocketProtocol::Tcp
                    && ep.state == SocketState::Listen
                    && ep.local_port > 0
                {
                    listening.insert(ep.local_port);
                }
                if let (Some(host), Some(port)) = (ep.remote_host.as_deref(), ep.remote_port)
                    && !is_unspecified_remote_host(host)
                    && port > 0
                {
                    let formatted = if ep.is_ipv6 {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    };
                    remotes.insert(formatted);
                }
            }
            return (
                listening.into_iter().collect(),
                remotes.into_iter().collect(),
            );
        }
        (Vec::new(), Vec::new())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = process_name;
        let mut tcp_rows = query_windows_extended_tcp_table(false).unwrap_or_default();
        if let Some(v6) = query_windows_extended_tcp_table(true) {
            tcp_rows.extend(v6);
        }
        let mut listening = BTreeSet::new();
        let mut remotes = BTreeSet::new();
        for row in tcp_rows {
            if row.pid != pid {
                continue;
            }
            if row.state == SocketState::Listen && row.local_port > 0 {
                listening.insert(row.local_port);
            }
            if !is_unspecified_remote_host(&row.remote_addr) && row.remote_port > 0 {
                let endpoint = if row.is_ipv6 {
                    format!("[{}]:{}", row.remote_addr, row.remote_port)
                } else {
                    format!("{}:{}", row.remote_addr, row.remote_port)
                };
                remotes.insert(endpoint);
            }
        }
        (
            listening.into_iter().collect(),
            remotes.into_iter().collect(),
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (pid, process_name);
        (Vec::new(), Vec::new())
    }
}

#[cfg(target_os = "linux")]
struct CompactProcSocket {
    protocol: SocketProtocol,
    local_port: u16,
    remote_addr: Option<(IpAddr, u16)>,
    state: SocketState,
}

#[cfg(target_os = "linux")]
fn parse_proc_net_inodes(
    raw: &str,
    is_ipv6: bool,
    is_udp: bool,
    inode_map: &mut HashMap<u64, CompactProcSocket>,
) {
    let protocol = if is_udp {
        SocketProtocol::Udp
    } else {
        SocketProtocol::Tcp
    };
    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let Some(_sl) = cols.next() else {
            continue;
        };
        let Some(local_field) = cols.next() else {
            continue;
        };
        let Some(remote_field) = cols.next() else {
            continue;
        };
        let Some(state_field) = cols.next() else {
            continue;
        };
        let Some(inode_field) = cols.nth(5) else {
            continue;
        };
        let Ok(inode) = inode_field.parse::<u64>() else {
            continue;
        };
        if inode == 0 || inode_map.contains_key(&inode) {
            continue;
        }
        let Some(local_port) = local_field
            .rsplit_once(':')
            .and_then(|(_, p)| u16::from_str_radix(p, 16).ok())
        else {
            continue;
        };
        let remote_addr = decode_proc_ip_port_addr(remote_field, is_ipv6)
            .filter(|(ip, port)| *port > 0 && !ip.is_unspecified());
        let state = if state_field.eq_ignore_ascii_case("01") {
            SocketState::Established
        } else if state_field.eq_ignore_ascii_case("0A") {
            SocketState::Listen
        } else {
            SocketState::Other
        };
        inode_map.insert(
            inode,
            CompactProcSocket {
                protocol,
                local_port,
                remote_addr,
                state,
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn sample_linux_sockets(pid_to_name: &HashMap<u32, String>) -> Vec<ProcessSocketSummary> {
    use std::collections::HashSet;
    use std::fmt::Write as _;
    use std::fs;

    if pid_to_name.is_empty() {
        return Vec::new();
    }

    if let Some(entries) = query_linux_netlink_all_inet_sockets() {
        let target_inodes: HashSet<u64> = entries
            .iter()
            .filter_map(|e| (e.inode > 0).then_some(e.inode))
            .collect();
        let inode_to_pids = map_linux_proc_fd_inodes_multi(pid_to_name, &target_inodes);
        return build_socket_summaries_from_netlink_entries(&entries, &inode_to_pids, pid_to_name);
    }

    let mut inode_map: HashMap<u64, CompactProcSocket> = HashMap::new();
    let tables = [
        ("/proc/net/tcp", false, false),
        ("/proc/net/tcp6", true, false),
        ("/proc/net/udp", false, true),
        ("/proc/net/udp6", true, true),
    ];

    for (path, is_ipv6, is_udp) in tables {
        if let Ok(raw) = fs::read_to_string(path) {
            parse_proc_net_inodes(&raw, is_ipv6, is_udp, &mut inode_map);
        }
    }

    if inode_map.is_empty() {
        return Vec::new();
    }

    let mut summaries = Vec::new();
    let mut seen_inodes = HashSet::new();
    let mut fd_dir = String::with_capacity(32);

    for (&pid, proc_name) in pid_to_name {
        fd_dir.clear();
        if write!(&mut fd_dir, "/proc/{pid}/fd").is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            continue;
        };

        seen_inodes.clear();
        let mut acc = ProcessAcc {
            process_name: proc_name.clone(),
            ..Default::default()
        };

        for entry in entries.flatten() {
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            let target_str = target.to_string_lossy();
            let Some(inode_str) = target_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            else {
                continue;
            };
            let Ok(inode) = inode_str.parse::<u64>() else {
                continue;
            };
            if !seen_inodes.insert(inode) {
                continue;
            }
            let Some(sock) = inode_map.get(&inode) else {
                continue;
            };

            match sock.protocol {
                SocketProtocol::Udp => acc.udp_sockets += 1,
                SocketProtocol::Tcp => match sock.state {
                    SocketState::Established => acc.tcp_established += 1,
                    SocketState::Listen => acc.tcp_listen += 1,
                    SocketState::Other => {}
                },
            }

            if sock.local_port > 0 {
                acc.local_ports.insert(sock.local_port);
            }
            if let Some((remote_ip, remote_port)) = sock.remote_addr {
                acc.remote_endpoints
                    .insert(std::net::SocketAddr::new(remote_ip, remote_port).to_string());
            }
        }

        if acc.tcp_established > 0 || acc.tcp_listen > 0 || acc.udp_sockets > 0 {
            summaries.push(acc.into_summary(pid));
        }
    }

    summaries
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn filter_and_name_socket_summaries(
    mut summaries: Vec<ProcessSocketSummary>,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<ProcessSocketSummary> {
    summaries.retain(|s| pid_to_name.contains_key(&s.pid));
    for summary in &mut summaries {
        if let Some(name) = pid_to_name.get(&summary.pid)
            && !name.is_empty()
        {
            summary.process_name = name.clone();
        }
    }
    summaries
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn resolve_native_or_fallback_sockets<F>(
    native: Option<Vec<ProcessSocketSummary>>,
    pid_to_name: &HashMap<u32, String>,
    fallback: F,
) -> Vec<ProcessSocketSummary>
where
    F: FnOnce() -> Vec<ProcessSocketSummary>,
{
    if let Some(summaries) = native {
        return summaries;
    }
    filter_and_name_socket_summaries(fallback(), pid_to_name)
}

#[cfg(target_os = "macos")]
fn sample_macos_sockets(pid_to_name: &HashMap<u32, String>) -> Vec<ProcessSocketSummary> {
    let native = collect_macos_libproc_endpoints_checked(pid_to_name)
        .map(|eps| build_macos_socket_summaries_from_endpoints(&eps, pid_to_name));
    resolve_native_or_fallback_sockets(native, pid_to_name, || {
        let Some(raw) = run_command_bounded(
            "lsof",
            &["-nP", "-iTCP", "-iUDP", "-F", "pcnPT"],
            NETWORK_CMD_TIMEOUT,
            MAX_NET_CMD_BYTES,
        ) else {
            return Vec::new();
        };
        parse_lsof_network_output(&raw)
    })
}

#[cfg(target_os = "windows")]
fn sample_windows_sockets(pid_to_name: &HashMap<u32, String>) -> Vec<ProcessSocketSummary> {
    let native = sample_windows_sockets_native(pid_to_name);
    let mut summaries = resolve_native_or_fallback_sockets(native, pid_to_name, || {
        let Some(raw) =
            run_command_bounded("netstat", &["-ano"], NETWORK_CMD_TIMEOUT, MAX_NET_CMD_BYTES)
        else {
            return Vec::new();
        };
        parse_windows_netstat_ano(&raw)
    });
    if let Some(etw_events) = drain_active_windows_etw_network_events() {
        merge_windows_etw_events_into_socket_summaries(&etw_events, pid_to_name, &mut summaries);
    }
    summaries
}

// ---------------------------------------------------------------------------
// F20: Live Per-Process & Per-Host Network Bandwidth Telemetry
// ---------------------------------------------------------------------------

const MAX_HOSTS_PER_PROCESS: usize = 10;
const MAX_GLOBAL_TOP_HOSTS: usize = 20;

/// Acquisition mode used to collect per-process network bandwidth counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BandwidthCaptureMode {
    /// Zero-driver local kernel socket/stats counters (Linux native `NETLINK_SOCK_DIAG`
    /// with `ss -tinp` fallback, macOS `nettop` + `libproc`, or Windows IP Helper
    /// `GetExtendedTcpTable` / TCP EStats).
    KernelZeroDriver,
    /// Bandwidth counters were unavailable on this platform or environment.
    Unavailable,
}

/// Aggregated traffic counters and rates for a single remote host endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHostTraffic {
    /// Remote host IP address or hostname.
    pub remote_host: String,
    /// Remote TCP/UDP port, if known.
    pub remote_port: Option<u16>,
    /// Cumulative received bytes observed for this host.
    pub rx_bytes: u64,
    /// Cumulative transmitted bytes observed for this host.
    pub tx_bytes: u64,
    /// Instantaneous receive rate in bytes per second.
    pub rx_bytes_per_sec: u64,
    /// Instantaneous transmit rate in bytes per second.
    pub tx_bytes_per_sec: u64,
    /// Number of active attributed connections/sockets to this host.
    pub connections: usize,
}

/// Live network bandwidth summary for a single OS process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessBandwidthEntry {
    /// Process identifier.
    pub pid: u32,
    /// Executable or process name.
    pub process_name: String,
    /// Cumulative received bytes attributed to this process.
    pub rx_bytes_total: u64,
    /// Cumulative transmitted bytes attributed to this process.
    pub tx_bytes_total: u64,
    /// Receive throughput in bytes per second across recent sample interval.
    pub rx_bytes_per_sec: u64,
    /// Transmit throughput in bytes per second across recent sample interval.
    pub tx_bytes_per_sec: u64,
    /// Active attributed socket/connection count.
    pub active_sockets: usize,
    /// Top remote hosts contacted by this process.
    pub top_hosts: Vec<RemoteHostTraffic>,
}

/// Point-in-time snapshot of live per-process and per-host network bandwidth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessBandwidthSnapshot {
    /// UTC timestamp when the snapshot was captured.
    pub captured_at: DateTime<Utc>,
    /// Capture backend used for this snapshot.
    pub capture_mode: BandwidthCaptureMode,
    /// Informational fallback reason when packet-probe mode was requested or degraded.
    pub fallback_note: Option<String>,
    /// Total receive throughput across all attributed processes (bytes/sec).
    pub total_rx_bytes_per_sec: u64,
    /// Total transmit throughput across all attributed processes (bytes/sec).
    pub total_tx_bytes_per_sec: u64,
    /// Per-process bandwidth summaries sorted by throughput descending.
    pub processes: Vec<ProcessBandwidthEntry>,
    /// Global top remote hosts sorted by throughput descending.
    pub top_remote_hosts: Vec<RemoteHostTraffic>,
}

/// Parsed socket traffic row from Linux `ss -tinp` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSockTrafficRow {
    /// Socket state token (e.g. `ESTAB`, `LISTEN`, `TIME-WAIT`).
    pub state: String,
    /// Local IP address.
    pub local_addr: String,
    /// Local port number.
    pub local_port: u16,
    /// Remote IP address.
    pub remote_addr: String,
    /// Remote port number.
    pub remote_port: u16,
    /// Attributed process ID from `users:(...)`, if present.
    pub pid: Option<u32>,
    /// Attributed process name from `users:(...)`, if present.
    pub process_name: Option<String>,
    /// Cumulative received bytes (`bytes_received:`).
    pub rx_bytes: u64,
    /// Cumulative transmitted bytes (`bytes_sent:` or fallback `bytes_acked:`).
    pub tx_bytes: u64,
}

/// Normalized raw observation input consumed by [`BandwidthSampler::sample_with_observations`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BandwidthRawSample {
    /// Process identifier.
    pub pid: u32,
    /// Process name.
    pub process_name: String,
    /// Optional remote host address.
    pub remote_host: Option<String>,
    /// Optional remote port.
    pub remote_port: Option<u16>,
    /// Cumulative received bytes.
    pub rx_bytes: u64,
    /// Cumulative transmitted bytes.
    pub tx_bytes: u64,
    /// Number of active sockets represented by this observation.
    pub active_sockets: usize,
}

fn parse_ss_endpoint(endpoint: &str) -> Option<(String, u16)> {
    let trimmed = endpoint.trim();
    if let Some(inner) = trimmed.strip_prefix('[') {
        let (addr, port_str) = inner.rsplit_once("]:")?;
        let port = if port_str == "*" {
            0
        } else {
            port_str.parse::<u16>().ok()?
        };
        let clean_addr = addr.split('%').next().unwrap_or(addr);
        return Some((clean_addr.to_string(), port));
    }
    let (addr, port_str) = trimmed.rsplit_once(':')?;
    let port = if port_str == "*" {
        0
    } else {
        port_str.parse::<u16>().ok()?
    };
    let clean_addr = addr.split('%').next().unwrap_or(addr);
    Some((clean_addr.to_string(), port))
}

fn parse_ss_users_proc(line: &str) -> Option<(Option<String>, u32)> {
    let users_idx = line.find("users:(")?;
    let rest = &line[users_idx..];
    let pid_marker = rest.find("pid=")?;
    let after_pid = &rest[pid_marker + 4..];
    let pid_digits: String = after_pid
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let pid = pid_digits.parse::<u32>().ok()?;

    // Extract the quoted process name immediately preceding `,pid=` if present.
    let before_pid = &rest[..pid_marker];
    let proc_name = before_pid.rfind('"').and_then(|end_quote| {
        let prefix = &before_pid[..end_quote];
        let start_quote = prefix.rfind('"')?;
        let name = &prefix[start_quote + 1..];
        if name.is_empty() {
            None
        } else {
            Some(name.to_string())
        }
    });

    Some((proc_name, pid))
}

struct PendingSsRow {
    state: String,
    local_addr: String,
    local_port: u16,
    remote_addr: String,
    remote_port: u16,
    pid: Option<u32>,
    process_name: Option<String>,
    rx_bytes: u64,
    bytes_sent: Option<u64>,
    bytes_acked: Option<u64>,
}

impl PendingSsRow {
    fn into_row(self) -> LinuxSockTrafficRow {
        LinuxSockTrafficRow {
            state: self.state,
            local_addr: self.local_addr,
            local_port: self.local_port,
            remote_addr: self.remote_addr,
            remote_port: self.remote_port,
            pid: self.pid,
            process_name: self.process_name,
            rx_bytes: self.rx_bytes,
            tx_bytes: self.bytes_sent.or(self.bytes_acked).unwrap_or(0),
        }
    }
}

/// Parses Linux `ss -tinp` output into [`LinuxSockTrafficRow`] records.
///
/// `ss` reads `NETLINK_SOCK_DIAG` directly from the Linux kernel without requiring root
/// or packet-capture drivers.
pub fn parse_linux_ss_tcp_info(raw: &str) -> Vec<LinuxSockTrafficRow> {
    let mut rows = Vec::new();
    let mut pending: Option<PendingSsRow> = None;

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            continue;
        }

        let is_indented = trimmed.starts_with(' ') || trimmed.starts_with('\t');
        if is_indented {
            if let Some(ref mut cur) = pending {
                if cur.pid.is_none()
                    && let Some((name, pid)) = parse_ss_users_proc(trimmed)
                {
                    cur.pid = Some(pid);
                    cur.process_name = name;
                }
                for tok in trimmed.split_whitespace() {
                    let clean = tok.trim_end_matches(',');
                    if let Some(val) = clean
                        .strip_prefix("bytes_received:")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        cur.rx_bytes = val;
                    } else if let Some(val) = clean
                        .strip_prefix("bytes_sent:")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        cur.bytes_sent = Some(val);
                    } else if let Some(val) = clean
                        .strip_prefix("bytes_acked:")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        cur.bytes_acked = Some(val);
                    }
                }
            }
            continue;
        }

        // Non-indented line starts a new socket entry (or header).
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("State") || cols[0].eq_ignore_ascii_case("Netid") {
            continue;
        }

        let offset =
            usize::from(cols[0].eq_ignore_ascii_case("tcp") || cols[0].eq_ignore_ascii_case("udp"));
        if cols.len() < offset + 5 {
            continue;
        }

        let state = cols[offset];
        let recv_q = cols[offset + 1];
        let send_q = cols[offset + 2];
        if recv_q.parse::<u64>().is_err() || send_q.parse::<u64>().is_err() {
            continue;
        }

        let Some((local_addr, local_port)) = parse_ss_endpoint(cols[offset + 3]) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_ss_endpoint(cols[offset + 4]) else {
            continue;
        };

        if let Some(prev) = pending.take() {
            rows.push(prev.into_row());
        }

        let (process_name, pid) = parse_ss_users_proc(trimmed)
            .map(|(n, p)| (n, Some(p)))
            .unwrap_or((None, None));

        pending = Some(PendingSsRow {
            state: state.to_string(),
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            pid,
            process_name,
            rx_bytes: 0,
            bytes_sent: None,
            bytes_acked: None,
        });
    }

    if let Some(prev) = pending.take() {
        rows.push(prev.into_row());
    }

    rows
}

/// Checks Linux `/proc/<pid>/status` content for `CAP_NET_RAW` (bit 13) in `CapEff:`.
pub fn parse_linux_cap_eff_has_net_raw(proc_status_raw: &str) -> bool {
    const CAP_NET_RAW_BIT: u64 = 1u64 << 13;
    for line in proc_status_raw.lines() {
        let Some(rest) = line.trim_start().strip_prefix("CapEff:") else {
            continue;
        };
        let hex_str = rest
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        if let Ok(mask) = u64::from_str_radix(hex_str, 16) {
            return (mask & CAP_NET_RAW_BIT) != 0;
        }
    }
    false
}

/// Parses macOS `nettop -P -L 1 -x -J bytes_in,bytes_out` CSV lines into `(pid, name, bytes_in, bytes_out)`.
pub fn parse_macos_nettop_csv(raw: &str) -> Vec<(u32, String, u64, u64)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        let mut parsed_row = None;

        for (idx, field) in fields.iter().enumerate() {
            let Some((proc_name, pid_str)) = field.rsplit_once('.') else {
                continue;
            };
            if proc_name.is_empty() || proc_name.contains(':') {
                continue;
            }
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };

            let mut nums = fields[idx + 1..]
                .iter()
                .filter(|f| !f.is_empty())
                .filter_map(|f| f.parse::<u64>().ok());
            let Some(bytes_in) = nums.next() else {
                continue;
            };
            let Some(bytes_out) = nums.next() else {
                continue;
            };

            parsed_row = Some((pid, proc_name.to_string(), bytes_in, bytes_out));
            break;
        }

        if let Some(row) = parsed_row {
            out.push(row);
        }
    }
    out
}

fn json_field_u64(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        let Some(val) = obj.get(*key) else {
            continue;
        };
        if let Some(n) = val.as_u64() {
            return Some(n);
        }
        if let Some(s) = val.as_str()
            && let Ok(n) = s.trim().parse::<u64>()
        {
            return Some(n);
        }
    }
    None
}

fn json_field_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        let Some(val) = obj.get(*key) else {
            continue;
        };
        if let Some(s) = val.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Parses Windows PowerShell/CIM TCP connection JSON into `(pid, remote_host, remote_port, rx_bytes, tx_bytes)`.
pub fn parse_windows_net_tcp_json(raw: &str) -> Vec<(u32, String, u16, u64, u64)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };

    let items: Vec<&serde_json::Map<String, serde_json::Value>> = match &val {
        serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_object()).collect(),
        serde_json::Value::Object(obj) => vec![obj],
        _ => return Vec::new(),
    };

    let mut out = Vec::with_capacity(items.len());
    for obj in items {
        let Some(pid_u64) = json_field_u64(
            obj,
            &["OwningProcess", "owning_process", "pid", "Pid", "PID"],
        ) else {
            continue;
        };
        let Ok(pid) = u32::try_from(pid_u64) else {
            continue;
        };
        let Some(remote_host) = json_field_str(
            obj,
            &[
                "RemoteAddress",
                "remote_address",
                "remote_host",
                "RemoteHost",
            ],
        ) else {
            continue;
        };
        let remote_port = json_field_u64(obj, &["RemotePort", "remote_port"])
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        let rx_bytes = json_field_u64(
            obj,
            &[
                "BytesReceived",
                "bytes_received",
                "DataBytesIn",
                "rx_bytes",
                "RxBytes",
            ],
        )
        .unwrap_or(0);
        let tx_bytes = json_field_u64(
            obj,
            &[
                "BytesSent",
                "bytes_sent",
                "DataBytesOut",
                "tx_bytes",
                "TxBytes",
            ],
        )
        .unwrap_or(0);

        out.push((pid, remote_host, remote_port, rx_bytes, tx_bytes));
    }

    out
}

fn compute_rate_bytes_per_sec(curr: u64, prev: Option<u64>, dt_secs: f64) -> u64 {
    if dt_secs < 1e-6 {
        return 0;
    }
    let Some(prev_val) = prev else {
        return 0;
    };
    let delta = curr.saturating_sub(prev_val);
    let rate = (delta as f64) / dt_secs;
    if rate.is_finite() && rate >= 0.0 {
        rate.round() as u64
    } else {
        0
    }
}

fn is_unspecified_remote_host(host: &str) -> bool {
    let h = host.trim();
    h.is_empty() || h == "0.0.0.0" || h == "::" || h == "*"
}

/// Stateful sampler that tracks cumulative per-process and per-host byte counters
/// across ticks to compute accurate `rx_bytes_per_sec` and `tx_bytes_per_sec` rates.
#[derive(Debug, Default)]
pub struct BandwidthSampler {
    prev_sample_at: Option<Instant>,
    prev_pid_totals: HashMap<u32, (u64, u64)>,
    prev_pid_host_totals: HashMap<(u32, String, Option<u16>), (u64, u64)>,
    prev_global_host_totals: HashMap<(String, Option<u16>), (u64, u64)>,
}

impl BandwidthSampler {
    /// Creates a new [`BandwidthSampler`] with empty rate baselines.
    pub fn new() -> Self {
        Self::default()
    }

    /// Samples live per-process and per-host network bandwidth using zero-driver
    /// local kernel telemetry by default, with optional Linux `CAP_NET_RAW` support.
    pub fn sample(
        &mut self,
        inspector: &dyn ProcessInspector,
        enable_packet_probe: bool,
    ) -> ProcessBandwidthSnapshot {
        let now = Instant::now();
        let captured_at = Utc::now();

        let Ok(processes) = inspector.list_processes_light() else {
            self.reset_state(now);
            return ProcessBandwidthSnapshot {
                captured_at,
                capture_mode: BandwidthCaptureMode::Unavailable,
                fallback_note: Some("Process list unavailable for bandwidth attribution.".into()),
                total_rx_bytes_per_sec: 0,
                total_tx_bytes_per_sec: 0,
                processes: Vec::new(),
                top_remote_hosts: Vec::new(),
            };
        };

        self.sample_with_processes_at(captured_at, now, &processes, enable_packet_probe)
    }

    /// Samples live per-process and per-host network bandwidth from an already-fetched
    /// process list without re-scanning the OS process table.
    pub fn sample_with_processes(
        &mut self,
        processes: &[ProcessInfo],
        enable_packet_probe: bool,
    ) -> ProcessBandwidthSnapshot {
        self.sample_with_processes_at(Utc::now(), Instant::now(), processes, enable_packet_probe)
    }

    fn sample_with_processes_at(
        &mut self,
        captured_at: DateTime<Utc>,
        now: Instant,
        processes: &[ProcessInfo],
        enable_packet_probe: bool,
    ) -> ProcessBandwidthSnapshot {
        let pid_to_name: HashMap<u32, String> =
            processes.iter().map(|p| (p.pid, p.name.clone())).collect();
        if pid_to_name.is_empty() {
            self.reset_state(now);
            return ProcessBandwidthSnapshot {
                captured_at,
                capture_mode: BandwidthCaptureMode::KernelZeroDriver,
                fallback_note: None,
                total_rx_bytes_per_sec: 0,
                total_tx_bytes_per_sec: 0,
                processes: Vec::new(),
                top_remote_hosts: Vec::new(),
            };
        }

        let (capture_mode, fallback_note, observations) =
            collect_platform_bandwidth_observations(&pid_to_name, enable_packet_probe);

        self.sample_with_observations_at(
            captured_at,
            now,
            capture_mode,
            fallback_note,
            &observations,
        )
    }

    /// Computes a [`ProcessBandwidthSnapshot`] from explicit cumulative byte observations
    /// at timestamp `now`, updating internal delta baselines.
    pub fn sample_with_observations(
        &mut self,
        now: Instant,
        capture_mode: BandwidthCaptureMode,
        fallback_note: Option<String>,
        observations: &[BandwidthRawSample],
    ) -> ProcessBandwidthSnapshot {
        self.sample_with_observations_at(Utc::now(), now, capture_mode, fallback_note, observations)
    }

    fn reset_state(&mut self, now: Instant) {
        self.prev_sample_at = Some(now);
        self.prev_pid_totals.clear();
        self.prev_pid_host_totals.clear();
        self.prev_global_host_totals.clear();
    }

    fn sample_with_observations_at(
        &mut self,
        captured_at: DateTime<Utc>,
        now: Instant,
        capture_mode: BandwidthCaptureMode,
        fallback_note: Option<String>,
        observations: &[BandwidthRawSample],
    ) -> ProcessBandwidthSnapshot {
        let dt_secs = self
            .prev_sample_at
            .map(|prev| now.saturating_duration_since(prev).as_secs_f64())
            .unwrap_or(0.0);

        struct ProcAcc {
            process_name: String,
            rx_total: u64,
            tx_total: u64,
            active_sockets: usize,
            hosts: HashMap<(String, Option<u16>), (u64, u64, usize)>,
        }

        let mut proc_map: HashMap<u32, ProcAcc> = HashMap::new();
        let mut global_host_map: HashMap<(String, Option<u16>), (u64, u64, usize)> = HashMap::new();

        for obs in observations {
            let entry = proc_map.entry(obs.pid).or_insert_with(|| ProcAcc {
                process_name: obs.process_name.clone(),
                rx_total: 0,
                tx_total: 0,
                active_sockets: 0,
                hosts: HashMap::new(),
            });
            if entry.process_name.is_empty() && !obs.process_name.is_empty() {
                entry.process_name = obs.process_name.clone();
            }
            entry.rx_total = entry.rx_total.saturating_add(obs.rx_bytes);
            entry.tx_total = entry.tx_total.saturating_add(obs.tx_bytes);
            entry.active_sockets = entry.active_sockets.saturating_add(obs.active_sockets);

            if let Some(ref host) = obs.remote_host
                && !is_unspecified_remote_host(host)
            {
                let host_key = (host.clone(), obs.remote_port);
                let conn_inc = obs.active_sockets.max(1);
                let ph = entry.hosts.entry(host_key.clone()).or_insert((0, 0, 0));
                ph.0 = ph.0.saturating_add(obs.rx_bytes);
                ph.1 = ph.1.saturating_add(obs.tx_bytes);
                ph.2 = ph.2.saturating_add(conn_inc);

                let gh = global_host_map.entry(host_key).or_insert((0, 0, 0));
                gh.0 = gh.0.saturating_add(obs.rx_bytes);
                gh.1 = gh.1.saturating_add(obs.tx_bytes);
                gh.2 = gh.2.saturating_add(conn_inc);
            }
        }

        let mut next_pid_totals = HashMap::with_capacity(proc_map.len());
        let mut next_pid_host_totals = HashMap::new();
        let mut next_global_host_totals = HashMap::with_capacity(global_host_map.len());

        let mut total_rx_bytes_per_sec = 0u64;
        let mut total_tx_bytes_per_sec = 0u64;
        let mut processes = Vec::with_capacity(proc_map.len());

        for (pid, acc) in proc_map {
            let prev_pid = self.prev_pid_totals.get(&pid).copied();
            let rx_rate = compute_rate_bytes_per_sec(acc.rx_total, prev_pid.map(|p| p.0), dt_secs);
            let tx_rate = compute_rate_bytes_per_sec(acc.tx_total, prev_pid.map(|p| p.1), dt_secs);
            next_pid_totals.insert(pid, (acc.rx_total, acc.tx_total));

            total_rx_bytes_per_sec = total_rx_bytes_per_sec.saturating_add(rx_rate);
            total_tx_bytes_per_sec = total_tx_bytes_per_sec.saturating_add(tx_rate);

            let mut top_hosts = Vec::with_capacity(acc.hosts.len());
            for ((remote_host, remote_port), (rx_bytes, tx_bytes, connections)) in acc.hosts {
                let key = (pid, remote_host.clone(), remote_port);
                let prev_host = self.prev_pid_host_totals.get(&key).copied();
                let h_rx_rate =
                    compute_rate_bytes_per_sec(rx_bytes, prev_host.map(|p| p.0), dt_secs);
                let h_tx_rate =
                    compute_rate_bytes_per_sec(tx_bytes, prev_host.map(|p| p.1), dt_secs);
                next_pid_host_totals.insert(key, (rx_bytes, tx_bytes));

                top_hosts.push(RemoteHostTraffic {
                    remote_host,
                    remote_port,
                    rx_bytes,
                    tx_bytes,
                    rx_bytes_per_sec: h_rx_rate,
                    tx_bytes_per_sec: h_tx_rate,
                    connections,
                });
            }

            sort_remote_hosts(&mut top_hosts);
            top_hosts.truncate(MAX_HOSTS_PER_PROCESS);

            processes.push(ProcessBandwidthEntry {
                pid,
                process_name: acc.process_name,
                rx_bytes_total: acc.rx_total,
                tx_bytes_total: acc.tx_total,
                rx_bytes_per_sec: rx_rate,
                tx_bytes_per_sec: tx_rate,
                active_sockets: acc.active_sockets,
                top_hosts,
            });
        }

        processes.sort_by(|a, b| {
            let rate_a = a.rx_bytes_per_sec.saturating_add(a.tx_bytes_per_sec);
            let rate_b = b.rx_bytes_per_sec.saturating_add(b.tx_bytes_per_sec);
            let tot_a = a.rx_bytes_total.saturating_add(a.tx_bytes_total);
            let tot_b = b.rx_bytes_total.saturating_add(b.tx_bytes_total);
            rate_b
                .cmp(&rate_a)
                .then_with(|| tot_b.cmp(&tot_a))
                .then_with(|| a.pid.cmp(&b.pid))
        });

        let mut top_remote_hosts = Vec::with_capacity(global_host_map.len());
        for ((remote_host, remote_port), (rx_bytes, tx_bytes, connections)) in global_host_map {
            let key = (remote_host.clone(), remote_port);
            let prev_gh = self.prev_global_host_totals.get(&key).copied();
            let rx_rate = compute_rate_bytes_per_sec(rx_bytes, prev_gh.map(|p| p.0), dt_secs);
            let tx_rate = compute_rate_bytes_per_sec(tx_bytes, prev_gh.map(|p| p.1), dt_secs);
            next_global_host_totals.insert(key, (rx_bytes, tx_bytes));

            top_remote_hosts.push(RemoteHostTraffic {
                remote_host,
                remote_port,
                rx_bytes,
                tx_bytes,
                rx_bytes_per_sec: rx_rate,
                tx_bytes_per_sec: tx_rate,
                connections,
            });
        }

        sort_remote_hosts(&mut top_remote_hosts);
        top_remote_hosts.truncate(MAX_GLOBAL_TOP_HOSTS);

        self.prev_sample_at = Some(now);
        self.prev_pid_totals = next_pid_totals;
        self.prev_pid_host_totals = next_pid_host_totals;
        self.prev_global_host_totals = next_global_host_totals;

        ProcessBandwidthSnapshot {
            captured_at,
            capture_mode,
            fallback_note,
            total_rx_bytes_per_sec,
            total_tx_bytes_per_sec,
            processes,
            top_remote_hosts,
        }
    }
}

fn sort_remote_hosts(hosts: &mut [RemoteHostTraffic]) {
    hosts.sort_by(|a, b| {
        let rate_a = a.rx_bytes_per_sec.saturating_add(a.tx_bytes_per_sec);
        let rate_b = b.rx_bytes_per_sec.saturating_add(b.tx_bytes_per_sec);
        let tot_a = a.rx_bytes.saturating_add(a.tx_bytes);
        let tot_b = b.rx_bytes.saturating_add(b.tx_bytes);
        rate_b
            .cmp(&rate_a)
            .then_with(|| tot_b.cmp(&tot_a))
            .then_with(|| a.remote_host.cmp(&b.remote_host))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
    });
}

/// Stateless helper that captures a single cumulative per-process bandwidth snapshot.
///
/// Instantaneous byte-per-second rates are `0` on a single stateless call; use
/// [`BandwidthSampler`] across multiple ticks to compute live throughput rates.
pub fn sample_process_bandwidth(
    inspector: &dyn ProcessInspector,
    enable_packet_probe: bool,
) -> ProcessBandwidthSnapshot {
    let mut sampler = BandwidthSampler::new();
    sampler.sample(inspector, enable_packet_probe)
}

/// Enriched remote endpoint combining port/service identification and optional GeoIP/ASN data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichedRemoteEndpoint {
    /// Formatted endpoint string (`ip:port` or `[ipv6]:port`).
    pub endpoint: String,
    /// Remote host IP address.
    pub remote_host: String,
    /// Remote TCP/UDP port, if present.
    pub remote_port: Option<u16>,
    /// Resolved service name from [`ServicePortCatalog`].
    pub service_name: Option<String>,
    /// Resolved service category from [`ServicePortCatalog`].
    pub service_category: Option<String>,
    /// ISO-3166-1 alpha-2 country code from optional `.mmdb`.
    pub country_code: Option<String>,
    /// English country name from optional `.mmdb`.
    pub country_name: Option<String>,
    /// Autonomous System Number from optional `.mmdb`.
    pub asn: Option<u32>,
    /// Autonomous System organization from optional `.mmdb`.
    pub asn_org: Option<String>,
}

/// Splits an `ip:port` or `[ipv6]:port` string into `(host, Option<port>)`.
pub fn parse_remote_endpoint_host_port(endpoint: &str) -> (String, Option<u16>) {
    let trimmed = endpoint.trim();
    if let Some(inner) = trimmed.strip_prefix('[')
        && let Some((host, port_str)) = inner.rsplit_once("]:")
    {
        return (
            host.to_string(),
            port_str.parse::<u16>().ok().filter(|&p| p > 0),
        );
    }
    if trimmed.matches(':').count() == 1
        && let Some((host, port_str)) = trimmed.split_once(':')
    {
        return (
            host.to_string(),
            port_str.parse::<u16>().ok().filter(|&p| p > 0),
        );
    }
    (trimmed.to_string(), None)
}

/// Enriches a `(remote_host, remote_port)` pair with [`ServicePortCatalog`] and optional
/// offline GeoIP/ASN `.mmdb` lookups (zero network calls).
pub fn enrich_remote_endpoint(
    remote_host: &str,
    remote_port: Option<u16>,
    protocol: &str,
    catalog: Option<&ServicePortCatalog>,
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
) -> EnrichedRemoteEndpoint {
    let clean_host = remote_host.trim().to_string();
    let endpoint = match remote_port {
        Some(p) if clean_host.contains(':') => format!("[{clean_host}]:{p}"),
        Some(p) => format!("{clean_host}:{p}"),
        None => clean_host.clone(),
    };

    let svc = remote_port.filter(|&p| p > 0).and_then(|p| {
        catalog.and_then(|c| c.lookup(p, protocol).or_else(|| c.lookup_any_proto(p)))
    });

    let geo = parse_and_lookup_ip(country_db, asn_db, &clean_host);

    EnrichedRemoteEndpoint {
        endpoint,
        remote_host: clean_host,
        remote_port,
        service_name: svc.map(|e| e.service.clone()),
        service_category: svc.map(|e| e.category.clone()),
        country_code: geo.as_ref().and_then(|g| g.country_code.clone()),
        country_name: geo.as_ref().and_then(|g| g.country_name.clone()),
        asn: geo.as_ref().and_then(|g| g.asn),
        asn_org: geo.and_then(|g| g.asn_org),
    }
}

/// Enriches a [`RemoteHostTraffic`] record with port/service and optional GeoIP/ASN metadata.
pub fn enrich_remote_host_traffic(
    host: &RemoteHostTraffic,
    catalog: Option<&ServicePortCatalog>,
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
) -> EnrichedRemoteEndpoint {
    enrich_remote_endpoint(
        &host.remote_host,
        host.remote_port,
        "tcp",
        catalog,
        country_db,
        asn_db,
    )
}

/// Enriches all remote endpoints on a [`ProcessSocketSummary`] with port/service and optional
/// GeoIP/ASN metadata.
pub fn enrich_socket_remote_endpoints(
    summary: &ProcessSocketSummary,
    catalog: Option<&ServicePortCatalog>,
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
) -> Vec<EnrichedRemoteEndpoint> {
    summary
        .remote_endpoints
        .iter()
        .map(|ep| {
            let (host, port) = parse_remote_endpoint_host_port(ep);
            enrich_remote_endpoint(&host, port, "tcp", catalog, country_db, asn_db)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Native Linux NETLINK_SOCK_DIAG (AF_NETLINK / NETLINK_INET_DIAG) Wire Protocol
// ---------------------------------------------------------------------------

/// Linux Netlink protocol constant for socket diagnostics (`NETLINK_SOCK_DIAG` / `NETLINK_INET_DIAG`).
pub const NETLINK_SOCK_DIAG_PROTO: i32 = 4;
/// Netlink message type for `SOCK_DIAG_BY_FAMILY`.
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;

const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_DUMP: u16 = 0x0300;
const INET_DIAG_INFO: u16 = 2;
const LINUX_AF_INET: u8 = 2;
const LINUX_AF_INET6: u8 = 10;
const LINUX_IPPROTO_TCP: u8 = 6;
const LINUX_IPPROTO_UDP: u8 = 17;
const NLMSG_HDRLEN: usize = 16;
const INET_DIAG_REQ_V2_LEN: usize = 56;
const INET_DIAG_MSG_LEN: usize = 72;
const NLA_HDRLEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3FFF;
const TCPI_BYTES_ACKED_OFFSET: usize = 120;
const TCPI_BYTES_RECEIVED_OFFSET: usize = 128;
const TCPI_BYTES_SENT_OFFSET: usize = 200;

/// Decoded socket row from Linux `NETLINK_SOCK_DIAG` (`SOCK_DIAG_BY_FAMILY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetlinkInetDiagEntry {
    /// Transport protocol (`Tcp` or `Udp`).
    pub protocol: SocketProtocol,
    /// Whether the socket belongs to `AF_INET6`.
    pub is_ipv6: bool,
    /// Raw Linux kernel socket state (`1` = ESTABLISHED, `10` = LISTEN, `7` = CLOSE/UDP, etc.).
    pub raw_state: u8,
    /// Normalized socket state.
    pub state: SocketState,
    /// Local IP address string.
    pub local_addr: String,
    /// Local port in host byte order.
    pub local_port: u16,
    /// Remote IP address string.
    pub remote_addr: String,
    /// Remote port in host byte order.
    pub remote_port: u16,
    /// Kernel socket inode (`idiag_inode`) mapped to PIDs via `/proc/<pid>/fd`.
    pub inode: u64,
    /// Cumulative received bytes from `INET_DIAG_INFO` (`tcpi_bytes_received`), `0` for UDP.
    pub rx_bytes: u64,
    /// Cumulative transmitted bytes from `INET_DIAG_INFO` (`tcpi_bytes_sent` or fallback
    /// `tcpi_bytes_acked`), `0` for UDP.
    pub tx_bytes: u64,
}

/// Outcome of decoding one `recv` datagram from a `NETLINK_SOCK_DIAG` multipart dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetlinkDiagChunkOutcome {
    /// Additional netlink datagrams are expected before `NLMSG_DONE`.
    Continue,
    /// Received `NLMSG_DONE`; multipart dump completed cleanly.
    Done,
    /// Received `NLMSG_ERROR` with non-zero kernel `-errno`.
    KernelError(i32),
}

const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Builds a 72-byte Linux `NETLINK_SOCK_DIAG` (`nlmsghdr` + `inet_diag_req_v2`) dump request
/// for IPv4/IPv6 TCP or UDP sockets.
#[must_use]
pub fn build_netlink_inet_diag_request(
    is_ipv6: bool,
    is_udp: bool,
    seq: u32,
) -> [u8; NLMSG_HDRLEN + INET_DIAG_REQ_V2_LEN] {
    let mut buf = [0u8; NLMSG_HDRLEN + INET_DIAG_REQ_V2_LEN];
    let total_len = (NLMSG_HDRLEN + INET_DIAG_REQ_V2_LEN) as u32;
    let flags = NLM_F_REQUEST | NLM_F_DUMP;

    // struct nlmsghdr (16 bytes, native endian)
    buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
    buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0u32.to_ne_bytes());

    // struct inet_diag_req_v2 (56 bytes)
    let req = &mut buf[NLMSG_HDRLEN..];
    req[0] = if is_ipv6 {
        LINUX_AF_INET6
    } else {
        LINUX_AF_INET
    };
    req[1] = if is_udp {
        LINUX_IPPROTO_UDP
    } else {
        LINUX_IPPROTO_TCP
    };
    req[2] = if is_udp {
        0
    } else {
        1u8 << (INET_DIAG_INFO - 1)
    };
    req[3] = 0; // pad
    req[4..8].copy_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states = all
    // req[8..56] = zeroed inet_diag_sockid
    buf
}

/// Extracts `(rx_bytes, tx_bytes)` from a raw Linux `INET_DIAG_INFO` (`struct tcp_info`) payload.
///
/// Uses `tcpi_bytes_received` (offset 128) for RX and `tcpi_bytes_sent` (offset 200) for TX,
/// falling back to `tcpi_bytes_acked` (offset 120) when the kernel returns a shorter `tcp_info`
/// or zero `tcpi_bytes_sent`.
#[must_use]
pub fn parse_linux_tcp_info_bytes(info: &[u8]) -> (u64, u64) {
    let bytes_acked = if info.len() >= TCPI_BYTES_ACKED_OFFSET + 8 {
        u64::from_ne_bytes([
            info[TCPI_BYTES_ACKED_OFFSET],
            info[TCPI_BYTES_ACKED_OFFSET + 1],
            info[TCPI_BYTES_ACKED_OFFSET + 2],
            info[TCPI_BYTES_ACKED_OFFSET + 3],
            info[TCPI_BYTES_ACKED_OFFSET + 4],
            info[TCPI_BYTES_ACKED_OFFSET + 5],
            info[TCPI_BYTES_ACKED_OFFSET + 6],
            info[TCPI_BYTES_ACKED_OFFSET + 7],
        ])
    } else {
        0
    };
    let bytes_received = if info.len() >= TCPI_BYTES_RECEIVED_OFFSET + 8 {
        u64::from_ne_bytes([
            info[TCPI_BYTES_RECEIVED_OFFSET],
            info[TCPI_BYTES_RECEIVED_OFFSET + 1],
            info[TCPI_BYTES_RECEIVED_OFFSET + 2],
            info[TCPI_BYTES_RECEIVED_OFFSET + 3],
            info[TCPI_BYTES_RECEIVED_OFFSET + 4],
            info[TCPI_BYTES_RECEIVED_OFFSET + 5],
            info[TCPI_BYTES_RECEIVED_OFFSET + 6],
            info[TCPI_BYTES_RECEIVED_OFFSET + 7],
        ])
    } else {
        0
    };
    let bytes_sent = if info.len() >= TCPI_BYTES_SENT_OFFSET + 8 {
        u64::from_ne_bytes([
            info[TCPI_BYTES_SENT_OFFSET],
            info[TCPI_BYTES_SENT_OFFSET + 1],
            info[TCPI_BYTES_SENT_OFFSET + 2],
            info[TCPI_BYTES_SENT_OFFSET + 3],
            info[TCPI_BYTES_SENT_OFFSET + 4],
            info[TCPI_BYTES_SENT_OFFSET + 5],
            info[TCPI_BYTES_SENT_OFFSET + 6],
            info[TCPI_BYTES_SENT_OFFSET + 7],
        ])
    } else {
        0
    };
    let tx_bytes = if bytes_sent > 0 {
        bytes_sent
    } else {
        bytes_acked
    };
    (bytes_received, tx_bytes)
}

/// Parses a binary `NETLINK_SOCK_DIAG` response buffer into [`NetlinkInetDiagEntry`] records.
///
/// Unconditional cross-platform wire decoder safe against truncated or malformed netlink headers
/// and attributes.
pub fn parse_netlink_inet_diag_messages(
    buf: &[u8],
    protocol: SocketProtocol,
    out: &mut Vec<NetlinkInetDiagEntry>,
) -> NetlinkDiagChunkOutcome {
    let mut offset = 0usize;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);

        if nlmsg_len < NLMSG_HDRLEN || offset.saturating_add(nlmsg_len) > buf.len() {
            break;
        }
        let msg_end = offset + nlmsg_len;

        match nlmsg_type {
            NLMSG_NOOP => {}
            NLMSG_DONE => return NetlinkDiagChunkOutcome::Done,
            NLMSG_ERROR => {
                if nlmsg_len >= NLMSG_HDRLEN + 4 {
                    let err_code = i32::from_ne_bytes([
                        buf[offset + NLMSG_HDRLEN],
                        buf[offset + NLMSG_HDRLEN + 1],
                        buf[offset + NLMSG_HDRLEN + 2],
                        buf[offset + NLMSG_HDRLEN + 3],
                    ]);
                    if err_code != 0 {
                        return NetlinkDiagChunkOutcome::KernelError(err_code);
                    }
                }
            }
            SOCK_DIAG_BY_FAMILY if nlmsg_len >= NLMSG_HDRLEN + INET_DIAG_MSG_LEN => {
                let msg = &buf[offset + NLMSG_HDRLEN..offset + NLMSG_HDRLEN + INET_DIAG_MSG_LEN];
                let family = msg[0];
                let is_ipv6 = match family {
                    LINUX_AF_INET => false,
                    LINUX_AF_INET6 => true,
                    _ => {
                        let step = nlmsg_align(nlmsg_len);
                        if step == 0 {
                            break;
                        }
                        offset = offset.saturating_add(step);
                        continue;
                    }
                };
                let raw_state = msg[1];
                let state = match raw_state {
                    1 => SocketState::Established,
                    10 => SocketState::Listen,
                    _ => SocketState::Other,
                };
                let local_port = u16::from_be_bytes([msg[4], msg[5]]);
                let remote_port = u16::from_be_bytes([msg[6], msg[7]]);
                let (local_addr, remote_addr) = if is_ipv6 {
                    let mut src16 = [0u8; 16];
                    let mut dst16 = [0u8; 16];
                    src16.copy_from_slice(&msg[8..24]);
                    dst16.copy_from_slice(&msg[24..40]);
                    (
                        Ipv6Addr::from(src16).to_string(),
                        Ipv6Addr::from(dst16).to_string(),
                    )
                } else {
                    (
                        Ipv4Addr::new(msg[8], msg[9], msg[10], msg[11]).to_string(),
                        Ipv4Addr::new(msg[24], msg[25], msg[26], msg[27]).to_string(),
                    )
                };
                let inode = u64::from(u32::from_ne_bytes([msg[68], msg[69], msg[70], msg[71]]));

                let mut rx_bytes = 0u64;
                let mut tx_bytes = 0u64;
                let attrs = &buf[offset + NLMSG_HDRLEN + INET_DIAG_MSG_LEN..msg_end];
                let mut attr_off = 0usize;
                while attr_off + NLA_HDRLEN <= attrs.len() {
                    let nla_len =
                        u16::from_ne_bytes([attrs[attr_off], attrs[attr_off + 1]]) as usize;
                    let nla_type = u16::from_ne_bytes([attrs[attr_off + 2], attrs[attr_off + 3]])
                        & NLA_TYPE_MASK;
                    if nla_len < NLA_HDRLEN || attr_off.saturating_add(nla_len) > attrs.len() {
                        break;
                    }
                    if nla_type == INET_DIAG_INFO {
                        let payload = &attrs[attr_off + NLA_HDRLEN..attr_off + nla_len];
                        let (rx, tx) = parse_linux_tcp_info_bytes(payload);
                        rx_bytes = rx;
                        tx_bytes = tx;
                    }
                    let attr_step = nlmsg_align(nla_len);
                    if attr_step == 0 {
                        break;
                    }
                    attr_off = attr_off.saturating_add(attr_step);
                }

                out.push(NetlinkInetDiagEntry {
                    protocol,
                    is_ipv6,
                    raw_state,
                    state,
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    inode,
                    rx_bytes,
                    tx_bytes,
                });
            }
            _ => {}
        }

        let step = nlmsg_align(nlmsg_len);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }
    NetlinkDiagChunkOutcome::Continue
}

/// Converts decoded [`NetlinkInetDiagEntry`] rows and an `inode -> pid` map into
/// [`BandwidthRawSample`] observations (covering both TCP byte counters and UDP/QUIC/DNS flows).
#[must_use]
pub fn build_bandwidth_samples_from_netlink_entries(
    entries: &[NetlinkInetDiagEntry],
    inode_to_pid: &HashMap<u64, u32>,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<BandwidthRawSample> {
    let mut observations = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.inode == 0 {
            continue;
        }
        // Skip passive TCP LISTEN sockets with zero traffic and no remote peer (matches `ss -tinp`).
        if entry.protocol == SocketProtocol::Tcp
            && entry.state == SocketState::Listen
            && entry.rx_bytes == 0
            && entry.tx_bytes == 0
            && entry.remote_port == 0
        {
            continue;
        }
        if entry.protocol == SocketProtocol::Udp && entry.local_port == 0 && entry.remote_port == 0
        {
            continue;
        }
        let Some(&pid) = inode_to_pid.get(&entry.inode) else {
            continue;
        };
        let Some(process_name) = pid_to_name.get(&pid) else {
            continue;
        };
        let remote_host = if is_unspecified_remote_host(&entry.remote_addr) {
            None
        } else {
            Some(entry.remote_addr.clone())
        };
        let remote_port = (entry.remote_port > 0).then_some(entry.remote_port);
        observations.push(BandwidthRawSample {
            pid,
            process_name: process_name.clone(),
            remote_host,
            remote_port,
            rx_bytes: entry.rx_bytes,
            tx_bytes: entry.tx_bytes,
            active_sockets: 1,
        });
    }
    observations
}

/// Converts decoded [`NetlinkInetDiagEntry`] rows and an `inode -> pids` map into
/// [`SocketConnectionRow`] items for the Active Socket Inspector & Dev Ports explorer.
#[must_use]
pub fn build_socket_rows_from_netlink_entries(
    entries: &[NetlinkInetDiagEntry],
    inode_to_pids: &HashMap<u64, Vec<u32>>,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<SocketConnectionRow> {
    let mut out = Vec::new();
    for entry in entries {
        if entry.inode == 0 {
            continue;
        }
        let Some(pids) = inode_to_pids.get(&entry.inode) else {
            continue;
        };
        let protocol = match entry.protocol {
            SocketProtocol::Tcp => "TCP",
            SocketProtocol::Udp => "UDP",
        };
        let state = match entry.protocol {
            SocketProtocol::Udp => "UDP",
            SocketProtocol::Tcp => match entry.state {
                SocketState::Listen => "LISTEN",
                SocketState::Established => "ESTABLISHED",
                SocketState::Other => "OTHER",
            },
        };
        let (remote_addr, remote_port) =
            if entry.remote_port > 0 && !is_unspecified_remote_host(&entry.remote_addr) {
                (Some(entry.remote_addr.clone()), Some(entry.remote_port))
            } else {
                (None, None)
            };
        for &pid in pids {
            let Some(proc_name) = pid_to_name.get(&pid) else {
                continue;
            };
            out.push(SocketConnectionRow {
                pid,
                process_name: proc_name.clone(),
                protocol: protocol.to_string(),
                state: state.to_string(),
                local_addr: entry.local_addr.clone(),
                local_port: entry.local_port,
                remote_addr: remote_addr.clone(),
                remote_port,
                service: None,
                country_code: None,
                asn_org: None,
            });
        }
    }
    out
}

/// Summarizes decoded [`NetlinkInetDiagEntry`] rows into [`ProcessSocketSummary`] entries.
#[must_use]
pub fn build_socket_summaries_from_netlink_entries(
    entries: &[NetlinkInetDiagEntry],
    inode_to_pids: &HashMap<u64, Vec<u32>>,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<ProcessSocketSummary> {
    let mut acc_map: HashMap<u32, ProcessAcc> = HashMap::new();
    for entry in entries {
        if entry.inode == 0 {
            continue;
        }
        let Some(pids) = inode_to_pids.get(&entry.inode) else {
            continue;
        };
        let remote_ep = if entry.remote_port > 0 && !is_unspecified_remote_host(&entry.remote_addr)
        {
            Some(if entry.is_ipv6 {
                format!("[{}]:{}", entry.remote_addr, entry.remote_port)
            } else {
                format!("{}:{}", entry.remote_addr, entry.remote_port)
            })
        } else {
            None
        };
        for &pid in pids {
            let Some(proc_name) = pid_to_name.get(&pid) else {
                continue;
            };
            let acc = acc_map.entry(pid).or_insert_with(|| ProcessAcc {
                process_name: proc_name.clone(),
                ..Default::default()
            });
            match entry.protocol {
                SocketProtocol::Udp => acc.udp_sockets += 1,
                SocketProtocol::Tcp => match entry.state {
                    SocketState::Established => acc.tcp_established += 1,
                    SocketState::Listen => acc.tcp_listen += 1,
                    SocketState::Other => {}
                },
            }
            if entry.local_port > 0 {
                acc.local_ports.insert(entry.local_port);
            }
            if let Some(ref ep) = remote_ep {
                acc.remote_endpoints.insert(ep.clone());
            }
        }
    }

    let mut summaries: Vec<ProcessSocketSummary> = acc_map
        .into_iter()
        .filter(|(_, acc)| acc.tcp_established > 0 || acc.tcp_listen > 0 || acc.udp_sockets > 0)
        .map(|(pid, acc)| acc.into_summary(pid))
        .collect();
    sort_summaries(&mut summaries);
    summaries
}

#[cfg(target_os = "linux")]
struct NetlinkFdGuard(libc::c_int);

#[cfg(target_os = "linux")]
impl Drop for NetlinkFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned file descriptor opened by `libc::socket`.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn query_linux_netlink_sock_diag_table(
    fd: libc::c_int,
    is_ipv6: bool,
    is_udp: bool,
    seq: u32,
    recv_buf: &mut [u8],
    out: &mut Vec<NetlinkInetDiagEntry>,
) -> Result<(), i32> {
    let req = build_netlink_inet_diag_request(is_ipv6, is_udp, seq);
    let mut addr: libc::sockaddr_nl = unsafe {
        // SAFETY: `sockaddr_nl` is a plain C POD struct; zero-init sets `nl_pad`, `nl_pid`, and `nl_groups` to 0.
        std::mem::zeroed()
    };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    loop {
        // SAFETY: `fd` is a valid open netlink socket, `req` is a 72-byte stack buffer, and `addr` is a valid `sockaddr_nl`.
        let sent = unsafe {
            libc::sendto(
                fd,
                req.as_ptr().cast::<libc::c_void>(),
                req.len(),
                0,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(-err);
        }
        break;
    }

    let protocol = if is_udp {
        SocketProtocol::Udp
    } else {
        SocketProtocol::Tcp
    };
    for _ in 0..4096 {
        // SAFETY: `fd` is a valid open netlink socket and `recv_buf` is a valid mutable slice.
        let n = unsafe {
            libc::recv(
                fd,
                recv_buf.as_mut_ptr().cast::<libc::c_void>(),
                recv_buf.len(),
                0,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(-err);
        }
        if n == 0 {
            return Ok(());
        }
        match parse_netlink_inet_diag_messages(&recv_buf[..n as usize], protocol, out) {
            NetlinkDiagChunkOutcome::Continue => {}
            NetlinkDiagChunkOutcome::Done => return Ok(()),
            NetlinkDiagChunkOutcome::KernelError(code) => return Err(code),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn query_linux_netlink_all_inet_sockets() -> Option<Vec<NetlinkInetDiagEntry>> {
    // SAFETY: Standard Linux `socket(2)` syscall with no pointer arguments; fd checked `< 0`.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG_PROTO,
        )
    };
    if raw_fd < 0 {
        return None;
    }
    let fd = NetlinkFdGuard(raw_fd);

    let tv = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `fd.0` is an open netlink socket and `tv` is a valid stack `libc::timeval`.
        unsafe {
            libc::setsockopt(
                fd.0,
                libc::SOL_SOCKET,
                opt,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }

    let mut recv_buf = vec![0u8; 32 * 1024];
    let mut entries = Vec::with_capacity(128);
    let mut any_ok = false;

    for (seq, (is_ipv6, is_udp)) in [(false, false), (true, false), (false, true), (true, true)]
        .into_iter()
        .enumerate()
    {
        if query_linux_netlink_sock_diag_table(
            fd.0,
            is_ipv6,
            is_udp,
            (seq as u32) + 1,
            &mut recv_buf,
            &mut entries,
        )
        .is_ok()
        {
            any_ok = true;
        }
    }

    any_ok.then_some(entries)
}

#[cfg(target_os = "linux")]
fn map_linux_proc_fd_inodes_single(
    pid_to_name: &HashMap<u32, String>,
    target_inodes: &HashSet<u64>,
) -> HashMap<u64, u32> {
    use std::fmt::Write as _;
    use std::fs;

    if target_inodes.is_empty() || pid_to_name.is_empty() {
        return HashMap::new();
    }

    let mut pids: Vec<u32> = pid_to_name.keys().copied().collect();
    pids.sort_unstable();

    let mut inode_to_pid: HashMap<u64, u32> = HashMap::with_capacity(target_inodes.len());
    let mut fd_dir = String::with_capacity(32);
    let mut path_buf = Vec::with_capacity(64);

    for pid in pids {
        if inode_to_pid.len() >= target_inodes.len() {
            break;
        }
        fd_dir.clear();
        if write!(&mut fd_dir, "/proc/{pid}/fd").is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Some(inode) =
                read_socket_inode_from_fd_entry(&fd_dir, &entry.file_name(), &mut path_buf)
            else {
                continue;
            };
            if target_inodes.contains(&inode) {
                inode_to_pid.entry(inode).or_insert(pid);
            }
        }
    }

    inode_to_pid
}

#[cfg(target_os = "linux")]
fn map_linux_proc_fd_inodes_multi(
    pid_to_name: &HashMap<u32, String>,
    target_inodes: &HashSet<u64>,
) -> HashMap<u64, Vec<u32>> {
    use std::fmt::Write as _;
    use std::fs;

    if target_inodes.is_empty() || pid_to_name.is_empty() {
        return HashMap::new();
    }

    let mut pids: Vec<u32> = pid_to_name.keys().copied().collect();
    pids.sort_unstable();

    let mut inode_to_pids: HashMap<u64, Vec<u32>> = HashMap::with_capacity(target_inodes.len());
    let mut seen_for_pid = HashSet::new();
    let mut fd_dir = String::with_capacity(32);
    let mut path_buf = Vec::with_capacity(64);

    for pid in pids {
        fd_dir.clear();
        if write!(&mut fd_dir, "/proc/{pid}/fd").is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            continue;
        };
        seen_for_pid.clear();
        for entry in entries.flatten() {
            let Some(inode) =
                read_socket_inode_from_fd_entry(&fd_dir, &entry.file_name(), &mut path_buf)
            else {
                continue;
            };
            if target_inodes.contains(&inode) && seen_for_pid.insert(inode) {
                inode_to_pids.entry(inode).or_default().push(pid);
            }
        }
    }

    inode_to_pids
}

#[cfg(target_os = "linux")]
fn collect_platform_bandwidth_observations(
    pid_to_name: &HashMap<u32, String>,
    enable_packet_probe: bool,
) -> (
    BandwidthCaptureMode,
    Option<String>,
    Vec<BandwidthRawSample>,
) {
    let packet_probe_note = enable_packet_probe.then(|| {
        "Raw wire packet capture is not active; using native zero-driver Linux NETLINK_SOCK_DIAG kernel socket counters (IPv4/IPv6 TCP + UDP)."
            .to_string()
    });

    if let Some(entries) = query_linux_netlink_all_inet_sockets() {
        let target_inodes: HashSet<u64> = entries
            .iter()
            .filter_map(|e| (e.inode > 0).then_some(e.inode))
            .collect();
        let inode_to_pid = map_linux_proc_fd_inodes_single(pid_to_name, &target_inodes);
        let observations =
            build_bandwidth_samples_from_netlink_entries(&entries, &inode_to_pid, pid_to_name);
        return (
            BandwidthCaptureMode::KernelZeroDriver,
            packet_probe_note,
            observations,
        );
    }

    // Clean fallback when AF_NETLINK / NETLINK_SOCK_DIAG is blocked in a restricted sandbox.
    let Some(raw) = run_command_bounded("ss", &["-tinp"], NETWORK_CMD_TIMEOUT, MAX_NET_CMD_BYTES)
    else {
        let note = packet_probe_note.unwrap_or_else(|| {
            "NETLINK_SOCK_DIAG and ss -tinp unavailable; kernel socket byte counters unavailable."
                .to_string()
        });
        return (BandwidthCaptureMode::Unavailable, Some(note), Vec::new());
    };

    let rows = parse_linux_ss_tcp_info(&raw);
    let mut observations = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(pid) = row.pid else {
            continue;
        };
        let Some(known_name) = pid_to_name.get(&pid) else {
            continue;
        };
        let process_name = if known_name.is_empty() {
            row.process_name.unwrap_or_default()
        } else {
            known_name.clone()
        };
        let remote_host = if is_unspecified_remote_host(&row.remote_addr) {
            None
        } else {
            Some(row.remote_addr)
        };
        let remote_port = if row.remote_port > 0 {
            Some(row.remote_port)
        } else {
            None
        };
        observations.push(BandwidthRawSample {
            pid,
            process_name,
            remote_host,
            remote_port,
            rx_bytes: row.rx_bytes,
            tx_bytes: row.tx_bytes,
            active_sockets: 1,
        });
    }

    let fallback_note = Some(
        "NETLINK_SOCK_DIAG unavailable in this environment; using ss -tinp TCP socket stats fallback."
            .to_string(),
    );
    (
        BandwidthCaptureMode::KernelZeroDriver,
        fallback_note,
        observations,
    )
}

#[cfg(target_os = "macos")]
fn collect_platform_bandwidth_observations(
    pid_to_name: &HashMap<u32, String>,
    enable_packet_probe: bool,
) -> (
    BandwidthCaptureMode,
    Option<String>,
    Vec<BandwidthRawSample>,
) {
    let fallback_note = if enable_packet_probe {
        Some(
            "Raw wire packet capture is not active; using zero-driver macOS nettop + libproc kernel socket counters."
                .to_string(),
        )
    } else {
        None
    };

    let Some(raw) = run_command_bounded(
        "nettop",
        &["-P", "-L", "1", "-x", "-J", "bytes_in,bytes_out"],
        NETWORK_CMD_TIMEOUT,
        MAX_NET_CMD_BYTES,
    ) else {
        return (
            BandwidthCaptureMode::Unavailable,
            Some(
                fallback_note
                    .unwrap_or_else(|| "nettop command unavailable or timed out.".to_string()),
            ),
            Vec::new(),
        );
    };

    let parsed = parse_macos_nettop_csv(&raw);
    let endpoints_by_pid = collect_macos_libproc_endpoints(pid_to_name);
    let observations = enrich_nettop_rows_with_endpoints(&parsed, &endpoints_by_pid, pid_to_name);

    (
        BandwidthCaptureMode::KernelZeroDriver,
        fallback_note,
        observations,
    )
}

#[cfg(target_os = "windows")]
fn collect_platform_bandwidth_observations(
    pid_to_name: &HashMap<u32, String>,
    enable_packet_probe: bool,
) -> (
    BandwidthCaptureMode,
    Option<String>,
    Vec<BandwidthRawSample>,
) {
    let etw_events = if enable_packet_probe {
        try_collect_windows_etw_network_events()
    } else {
        None
    };
    let etw_active = etw_events.is_some();

    let mut fallback_note = if enable_packet_probe {
        if etw_active {
            Some(
                "Windows read-only ETW Kernel-Network session active alongside IP Helper counters."
                    .to_string(),
            )
        } else {
            Some(
                "Windows ETW Kernel-Network session requires elevation; using Windows IP Helper GetExtendedTcpTable + GetPerTcpConnectionEStats kernel socket counters."
                    .to_string(),
            )
        }
    } else {
        None
    };

    if let Some((mut observations, estats_enabled)) =
        collect_windows_iphelper_bandwidth_observations(pid_to_name)
    {
        if let Some(events) = etw_events {
            merge_windows_etw_events_into_bandwidth_samples(
                &events,
                pid_to_name,
                &mut observations,
            );
        }
        if !estats_enabled && !etw_active && fallback_note.is_none() {
            fallback_note = Some(
                "Windows TCP EStats collection requires elevation on some connections; socket endpoints collected via GetExtendedTcpTable."
                    .to_string(),
            );
        }
        return (
            BandwidthCaptureMode::KernelZeroDriver,
            fallback_note,
            observations,
        );
    }

    if let Some(events) = etw_events {
        let mut observations = Vec::new();
        merge_windows_etw_events_into_bandwidth_samples(&events, pid_to_name, &mut observations);
        return (
            BandwidthCaptureMode::KernelZeroDriver,
            fallback_note,
            observations,
        );
    }

    let ps_cmd = "Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object OwningProcess,RemoteAddress,RemotePort | ConvertTo-Json -Compress";
    let Some(raw) = run_command_bounded(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps_cmd],
        NETWORK_CMD_TIMEOUT,
        MAX_NET_CMD_BYTES,
    ) else {
        return (
            BandwidthCaptureMode::Unavailable,
            Some(fallback_note.unwrap_or_else(|| {
                "Windows GetExtendedTcpTable and Get-NetTCPConnection queries unavailable."
                    .to_string()
            })),
            Vec::new(),
        );
    };

    let parsed = parse_windows_net_tcp_json(&raw);
    let mut observations = Vec::with_capacity(parsed.len());
    for (pid, remote_host, remote_port, rx_bytes, tx_bytes) in parsed {
        let Some(process_name) = pid_to_name.get(&pid) else {
            continue;
        };
        observations.push(BandwidthRawSample {
            pid,
            process_name: process_name.clone(),
            remote_host: if is_unspecified_remote_host(&remote_host) {
                None
            } else {
                Some(remote_host)
            },
            remote_port: if remote_port > 0 {
                Some(remote_port)
            } else {
                None
            },
            rx_bytes,
            tx_bytes,
            active_sockets: 1,
        });
    }

    (
        BandwidthCaptureMode::KernelZeroDriver,
        fallback_note,
        observations,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn collect_platform_bandwidth_observations(
    _pid_to_name: &HashMap<u32, String>,
    _enable_packet_probe: bool,
) -> (
    BandwidthCaptureMode,
    Option<String>,
    Vec<BandwidthRawSample>,
) {
    (
        BandwidthCaptureMode::Unavailable,
        Some("Per-process bandwidth telemetry is unsupported on this OS.".to_string()),
        Vec::new(),
    )
}

// ---------------------------------------------------------------------------
// Cross-OS Native Parsers, Accumulators & FFI Probes (Win32 IP Helper / ETW + macOS libproc)
// ---------------------------------------------------------------------------

/// Decoded TCP connection row from Windows `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsTcpTableRow {
    /// Whether this row came from an IPv6 table (`AF_INET6`).
    pub is_ipv6: bool,
    /// Owning process ID.
    pub pid: u32,
    /// Raw Windows `MIB_TCP_STATE` (`2` = LISTEN, `5` = ESTAB).
    pub state_code: u32,
    /// Normalized socket state.
    pub state: SocketState,
    /// Decoded local IP string.
    pub local_addr: String,
    /// Local port in host byte order.
    pub local_port: u16,
    /// Decoded remote IP string.
    pub remote_addr: String,
    /// Remote port in host byte order.
    pub remote_port: u16,
    /// Raw 16-byte local address (IPv4 uses first 4 bytes).
    pub raw_local_addr: [u8; 16],
    /// Raw 16-byte remote address (IPv4 uses first 4 bytes).
    pub raw_remote_addr: [u8; 16],
    /// Raw local scope ID (IPv6).
    pub local_scope_id: u32,
    /// Raw remote scope ID (IPv6).
    pub remote_scope_id: u32,
    /// Raw `dwLocalPort` word as stored by Win32 IP Helper (network byte order in low 16 bits).
    pub raw_local_port: u32,
    /// Raw `dwRemotePort` word as stored by Win32 IP Helper (network byte order in low 16 bits).
    pub raw_remote_port: u32,
}

/// Decoded UDP socket row from Windows `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsUdpTableRow {
    /// Whether this row came from an IPv6 table (`AF_INET6`).
    pub is_ipv6: bool,
    /// Owning process ID.
    pub pid: u32,
    /// Local port in host byte order.
    pub local_port: u16,
}

fn map_windows_tcp_state(state_code: u32) -> SocketState {
    match state_code {
        2 => SocketState::Listen,      // MIB_TCP_STATE_LISTEN
        5 => SocketState::Established, // MIB_TCP_STATE_ESTAB
        _ => SocketState::Other,
    }
}

fn decode_win_nbo_port(raw_port_dword: u32) -> u16 {
    let low_bytes = (raw_port_dword as u16).to_ne_bytes();
    u16::from_be_bytes(low_bytes)
}

/// Parses raw bytes returned by Windows `GetExtendedTcpTable(..., AF_INET, TCP_TABLE_OWNER_PID_ALL, ...)`.
pub fn parse_windows_tcp4_table_bytes(raw: &[u8]) -> Vec<WindowsTcpTableRow> {
    const ROW_SIZE: usize = 24;
    if raw.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let max_rows = (raw.len() - 4) / ROW_SIZE;
    let n = count.min(max_rows);
    let mut rows = Vec::with_capacity(n);

    for idx in 0..n {
        let off = 4 + idx * ROW_SIZE;
        let state_code = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let local_bytes = [raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]];
        let raw_local_port =
            u32::from_le_bytes([raw[off + 8], raw[off + 9], raw[off + 10], raw[off + 11]]);
        let remote_bytes = [raw[off + 12], raw[off + 13], raw[off + 14], raw[off + 15]];
        let raw_remote_port =
            u32::from_le_bytes([raw[off + 16], raw[off + 17], raw[off + 18], raw[off + 19]]);
        let pid = u32::from_le_bytes([raw[off + 20], raw[off + 21], raw[off + 22], raw[off + 23]]);

        let mut raw_local_addr = [0u8; 16];
        raw_local_addr[..4].copy_from_slice(&local_bytes);
        let mut raw_remote_addr = [0u8; 16];
        raw_remote_addr[..4].copy_from_slice(&remote_bytes);

        rows.push(WindowsTcpTableRow {
            is_ipv6: false,
            pid,
            state_code,
            state: map_windows_tcp_state(state_code),
            local_addr: Ipv4Addr::from(local_bytes).to_string(),
            local_port: decode_win_nbo_port(raw_local_port),
            remote_addr: Ipv4Addr::from(remote_bytes).to_string(),
            remote_port: decode_win_nbo_port(raw_remote_port),
            raw_local_addr,
            raw_remote_addr,
            local_scope_id: 0,
            remote_scope_id: 0,
            raw_local_port,
            raw_remote_port,
        });
    }

    rows
}

/// Parses raw bytes returned by Windows `GetExtendedTcpTable(..., AF_INET6, TCP_TABLE_OWNER_PID_ALL, ...)`.
pub fn parse_windows_tcp6_table_bytes(raw: &[u8]) -> Vec<WindowsTcpTableRow> {
    const ROW_SIZE: usize = 56;
    if raw.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let max_rows = (raw.len() - 4) / ROW_SIZE;
    let n = count.min(max_rows);
    let mut rows = Vec::with_capacity(n);

    for idx in 0..n {
        let off = 4 + idx * ROW_SIZE;
        let mut local_addr_bytes = [0u8; 16];
        local_addr_bytes.copy_from_slice(&raw[off..off + 16]);
        let local_scope_id =
            u32::from_le_bytes([raw[off + 16], raw[off + 17], raw[off + 18], raw[off + 19]]);
        let raw_local_port =
            u32::from_le_bytes([raw[off + 20], raw[off + 21], raw[off + 22], raw[off + 23]]);

        let mut remote_addr_bytes = [0u8; 16];
        remote_addr_bytes.copy_from_slice(&raw[off + 24..off + 40]);
        let remote_scope_id =
            u32::from_le_bytes([raw[off + 40], raw[off + 41], raw[off + 42], raw[off + 43]]);
        let raw_remote_port =
            u32::from_le_bytes([raw[off + 44], raw[off + 45], raw[off + 46], raw[off + 47]]);
        let state_code =
            u32::from_le_bytes([raw[off + 48], raw[off + 49], raw[off + 50], raw[off + 51]]);
        let pid = u32::from_le_bytes([raw[off + 52], raw[off + 53], raw[off + 54], raw[off + 55]]);

        rows.push(WindowsTcpTableRow {
            is_ipv6: true,
            pid,
            state_code,
            state: map_windows_tcp_state(state_code),
            local_addr: Ipv6Addr::from(local_addr_bytes).to_string(),
            local_port: decode_win_nbo_port(raw_local_port),
            remote_addr: Ipv6Addr::from(remote_addr_bytes).to_string(),
            remote_port: decode_win_nbo_port(raw_remote_port),
            raw_local_addr: local_addr_bytes,
            raw_remote_addr: remote_addr_bytes,
            local_scope_id,
            remote_scope_id,
            raw_local_port,
            raw_remote_port,
        });
    }

    rows
}

/// Parses raw bytes returned by Windows `GetExtendedUdpTable(..., AF_INET | AF_INET6, UDP_TABLE_OWNER_PID, ...)`.
pub fn parse_windows_udp_table_bytes(raw: &[u8], is_ipv6: bool) -> Vec<WindowsUdpTableRow> {
    let row_size = if is_ipv6 { 28 } else { 12 };
    if raw.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let max_rows = (raw.len() - 4) / row_size;
    let n = count.min(max_rows);
    let mut rows = Vec::with_capacity(n);

    for idx in 0..n {
        let off = 4 + idx * row_size;
        let (port_off, pid_off) = if is_ipv6 {
            (off + 20, off + 24)
        } else {
            (off + 4, off + 8)
        };
        let raw_port = u32::from_le_bytes([
            raw[port_off],
            raw[port_off + 1],
            raw[port_off + 2],
            raw[port_off + 3],
        ]);
        let pid = u32::from_le_bytes([
            raw[pid_off],
            raw[pid_off + 1],
            raw[pid_off + 2],
            raw[pid_off + 3],
        ]);
        rows.push(WindowsUdpTableRow {
            is_ipv6,
            pid,
            local_port: decode_win_nbo_port(raw_port),
        });
    }

    rows
}

/// Decodes Windows `TCP_ESTATS_DATA_ROD_v0` bytes into `(rx_bytes, tx_bytes)` (`DataBytesIn`, `DataBytesOut`).
pub fn parse_windows_tcp_estats_data_rod(raw: &[u8]) -> Option<(u64, u64)> {
    // Layout: DataBytesOut (0..8), DataSegsOut (8..16), DataBytesIn (16..24), ...
    if raw.len() < 24 {
        return None;
    }
    let data_bytes_out = u64::from_le_bytes(raw[0..8].try_into().ok()?);
    let data_bytes_in = u64::from_le_bytes(raw[16..24].try_into().ok()?);
    Some((data_bytes_in, data_bytes_out))
}

/// `Microsoft-Windows-Kernel-Network` ETW provider GUID (`{7dd42a49-5329-4832-8dfd-43d979153a88}`).
pub const WINDOWS_ETW_KERNEL_NETWORK_GUID_U128: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;

/// Decoded `Microsoft-Windows-Kernel-Network` ETW `EVENT_RECORD` observation (IPv4/IPv6 TCP/UDP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsEtwNetworkEvent {
    /// Owning process ID.
    pub pid: u32,
    /// Transport protocol (`Tcp` or `Udp`).
    pub protocol: SocketProtocol,
    /// Whether addresses are IPv6.
    pub is_ipv6: bool,
    /// Local IP address string.
    pub local_addr: String,
    /// Local port in host byte order.
    pub local_port: u16,
    /// Remote peer IP address string.
    pub remote_addr: String,
    /// Remote peer port in host byte order.
    pub remote_port: u16,
    /// Bytes received in this event (0 for send/connect events).
    pub rx_bytes: u64,
    /// Bytes sent in this event (0 for recv/connect events).
    pub tx_bytes: u64,
}

/// Decodes a `Microsoft-Windows-Kernel-Network` ETW `EVENT_RECORD` payload into a structured
/// [`WindowsEtwNetworkEvent`], supporting TCP/UDP IPv4 (10, 11, 12, 15, 42, 43) and
/// IPv6 (26, 27, 28, 31, 58, 59) events.
pub fn parse_windows_etw_network_record(
    event_id: u16,
    header_pid: u32,
    payload: &[u8],
) -> Option<WindowsEtwNetworkEvent> {
    let (is_ipv6, protocol, is_recv, is_data) = match event_id {
        10 => (false, SocketProtocol::Tcp, false, true),
        11 => (false, SocketProtocol::Tcp, true, true),
        12 | 15 => (false, SocketProtocol::Tcp, false, false),
        42 => (false, SocketProtocol::Udp, false, true),
        43 => (false, SocketProtocol::Udp, true, true),
        26 => (true, SocketProtocol::Tcp, false, true),
        27 => (true, SocketProtocol::Tcp, true, true),
        28 | 31 => (true, SocketProtocol::Tcp, false, false),
        58 => (true, SocketProtocol::Udp, false, true),
        59 => (true, SocketProtocol::Udp, true, true),
        _ => return None,
    };

    if !is_ipv6 {
        if payload.len() < 20 {
            return None;
        }
        let ev_pid = u32::from_le_bytes(payload[0..4].try_into().ok()?);
        let pid = if header_pid > 0 { header_pid } else { ev_pid };
        let size = if is_data {
            u64::from(u32::from_le_bytes(payload[4..8].try_into().ok()?))
        } else {
            0
        };
        let remote_addr =
            Ipv4Addr::new(payload[8], payload[9], payload[10], payload[11]).to_string();
        let local_addr =
            Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]).to_string();
        let remote_port = u16::from_be_bytes([payload[16], payload[17]]);
        let local_port = u16::from_be_bytes([payload[18], payload[19]]);
        let (rx_bytes, tx_bytes) = if is_recv { (size, 0) } else { (0, size) };
        Some(WindowsEtwNetworkEvent {
            pid,
            protocol,
            is_ipv6: false,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            rx_bytes,
            tx_bytes,
        })
    } else {
        if payload.len() < 44 {
            return None;
        }
        let ev_pid = u32::from_le_bytes(payload[0..4].try_into().ok()?);
        let pid = if header_pid > 0 { header_pid } else { ev_pid };
        let size = if is_data {
            u64::from(u32::from_le_bytes(payload[4..8].try_into().ok()?))
        } else {
            0
        };
        let d6: [u8; 16] = payload[8..24].try_into().ok()?;
        let s6: [u8; 16] = payload[24..40].try_into().ok()?;
        let remote_addr = Ipv6Addr::from(d6).to_string();
        let local_addr = Ipv6Addr::from(s6).to_string();
        let remote_port = u16::from_be_bytes([payload[40], payload[41]]);
        let local_port = u16::from_be_bytes([payload[42], payload[43]]);
        let (rx_bytes, tx_bytes) = if is_recv { (size, 0) } else { (0, size) };
        Some(WindowsEtwNetworkEvent {
            pid,
            protocol,
            is_ipv6: true,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            rx_bytes,
            tx_bytes,
        })
    }
}

/// Decodes a `Microsoft-Windows-Kernel-Network` TCP/UDP ETW event payload into a cumulative-delta
/// [`BandwidthRawSample`], supporting IPv4 (10/11/12/15/42/43) and IPv6 (26/27/28/31/58/59).
pub fn parse_windows_etw_network_event(
    event_id: u16,
    pid: u32,
    process_name: &str,
    payload: &[u8],
) -> Option<BandwidthRawSample> {
    let ev = parse_windows_etw_network_record(event_id, pid, payload)?;
    Some(BandwidthRawSample {
        pid: ev.pid,
        process_name: process_name.to_string(),
        remote_host: (!is_unspecified_remote_host(&ev.remote_addr)).then_some(ev.remote_addr),
        remote_port: (ev.remote_port > 0).then_some(ev.remote_port),
        rx_bytes: ev.rx_bytes,
        tx_bytes: ev.tx_bytes,
        active_sockets: 1,
    })
}

/// Merges transient Windows ETW network observations into `observations` so short-lived
/// connections and UDP/TCP byte transfers captured between IP Helper polls are attributed cleanly.
pub fn merge_windows_etw_events_into_bandwidth_samples(
    events: &[WindowsEtwNetworkEvent],
    pid_to_name: &HashMap<u32, String>,
    observations: &mut Vec<BandwidthRawSample>,
) {
    type EtwBandwidthKey = (u32, Option<String>, Option<u16>);
    let mut agg: HashMap<EtwBandwidthKey, (u64, u64)> = HashMap::new();
    for ev in events {
        if !pid_to_name.contains_key(&ev.pid) {
            continue;
        }
        let remote_host =
            (!is_unspecified_remote_host(&ev.remote_addr)).then(|| ev.remote_addr.clone());
        let remote_port = (ev.remote_port > 0).then_some(ev.remote_port);
        let entry = agg
            .entry((ev.pid, remote_host, remote_port))
            .or_insert((0, 0));
        entry.0 = entry.0.saturating_add(ev.rx_bytes);
        entry.1 = entry.1.saturating_add(ev.tx_bytes);
    }

    for ((pid, remote_host, remote_port), (rx_bytes, tx_bytes)) in agg {
        let Some(process_name) = pid_to_name.get(&pid) else {
            continue;
        };
        if let Some(existing) = observations.iter_mut().find(|obs| {
            obs.pid == pid && obs.remote_host == remote_host && obs.remote_port == remote_port
        }) {
            if existing.rx_bytes == 0 && existing.tx_bytes == 0 {
                existing.rx_bytes = rx_bytes;
                existing.tx_bytes = tx_bytes;
            }
        } else {
            observations.push(BandwidthRawSample {
                pid,
                process_name: process_name.clone(),
                remote_host,
                remote_port,
                rx_bytes,
                tx_bytes,
                active_sockets: 1,
            });
        }
    }
}

/// Merges transient Windows ETW network connections into [`ProcessSocketSummary`] entries so
/// short-lived outbound endpoints are preserved alongside `GetExtendedTcpTable` snapshots.
pub fn merge_windows_etw_events_into_socket_summaries(
    events: &[WindowsEtwNetworkEvent],
    pid_to_name: &HashMap<u32, String>,
    summaries: &mut Vec<ProcessSocketSummary>,
) {
    if events.is_empty() {
        return;
    }
    let mut by_pid: HashMap<u32, usize> = summaries
        .iter()
        .enumerate()
        .map(|(idx, s)| (s.pid, idx))
        .collect();

    for ev in events {
        let Some(name) = pid_to_name.get(&ev.pid) else {
            continue;
        };
        let endpoint = if !is_unspecified_remote_host(&ev.remote_addr) && ev.remote_port > 0 {
            Some(if ev.is_ipv6 {
                format!("[{}]:{}", ev.remote_addr, ev.remote_port)
            } else {
                format!("{}:{}", ev.remote_addr, ev.remote_port)
            })
        } else {
            None
        };

        if let Some(&idx) = by_pid.get(&ev.pid) {
            let summary = &mut summaries[idx];
            if ev.local_port > 0 && !summary.local_ports.contains(&ev.local_port) {
                summary.local_ports.push(ev.local_port);
                summary.local_ports.sort_unstable();
            }
            if let Some(ep) = endpoint
                && !summary.remote_endpoints.contains(&ep)
            {
                summary.remote_endpoints.push(ep);
                summary.remote_endpoints.sort();
                match ev.protocol {
                    SocketProtocol::Tcp => summary.tcp_established += 1,
                    SocketProtocol::Udp => summary.udp_sockets += 1,
                }
            }
        } else if endpoint.is_some() || ev.local_port > 0 {
            let mut local_ports = Vec::new();
            if ev.local_port > 0 {
                local_ports.push(ev.local_port);
            }
            let mut remote_endpoints = Vec::new();
            let (tcp_established, udp_sockets) = if let Some(ep) = endpoint {
                remote_endpoints.push(ep);
                match ev.protocol {
                    SocketProtocol::Tcp => (1, 0),
                    SocketProtocol::Udp => (0, 1),
                }
            } else {
                match ev.protocol {
                    SocketProtocol::Tcp => (0, 0),
                    SocketProtocol::Udp => (0, 1),
                }
            };
            let idx = summaries.len();
            summaries.push(ProcessSocketSummary {
                pid: ev.pid,
                process_name: name.clone(),
                tcp_established,
                tcp_listen: 0,
                udp_sockets,
                local_ports,
                remote_endpoints,
                enriched_remotes: Vec::new(),
            });
            by_pid.insert(ev.pid, idx);
        }
    }

    sort_summaries(summaries);
}

/// Summarizes Windows TCP/UDP table rows into [`ProcessSocketSummary`] entries.
pub fn summarize_windows_socket_rows(
    tcp_rows: &[WindowsTcpTableRow],
    udp_rows: &[WindowsUdpTableRow],
    pid_to_name: &HashMap<u32, String>,
) -> Vec<ProcessSocketSummary> {
    let mut acc_map: HashMap<u32, ProcessAcc> = HashMap::new();

    for row in tcp_rows {
        let Some(name) = pid_to_name.get(&row.pid) else {
            continue;
        };
        let acc = acc_map.entry(row.pid).or_insert_with(|| ProcessAcc {
            process_name: name.clone(),
            ..Default::default()
        });
        match row.state {
            SocketState::Established => acc.tcp_established += 1,
            SocketState::Listen => acc.tcp_listen += 1,
            SocketState::Other => {}
        }
        if row.local_port > 0 {
            acc.local_ports.insert(row.local_port);
        }
        if !is_unspecified_remote_host(&row.remote_addr) && row.remote_port > 0 {
            let endpoint = if row.is_ipv6 {
                format!("[{}]:{}", row.remote_addr, row.remote_port)
            } else {
                format!("{}:{}", row.remote_addr, row.remote_port)
            };
            acc.remote_endpoints.insert(endpoint);
        }
    }

    for row in udp_rows {
        let Some(name) = pid_to_name.get(&row.pid) else {
            continue;
        };
        let acc = acc_map.entry(row.pid).or_insert_with(|| ProcessAcc {
            process_name: name.clone(),
            ..Default::default()
        });
        acc.udp_sockets += 1;
        if row.local_port > 0 {
            acc.local_ports.insert(row.local_port);
        }
    }

    let mut summaries: Vec<ProcessSocketSummary> = acc_map
        .into_iter()
        .filter(|(_, acc)| {
            acc.tcp_established > 0
                || acc.tcp_listen > 0
                || acc.udp_sockets > 0
                || !acc.local_ports.is_empty()
        })
        .map(|(pid, acc)| acc.into_summary(pid))
        .collect();

    sort_summaries(&mut summaries);
    summaries
}

/// Per-socket metadata extracted from macOS `libproc` (`proc_pidinfo` / `proc_pidfdinfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsProcSocketEndpoint {
    /// Owning process ID.
    pub pid: u32,
    /// Transport protocol.
    pub protocol: SocketProtocol,
    /// Whether this socket is IPv6.
    pub is_ipv6: bool,
    /// Local bound port (`> 0` if bound).
    pub local_port: u16,
    /// Remote IP address, if connected.
    pub remote_host: Option<String>,
    /// Remote port, if connected (`> 0`).
    pub remote_port: Option<u16>,
    /// Normalized socket state.
    pub state: SocketState,
}

/// Builds [`ProcessSocketSummary`] entries from macOS `libproc` socket endpoints.
pub fn build_macos_socket_summaries_from_endpoints(
    endpoints_by_pid: &HashMap<u32, Vec<MacOsProcSocketEndpoint>>,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<ProcessSocketSummary> {
    let mut summaries = Vec::new();
    for (&pid, endpoints) in endpoints_by_pid {
        let Some(name) = pid_to_name.get(&pid) else {
            continue;
        };
        let mut acc = ProcessAcc {
            process_name: name.clone(),
            ..Default::default()
        };
        for ep in endpoints {
            match ep.protocol {
                SocketProtocol::Udp => acc.udp_sockets += 1,
                SocketProtocol::Tcp => match ep.state {
                    SocketState::Established => acc.tcp_established += 1,
                    SocketState::Listen => acc.tcp_listen += 1,
                    SocketState::Other => {}
                },
            }
            if ep.local_port > 0 {
                acc.local_ports.insert(ep.local_port);
            }
            if let (Some(host), Some(port)) = (&ep.remote_host, ep.remote_port)
                && !is_unspecified_remote_host(host)
                && port > 0
            {
                let formatted = if ep.is_ipv6 {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
                acc.remote_endpoints.insert(formatted);
            }
        }
        if acc.tcp_established > 0
            || acc.tcp_listen > 0
            || acc.udp_sockets > 0
            || !acc.local_ports.is_empty()
        {
            summaries.push(acc.into_summary(pid));
        }
    }
    sort_summaries(&mut summaries);
    summaries
}

/// Enriches macOS `nettop` per-PID byte counters with remote host/port endpoints discovered
/// via `libproc`, distributing each PID's byte counters across its active remote endpoints so
/// total per-PID `rx_bytes` and `tx_bytes` are preserved without over-counting.
pub fn enrich_nettop_rows_with_endpoints(
    nettop_rows: &[(u32, String, u64, u64)],
    endpoints_by_pid: &HashMap<u32, Vec<MacOsProcSocketEndpoint>>,
    pid_to_name: &HashMap<u32, String>,
) -> Vec<BandwidthRawSample> {
    let mut observations = Vec::with_capacity(nettop_rows.len());

    for &(pid, ref parsed_name, rx_bytes, tx_bytes) in nettop_rows {
        let Some(known_name) = pid_to_name.get(&pid) else {
            continue;
        };
        let process_name = if known_name.is_empty() {
            parsed_name.clone()
        } else {
            known_name.clone()
        };

        let mut host_counts: HashMap<(String, Option<u16>), usize> = HashMap::new();
        let mut total_sockets = 0usize;
        if let Some(eps) = endpoints_by_pid.get(&pid) {
            total_sockets = eps.len();
            for ep in eps {
                if let Some(ref host) = ep.remote_host
                    && !is_unspecified_remote_host(host)
                {
                    let key = (host.clone(), ep.remote_port.filter(|&p| p > 0));
                    *host_counts.entry(key).or_insert(0) += 1;
                }
            }
        }

        if host_counts.is_empty() {
            observations.push(BandwidthRawSample {
                pid,
                process_name,
                remote_host: None,
                remote_port: None,
                rx_bytes,
                tx_bytes,
                active_sockets: total_sockets.max(1),
            });
            continue;
        }

        let mut hosts: Vec<((String, Option<u16>), usize)> = host_counts.into_iter().collect();
        hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let n = hosts.len() as u64;
        let rx_base = rx_bytes / n;
        let rx_rem = rx_bytes % n;
        let tx_base = tx_bytes / n;
        let tx_rem = tx_bytes % n;

        for (idx, ((host, port), conns)) in hosts.into_iter().enumerate() {
            observations.push(BandwidthRawSample {
                pid,
                process_name: process_name.clone(),
                remote_host: Some(host),
                remote_port: port,
                rx_bytes: rx_base + if idx == 0 { rx_rem } else { 0 },
                tx_bytes: tx_base + if idx == 0 { tx_rem } else { 0 },
                active_sockets: conns,
            });
        }
    }

    observations
}

/// Allocates 8-byte-aligned backing storage for an `EVENT_TRACE_PROPERTIES` header followed by a
/// null-terminated UTF-16 logger name at byte offset `props_size`, returning `(backing, total_bytes)`.
#[cfg(any(target_os = "windows", test))]
fn allocate_aligned_etw_properties_backing(
    props_size: usize,
    wide_name: &[u16],
) -> (Vec<u64>, usize) {
    let name_bytes = std::mem::size_of_val(wide_name);
    let total_bytes = props_size.saturating_add(name_bytes);
    let mut backing = vec![0u64; total_bytes.div_ceil(std::mem::size_of::<u64>())];
    if !wide_name.is_empty() {
        // SAFETY: `backing` holds `backing.len() * 8 >= props_size + name_bytes` zeroed bytes;
        // copying raw UTF-16 bytes into `base + props_size` is valid regardless of `props_size` parity.
        unsafe {
            let base = backing.as_mut_ptr().cast::<u8>();
            std::ptr::copy_nonoverlapping(
                wide_name.as_ptr().cast::<u8>(),
                base.add(props_size),
                name_bytes,
            );
        }
    }
    (backing, total_bytes)
}

#[cfg(target_os = "windows")]
mod windows_net_etw {
    use super::*;
    use std::collections::VecDeque;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
        EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2,
        OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
        PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW, TRACE_LEVEL_INFORMATION,
        WNODE_FLAG_TRACED_GUID,
    };
    use windows_sys::core::GUID;

    const SESSION_NAME: &str = "BroomieMonitorNetEtw";
    const INVALID_TRACE_HANDLE: u64 = u64::MAX;
    const MAX_BUFFERED_NET_EVENTS: usize = 4096;
    const NET_PROVIDER_GUID: GUID = GUID::from_u128(WINDOWS_ETW_KERNEL_NETWORK_GUID_U128);

    struct NetEtwState {
        events: Mutex<VecDeque<WindowsEtwNetworkEvent>>,
        stop: AtomicBool,
    }

    unsafe extern "system" fn buffer_cb(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
        if logfile.is_null() {
            return 0;
        }
        // SAFETY: `logfile.Context` points to `Arc<NetEtwState>` owned by the consumer thread.
        let ptr = unsafe { (*logfile).Context };
        if ptr.is_null() {
            return 0;
        }
        // SAFETY: `ptr` remains live until `ProcessTrace` exits.
        let state = unsafe { &*(ptr as *const NetEtwState) };
        if state.stop.load(Ordering::Relaxed) {
            0
        } else {
            1
        }
    }

    unsafe extern "system" fn record_cb(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        // SAFETY: `record` is provided by ETW `ProcessTrace`.
        let rec = unsafe { &*record };
        if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength == 0 {
            return;
        }
        // SAFETY: `UserContext` points to `NetEtwState` kept alive by the consumer thread.
        let state = unsafe { &*(rec.UserContext as *const NetEtwState) };
        if state.stop.load(Ordering::Relaxed) {
            return;
        }
        let g = &rec.EventHeader.ProviderId;
        if g.data1 != NET_PROVIDER_GUID.data1
            || g.data2 != NET_PROVIDER_GUID.data2
            || g.data3 != NET_PROVIDER_GUID.data3
            || g.data4 != NET_PROVIDER_GUID.data4
        {
            return;
        }
        // SAFETY: `UserData` is valid for `UserDataLength` bytes during the callback.
        let payload = unsafe {
            std::slice::from_raw_parts(rec.UserData.cast::<u8>(), usize::from(rec.UserDataLength))
        };
        if let Some(ev) = parse_windows_etw_network_record(
            rec.EventHeader.EventDescriptor.Id,
            rec.EventHeader.ProcessId,
            payload,
        ) && let Ok(mut q) = state.events.lock()
        {
            if q.len() >= MAX_BUFFERED_NET_EVENTS {
                let _ = q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub struct WindowsNetworkEtwSession {
        session_name_wide: Vec<u16>,
        control_handle: CONTROLTRACE_HANDLE,
        trace_handle: PROCESSTRACE_HANDLE,
        state: Arc<NetEtwState>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl WindowsNetworkEtwSession {
        fn start() -> Option<Self> {
            let session_name_wide: Vec<u16> = SESSION_NAME
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let (mut backing, total_bytes) =
                allocate_aligned_etw_properties_backing(props_size, &session_name_wide);

            let init_props = |buf: &mut [u64]| {
                // SAFETY: `buf` is 8-byte aligned and large enough for `EVENT_TRACE_PROPERTIES`.
                let props = unsafe { &mut *(buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
                *props = EVENT_TRACE_PROPERTIES::default();
                props.Wnode.BufferSize = total_bytes as u32;
                props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                props.Wnode.ClientContext = 1;
                props.BufferSize = 64;
                props.MinimumBuffers = 2;
                props.MaximumBuffers = 8;
                props.FlushTimer = 1;
                props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                props.LoggerNameOffset = props_size as u32;
            };

            init_props(&mut backing);
            let mut control_handle = CONTROLTRACE_HANDLE { Value: 0 };
            // SAFETY: `backing` holds initialized `EVENT_TRACE_PROPERTIES` + wide logger name.
            let mut rc = unsafe {
                StartTraceW(
                    &mut control_handle,
                    session_name_wide.as_ptr(),
                    backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                )
            };
            if rc == ERROR_ALREADY_EXISTS {
                let (mut stop_buf, _) =
                    allocate_aligned_etw_properties_backing(props_size, &session_name_wide);
                init_props(&mut stop_buf);
                // SAFETY: Stopping stale session before retry.
                unsafe {
                    let _ = ControlTraceW(
                        CONTROLTRACE_HANDLE { Value: 0 },
                        session_name_wide.as_ptr(),
                        stop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                init_props(&mut backing);
                // SAFETY: Retrying `StartTraceW` after cleanup.
                rc = unsafe {
                    StartTraceW(
                        &mut control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    )
                };
            }
            if rc != ERROR_SUCCESS {
                return None;
            }

            // SAFETY: Enabling read-only `Microsoft-Windows-Kernel-Network` provider.
            let rc_en = unsafe {
                EnableTraceEx2(
                    control_handle,
                    &NET_PROVIDER_GUID,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    u64::MAX,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if rc_en != ERROR_SUCCESS {
                // SAFETY: Provider enable failed; stop trace cleanly.
                unsafe {
                    let _ = ControlTraceW(
                        control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                return None;
            }

            let state = Arc::new(NetEtwState {
                events: Mutex::new(VecDeque::with_capacity(256)),
                stop: AtomicBool::new(false),
            });

            let mut logger_name_mut = session_name_wide.clone();
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: logger_name_mut.as_mut_ptr(),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                        | PROCESS_TRACE_MODE_EVENT_RECORD,
                },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                    EventRecordCallback: Some(record_cb),
                },
                BufferCallback: Some(buffer_cb),
                Context: Arc::as_ptr(&state) as *mut c_void,
                ..EVENT_TRACE_LOGFILEW::default()
            };

            // SAFETY: `logfile` references valid NUL-terminated logger name and live `state`.
            let trace_handle = unsafe { OpenTraceW(&mut logfile) };
            if trace_handle.Value == INVALID_TRACE_HANDLE {
                // SAFETY: `OpenTraceW` failed; stop trace cleanly.
                unsafe {
                    let _ = ControlTraceW(
                        control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                return None;
            }

            let thread_state = Arc::clone(&state);
            let h_val = trace_handle.Value;
            let worker = std::thread::Builder::new()
                .name("broomie-net-etw".to_string())
                .spawn(move || {
                    let _keep = thread_state;
                    let handles = [PROCESSTRACE_HANDLE { Value: h_val }];
                    // SAFETY: `handles[0]` is opened by `OpenTraceW` and `_keep` outlives `ProcessTrace`.
                    unsafe {
                        let _ =
                            ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                    }
                })
                .ok()?;

            Some(Self {
                session_name_wide,
                control_handle,
                trace_handle,
                state,
                worker: Some(worker),
            })
        }

        fn drain(&self) -> Vec<WindowsEtwNetworkEvent> {
            let Ok(mut q) = self.state.events.lock() else {
                return Vec::new();
            };
            q.drain(..).collect()
        }
    }

    impl Drop for WindowsNetworkEtwSession {
        fn drop(&mut self) {
            self.state.stop.store(true, Ordering::Relaxed);
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let (mut backing, total_bytes) =
                allocate_aligned_etw_properties_backing(props_size, &self.session_name_wide);
            // SAFETY: Cleanly stop and close ETW trace session on drop.
            unsafe {
                let props = &mut *(backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>());
                *props = EVENT_TRACE_PROPERTIES::default();
                props.Wnode.BufferSize = total_bytes as u32;
                props.LoggerNameOffset = props_size as u32;
                let _ = ControlTraceW(
                    self.control_handle,
                    self.session_name_wide.as_ptr(),
                    props,
                    EVENT_TRACE_CONTROL_STOP,
                );
                let _ = CloseTrace(self.trace_handle);
            }
            if let Some(worker) = self.worker.take() {
                drop(worker.join());
            }
        }
    }

    static SESSION: OnceLock<Option<WindowsNetworkEtwSession>> = OnceLock::new();

    pub fn try_collect() -> Option<Vec<WindowsEtwNetworkEvent>> {
        let session = SESSION
            .get_or_init(WindowsNetworkEtwSession::start)
            .as_ref()?;
        Some(session.drain())
    }

    pub fn drain_if_active() -> Option<Vec<WindowsEtwNetworkEvent>> {
        let session = SESSION.get()?.as_ref()?;
        Some(session.drain())
    }
}

#[cfg(target_os = "windows")]
fn try_collect_windows_etw_network_events() -> Option<Vec<WindowsEtwNetworkEvent>> {
    windows_net_etw::try_collect()
}

#[cfg(target_os = "windows")]
fn drain_active_windows_etw_network_events() -> Option<Vec<WindowsEtwNetworkEvent>> {
    windows_net_etw::drain_if_active()
}

#[cfg(target_os = "windows")]
fn query_windows_extended_tcp_table(is_ipv6: bool) -> Option<Vec<WindowsTcpTableRow>> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let af = if is_ipv6 {
        u32::from(AF_INET6)
    } else {
        u32::from(AF_INET)
    };
    let mut size: u32 = 0;
    // SAFETY: Probing required buffer size with null pointer and `size = 0`.
    let rc0 = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc0 != ERROR_INSUFFICIENT_BUFFER && rc0 != NO_ERROR {
        return None;
    }
    if size < 4 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(64)];
    let mut actual_size = u32::try_from(buf.len()).unwrap_or(size);
    // SAFETY: `buf` is allocated with `actual_size` bytes for `GetExtendedTcpTable`.
    let rc1 = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut actual_size,
            0,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc1 != NO_ERROR {
        return None;
    }
    let used = (actual_size as usize).min(buf.len());
    if is_ipv6 {
        Some(parse_windows_tcp6_table_bytes(&buf[..used]))
    } else {
        Some(parse_windows_tcp4_table_bytes(&buf[..used]))
    }
}

#[cfg(target_os = "windows")]
fn query_windows_extended_udp_table(is_ipv6: bool) -> Option<Vec<WindowsUdpTableRow>> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let af = if is_ipv6 {
        u32::from(AF_INET6)
    } else {
        u32::from(AF_INET)
    };
    let mut size: u32 = 0;
    // SAFETY: Probing required buffer size with null pointer and `size = 0`.
    let rc0 = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc0 != ERROR_INSUFFICIENT_BUFFER && rc0 != NO_ERROR {
        return None;
    }
    if size < 4 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; (size as usize).saturating_add(64)];
    let mut actual_size = u32::try_from(buf.len()).unwrap_or(size);
    // SAFETY: `buf` is allocated with `actual_size` bytes for `GetExtendedUdpTable`.
    let rc1 = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr().cast(),
            &mut actual_size,
            0,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc1 != NO_ERROR {
        return None;
    }
    let used = (actual_size as usize).min(buf.len());
    Some(parse_windows_udp_table_bytes(&buf[..used], is_ipv6))
}

#[cfg(target_os = "windows")]
fn sample_windows_sockets_native(
    pid_to_name: &HashMap<u32, String>,
) -> Option<Vec<ProcessSocketSummary>> {
    let (tcp_rows, udp_rows) = combine_windows_native_tables(
        query_windows_extended_tcp_table(false),
        query_windows_extended_tcp_table(true),
        query_windows_extended_udp_table(false),
        query_windows_extended_udp_table(true),
    )?;
    if tcp_rows.is_empty() && udp_rows.is_empty() {
        return Some(Vec::new());
    }
    Some(summarize_windows_socket_rows(
        &tcp_rows,
        &udp_rows,
        pid_to_name,
    ))
}

#[cfg(target_os = "windows")]
fn query_tcp_row_estats(row: &WindowsTcpTableRow) -> (Option<(u64, u64)>, bool) {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetPerTcp6ConnectionEStats, GetPerTcpConnectionEStats, MIB_TCP_STATE, MIB_TCP6ROW,
        MIB_TCPROW_LH, MIB_TCPROW_LH_0, SetPerTcp6ConnectionEStats, SetPerTcpConnectionEStats,
        TCP_ESTATS_DATA_ROD_v0, TCP_ESTATS_DATA_RW_v0, TcpConnectionEstatsData,
    };

    let mut rw = TCP_ESTATS_DATA_RW_v0 {
        EnableCollection: 1,
    };
    let mut rod = TCP_ESTATS_DATA_ROD_v0::default();
    let rw_size = u32::try_from(std::mem::size_of::<TCP_ESTATS_DATA_RW_v0>()).unwrap_or(1);
    let rod_size = u32::try_from(std::mem::size_of::<TCP_ESTATS_DATA_ROD_v0>()).unwrap_or(0);

    if !row.is_ipv6 {
        let local_addr = u32::from_ne_bytes([
            row.raw_local_addr[0],
            row.raw_local_addr[1],
            row.raw_local_addr[2],
            row.raw_local_addr[3],
        ]);
        let remote_addr = u32::from_ne_bytes([
            row.raw_remote_addr[0],
            row.raw_remote_addr[1],
            row.raw_remote_addr[2],
            row.raw_remote_addr[3],
        ]);
        let mib = MIB_TCPROW_LH {
            Anonymous: MIB_TCPROW_LH_0 {
                dwState: row.state_code,
            },
            dwLocalAddr: local_addr,
            dwLocalPort: row.raw_local_port,
            dwRemoteAddr: remote_addr,
            dwRemotePort: row.raw_remote_port,
        };
        // SAFETY: `mib`, `rw`, and `rod` are valid stack structs matching Win32 IP Helper ABI.
        let set_rc = unsafe {
            SetPerTcpConnectionEStats(
                &mib,
                TcpConnectionEstatsData,
                std::ptr::addr_of!(rw).cast(),
                0,
                rw_size,
                0,
            )
        };
        // SAFETY: `mib`, `rw`, and `rod` are valid stack structs for `GetPerTcpConnectionEStats`.
        let get_rc = unsafe {
            GetPerTcpConnectionEStats(
                &mib,
                TcpConnectionEstatsData,
                std::ptr::addr_of_mut!(rw).cast(),
                0,
                rw_size,
                std::ptr::null_mut(),
                0,
                0,
                std::ptr::addr_of_mut!(rod).cast(),
                0,
                rod_size,
            )
        };
        if get_rc == NO_ERROR {
            return (
                Some((rod.DataBytesIn, rod.DataBytesOut)),
                set_rc == NO_ERROR || rw.EnableCollection != 0,
            );
        }
        return (None, false);
    }

    let mut mib6 = MIB_TCP6ROW {
        State: row.state_code as MIB_TCP_STATE,
        dwLocalScopeId: row.local_scope_id,
        dwLocalPort: row.raw_local_port,
        dwRemoteScopeId: row.remote_scope_id,
        dwRemotePort: row.raw_remote_port,
        ..Default::default()
    };
    mib6.LocalAddr.u.Byte = row.raw_local_addr;
    mib6.RemoteAddr.u.Byte = row.raw_remote_addr;

    // SAFETY: `mib6`, `rw`, and `rod` are valid stack structs matching Win32 IPv6 EStats ABI.
    let set_rc = unsafe {
        SetPerTcp6ConnectionEStats(
            &mib6,
            TcpConnectionEstatsData,
            std::ptr::addr_of!(rw).cast(),
            0,
            rw_size,
            0,
        )
    };
    // SAFETY: `mib6`, `rw`, and `rod` are valid stack structs for `GetPerTcp6ConnectionEStats`.
    let get_rc = unsafe {
        GetPerTcp6ConnectionEStats(
            &mib6,
            TcpConnectionEstatsData,
            std::ptr::addr_of_mut!(rw).cast(),
            0,
            rw_size,
            std::ptr::null_mut(),
            0,
            0,
            std::ptr::addr_of_mut!(rod).cast(),
            0,
            rod_size,
        )
    };
    if get_rc == NO_ERROR {
        (
            Some((rod.DataBytesIn, rod.DataBytesOut)),
            set_rc == NO_ERROR || rw.EnableCollection != 0,
        )
    } else {
        (None, false)
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_iphelper_bandwidth_observations(
    pid_to_name: &HashMap<u32, String>,
) -> Option<(Vec<BandwidthRawSample>, bool)> {
    let mut tcp_rows = query_windows_extended_tcp_table(false)?;
    if let Some(v6) = query_windows_extended_tcp_table(true) {
        tcp_rows.extend(v6);
    }

    let mut observations = Vec::new();
    let mut any_estats_ok = false;

    for row in tcp_rows {
        let Some(process_name) = pid_to_name.get(&row.pid) else {
            continue;
        };
        if row.state != SocketState::Established {
            continue;
        }
        let (estats, ok) = query_tcp_row_estats(&row);
        if ok {
            any_estats_ok = true;
        }
        let (rx_bytes, tx_bytes) = estats.unwrap_or((0, 0));
        observations.push(BandwidthRawSample {
            pid: row.pid,
            process_name: process_name.clone(),
            remote_host: (!is_unspecified_remote_host(&row.remote_addr)).then_some(row.remote_addr),
            remote_port: (row.remote_port > 0).then_some(row.remote_port),
            rx_bytes,
            tx_bytes,
            active_sockets: 1,
        });
    }

    Some((observations, any_estats_ok))
}

#[cfg(target_os = "macos")]
mod mac_libproc {
    pub const PROC_PIDLISTFDS: libc::c_int = 1;
    pub const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    pub const PROX_FDTYPE_SOCKET: u32 = 2;
    pub const SOCKINFO_IN: libc::c_int = 1;
    pub const SOCKINFO_TCP: libc::c_int = 2;
    pub const INI_IPV4: u8 = 0x1;
    pub const INI_IPV6: u8 = 0x2;
    pub const TSI_S_LISTEN: libc::c_int = 1;
    pub const TSI_S_ESTABLISHED: libc::c_int = 4;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ProcFdInfo {
        pub proc_fd: i32,
        pub proc_fdtype: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ProcFileInfo {
        pub fi_openflags: u32,
        pub fi_status: u32,
        pub fi_offset: i64,
        pub fi_type: i32,
        pub fi_guardflags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct InSockInfo {
        pub insi_fport: i32,
        pub insi_lport: i32,
        pub insi_gencnt: u64,
        pub insi_flags: u32,
        pub insi_flow: u32,
        pub insi_vflag: u8,
        pub insi_ip_ttl: u8,
        pub rfu_1: u32,
        pub insi_faddr: [u8; 16],
        pub insi_laddr: [u8; 16],
        pub insi_v4_tos: u8,
        pub insi_v6_pad: [u8; 12],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct TcpSockInfo {
        pub tcpsi_ini: InSockInfo,
        pub tcpsi_state: i32,
        pub tcpsi_timer: [i32; 4],
        pub tcpsi_mss: i32,
        pub tcpsi_flags: u32,
        pub rfu_1: u32,
        pub tcpsi_tp: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SocketInfoHeader {
        pub soi_stat: [u8; 136],
        pub soi_so: u64,
        pub soi_pcb: u64,
        pub soi_type: i32,
        pub soi_protocol: i32,
        pub soi_family: i32,
        pub soi_options: i16,
        pub soi_linger: i16,
        pub soi_state: i16,
        pub soi_qlen: i16,
        pub soi_incqlen: i16,
        pub soi_qlimit: i16,
        pub soi_timeo: i16,
        pub soi_error: u16,
        pub soi_oobmark: u32,
        pub soi_rcv: [u8; 24],
        pub soi_snd: [u8; 24],
        pub soi_kind: i32,
        pub rfu_1: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub union SocketProtoUnion {
        pub pri_in: InSockInfo,
        pub pri_tcp: TcpSockInfo,
        pub raw_pad: [u8; 528],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SocketFdInfo {
        pub pfi: ProcFileInfo,
        pub header: SocketInfoHeader,
        pub proto: SocketProtoUnion,
    }

    const _: () = assert!(std::mem::size_of::<ProcFdInfo>() == 8);
    const _: () = assert!(std::mem::size_of::<SocketFdInfo>() == 792);

    unsafe extern "C" {
        pub fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;

        pub fn proc_pidfdinfo(
            pid: libc::c_int,
            fd: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }
}

#[cfg(target_os = "macos")]
fn decode_macos_in_sock_info(
    ini: &mac_libproc::InSockInfo,
) -> (bool, u16, Option<String>, Option<u16>) {
    let is_ipv6 = (ini.insi_vflag & mac_libproc::INI_IPV6) != 0
        && (ini.insi_vflag & mac_libproc::INI_IPV4) == 0;
    let local_port = decode_win_nbo_port(ini.insi_lport as u32);
    let remote_port_val = decode_win_nbo_port(ini.insi_fport as u32);

    let remote_host = if is_ipv6 {
        let addr = Ipv6Addr::from(ini.insi_faddr);
        if addr.is_unspecified() {
            None
        } else {
            Some(addr.to_string())
        }
    } else {
        let addr = Ipv4Addr::new(
            ini.insi_faddr[12],
            ini.insi_faddr[13],
            ini.insi_faddr[14],
            ini.insi_faddr[15],
        );
        if addr.is_unspecified() {
            None
        } else {
            Some(addr.to_string())
        }
    };

    (
        is_ipv6,
        local_port,
        remote_host,
        (remote_port_val > 0).then_some(remote_port_val),
    )
}

#[cfg(any(target_os = "macos", test))]
const MAX_MACOS_PROC_FDS: usize = 16_384;

#[cfg(any(target_os = "macos", test))]
fn compute_macos_fd_buffer_len(needed_bytes: i32, proc_fdinfo_size: usize) -> Option<usize> {
    if needed_bytes <= 0 || proc_fdinfo_size == 0 {
        return None;
    }
    let needed_fds = (needed_bytes as usize).div_ceil(proc_fdinfo_size);
    // Add headroom for FDs opened between the size probe and fetch, capped at MAX_MACOS_PROC_FDS.
    Some(needed_fds.saturating_add(64).clamp(256, MAX_MACOS_PROC_FDS))
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacOsProcPidInfoOutcome {
    /// Positive byte count returned by `proc_pidinfo`.
    Bytes(i32),
    /// Return value `0` with `errno == 0` (process legitimately has zero descriptors).
    EmptySuccess,
    /// Syscall failure (`ret < 0`, or `ret == 0` with non-zero `errno` such as `EPERM`/`ESRCH`).
    Error,
}

#[cfg(any(target_os = "macos", test))]
fn classify_macos_proc_pidinfo_result(
    ret: i32,
    raw_os_error: Option<i32>,
) -> MacOsProcPidInfoOutcome {
    if ret > 0 {
        MacOsProcPidInfoOutcome::Bytes(ret)
    } else if ret == 0 && raw_os_error == Some(0) {
        MacOsProcPidInfoOutcome::EmptySuccess
    } else {
        MacOsProcPidInfoOutcome::Error
    }
}

#[cfg(target_os = "macos")]
fn query_macos_proc_pidlistfds(
    pid_i32: libc::c_int,
    fd_buf: Option<&mut [mac_libproc::ProcFdInfo]>,
) -> MacOsProcPidInfoOutcome {
    let (buf_ptr, buf_bytes) = match fd_buf {
        Some(slice) => {
            let bytes = libc::c_int::try_from(std::mem::size_of_val(slice)).unwrap_or(i32::MAX);
            (slice.as_mut_ptr().cast::<libc::c_void>(), bytes)
        }
        None => (std::ptr::null_mut(), 0),
    };
    // SAFETY: `libc::__error()` returns a valid, thread-local pointer to `errno` on macOS.
    // Zeroing `errno` immediately before `proc_pidinfo` lets us distinguish a genuine 0-FD
    // result (`ret == 0 && errno == 0`) from libproc syscall errors (`ret == 0` with `EPERM`
    // or `ESRCH`). `buf_ptr` is either null with `buf_bytes == 0` (size probe) or points to a
    // live mutable `ProcFdInfo` slice of at least `buf_bytes` bytes.
    let ret = unsafe {
        *libc::__error() = 0;
        mac_libproc::proc_pidinfo(pid_i32, mac_libproc::PROC_PIDLISTFDS, 0, buf_ptr, buf_bytes)
    };
    let raw_os_error = std::io::Error::last_os_error().raw_os_error();
    classify_macos_proc_pidinfo_result(ret, raw_os_error)
}

#[cfg(target_os = "macos")]
fn collect_macos_libproc_endpoints(
    pid_to_name: &HashMap<u32, String>,
) -> HashMap<u32, Vec<MacOsProcSocketEndpoint>> {
    collect_macos_libproc_endpoints_checked(pid_to_name).unwrap_or_default()
}

#[cfg(target_os = "macos")]
fn collect_macos_libproc_endpoints_checked(
    pid_to_name: &HashMap<u32, String>,
) -> Option<HashMap<u32, Vec<MacOsProcSocketEndpoint>>> {
    use mac_libproc::*;

    let mut out: HashMap<u32, Vec<MacOsProcSocketEndpoint>> = HashMap::new();
    let mut fd_buf: Vec<ProcFdInfo> = vec![ProcFdInfo::default(); 256];
    let mut any_pid_inspected = false;

    for &pid in pid_to_name.keys() {
        let Ok(pid_i32) = libc::c_int::try_from(pid) else {
            continue;
        };
        if pid_i32 <= 0 {
            continue;
        }
        let needed_bytes = match query_macos_proc_pidlistfds(pid_i32, None) {
            MacOsProcPidInfoOutcome::Bytes(n) => n,
            MacOsProcPidInfoOutcome::EmptySuccess => {
                any_pid_inspected = true;
                continue;
            }
            MacOsProcPidInfoOutcome::Error => continue,
        };
        let Some(target_len) =
            compute_macos_fd_buffer_len(needed_bytes, std::mem::size_of::<ProcFdInfo>())
        else {
            continue;
        };
        if fd_buf.len() < target_len {
            fd_buf.resize_with(target_len, ProcFdInfo::default);
        }
        let ret = match query_macos_proc_pidlistfds(pid_i32, Some(&mut fd_buf)) {
            MacOsProcPidInfoOutcome::Bytes(n) => {
                any_pid_inspected = true;
                n
            }
            MacOsProcPidInfoOutcome::EmptySuccess => {
                any_pid_inspected = true;
                continue;
            }
            MacOsProcPidInfoOutcome::Error => continue,
        };
        let fd_count = ((ret as usize) / std::mem::size_of::<ProcFdInfo>()).min(fd_buf.len());
        let mut endpoints = Vec::new();

        for fd_info in &fd_buf[..fd_count] {
            if fd_info.proc_fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            // SAFETY: `SocketFdInfo` is a POD C struct (`792` bytes) filled by `proc_pidfdinfo`.
            let mut sinfo: SocketFdInfo = unsafe { std::mem::zeroed() };
            let sinfo_len =
                libc::c_int::try_from(std::mem::size_of::<SocketFdInfo>()).unwrap_or(792);
            // SAFETY: `sinfo` is a stack-allocated `SocketFdInfo` of `sinfo_len` bytes.
            let sret = unsafe {
                proc_pidfdinfo(
                    pid_i32,
                    fd_info.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    std::ptr::addr_of_mut!(sinfo).cast(),
                    sinfo_len,
                )
            };
            if sret < sinfo_len {
                continue;
            }
            let family = sinfo.header.soi_family;
            if family != libc::AF_INET && family != libc::AF_INET6 {
                continue;
            }

            let kind = sinfo.header.soi_kind;
            if kind == SOCKINFO_TCP {
                // SAFETY: `soi_kind == SOCKINFO_TCP` selects the `pri_tcp` union variant.
                let tcp = unsafe { sinfo.proto.pri_tcp };
                let (is_ipv6, local_port, remote_host, remote_port) =
                    decode_macos_in_sock_info(&tcp.tcpsi_ini);
                let state = match tcp.tcpsi_state {
                    TSI_S_ESTABLISHED => SocketState::Established,
                    TSI_S_LISTEN => SocketState::Listen,
                    _ => SocketState::Other,
                };
                endpoints.push(MacOsProcSocketEndpoint {
                    pid,
                    protocol: SocketProtocol::Tcp,
                    is_ipv6,
                    local_port,
                    remote_host,
                    remote_port,
                    state,
                });
            } else if kind == SOCKINFO_IN && sinfo.header.soi_protocol == libc::IPPROTO_UDP {
                // SAFETY: `soi_kind == SOCKINFO_IN` selects the `pri_in` union variant.
                let ini = unsafe { sinfo.proto.pri_in };
                let (is_ipv6, local_port, remote_host, remote_port) =
                    decode_macos_in_sock_info(&ini);
                endpoints.push(MacOsProcSocketEndpoint {
                    pid,
                    protocol: SocketProtocol::Udp,
                    is_ipv6,
                    local_port,
                    remote_host,
                    remote_port,
                    state: SocketState::Other,
                });
            }
        }

        if !endpoints.is_empty() {
            out.insert(pid, endpoints);
        }
    }

    if !any_pid_inspected && out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(target_os = "macos")]
fn decode_macos_local_ip(ini: &mac_libproc::InSockInfo, is_ipv6: bool) -> String {
    if is_ipv6 {
        Ipv6Addr::from(ini.insi_laddr).to_string()
    } else {
        Ipv4Addr::new(
            ini.insi_laddr[12],
            ini.insi_laddr[13],
            ini.insi_laddr[14],
            ini.insi_laddr[15],
        )
        .to_string()
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_libproc_socket_rows_checked(
    pid_to_name: &HashMap<u32, String>,
) -> Option<Vec<SocketConnectionRow>> {
    use mac_libproc::*;

    if pid_to_name.is_empty() {
        return Some(Vec::new());
    }

    let mut rows = Vec::new();
    let mut fd_buf: Vec<ProcFdInfo> = vec![ProcFdInfo::default(); 256];
    let mut any_pid_inspected = false;

    for (&pid, proc_name) in pid_to_name {
        let Ok(pid_i32) = libc::c_int::try_from(pid) else {
            continue;
        };
        if pid_i32 <= 0 {
            continue;
        }
        let needed_bytes = match query_macos_proc_pidlistfds(pid_i32, None) {
            MacOsProcPidInfoOutcome::Bytes(n) => n,
            MacOsProcPidInfoOutcome::EmptySuccess => {
                any_pid_inspected = true;
                continue;
            }
            MacOsProcPidInfoOutcome::Error => continue,
        };
        let Some(target_len) =
            compute_macos_fd_buffer_len(needed_bytes, std::mem::size_of::<ProcFdInfo>())
        else {
            continue;
        };
        if fd_buf.len() < target_len {
            fd_buf.resize_with(target_len, ProcFdInfo::default);
        }
        let ret = match query_macos_proc_pidlistfds(pid_i32, Some(&mut fd_buf)) {
            MacOsProcPidInfoOutcome::Bytes(n) => {
                any_pid_inspected = true;
                n
            }
            MacOsProcPidInfoOutcome::EmptySuccess => {
                any_pid_inspected = true;
                continue;
            }
            MacOsProcPidInfoOutcome::Error => continue,
        };
        let fd_count = ((ret as usize) / std::mem::size_of::<ProcFdInfo>()).min(fd_buf.len());
        for fd_info in &fd_buf[..fd_count] {
            if fd_info.proc_fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            // SAFETY: `SocketFdInfo` is a POD C struct zeroed before `proc_pidfdinfo`.
            let mut sinfo: SocketFdInfo = unsafe { std::mem::zeroed() };
            let sinfo_len =
                libc::c_int::try_from(std::mem::size_of::<SocketFdInfo>()).unwrap_or(792);
            // SAFETY: `sinfo` is stack-allocated for `sinfo_len` bytes.
            let sret = unsafe {
                proc_pidfdinfo(
                    pid_i32,
                    fd_info.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    std::ptr::addr_of_mut!(sinfo).cast(),
                    sinfo_len,
                )
            };
            if sret < sinfo_len {
                continue;
            }
            let family = sinfo.header.soi_family;
            if family != libc::AF_INET && family != libc::AF_INET6 {
                continue;
            }
            let kind = sinfo.header.soi_kind;
            if kind == SOCKINFO_TCP {
                // SAFETY: `soi_kind == SOCKINFO_TCP` selects `pri_tcp`.
                let tcp = unsafe { sinfo.proto.pri_tcp };
                let (is_ipv6, local_port, remote_addr, remote_port) =
                    decode_macos_in_sock_info(&tcp.tcpsi_ini);
                let local_addr = decode_macos_local_ip(&tcp.tcpsi_ini, is_ipv6);
                let state = match tcp.tcpsi_state {
                    TSI_S_ESTABLISHED => "ESTABLISHED",
                    TSI_S_LISTEN => "LISTEN",
                    _ => "OTHER",
                }
                .to_string();
                rows.push(SocketConnectionRow {
                    pid,
                    process_name: proc_name.clone(),
                    protocol: "TCP".to_string(),
                    state,
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    service: None,
                    country_code: None,
                    asn_org: None,
                });
            } else if kind == SOCKINFO_IN && sinfo.header.soi_protocol == libc::IPPROTO_UDP {
                // SAFETY: `soi_kind == SOCKINFO_IN` selects `pri_in`.
                let ini = unsafe { sinfo.proto.pri_in };
                let (is_ipv6, local_port, remote_addr, remote_port) =
                    decode_macos_in_sock_info(&ini);
                let local_addr = decode_macos_local_ip(&ini, is_ipv6);
                rows.push(SocketConnectionRow {
                    pid,
                    process_name: proc_name.clone(),
                    protocol: "UDP".to_string(),
                    state: "UDP".to_string(),
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    service: None,
                    country_code: None,
                    asn_org: None,
                });
            }
        }
    }
    if !any_pid_inspected && rows.is_empty() {
        None
    } else {
        Some(rows)
    }
}

/// Hierarchical grouping dimension for Network Intelligence 2.0 connection inspection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkGroupBy {
    /// Group live connections by owning application/process name.
    #[default]
    App,
    /// Group live connections by remote host/domain/service endpoint.
    Domain,
    /// Group live connections by remote Autonomous System organization (`asn_org`).
    Asn,
    /// Group live connections by remote ISO country code (`country_code`).
    Country,
}

impl NetworkGroupBy {
    /// All supported grouping dimensions in UI display order.
    pub const ALL: &'static [Self] = &[Self::App, Self::Domain, Self::Asn, Self::Country];

    /// Stable lowercase slug for widget keys.
    #[must_use]
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Domain => "domain",
            Self::Asn => "asn",
            Self::Country => "country",
        }
    }
}

/// Aggregated hierarchical connection group returned by [`group_socket_connections`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConnectionGroup {
    /// Stable grouping key.
    pub group_key: String,
    /// Display label for the group header.
    pub group_label: String,
    /// Total socket rows in this group.
    pub connection_count: usize,
    /// Count of `ESTABLISHED` sockets in this group.
    pub established_count: usize,
    /// Count of `LISTEN` sockets in this group.
    pub listen_count: usize,
    /// Aggregate estimated RX bytes/sec across distinct member PIDs.
    pub rx_bytes_per_sec: u64,
    /// Aggregate estimated TX bytes/sec across distinct member PIDs.
    pub tx_bytes_per_sec: u64,
    /// Member socket rows in deterministic order.
    pub members: Vec<SocketConnectionRow>,
}

/// Groups live [`SocketConnectionRow`] entries hierarchically by [`NetworkGroupBy`]
/// (`App`, `Domain`, `Asn`, or `Country`) with optional per-PID bandwidth attribution.
#[must_use]
pub fn group_socket_connections(
    snapshot: &SocketInspectionSnapshot,
    bandwidth: Option<&ProcessBandwidthSnapshot>,
    group_by: NetworkGroupBy,
) -> Vec<NetworkConnectionGroup> {
    let bw_by_pid: HashMap<u32, (u64, u64)> = bandwidth
        .map(|b| {
            b.processes
                .iter()
                .map(|p| (p.pid, (p.rx_bytes_per_sec, p.tx_bytes_per_sec)))
                .collect()
        })
        .unwrap_or_default();

    let mut groups: std::collections::BTreeMap<
        String,
        (String, Vec<SocketConnectionRow>, HashSet<u32>),
    > = std::collections::BTreeMap::new();
    for conn in &snapshot.connections {
        let (key, label) = match group_by {
            NetworkGroupBy::App => {
                let name = if conn.process_name.trim().is_empty() {
                    format!("PID {}", conn.pid)
                } else {
                    conn.process_name.clone()
                };
                (name.to_ascii_lowercase(), name)
            }
            NetworkGroupBy::Domain => {
                let host = conn
                    .remote_addr
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|addr| match &conn.service {
                        Some(svc) if !svc.is_empty() => format!("{addr} ({svc})"),
                        _ => addr.to_string(),
                    })
                    .unwrap_or_else(|| "Local / Listening".to_string());
                (host.to_ascii_lowercase(), host)
            }
            NetworkGroupBy::Asn => {
                let asn = conn
                    .asn_org
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Local / Unresolved ASN")
                    .to_string();
                (asn.to_ascii_lowercase(), asn)
            }
            NetworkGroupBy::Country => {
                let cc = conn
                    .country_code
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("LOCAL")
                    .to_ascii_uppercase();
                (cc.clone(), cc)
            }
        };
        let entry = groups
            .entry(key)
            .or_insert_with(|| (label, Vec::new(), HashSet::new()));
        entry.1.push(conn.clone());
        entry.2.insert(conn.pid);
    }

    let mut out: Vec<NetworkConnectionGroup> = groups
        .into_iter()
        .map(|(group_key, (group_label, members, pids))| {
            let established_count = members
                .iter()
                .filter(|c| c.state.eq_ignore_ascii_case("ESTABLISHED"))
                .count();
            let listen_count = members
                .iter()
                .filter(|c| c.state.eq_ignore_ascii_case("LISTEN"))
                .count();
            let mut rx_bps = 0u64;
            let mut tx_bps = 0u64;
            for pid in pids {
                if let Some(&(r, t)) = bw_by_pid.get(&pid) {
                    rx_bps = rx_bps.saturating_add(r);
                    tx_bps = tx_bps.saturating_add(t);
                }
            }
            let connection_count = members.len();
            NetworkConnectionGroup {
                group_key,
                group_label,
                connection_count,
                established_count,
                listen_count,
                rx_bytes_per_sec: rx_bps,
                tx_bytes_per_sec: tx_bps,
                members,
            }
        })
        .collect();

    out.sort_by(|a, b| {
        let bw_a = a.rx_bytes_per_sec.saturating_add(a.tx_bytes_per_sec);
        let bw_b = b.rx_bytes_per_sec.saturating_add(b.tx_bytes_per_sec);
        bw_b.cmp(&bw_a)
            .then_with(|| b.connection_count.cmp(&a.connection_count))
            .then_with(|| a.group_label.cmp(&b.group_label))
    });
    out
}

/// DNS transport encryption posture derived purely from configured OS resolvers (zero wire capture).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTransportPosture {
    /// DNS-over-HTTPS (DoH).
    EncryptedDoH,
    /// DNS-over-TLS (DoT, TCP/853 or explicit `DNSOverTLS=yes`).
    EncryptedDoT,
    /// DNS-over-QUIC (DoQ).
    EncryptedDoQ,
    /// Local loopback DNS stub resolver (`127.0.0.53`, `127.0.0.1`, `::1`) without explicit DoT/DoH proof.
    LoopbackStub,
    /// Unencrypted plaintext UDP/TCP port 53 resolver.
    PlaintextUdp53,
    /// Unclassified resolver endpoint.
    Unknown,
}

/// Single audited DNS resolver entry with transport encryption posture and offline `.mmdb` ASN/country.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResolverAuditEntry {
    /// Configured resolver IP address or URI (`1.1.1.1`, `https://dns.quad9.net/dns-query`, etc.).
    pub address: String,
    /// Effective DNS port (`53`, `443`, `853`, etc.).
    pub port: u16,
    /// Classified transport encryption posture.
    pub posture: DnsTransportPosture,
    /// `true` when this resolver uses encrypted DNS (`DoH` / `DoT` / `DoQ`).
    pub encrypted: bool,
    /// Recognized public resolver provider hint, if matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_hint: Option<String>,
    /// Autonomous System Number from local `.mmdb`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// Autonomous System Organization from local `.mmdb`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_org: Option<String>,
    /// ISO 3166-1 alpha-2 country code from local `.mmdb`, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    /// Optional OS interface or scope label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

/// Read-only DNS Encryption Posture Audit report (zero raw packet capture).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsPostureAuditReport {
    /// Deduplicated configured DNS resolvers with encryption posture and GeoIP/ASN context.
    pub resolvers: Vec<DnsResolverAuditEntry>,
    /// Count of encrypted resolvers (`DoH` / `DoT` / `DoQ`).
    pub encrypted_count: usize,
    /// Count of plaintext UDP:53 resolvers.
    pub plaintext_count: usize,
    /// Count of local loopback stub resolvers.
    pub loopback_stub_count: usize,
    /// `true` when at least one encrypted resolver is configured and zero plaintext resolvers exist.
    pub overall_encrypted: bool,
    /// Concise human-readable posture summary.
    pub summary: String,
}

fn known_dns_provider_hint(addr: &str) -> Option<&'static str> {
    let lower = addr.to_ascii_lowercase();
    if lower.starts_with("1.1.1.")
        || lower.starts_with("1.0.0.")
        || lower.starts_with("2606:4700:4700::")
        || lower.contains("cloudflare-dns.com")
    {
        Some("Cloudflare")
    } else if lower == "8.8.8.8"
        || lower == "8.8.4.4"
        || lower.starts_with("2001:4860:4860::")
        || lower.contains("dns.google")
    {
        Some("Google Public DNS")
    } else if lower == "9.9.9.9"
        || lower == "149.112.112.112"
        || lower.starts_with("2620:fe::")
        || lower.contains("quad9.net")
    {
        Some("Quad9")
    } else if lower.contains("nextdns.io")
        || lower.starts_with("45.90.28.")
        || lower.starts_with("45.90.30.")
    {
        Some("NextDNS")
    } else if lower == "100.100.100.100" {
        Some("Tailscale MagicDNS")
    } else {
        None
    }
}

/// Audits configured OS DNS resolvers for plaintext UDP:53 vs encrypted DoH/DoT/DoQ posture
/// and enriches each IP via optional local `.mmdb` GeoIP/ASN databases (zero wire capture).
#[must_use]
pub fn audit_dns_posture_from_config(
    resolv_conf: Option<&str>,
    resolvectl_status: Option<&str>,
    scutil_dns: Option<&str>,
    windows_dns_json: Option<&str>,
    mmdb_readers: &[&crate::mmdb::MmdbReader],
) -> DnsPostureAuditReport {
    let mut raw_entries: Vec<(String, u16, DnsTransportPosture, Option<String>)> = Vec::new();
    let mut systemd_dot_enabled = false;

    if let Some(rc) = resolvectl_status {
        let mut current_iface: Option<String> = None;
        let mut link_dot = false;
        for line in rc.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Link ") {
                current_iface = trimmed
                    .split('(')
                    .nth(1)
                    .and_then(|s| s.split(')').next())
                    .map(str::to_string);
                link_dot = false;
            } else if trimmed.starts_with("Global") {
                current_iface = Some("Global".to_string());
                link_dot = false;
            }
            if trimmed.contains("+DNSOverTLS")
                || trimmed.to_ascii_lowercase().contains("dnsovertls=yes")
                || trimmed
                    .to_ascii_lowercase()
                    .contains("dnsovertls=opportunistic")
            {
                systemd_dot_enabled = true;
                link_dot = true;
            }
            if let Some(rest) = trimmed
                .strip_prefix("Current DNS Server:")
                .or_else(|| trimmed.strip_prefix("DNS Servers:"))
            {
                for tok in rest.split_whitespace() {
                    let (addr, port, explicit_posture) = parse_dns_endpoint_token(tok);
                    if addr.is_empty() {
                        continue;
                    }
                    let posture = match explicit_posture {
                        DnsTransportPosture::PlaintextUdp53 if link_dot || systemd_dot_enabled => {
                            DnsTransportPosture::EncryptedDoT
                        }
                        other => other,
                    };
                    let eff_port = if posture == DnsTransportPosture::EncryptedDoT && port == 53 {
                        853
                    } else {
                        port
                    };
                    raw_entries.push((addr, eff_port, posture, current_iface.clone()));
                }
            }
        }
    }

    if let Some(rc) = resolv_conf {
        for line in rc.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver")
                && let Some(tok) = rest.split_whitespace().next()
            {
                let (addr, port, mut posture) = parse_dns_endpoint_token(tok);
                if !addr.is_empty() {
                    if posture == DnsTransportPosture::LoopbackStub && systemd_dot_enabled {
                        posture = DnsTransportPosture::EncryptedDoT;
                    }
                    raw_entries.push((addr, port, posture, Some("resolv.conf".to_string())));
                }
            }
        }
    }

    if let Some(sc) = scutil_dns {
        let mut cur_iface: Option<String> = None;
        for line in sc.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("if_index") {
                cur_iface = rest
                    .split('(')
                    .nth(1)
                    .and_then(|s| s.split(')').next())
                    .map(str::to_string);
            } else if trimmed.starts_with("nameserver[")
                && let Some((_, rhs)) = trimmed.split_once(':')
            {
                let tok = rhs.trim();
                let (addr, port, posture) = parse_dns_endpoint_token(tok);
                if !addr.is_empty() {
                    raw_entries.push((addr, port, posture, cur_iface.clone()));
                }
            }
        }
    }

    if let Some(win_raw) = windows_dns_json
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(win_raw.trim())
    {
        let items: Vec<&serde_json::Value> = match &val {
            serde_json::Value::Array(arr) => arr.iter().collect(),
            serde_json::Value::Object(_) => vec![&val],
            _ => Vec::new(),
        };
        for item in items {
            let iface = item
                .get("InterfaceAlias")
                .or_else(|| item.get("interface"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let doh = item
                .get("DohTemplate")
                .or_else(|| item.get("doh_template"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(url) = doh {
                let (addr, port, posture) = parse_dns_endpoint_token(url);
                raw_entries.push((addr, port, posture, iface.clone()));
            }
            if let Some(servers) = item
                .get("ServerAddresses")
                .or_else(|| item.get("servers"))
                .and_then(|v| v.as_array())
            {
                for s in servers {
                    if let Some(tok) = s.as_str() {
                        let (addr, port, mut posture) = parse_dns_endpoint_token(tok);
                        if doh.is_some() && posture == DnsTransportPosture::PlaintextUdp53 {
                            posture = DnsTransportPosture::EncryptedDoH;
                        }
                        if !addr.is_empty() {
                            raw_entries.push((addr, port, posture, iface.clone()));
                        }
                    }
                }
            }
        }
    }

    let mut seen: HashSet<(String, u16)> = HashSet::new();
    let mut resolvers: Vec<DnsResolverAuditEntry> = Vec::new();
    for (address, port, posture, interface) in raw_entries {
        if !seen.insert((address.clone(), port)) {
            continue;
        }
        let encrypted = matches!(
            posture,
            DnsTransportPosture::EncryptedDoH
                | DnsTransportPosture::EncryptedDoT
                | DnsTransportPosture::EncryptedDoQ
        );
        let geo = if mmdb_readers.is_empty() {
            None
        } else {
            let country_db = mmdb_readers.first().copied();
            let asn_db = mmdb_readers.get(1).copied().or(country_db);
            crate::mmdb::parse_and_lookup_ip(country_db, asn_db, &address)
        };
        resolvers.push(DnsResolverAuditEntry {
            provider_hint: known_dns_provider_hint(&address).map(str::to_string),
            asn: geo.as_ref().and_then(|g| g.asn),
            asn_org: geo.as_ref().and_then(|g| g.asn_org.clone()),
            country_code: geo.as_ref().and_then(|g| g.country_code.clone()),
            address,
            port,
            posture,
            encrypted,
            interface,
        });
    }

    let encrypted_count = resolvers.iter().filter(|r| r.encrypted).count();
    let plaintext_count = resolvers
        .iter()
        .filter(|r| r.posture == DnsTransportPosture::PlaintextUdp53)
        .count();
    let loopback_stub_count = resolvers
        .iter()
        .filter(|r| r.posture == DnsTransportPosture::LoopbackStub)
        .count();
    let overall_encrypted = encrypted_count > 0 && plaintext_count == 0;
    let summary = if resolvers.is_empty() {
        "No configured DNS resolvers detected".to_string()
    } else if overall_encrypted {
        format!("Encrypted DNS active ({encrypted_count} DoH/DoT/DoQ resolver(s))")
    } else if plaintext_count > 0 {
        format!(
            "Plaintext UDP:53 detected ({plaintext_count} plaintext, {encrypted_count} encrypted)"
        )
    } else {
        format!("Local loopback stub only ({loopback_stub_count} stub resolver(s))")
    };

    DnsPostureAuditReport {
        resolvers,
        encrypted_count,
        plaintext_count,
        loopback_stub_count,
        overall_encrypted,
        summary,
    }
}

fn parse_dns_endpoint_token(raw: &str) -> (String, u16, DnsTransportPosture) {
    let clean = raw.trim().trim_end_matches(',');
    if clean.is_empty() {
        return (String::new(), 53, DnsTransportPosture::Unknown);
    }
    let lower = clean.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return (clean.to_string(), 443, DnsTransportPosture::EncryptedDoH);
    }
    if lower.starts_with("tls://") {
        return (clean.to_string(), 853, DnsTransportPosture::EncryptedDoT);
    }
    if lower.starts_with("quic://") {
        return (clean.to_string(), 853, DnsTransportPosture::EncryptedDoQ);
    }

    // systemd-resolved syntax: `1.1.1.1#cloudflare-dns.com` or `1.1.1.1:853#cloudflare-dns.com`
    let (before_hash, has_sni) = match clean.split_once('#') {
        Some((lhs, rhs)) if !rhs.is_empty() => (lhs, true),
        _ => (clean, false),
    };
    let (addr, port) = if let Ok(ip) = before_hash.parse::<IpAddr>() {
        (ip.to_string(), 53u16)
    } else if let Some((h, p_str)) = before_hash.rsplit_once(':')
        && let Ok(p) = p_str.parse::<u16>()
    {
        (h.trim_matches(['[', ']']).to_string(), p)
    } else {
        (before_hash.to_string(), 53u16)
    };

    let posture = if port == 853 || has_sni {
        DnsTransportPosture::EncryptedDoT
    } else if port == 443 {
        DnsTransportPosture::EncryptedDoH
    } else if is_loopback_bind(&addr) || addr == "127.0.0.53" || addr == "127.0.0.54" {
        DnsTransportPosture::LoopbackStub
    } else if addr.parse::<IpAddr>().is_ok() {
        DnsTransportPosture::PlaintextUdp53
    } else {
        DnsTransportPosture::Unknown
    };
    (addr, port, posture)
}

/// Audits DNS encryption posture from already-sampled [`crate::network_anomalies::NetworkInterfaceSummary`]
/// entries plus optional local `.mmdb` databases.
#[must_use]
pub fn audit_dns_posture_from_interfaces(
    interfaces: &[crate::network_anomalies::NetworkInterfaceSummary],
    mmdb_readers: &[&crate::mmdb::MmdbReader],
) -> DnsPostureAuditReport {
    let mut synthetic_resolv = String::new();
    for iface in interfaces {
        for dns in &iface.dns_servers {
            let trimmed = dns.trim();
            if !trimmed.is_empty() {
                synthetic_resolv.push_str("nameserver ");
                synthetic_resolv.push_str(trimmed);
                synthetic_resolv.push('\n');
            }
        }
    }
    audit_dns_posture_from_config(
        (!synthetic_resolv.is_empty()).then_some(synthetic_resolv.as_str()),
        None,
        None,
        None,
        mmdb_readers,
    )
}

/// Exposure classification badge for a `Dev Listening Port`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListeningPortExposure {
    /// Bound strictly to loopback (`127.0.0.1` / `::1`) with no Tailscale Serve/Funnel proxy.
    Loopback,
    /// Bound to all interfaces (`0.0.0.0` / `::` / `*`) or a LAN IP.
    LanAllInterfaces,
    /// Exposed to the private tailnet via `tailscale serve`.
    TailscaleServe,
    /// Exposed publicly to the internet via `tailscale funnel`.
    PublicFunnel,
}

/// Parsed Tailscale Serve / Funnel exposure targeting a local listening port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleServeExposure {
    /// Local target port being proxied by Tailscale Serve/Funnel.
    pub local_port: u16,
    /// Exposure scope (`TailscaleServe` vs `PublicFunnel`).
    pub exposure: ListeningPortExposure,
    /// Optional Tailscale DNS host/URL serving this port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

/// Mockable non-shell runner for `tailscale serve status --json`.
pub trait TailscaleServeProbe: Send + Sync {
    /// Returns `Ok(Some(json))` when `tailscale serve status --json` succeeds, or `Ok(None)`
    /// when Tailscale is not installed or serve is inactive.
    fn serve_status_json(&self) -> Result<Option<String>, crate::error::MonitorError>;
}

/// Default live non-shell runner invoking `tailscale serve status --json`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTailscaleServeProbe;

impl TailscaleServeProbe for SystemTailscaleServeProbe {
    fn serve_status_json(&self) -> Result<Option<String>, crate::error::MonitorError> {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            match crate::cmd::run_command_bounded(
                "tailscale",
                &["serve", "status", "--json"],
                Duration::from_millis(1200),
                512 * 1024,
            ) {
                Some(out) => {
                    let text = out.trim().to_string();
                    if text.is_empty() || text == "{}" {
                        Ok(None)
                    } else {
                        Ok(Some(text))
                    }
                }
                None => Ok(None),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Ok(None)
        }
    }
}

/// Extracts a local port number from Tailscale Serve proxy targets such as
/// `"http://127.0.0.1:3000"`, `"127.0.0.1:8080"`, or `"localhost:5173"`.
fn extract_tailscale_proxy_local_port(target: &str) -> Option<u16> {
    let trimmed = target.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| trimmed.strip_prefix("tcp://"))
        .or_else(|| trimmed.strip_prefix("http+insecure://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let port_str = authority.rsplit_once(':')?.1;
    port_str.parse::<u16>().ok().filter(|&p| p > 0)
}

/// Parses `tailscale serve status --json` output into per-port [`TailscaleServeExposure`] entries.
pub fn parse_tailscale_serve_status_json(
    raw: &str,
) -> Result<Vec<TailscaleServeExposure>, crate::error::MonitorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(Vec::new());
    }
    let doc: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
        crate::error::MonitorError::InvalidAction(format!(
            "invalid tailscale serve status JSON: {e}"
        ))
    })?;

    let mut funnel_hosts: HashSet<String> = HashSet::new();
    if let Some(af) = doc.get("AllowFunnel").and_then(|v| v.as_object()) {
        for (host_port, enabled) in af {
            if enabled.as_bool() == Some(true) {
                funnel_hosts.insert(host_port.to_ascii_lowercase());
            }
        }
    }

    let mut by_port: std::collections::BTreeMap<u16, TailscaleServeExposure> =
        std::collections::BTreeMap::new();
    let mut record = |port: u16, exposure: ListeningPortExposure, url: Option<String>| {
        by_port
            .entry(port)
            .and_modify(|existing| {
                if exposure == ListeningPortExposure::PublicFunnel {
                    existing.exposure = ListeningPortExposure::PublicFunnel;
                    if url.is_some() {
                        existing.public_url = url.clone();
                    }
                }
            })
            .or_insert(TailscaleServeExposure {
                local_port: port,
                exposure,
                public_url: url,
            });
    };

    if let Some(web) = doc.get("Web").and_then(|v| v.as_object()) {
        for (host_port, cfg) in web {
            let is_funnel = funnel_hosts.contains(&host_port.to_ascii_lowercase());
            let exposure = if is_funnel {
                ListeningPortExposure::PublicFunnel
            } else {
                ListeningPortExposure::TailscaleServe
            };
            if let Some(handlers) = cfg.get("Handlers").and_then(|v| v.as_object()) {
                for (mount, handler) in handlers {
                    if let Some(proxy) = handler.get("Proxy").and_then(|v| v.as_str())
                        && let Some(local_port) = extract_tailscale_proxy_local_port(proxy)
                    {
                        let url = format!("https://{host_port}{mount}");
                        record(local_port, exposure, Some(url));
                    }
                }
            }
        }
    }

    if let Some(tcp) = doc.get("TCP").and_then(|v| v.as_object()) {
        for (ext_port, cfg) in tcp {
            let is_funnel = funnel_hosts
                .iter()
                .any(|hp| hp.ends_with(&format!(":{ext_port}")));
            let exposure = if is_funnel {
                ListeningPortExposure::PublicFunnel
            } else {
                ListeningPortExposure::TailscaleServe
            };
            if let Some(fwd) = cfg.get("TCPForward").and_then(|v| v.as_str())
                && let Some(local_port) = extract_tailscale_proxy_local_port(fwd)
            {
                record(local_port, exposure, Some(format!("tcp:{ext_port}")));
            }
        }
    }

    Ok(by_port.into_values().collect())
}

/// Queries Tailscale Serve/Funnel exposures using any mockable [`TailscaleServeProbe`].
#[must_use]
pub fn sample_tailscale_serve_exposures_with_probe(
    probe: &dyn TailscaleServeProbe,
) -> Vec<TailscaleServeExposure> {
    match probe.serve_status_json() {
        Ok(Some(raw)) => parse_tailscale_serve_status_json(&raw).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Classifies the effective exposure badge for a [`ListeningPortEntry`] given active Tailscale
/// Serve/Funnel mappings (`PublicFunnel` > `TailscaleServe` > `LanAllInterfaces` > `Loopback`).
#[must_use]
pub fn classify_listening_port_exposure(
    entry: &ListeningPortEntry,
    ts_exposures: &[TailscaleServeExposure],
) -> ListeningPortExposure {
    if let Some(ts) = ts_exposures.iter().find(|e| e.local_port == entry.port) {
        return ts.exposure;
    }
    if entry.is_loopback {
        ListeningPortExposure::Loopback
    } else {
        ListeningPortExposure::LanAllInterfaces
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsof_preserves_protocol_before_name_for_tcp_without_state_and_udp() {
        let sample = "\
p700
cproxy
PTCP
n127.0.0.1:50000->127.0.0.1:8080
PTCP
n*:3000
TST=LISTEN
PTCP
n10.0.0.2:44444->1.1.1.1:443
TST=ESTABLISHED
PUDP
n*:5353
";
        let summaries = parse_lsof_network_output(sample);
        assert_eq!(summaries.len(), 1);
        let s = &summaries[0];
        assert_eq!(s.pid, 700);
        assert_eq!(s.process_name, "proxy");
        assert_eq!(s.tcp_listen, 1);
        assert_eq!(s.tcp_established, 1);
        assert_eq!(
            s.udp_sockets, 1,
            "TCP socket without TST= must not be counted as UDP"
        );
        assert_eq!(s.local_ports, vec![3000, 5353, 44444, 50000]);
        assert_eq!(
            s.remote_endpoints,
            vec!["1.1.1.1:443".to_string(), "127.0.0.1:8080".to_string(),]
        );
    }

    #[test]
    fn windows_iphelper_tables_and_estats_parsers_work_cross_platform() {
        // 1 IPv4 TCP row: ESTAB (5), 10.0.0.5:51000 -> 93.184.216.34:443, PID 4242
        let mut tcp4 = Vec::new();
        tcp4.extend_from_slice(&1u32.to_le_bytes()); // dwNumEntries
        tcp4.extend_from_slice(&5u32.to_le_bytes()); // dwState = ESTAB
        tcp4.extend_from_slice(&[10, 0, 0, 5]); // dwLocalAddr
        tcp4.extend_from_slice(&u32::from(51000u16.to_be()).to_ne_bytes()); // dwLocalPort
        tcp4.extend_from_slice(&[93, 184, 216, 34]); // dwRemoteAddr
        tcp4.extend_from_slice(&u32::from(443u16.to_be()).to_ne_bytes()); // dwRemotePort
        tcp4.extend_from_slice(&4242u32.to_le_bytes()); // dwOwningPid

        let parsed4 = parse_windows_tcp4_table_bytes(&tcp4);
        assert_eq!(parsed4.len(), 1);
        assert_eq!(parsed4[0].pid, 4242);
        assert_eq!(parsed4[0].state, SocketState::Established);
        assert_eq!(parsed4[0].local_addr, "10.0.0.5");
        assert_eq!(parsed4[0].local_port, 51000);
        assert_eq!(parsed4[0].remote_addr, "93.184.216.34");
        assert_eq!(parsed4[0].remote_port, 443);

        // 1 IPv6 TCP row: LISTEN (2), [::1]:8443 -> [::]:0, PID 4242
        let mut tcp6 = Vec::new();
        tcp6.extend_from_slice(&1u32.to_le_bytes());
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        tcp6.extend_from_slice(&lo6);
        tcp6.extend_from_slice(&0u32.to_le_bytes());
        tcp6.extend_from_slice(&u32::from(8443u16.to_be()).to_ne_bytes());
        tcp6.extend_from_slice(&[0u8; 16]);
        tcp6.extend_from_slice(&0u32.to_le_bytes());
        tcp6.extend_from_slice(&0u32.to_le_bytes());
        tcp6.extend_from_slice(&2u32.to_le_bytes()); // LISTEN
        tcp6.extend_from_slice(&4242u32.to_le_bytes());

        let parsed6 = parse_windows_tcp6_table_bytes(&tcp6);
        assert_eq!(parsed6.len(), 1);
        assert!(parsed6[0].is_ipv6);
        assert_eq!(parsed6[0].state, SocketState::Listen);
        assert_eq!(parsed6[0].local_addr, "::1");
        assert_eq!(parsed6[0].local_port, 8443);

        // UDPv4 row: PID 4242, port 5353
        let mut udp4 = Vec::new();
        udp4.extend_from_slice(&1u32.to_le_bytes());
        udp4.extend_from_slice(&[0, 0, 0, 0]);
        udp4.extend_from_slice(&u32::from(5353u16.to_be()).to_ne_bytes());
        udp4.extend_from_slice(&4242u32.to_le_bytes());
        let parsed_udp = parse_windows_udp_table_bytes(&udp4, false);
        assert_eq!(parsed_udp.len(), 1);
        assert_eq!(parsed_udp[0].local_port, 5353);

        let mut pid_map = HashMap::new();
        pid_map.insert(4242, "curl.exe".to_string());
        let mut all_tcp = parsed4;
        all_tcp.extend(parsed6);
        let summaries = summarize_windows_socket_rows(&all_tcp, &parsed_udp, &pid_map);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].tcp_established, 1);
        assert_eq!(summaries[0].tcp_listen, 1);
        assert_eq!(summaries[0].udp_sockets, 1);
        assert_eq!(
            summaries[0].remote_endpoints,
            vec!["93.184.216.34:443".to_string()]
        );

        // EStats ROD v0: DataBytesOut = 12345, DataBytesIn = 98765
        let mut rod = [0u8; 32];
        rod[0..8].copy_from_slice(&12_345u64.to_le_bytes());
        rod[16..24].copy_from_slice(&98_765u64.to_le_bytes());
        assert_eq!(
            parse_windows_tcp_estats_data_rod(&rod),
            Some((98_765, 12_345))
        );
        assert_eq!(parse_windows_tcp_estats_data_rod(&rod[..10]), None);

        // ETW Kernel-Network IPv4 Recv (event 11)
        let mut etw_payload = [0u8; 20];
        etw_payload[0..4].copy_from_slice(&4242u32.to_le_bytes());
        etw_payload[4..8].copy_from_slice(&4096u32.to_le_bytes());
        etw_payload[8..12].copy_from_slice(&[1, 1, 1, 1]);
        etw_payload[12..16].copy_from_slice(&[192, 168, 1, 50]);
        etw_payload[16..18].copy_from_slice(&443u16.to_be_bytes());
        etw_payload[18..20].copy_from_slice(&50505u16.to_be_bytes());
        let ev = parse_windows_etw_network_event(11, 0, "curl.exe", &etw_payload)
            .expect("etw recv event");
        assert_eq!(ev.pid, 4242);
        assert_eq!(ev.rx_bytes, 4096);
        assert_eq!(ev.tx_bytes, 0);
        assert_eq!(ev.remote_host.as_deref(), Some("1.1.1.1"));
        assert_eq!(ev.remote_port, Some(443));

        // Structured ETW IPv4 TCP Connect (event 12) + IPv6 UDP Send (event 58) + merge into summaries/bandwidth
        let rec_v4 =
            parse_windows_etw_network_record(12, 4242, &etw_payload).expect("etw connect record");
        assert_eq!(rec_v4.protocol, SocketProtocol::Tcp);
        assert_eq!(rec_v4.local_port, 50505);
        assert_eq!(rec_v4.remote_addr, "1.1.1.1");
        assert_eq!(rec_v4.rx_bytes, 0);
        assert_eq!(rec_v4.tx_bytes, 0);

        let mut etw_v6 = [0u8; 44];
        etw_v6[0..4].copy_from_slice(&4242u32.to_le_bytes());
        etw_v6[4..8].copy_from_slice(&1200u32.to_le_bytes());
        etw_v6[8..24]
            .copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
        etw_v6[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        etw_v6[40..42].copy_from_slice(&53u16.to_be_bytes());
        etw_v6[42..44].copy_from_slice(&60053u16.to_be_bytes());
        let rec_v6 = parse_windows_etw_network_record(58, 0, &etw_v6).expect("etw udp6 send");
        assert_eq!(rec_v6.protocol, SocketProtocol::Udp);
        assert!(rec_v6.is_ipv6);
        assert_eq!(rec_v6.tx_bytes, 1200);
        assert_eq!(rec_v6.remote_port, 53);

        let mut pid_map = HashMap::new();
        pid_map.insert(4242, "curl.exe".to_string());
        let mut summaries = Vec::new();
        merge_windows_etw_events_into_socket_summaries(
            &[rec_v4.clone(), rec_v6.clone()],
            &pid_map,
            &mut summaries,
        );
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].tcp_established, 1);
        assert_eq!(summaries[0].udp_sockets, 1);
        assert!(
            summaries[0]
                .remote_endpoints
                .contains(&"1.1.1.1:443".to_string())
        );
        assert!(
            summaries[0]
                .remote_endpoints
                .contains(&"[2606:4700:4700::1111]:53".to_string())
        );

        let mut bw = Vec::new();
        merge_windows_etw_events_into_bandwidth_samples(&[rec_v4, rec_v6], &pid_map, &mut bw);
        assert_eq!(bw.len(), 2);
        assert!(
            bw.iter()
                .any(|s| s.tx_bytes == 1200 && s.remote_port == Some(53))
        );
    }

    #[test]
    fn macos_nettop_libproc_enrichment_preserves_byte_totals_and_attributes_hosts() {
        let nettop = vec![
            (101, "curl".to_string(), 1_000u64, 300u64),
            (202, "mDNSResponder".to_string(), 500u64, 100u64),
        ];
        let mut pid_to_name = HashMap::new();
        pid_to_name.insert(101, "curl".to_string());
        pid_to_name.insert(202, "mDNSResponder".to_string());

        let mut endpoints = HashMap::new();
        endpoints.insert(
            101,
            vec![
                MacOsProcSocketEndpoint {
                    pid: 101,
                    protocol: SocketProtocol::Tcp,
                    is_ipv6: false,
                    local_port: 51001,
                    remote_host: Some("1.1.1.1".to_string()),
                    remote_port: Some(443),
                    state: SocketState::Established,
                },
                MacOsProcSocketEndpoint {
                    pid: 101,
                    protocol: SocketProtocol::Tcp,
                    is_ipv6: false,
                    local_port: 51002,
                    remote_host: Some("8.8.8.8".to_string()),
                    remote_port: Some(443),
                    state: SocketState::Established,
                },
                MacOsProcSocketEndpoint {
                    pid: 101,
                    protocol: SocketProtocol::Tcp,
                    is_ipv6: false,
                    local_port: 51003,
                    remote_host: Some("8.8.8.8".to_string()),
                    remote_port: Some(443),
                    state: SocketState::Established,
                },
            ],
        );

        let obs = enrich_nettop_rows_with_endpoints(&nettop, &endpoints, &pid_to_name);
        let mut sampler = BandwidthSampler::new();
        let t0 = Instant::now();
        let snap0 = sampler.sample_with_observations(
            t0,
            BandwidthCaptureMode::KernelZeroDriver,
            None,
            &obs,
        );

        let curl_entry = snap0
            .processes
            .iter()
            .find(|p| p.pid == 101)
            .expect("curl entry");
        assert_eq!(curl_entry.rx_bytes_total, 1_000);
        assert_eq!(curl_entry.tx_bytes_total, 300);
        assert_eq!(curl_entry.active_sockets, 3);
        assert_eq!(curl_entry.top_hosts.len(), 2);
        assert!(
            curl_entry
                .top_hosts
                .iter()
                .any(|h| h.remote_host == "8.8.8.8" && h.connections == 2)
        );

        let summaries = build_macos_socket_summaries_from_endpoints(&endpoints, &pid_to_name);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].tcp_established, 3);
        assert_eq!(
            summaries[0].remote_endpoints,
            vec!["1.1.1.1:443".to_string(), "8.8.8.8:443".to_string()]
        );
    }

    #[test]
    fn mon01_etw_properties_backing_is_8byte_aligned_and_writes_wide_name() {
        let wide: Vec<u16> = "BroomieNetEtwProbe_123"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // Deliberately test non-8-byte aligned header size too (e.g. 120 or 121) to prove alignment safety.
        for props_size in [120usize, 121usize] {
            let (backing, total_bytes) = allocate_aligned_etw_properties_backing(props_size, &wide);
            assert_eq!(backing.as_ptr() as usize % 8, 0);
            assert_eq!(total_bytes, props_size + wide.len() * 2);
            assert!(backing.len() * 8 >= total_bytes);
            // SAFETY: `backing` byte view of `total_bytes` is initialized.
            let raw =
                unsafe { std::slice::from_raw_parts(backing.as_ptr().cast::<u8>(), total_bytes) };
            let decoded: Vec<u16> = raw[props_size..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                .collect();
            assert_eq!(decoded, wide);
        }
    }

    #[test]
    fn mon10_macos_fd_buffer_len_scales_past_256_and_clamps() {
        assert_eq!(compute_macos_fd_buffer_len(0, 8), None);
        assert_eq!(compute_macos_fd_buffer_len(-1, 8), None);
        assert_eq!(compute_macos_fd_buffer_len(64, 8), Some(256));
        assert_eq!(compute_macos_fd_buffer_len(600 * 8, 8), Some(664));
        assert_eq!(
            compute_macos_fd_buffer_len(50_000 * 8, 8),
            Some(MAX_MACOS_PROC_FDS)
        );
    }

    #[test]
    fn phase4_listening_ports_and_socket_rows_work_cross_platform() {
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(is_loopback_bind("::1"));
        assert!(is_loopback_bind("localhost"));
        assert!(!is_loopback_bind("0.0.0.0"));
        assert!(!is_loopback_bind("::"));

        let mut names = HashMap::new();
        names.insert(700u32, "vite-dev".to_string());
        names.insert(800u32, "postgres".to_string());
        let lsof = concat!(
            "p700\ncvite-dev\nPTCP\nn127.0.0.1:5173\nTST=LISTEN\n",
            "p800\ncpostgres\nPTCP\nn0.0.0.0:5432\nTST=LISTEN\n",
            "PTCP\nn10.0.0.5:50120->1.1.1.1:443\nTST=ESTABLISHED\n",
        );
        let rows = parse_lsof_socket_rows(lsof, &names);
        assert_eq!(rows.len(), 3);
        let ports = build_listening_port_entries(&rows);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 5173);
        assert!(ports[0].is_loopback);
        assert_eq!(ports[1].port, 5432);
        assert!(!ports[1].is_loopback);

        let win_netstat = concat!(
            "  TCP    127.0.0.1:3000         0.0.0.0:0              LISTENING       700\n",
            "  TCP    10.0.0.5:50000         93.184.216.34:443      ESTABLISHED     800\n",
        );
        let win_rows = parse_windows_netstat_ano_rows(win_netstat, &names);
        assert_eq!(win_rows.len(), 2);
        assert_eq!(win_rows[0].state, "LISTEN");
        assert_eq!(win_rows[0].local_port, 3000);
        assert_eq!(win_rows[1].remote_port, Some(443));
    }

    #[test]
    fn fallback_socket_filtering_isolates_target_pids_and_respects_empty_native_success() {
        let mut pid_to_name = HashMap::new();
        pid_to_name.insert(4242, "agent-worker".to_string());

        // Native success with 0 open sockets (`Some(empty)`) must NOT invoke fallback.
        let mut fallback_called = false;
        let quiet = resolve_native_or_fallback_sockets(Some(Vec::new()), &pid_to_name, || {
            fallback_called = true;
            Vec::new()
        });
        assert!(quiet.is_empty());
        assert!(
            !fallback_called,
            "native success with 0 sockets must not spawn global fallback"
        );

        // Native failure (`None`) on macOS `lsof` fallback must retain only target PIDs.
        let lsof_sample = "\
p101
cunrelated-browser
PTCP
n10.0.0.5:51234->93.184.216.34:443
TST=ESTABLISHED
p4242
cagent
PTCP
n127.0.0.1:49000->127.0.0.1:9000
TST=ESTABLISHED
p9999
csystemd
PUDP
n*:5353
";
        let lsof_filtered = resolve_native_or_fallback_sockets(None, &pid_to_name, || {
            parse_lsof_network_output(lsof_sample)
        });
        assert_eq!(lsof_filtered.len(), 1);
        assert_eq!(lsof_filtered[0].pid, 4242);
        assert_eq!(lsof_filtered[0].process_name, "agent-worker");
        assert_eq!(lsof_filtered[0].tcp_established, 1);

        // Native failure (`None`) on Windows `netstat -ano` fallback must retain only target PIDs.
        let netstat_sample = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    10.0.0.5:51234         93.184.216.34:443      ESTABLISHED     101
  TCP    127.0.0.1:49000        127.0.0.1:9000         ESTABLISHED     4242
  UDP    0.0.0.0:5353           *:*                                    9999
";
        let netstat_filtered = resolve_native_or_fallback_sockets(None, &pid_to_name, || {
            parse_windows_netstat_ano(netstat_sample)
        });
        assert_eq!(netstat_filtered.len(), 1);
        assert_eq!(netstat_filtered[0].pid, 4242);
        assert_eq!(netstat_filtered[0].process_name, "agent-worker");
        assert_eq!(netstat_filtered[0].tcp_established, 1);

        // Checked native socket row sampling: `Some(empty)` must NOT invoke fallback, while `None` must.
        let mut rows_fallback_called = false;
        let quiet_rows = resolve_native_or_fallback_socket_rows(Some(Vec::new()), || {
            rows_fallback_called = true;
            Vec::new()
        });
        assert!(quiet_rows.is_empty());
        assert!(
            !rows_fallback_called,
            "native empty socket rows (Some([])) must not fall back to global lsof"
        );
        let fallback_rows = resolve_native_or_fallback_socket_rows(None, || {
            vec![SocketConnectionRow {
                pid: 4242,
                process_name: "agent-worker".to_string(),
                protocol: "TCP".to_string(),
                state: "LISTEN".to_string(),
                local_addr: "127.0.0.1".to_string(),
                local_port: 8080,
                remote_addr: None,
                remote_port: None,
                service: None,
                country_code: None,
                asn_org: None,
            }]
        });
        assert_eq!(fallback_rows.len(), 1);
        assert_eq!(fallback_rows[0].local_port, 8080);
    }

    #[test]
    fn windows_native_table_combination_distinguishes_empty_success_from_total_failure() {
        // All four native IpHelper calls failing yields `None` so `netstat -ano` fallback runs.
        let all_failed: Option<(Vec<u8>, Vec<u8>)> =
            combine_windows_native_tables(None, None, None, None);
        assert!(all_failed.is_none());

        // At least one native table succeeding with 0 rows yields `Some(([], []))`, preventing fallback.
        let quiet_success: Option<(Vec<u8>, Vec<u8>)> =
            combine_windows_native_tables(Some(Vec::new()), None, Some(Vec::new()), None);
        assert_eq!(quiet_success, Some((Vec::new(), Vec::new())));

        // Partial table availability merges IPv4 and IPv6 rows cleanly.
        let merged =
            combine_windows_native_tables(Some(vec![1u8]), Some(vec![2u8]), None, Some(vec![3u8]));
        assert_eq!(merged, Some((vec![1u8, 2u8], vec![3u8])));
    }

    #[test]
    fn macos_proc_pidinfo_classification_treats_zero_with_errno_as_error() {
        assert_eq!(
            classify_macos_proc_pidinfo_result(64, Some(0)),
            MacOsProcPidInfoOutcome::Bytes(64)
        );
        assert_eq!(
            classify_macos_proc_pidinfo_result(64, Some(1)),
            MacOsProcPidInfoOutcome::Bytes(64)
        );
        assert_eq!(
            classify_macos_proc_pidinfo_result(0, Some(0)),
            MacOsProcPidInfoOutcome::EmptySuccess
        );
        // `proc_pidinfo` converts EPERM (1) / ESRCH (3) into return value `0` with errno set.
        assert_eq!(
            classify_macos_proc_pidinfo_result(0, Some(1)),
            MacOsProcPidInfoOutcome::Error
        );
        assert_eq!(
            classify_macos_proc_pidinfo_result(0, Some(3)),
            MacOsProcPidInfoOutcome::Error
        );
        assert_eq!(
            classify_macos_proc_pidinfo_result(0, None),
            MacOsProcPidInfoOutcome::Error
        );
        assert_eq!(
            classify_macos_proc_pidinfo_result(-1, Some(0)),
            MacOsProcPidInfoOutcome::Error
        );
    }

    #[test]
    fn socket_samplers_use_light_process_enumeration_without_listening_port_scan() {
        use broomie_platform::{MockProcessBackend, ProcessStatus};

        let mock = MockProcessBackend::new(
            vec![ProcessInfo {
                pid: 4242,
                ppid: Some(1),
                pgid: Some(4242),
                name: "nonexistent-test-proc".to_string(),
                cmd: vec!["nonexistent-test-proc".to_string()],
                exe: None,
                cwd: None,
                status: ProcessStatus::Sleeping,
                cpu_percent: 0.0,
                memory_bytes: 1024,
                written_bytes: 0,
                start_time_secs: 100,
                run_time_secs: 10,
                listening_ports: vec![8080],
            }],
            9999,
        );

        let _ = sample_process_network_connections(&mock, 8);
        let _ = sample_socket_inspection(&mock, None, None, None);

        assert_eq!(mock.list_full_calls(), 0);
        assert_eq!(mock.list_light_calls(), 2);
    }

    #[test]
    fn bandwidth_sampler_sample_with_processes_handles_empty_and_non_empty_inputs() {
        let mut sampler = BandwidthSampler::new();
        let empty = sampler.sample_with_processes(&[], false);
        assert_eq!(empty.capture_mode, BandwidthCaptureMode::KernelZeroDriver);
        assert!(empty.processes.is_empty());
        assert_eq!(empty.total_rx_bytes_per_sec, 0);
        assert_eq!(empty.total_tx_bytes_per_sec, 0);
    }

    fn craft_netlink_inet_diag_msg(
        family: u8,
        state: u8,
        sport: u16,
        dport: u16,
        src: [u8; 16],
        dst: [u8; 16],
        inode: u32,
        tcp_info_payload: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut attrs = Vec::new();
        if let Some(info) = tcp_info_payload {
            let nla_len = (NLA_HDRLEN + info.len()) as u16;
            attrs.extend_from_slice(&nla_len.to_ne_bytes());
            attrs.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
            attrs.extend_from_slice(info);
            while attrs.len() % 4 != 0 {
                attrs.push(0);
            }
        }
        let nlmsg_len = (NLMSG_HDRLEN + INET_DIAG_MSG_LEN + attrs.len()) as u32;
        let mut msg = Vec::with_capacity(nlmsg_align(nlmsg_len as usize));
        msg.extend_from_slice(&nlmsg_len.to_ne_bytes());
        msg.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg.extend_from_slice(&0x0002u16.to_ne_bytes()); // NLM_F_MULTI
        msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
        msg.extend_from_slice(&0u32.to_ne_bytes()); // pid

        let mut body = [0u8; INET_DIAG_MSG_LEN];
        body[0] = family;
        body[1] = state;
        body[4..6].copy_from_slice(&sport.to_be_bytes());
        body[6..8].copy_from_slice(&dport.to_be_bytes());
        body[8..24].copy_from_slice(&src);
        body[24..40].copy_from_slice(&dst);
        body[68..72].copy_from_slice(&inode.to_ne_bytes());
        msg.extend_from_slice(&body);
        msg.extend_from_slice(&attrs);
        while msg.len() % 4 != 0 {
            msg.push(0);
        }
        msg
    }

    fn craft_nlmsg_control(msg_type: u16, err_code: Option<i32>) -> Vec<u8> {
        let payload_len = if err_code.is_some() { 4 } else { 0 };
        let nlmsg_len = (NLMSG_HDRLEN + payload_len) as u32;
        let mut msg = Vec::with_capacity(nlmsg_len as usize);
        msg.extend_from_slice(&nlmsg_len.to_ne_bytes());
        msg.extend_from_slice(&msg_type.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&1u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        if let Some(code) = err_code {
            msg.extend_from_slice(&code.to_ne_bytes());
        }
        msg
    }

    #[test]
    fn netlink_inet_diag_request_encodes_ipv4_ipv6_tcp_udp_wire_headers() {
        let tcp4 = build_netlink_inet_diag_request(false, false, 7);
        assert_eq!(tcp4.len(), 72);
        assert_eq!(u32::from_ne_bytes([tcp4[0], tcp4[1], tcp4[2], tcp4[3]]), 72);
        assert_eq!(u16::from_ne_bytes([tcp4[4], tcp4[5]]), SOCK_DIAG_BY_FAMILY);
        assert_eq!(
            u16::from_ne_bytes([tcp4[6], tcp4[7]]),
            NLM_F_REQUEST | NLM_F_DUMP
        );
        assert_eq!(
            u32::from_ne_bytes([tcp4[8], tcp4[9], tcp4[10], tcp4[11]]),
            7
        );
        assert_eq!(tcp4[16], LINUX_AF_INET);
        assert_eq!(tcp4[17], LINUX_IPPROTO_TCP);
        assert_eq!(tcp4[18], 1u8 << (INET_DIAG_INFO - 1));
        assert_eq!(
            u32::from_ne_bytes([tcp4[20], tcp4[21], tcp4[22], tcp4[23]]),
            u32::MAX
        );

        let udp6 = build_netlink_inet_diag_request(true, true, 42);
        assert_eq!(udp6[16], LINUX_AF_INET6);
        assert_eq!(udp6[17], LINUX_IPPROTO_UDP);
        assert_eq!(udp6[18], 0);
    }

    #[test]
    fn netlink_inet_diag_parser_decodes_ipv4_ipv6_tcp_udp_and_handles_control_and_truncation() {
        // 1. IPv4 TCP with full tcp_info (bytes_sent > 0 takes precedence over bytes_acked)
        let mut tcp_info_full = vec![0u8; 216];
        tcp_info_full[TCPI_BYTES_ACKED_OFFSET..TCPI_BYTES_ACKED_OFFSET + 8]
            .copy_from_slice(&4_000u64.to_ne_bytes());
        tcp_info_full[TCPI_BYTES_RECEIVED_OFFSET..TCPI_BYTES_RECEIVED_OFFSET + 8]
            .copy_from_slice(&123_456u64.to_ne_bytes());
        tcp_info_full[TCPI_BYTES_SENT_OFFSET..TCPI_BYTES_SENT_OFFSET + 8]
            .copy_from_slice(&65_432u64.to_ne_bytes());

        let mut src4 = [0u8; 16];
        src4[..4].copy_from_slice(&[10, 0, 0, 5]);
        let mut dst4 = [0u8; 16];
        dst4[..4].copy_from_slice(&[1, 1, 1, 1]);

        // 2. IPv6 TCP with shorter tcp_info (falls back cleanly to bytes_acked)
        let mut tcp_info_short = vec![0u8; 144];
        tcp_info_short[TCPI_BYTES_ACKED_OFFSET..TCPI_BYTES_ACKED_OFFSET + 8]
            .copy_from_slice(&9_999u64.to_ne_bytes());
        tcp_info_short[TCPI_BYTES_RECEIVED_OFFSET..TCPI_BYTES_RECEIVED_OFFSET + 8]
            .copy_from_slice(&8_888u64.to_ne_bytes());
        let src6 = Ipv6Addr::LOCALHOST.octets();
        let dst6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets();

        // Combine NOOP + ACK(0) + TCP4 + TCP6 + LISTEN + DONE into one binary stream.
        let mut stream = Vec::new();
        stream.extend_from_slice(&craft_nlmsg_control(NLMSG_NOOP, None));
        stream.extend_from_slice(&craft_nlmsg_control(NLMSG_ERROR, Some(0)));
        stream.extend_from_slice(&craft_netlink_inet_diag_msg(
            LINUX_AF_INET,
            1, // ESTABLISHED
            51234,
            443,
            src4,
            dst4,
            7777,
            Some(&tcp_info_full),
        ));
        stream.extend_from_slice(&craft_netlink_inet_diag_msg(
            LINUX_AF_INET6,
            1, // ESTABLISHED
            51235,
            443,
            src6,
            dst6,
            8888,
            Some(&tcp_info_short),
        ));
        stream.extend_from_slice(&craft_netlink_inet_diag_msg(
            LINUX_AF_INET,
            10, // LISTEN
            8080,
            0,
            [0u8; 16],
            [0u8; 16],
            9999,
            None,
        ));
        stream.extend_from_slice(&craft_nlmsg_control(NLMSG_DONE, None));

        let mut tcp_entries = Vec::new();
        let outcome =
            parse_netlink_inet_diag_messages(&stream, SocketProtocol::Tcp, &mut tcp_entries);
        assert_eq!(outcome, NetlinkDiagChunkOutcome::Done);
        assert_eq!(tcp_entries.len(), 3);

        assert_eq!(tcp_entries[0].protocol, SocketProtocol::Tcp);
        assert!(!tcp_entries[0].is_ipv6);
        assert_eq!(tcp_entries[0].state, SocketState::Established);
        assert_eq!(tcp_entries[0].local_addr, "10.0.0.5");
        assert_eq!(tcp_entries[0].local_port, 51234);
        assert_eq!(tcp_entries[0].remote_addr, "1.1.1.1");
        assert_eq!(tcp_entries[0].remote_port, 443);
        assert_eq!(tcp_entries[0].inode, 7777);
        assert_eq!(tcp_entries[0].rx_bytes, 123_456);
        assert_eq!(tcp_entries[0].tx_bytes, 65_432);

        assert!(tcp_entries[1].is_ipv6);
        assert_eq!(tcp_entries[1].local_addr, "::1");
        assert_eq!(tcp_entries[1].remote_addr, "2606:4700:4700::1111");
        assert_eq!(tcp_entries[1].rx_bytes, 8_888);
        assert_eq!(tcp_entries[1].tx_bytes, 9_999);

        assert_eq!(tcp_entries[2].state, SocketState::Listen);
        assert_eq!(tcp_entries[2].local_port, 8080);

        // 3. UDP QUIC/HTTP3 (443) + DNS (53) entries
        let mut udp_dst = [0u8; 16];
        udp_dst[..4].copy_from_slice(&[8, 8, 8, 8]);
        let mut udp_stream = Vec::new();
        udp_stream.extend_from_slice(&craft_netlink_inet_diag_msg(
            LINUX_AF_INET,
            1,
            54000,
            443,
            src4,
            dst4,
            4444,
            None,
        ));
        udp_stream.extend_from_slice(&craft_netlink_inet_diag_msg(
            LINUX_AF_INET,
            7, // CLOSE/unconnected or connected DNS
            54001,
            53,
            src4,
            udp_dst,
            5555,
            None,
        ));
        let mut udp_entries = Vec::new();
        let udp_outcome =
            parse_netlink_inet_diag_messages(&udp_stream, SocketProtocol::Udp, &mut udp_entries);
        assert_eq!(udp_outcome, NetlinkDiagChunkOutcome::Continue);
        assert_eq!(udp_entries.len(), 2);
        assert_eq!(udp_entries[0].protocol, SocketProtocol::Udp);
        assert_eq!(udp_entries[0].remote_port, 443);
        assert_eq!(udp_entries[1].remote_addr, "8.8.8.8");
        assert_eq!(udp_entries[1].remote_port, 53);

        // 4. Aggregation: maps inodes -> PIDs, includes TCP + UDP QUIC/DNS, skips idle TCP LISTEN.
        let mut all_entries = tcp_entries;
        all_entries.extend(udp_entries);
        let mut inode_to_pid = HashMap::new();
        inode_to_pid.insert(7777, 100);
        inode_to_pid.insert(8888, 100);
        inode_to_pid.insert(9999, 100);
        inode_to_pid.insert(4444, 200);
        inode_to_pid.insert(5555, 200);
        let mut pid_to_name = HashMap::new();
        pid_to_name.insert(100, "curl".to_string());
        pid_to_name.insert(200, "chromium".to_string());

        let bw =
            build_bandwidth_samples_from_netlink_entries(&all_entries, &inode_to_pid, &pid_to_name);
        assert_eq!(
            bw.len(),
            4,
            "passive TCP LISTEN skipped, 2 TCP + 2 UDP kept"
        );
        assert!(
            bw.iter()
                .any(|s| s.pid == 100 && s.rx_bytes == 123_456 && s.tx_bytes == 65_432)
        );
        assert!(
            bw.iter()
                .any(|s| s.pid == 200 && s.remote_port == Some(443))
        );
        assert!(bw.iter().any(|s| s.pid == 200 && s.remote_port == Some(53)));

        let mut inode_to_pids = HashMap::new();
        for (&inode, &pid) in &inode_to_pid {
            inode_to_pids.insert(inode, vec![pid]);
        }
        let rows =
            build_socket_rows_from_netlink_entries(&all_entries, &inode_to_pids, &pid_to_name);
        assert_eq!(
            rows.len(),
            5,
            "all TCP (incl. LISTEN) and UDP rows included"
        );
        let summaries =
            build_socket_summaries_from_netlink_entries(&all_entries, &inode_to_pids, &pid_to_name);
        assert_eq!(summaries.len(), 2);
        let curl = summaries.iter().find(|s| s.pid == 100).expect("curl");
        assert_eq!(curl.tcp_established, 2);
        assert_eq!(curl.tcp_listen, 1);
        let chrome = summaries.iter().find(|s| s.pid == 200).expect("chromium");
        assert_eq!(chrome.udp_sockets, 2);

        // 5. Kernel error (-EPERM) and truncated buffers fail safely without panicking.
        let err_buf = craft_nlmsg_control(NLMSG_ERROR, Some(-1));
        let mut empty = Vec::new();
        assert_eq!(
            parse_netlink_inet_diag_messages(&err_buf, SocketProtocol::Tcp, &mut empty),
            NetlinkDiagChunkOutcome::KernelError(-1)
        );
        assert!(empty.is_empty());

        let trunc = &stream[..NLMSG_HDRLEN + 10];
        assert_eq!(
            parse_netlink_inet_diag_messages(trunc, SocketProtocol::Tcp, &mut empty),
            NetlinkDiagChunkOutcome::Continue
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_netlink_sock_diag_captures_live_tcp_and_udp_sockets() {
        let tcp_listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback tcp listener");
        let tcp_port = tcp_listener.local_addr().expect("tcp addr").port();
        let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp socket");
        let udp_port = udp_sock.local_addr().expect("udp addr").port();

        // If the sandbox blocks AF_NETLINK entirely, `query_linux_netlink_all_inet_sockets`
        // returns `None` cleanly; on standard Linux kernels it must return both our TCP & UDP ports.
        if let Some(entries) = query_linux_netlink_all_inet_sockets() {
            assert!(
                entries
                    .iter()
                    .any(|e| e.protocol == SocketProtocol::Tcp && e.local_port == tcp_port),
                "expected NETLINK_SOCK_DIAG to capture live TCP port {tcp_port}"
            );
            assert!(
                entries
                    .iter()
                    .any(|e| e.protocol == SocketProtocol::Udp && e.local_port == udp_port),
                "expected NETLINK_SOCK_DIAG to capture live UDP port {udp_port}"
            );
        }
        drop((tcp_listener, udp_sock));
    }

    #[test]
    fn network_2_0_grouping_dns_posture_and_tailscale_serve_funnel_badges() {
        // 1. Hierarchical connection grouping (App / Domain / ASN / Country)
        let snap = SocketInspectionSnapshot {
            connections: vec![
                SocketConnectionRow {
                    pid: 10,
                    process_name: "curl".to_string(),
                    protocol: "TCP".to_string(),
                    state: "ESTABLISHED".to_string(),
                    local_addr: "192.168.1.5".to_string(),
                    local_port: 50000,
                    remote_addr: Some("1.1.1.1".to_string()),
                    remote_port: Some(443),
                    service: Some("HTTPS".to_string()),
                    country_code: Some("US".to_string()),
                    asn_org: Some("Cloudflare".to_string()),
                },
                SocketConnectionRow {
                    pid: 20,
                    process_name: "firefox".to_string(),
                    protocol: "TCP".to_string(),
                    state: "ESTABLISHED".to_string(),
                    local_addr: "192.168.1.5".to_string(),
                    local_port: 50001,
                    remote_addr: Some("1.1.1.1".to_string()),
                    remote_port: Some(443),
                    service: Some("HTTPS".to_string()),
                    country_code: Some("US".to_string()),
                    asn_org: Some("Cloudflare".to_string()),
                },
                SocketConnectionRow {
                    pid: 30,
                    process_name: "node".to_string(),
                    protocol: "TCP".to_string(),
                    state: "LISTEN".to_string(),
                    local_addr: "127.0.0.1".to_string(),
                    local_port: 3000,
                    remote_addr: None,
                    remote_port: None,
                    service: Some("HTTP".to_string()),
                    country_code: None,
                    asn_org: None,
                },
            ],
            listening_ports: vec![
                ListeningPortEntry {
                    port: 3000,
                    protocol: "TCP".to_string(),
                    bind_addr: "127.0.0.1".to_string(),
                    pid: 30,
                    process_name: "node".to_string(),
                    service: Some("HTTP".to_string()),
                    is_loopback: true,
                },
                ListeningPortEntry {
                    port: 8080,
                    protocol: "TCP".to_string(),
                    bind_addr: "127.0.0.1".to_string(),
                    pid: 31,
                    process_name: "vite".to_string(),
                    service: Some("HTTP".to_string()),
                    is_loopback: true,
                },
                ListeningPortEntry {
                    port: 5432,
                    protocol: "TCP".to_string(),
                    bind_addr: "0.0.0.0".to_string(),
                    pid: 32,
                    process_name: "postgres".to_string(),
                    service: Some("PostgreSQL".to_string()),
                    is_loopback: false,
                },
                ListeningPortEntry {
                    port: 6379,
                    protocol: "TCP".to_string(),
                    bind_addr: "127.0.0.1".to_string(),
                    pid: 33,
                    process_name: "redis".to_string(),
                    service: Some("Redis".to_string()),
                    is_loopback: true,
                },
            ],
        };
        assert_eq!(
            group_socket_connections(&snap, None, NetworkGroupBy::App).len(),
            3
        );
        let by_asn = group_socket_connections(&snap, None, NetworkGroupBy::Asn);
        assert_eq!(by_asn[0].group_label, "Cloudflare");
        assert_eq!(by_asn[0].connection_count, 2);
        let by_country = group_socket_connections(&snap, None, NetworkGroupBy::Country);
        assert_eq!(by_country[0].group_label, "US");
        let by_domain = group_socket_connections(&snap, None, NetworkGroupBy::Domain);
        assert_eq!(by_domain[0].group_label, "1.1.1.1 (HTTPS)");

        // 2. DNS Encryption Posture Audit (DoT/DoH vs plaintext UDP:53)
        let dot_report = audit_dns_posture_from_config(
            Some("nameserver 127.0.0.53\n"),
            Some(
                "Global\n  Protocols: +LLMNR +DNSOverTLS\n  Current DNS Server: 1.1.1.1#cloudflare-dns.com\n",
            ),
            None,
            None,
            &[],
        );
        assert!(dot_report.overall_encrypted);
        assert_eq!(dot_report.plaintext_count, 0);
        assert!(dot_report.encrypted_count >= 1);

        let plain_report =
            audit_dns_posture_from_config(Some("nameserver 8.8.8.8\n"), None, None, None, &[]);
        assert!(!plain_report.overall_encrypted);
        assert_eq!(plain_report.plaintext_count, 1);
        assert_eq!(
            plain_report.resolvers[0].provider_hint.as_deref(),
            Some("Google Public DNS")
        );

        // 3. Tailscale Serve / Funnel exposure badges via mockable probe
        struct MockTsProbe(String);
        impl TailscaleServeProbe for MockTsProbe {
            fn serve_status_json(&self) -> Result<Option<String>, crate::error::MonitorError> {
                Ok(Some(self.0.clone()))
            }
        }
        let ts_probe = MockTsProbe(
            r#"{
              "AllowFunnel": { "devbox.tail123.ts.net:443": true },
              "Web": {
                "devbox.tail123.ts.net:443": {
                  "Handlers": { "/": { "Proxy": "http://127.0.0.1:3000" } }
                },
                "devbox.tail123.ts.net:8443": {
                  "Handlers": { "/": { "Proxy": "http://127.0.0.1:8080" } }
                }
              }
            }"#
            .to_string(),
        );
        let exposures = sample_tailscale_serve_exposures_with_probe(&ts_probe);
        assert_eq!(
            classify_listening_port_exposure(&snap.listening_ports[0], &exposures),
            ListeningPortExposure::PublicFunnel
        );
        assert_eq!(
            classify_listening_port_exposure(&snap.listening_ports[1], &exposures),
            ListeningPortExposure::TailscaleServe
        );
        assert_eq!(
            classify_listening_port_exposure(&snap.listening_ports[2], &exposures),
            ListeningPortExposure::LanAllInterfaces
        );
        assert_eq!(
            classify_listening_port_exposure(&snap.listening_ports[3], &exposures),
            ListeningPortExposure::Loopback
        );
    }
}
