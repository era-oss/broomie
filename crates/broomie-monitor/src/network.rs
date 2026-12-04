//! Read-only per-process network connection and socket attribution telemetry.

use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::time::Duration;
use std::time::Instant;

use broomie_platform::ProcessInspector;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;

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

fn decode_proc_ip_port(field: &str, is_ipv6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = field.rsplit_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_ipv6 {
        if addr_hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(addr_hex, 16).ok()?;
        let ip = Ipv4Addr::from(word.to_ne_bytes());
        return Some((ip.to_string(), port));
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
    Some((ip.to_string(), port))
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

    let Ok(processes) = inspector.list_processes() else {
        return Vec::new();
    };

    let pid_to_name: HashMap<u32, String> = processes
        .into_iter()
        .map(|proc_info| (proc_info.pid, proc_info.name))
        .collect();
    if pid_to_name.is_empty() {
        return Vec::new();
    }

    #[cfg(target_os = "linux")]
    let mut summaries = sample_linux_sockets(&pid_to_name);

    #[cfg(target_os = "macos")]
    let mut summaries = sample_macos_sockets(&pid_to_name);

    #[cfg(target_os = "windows")]
    let mut summaries = sample_windows_sockets(&pid_to_name);

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let mut summaries: Vec<ProcessSocketSummary> = {
        let _ = pid_to_name;
        Vec::new()
    };

    sort_summaries(&mut summaries);
    summaries.truncate(top);
    summaries
}

#[cfg(target_os = "linux")]
struct CompactProcSocket {
    protocol: SocketProtocol,
    is_ipv6: bool,
    local_port: u16,
    remote_addr: Option<(String, u16)>,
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
        let remote_addr = decode_proc_ip_port(remote_field, is_ipv6)
            .filter(|(addr, port)| *port > 0 && addr != "0.0.0.0" && addr != "::" && addr != "*");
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
                is_ipv6,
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
            if let Some((ref remote_ip, remote_port)) = sock.remote_addr {
                let endpoint = if sock.is_ipv6 {
                    format!("[{remote_ip}]:{remote_port}")
                } else {
                    format!("{remote_ip}:{remote_port}")
                };
                acc.remote_endpoints.insert(endpoint);
            }
        }

        if acc.tcp_established > 0 || acc.tcp_listen > 0 || acc.udp_sockets > 0 {
            summaries.push(acc.into_summary(pid));
        }
    }

    summaries
}

#[cfg(target_os = "macos")]
fn sample_macos_sockets(pid_to_name: &HashMap<u32, String>) -> Vec<ProcessSocketSummary> {
    let Some(raw) = run_command_bounded(
        "lsof",
        &["-nP", "-iTCP", "-iUDP", "-F", "pcnPT"],
        NETWORK_CMD_TIMEOUT,
        MAX_NET_CMD_BYTES,
    ) else {
        return Vec::new();
    };

    let mut summaries = parse_lsof_network_output(&raw);
    for summary in &mut summaries {
        if let Some(name) = pid_to_name.get(&summary.pid)
            && !name.is_empty()
        {
            summary.process_name = name.clone();
        }
    }
    summaries
}

#[cfg(target_os = "windows")]
fn sample_windows_sockets(pid_to_name: &HashMap<u32, String>) -> Vec<ProcessSocketSummary> {
    let Some(raw) =
        run_command_bounded("netstat", &["-ano"], NETWORK_CMD_TIMEOUT, MAX_NET_CMD_BYTES)
    else {
        return Vec::new();
    };

    let mut summaries = parse_windows_netstat_ano(&raw);
    for summary in &mut summaries {
        if let Some(name) = pid_to_name.get(&summary.pid) {
            summary.process_name = name.clone();
        }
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
    /// Zero-driver local kernel counters (`ss`/NETLINK_SOCK_DIAG, `nettop`, or OS TCP stats).
    KernelZeroDriver,
    /// Optional Linux `CAP_NET_RAW` packet-capable telemetry path.
    LinuxPacketCapNetRaw,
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

        let pid_to_name: HashMap<u32, String> =
            processes.into_iter().map(|p| (p.pid, p.name)).collect();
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

#[cfg(target_os = "linux")]
fn collect_platform_bandwidth_observations(
    pid_to_name: &HashMap<u32, String>,
    enable_packet_probe: bool,
) -> (
    BandwidthCaptureMode,
    Option<String>,
    Vec<BandwidthRawSample>,
) {
    let (capture_mode, mut fallback_note) = if enable_packet_probe {
        let has_cap = std::fs::read_to_string("/proc/self/status")
            .map(|s| parse_linux_cap_eff_has_net_raw(&s))
            .unwrap_or(false);
        if has_cap {
            (BandwidthCaptureMode::LinuxPacketCapNetRaw, None)
        } else {
            (
                BandwidthCaptureMode::KernelZeroDriver,
                Some(
                    "CAP_NET_RAW unavailable in CapEff; gracefully falling back to zero-driver Linux kernel counters (ss/NETLINK_SOCK_DIAG)."
                        .to_string(),
                ),
            )
        }
    } else {
        (BandwidthCaptureMode::KernelZeroDriver, None)
    };

    let Some(raw) = run_command_bounded("ss", &["-tinp"], NETWORK_CMD_TIMEOUT, MAX_NET_CMD_BYTES)
    else {
        let note = fallback_note.take().unwrap_or_else(|| {
            "ss -tinp unavailable or timed out; kernel socket byte counters unavailable."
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

    (capture_mode, fallback_note, observations)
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
            "Packet-level probe is Linux-only; using zero-driver macOS nettop kernel counters."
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
    let mut observations = Vec::with_capacity(parsed.len());
    for (pid, parsed_name, rx_bytes, tx_bytes) in parsed {
        let Some(known_name) = pid_to_name.get(&pid) else {
            continue;
        };
        let process_name = if known_name.is_empty() {
            parsed_name
        } else {
            known_name.clone()
        };
        observations.push(BandwidthRawSample {
            pid,
            process_name,
            remote_host: None,
            remote_port: None,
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

#[cfg(target_os = "windows")]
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
            "Packet-level probe is Linux-only; using zero-driver Windows Get-NetTCPConnection telemetry."
                .to_string(),
        )
    } else {
        None
    };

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
                "Windows Get-NetTCPConnection query unavailable or timed out.".to_string()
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
}
