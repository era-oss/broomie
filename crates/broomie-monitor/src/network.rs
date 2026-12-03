//! Read-only per-process network connection and socket attribution telemetry.

use std::collections::{BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::time::Duration;

use broomie_platform::ProcessInspector;
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;

#[cfg(any(target_os = "macos", target_os = "windows"))]
const NETWORK_CMD_TIMEOUT: Duration = Duration::from_millis(1800);
#[cfg(any(target_os = "macos", target_os = "windows"))]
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
