use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use crate::process::ProcessStatus;

/// Parsed fields from `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStat {
    /// Process ID.
    pub pid: u32,
    /// Process comm name (inside parentheses).
    pub comm: String,
    /// Single-character state (`R`, `S`, `D`, `Z`, `T`, `I`, ...).
    pub state: char,
    /// Parent PID.
    pub ppid: u32,
    /// Process group ID.
    pub pgid: u32,
}

impl ProcStat {
    /// Converts the `/proc/<pid>/stat` state character to [`ProcessStatus`].
    pub fn process_status(&self) -> ProcessStatus {
        match self.state {
            'R' => ProcessStatus::Running,
            'S' | 'D' => ProcessStatus::Sleeping,
            'Z' => ProcessStatus::Zombie,
            'T' | 't' => ProcessStatus::Stopped,
            'I' => ProcessStatus::Idle,
            _ => ProcessStatus::Unknown,
        }
    }
}

/// Parses a single `/proc/<pid>/stat` line, safely handling spaces and parentheses inside `(comm)`.
pub fn parse_proc_stat(line: &str) -> Option<ProcStat> {
    let line = line.trim();
    let open_paren = line.find('(')?;
    let close_paren = line.rfind(')')?;
    if close_paren <= open_paren {
        return None;
    }

    let pid: u32 = line[..open_paren].trim().parse().ok()?;
    let comm = line[open_paren + 1..close_paren].to_string();
    let rest = line[close_paren + 1..].trim_start();
    let mut fields = rest.split_whitespace();

    let state = fields.next()?.chars().next()?;
    let ppid: u32 = fields.next()?.parse().ok()?;
    let pgid: u32 = fields.next()?.parse().ok()?;

    Some(ProcStat {
        pid,
        comm,
        state,
        ppid,
        pgid,
    })
}

/// Parses `/proc/net/tcp` or `/proc/net/tcp6` content and returns a map of `socket_inode -> listening_port`.
///
/// Only sockets in TCP `LISTEN` state (`st == "0A"`) are returned.
pub fn parse_proc_net_tcp(content: &str) -> HashMap<u64, u16> {
    let mut map = HashMap::new();
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Format: sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...
        if fields.len() < 10 {
            continue;
        }
        let state = fields[3];
        if !state.eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((_, port_hex)) = fields[1].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if port > 0 && inode > 0 {
            map.insert(inode, port);
        }
    }
    map
}

/// Reads `/proc/net/tcp` and `/proc/net/tcp6` and resolves listening TCP ports per PID via `/proc/<pid>/fd`.
#[allow(dead_code)]
pub fn collect_listening_ports_by_pid(pids: &[u32]) -> HashMap<u32, Vec<u16>> {
    let mut inode_to_port = HashMap::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(content) = fs::read_to_string(path) {
            inode_to_port.extend(parse_proc_net_tcp(&content));
        }
    }

    let mut result = HashMap::new();
    if inode_to_port.is_empty() {
        return result;
    }

    for &pid in pids {
        let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let mut ports = Vec::new();
        for entry in entries.flatten() {
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            let target_str = target.to_string_lossy();
            if let Some(rest) = target_str
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                && let Ok(inode) = rest.parse::<u64>()
                && let Some(&port) = inode_to_port.get(&inode)
                && !ports.contains(&port)
            {
                ports.push(port);
            }
        }
        if !ports.is_empty() {
            ports.sort_unstable();
            result.insert(pid, ports);
        }
    }
    result
}
