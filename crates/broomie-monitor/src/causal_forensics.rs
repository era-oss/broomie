use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use broomie_storage::{
    AgentFlightSessionRecord, AuditRecord, DirGrowthRecord, DiskSnapshotSummary,
    NetworkFlowRollupRecord, ProcessWriteSample, ProcessWriteSummary, StorageDb,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use crate::agents::{AgentNode, AgentRole, AgentState, AgentTreeSnapshot};
use crate::error::MonitorError;
use crate::network::ProcessBandwidthSnapshot;

const BUCKET_SECS: i64 = 900; // 15-minute temporal buckets
const DEFAULT_SPIKE_MIN_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB threshold for spike highlighting
const MAX_FORENSICS_NODES: usize = 64;
const MAX_FORENSICS_EDGES: usize = 128;
const MAX_FORENSICS_SPIKES: usize = 24;

/// Timestamped directory size sample read from `dir_snapshots` for temporal bucketing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampedDirSnapshot {
    pub captured_at: DateTime<Utc>,
    pub dir_path: String,
    pub category: String,
    pub size_bytes: u64,
    pub file_count: u64,
}

/// Complete multi-source telemetry input for [`build_causal_forensics_graph_from_input`].
#[derive(Debug, Clone, Default)]
pub struct CausalForensicsInput {
    pub now: DateTime<Utc>,
    pub window_hours: i64,
    pub dir_growth: Vec<DirGrowthRecord>,
    pub dir_snapshots: Vec<TimestampedDirSnapshot>,
    pub process_writes: Vec<ProcessWriteSample>,
    pub top_writers: Vec<ProcessWriteSummary>,
    pub disk_snapshots: Vec<DiskSnapshotSummary>,
    pub flight_sessions: Vec<AgentFlightSessionRecord>,
    pub audit_logs: Vec<AuditRecord>,
    pub agent_tree: Option<AgentTreeSnapshot>,
    pub bandwidth: Option<ProcessBandwidthSnapshot>,
    pub network_rollups: Vec<NetworkFlowRollupRecord>,
}

/// Entity type of a node in [`CausalForensicsGraph`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalNodeKind {
    Process,
    Directory,
    RemoteHost,
    AgentSession,
    DiskVolume,
    AuditAction,
}

/// Vertex in the causal disk & bandwidth forensics graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalNode {
    /// Deterministic node identifier (e.g. `"proc:cargo"`, `"dir:/home/u/.cargo/registry"`).
    pub id: String,
    /// Node category.
    pub kind: CausalNodeKind,
    /// Human-readable display label.
    pub label: String,
    /// Optional secondary detail (e.g. category, branch, or protocol).
    pub subtitle: Option<String>,
    /// Attributed disk growth or write volume in bytes.
    pub bytes_impact: u64,
    /// Observed throughput rate (disk write or network RX/TX bytes/sec).
    pub rate_bytes_per_sec: u64,
    /// Associated PID if applicable.
    pub pid: Option<u32>,
    /// Associated filesystem path if applicable.
    pub path: Option<PathBuf>,
    /// Most relevant event timestamp if known.
    pub timestamp: Option<DateTime<Utc>>,
}

/// Causal relationship category between two [`CausalNode`] vertices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalEdgeKind {
    WroteTo,
    DownloadedFrom,
    SpawnedBy,
    MutatedDuringFlight,
    CleanedBy,
    GrewVolume,
}

/// Directed causal edge connecting source/cause to target/effect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalEdge {
    pub from_id: String,
    pub to_id: String,
    pub kind: CausalEdgeKind,
    pub weight_bytes: u64,
    /// Correlation confidence in `[0.0, 1.0]`.
    pub confidence: f64,
    pub label: String,
}

/// Quick remediation action descriptor surfaced alongside causal spikes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ForensicsRemediationAction {
    /// Clean or prune a rapidly growing cache / temp / dev directory.
    CleanCachePath {
        path: PathBuf,
        estimated_bytes: u64,
        label: String,
    },
    /// Reap an orphaned, zombie, or runaway MCP server / agent helper.
    ReapOrphanMcp {
        pid: u32,
        harness_id: String,
        label: String,
    },
    /// Prune or inspect a multi-agent Git worktree exhibiting heavy footprint/growth.
    PruneWorktree {
        worktree_path: PathBuf,
        branch: Option<String>,
        label: String,
    },
}

/// Correlated temporal spike attribution with human-readable explanation and quick remediations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CausalSpikeAttribution {
    /// Deterministic spike identifier.
    pub spike_id: String,
    /// Start of the 15-minute temporal bucket.
    pub bucket_start: DateTime<Utc>,
    /// End of the 15-minute temporal bucket.
    pub bucket_end: DateTime<Utc>,
    /// Net positive disk growth or write volume observed in this spike.
    pub spike_bytes: u64,
    /// Correlated network download throughput observed (bytes/sec), if any.
    pub network_rx_bytes_per_sec: u64,
    /// Primary cause node ID in [`CausalForensicsGraph::nodes`], if attributed.
    pub primary_cause_node_id: Option<String>,
    /// Target directory/volume node ID in [`CausalForensicsGraph::nodes`], if attributed.
    pub target_node_id: Option<String>,
    /// Plain-English causal explanation combining process, directory, network, and flight context.
    pub explanation: String,
    /// Correlation confidence in `[0.0, 1.0]`.
    pub confidence: f64,
    /// Quick remediation descriptors suitable for 1-click UI actions.
    pub remediations: Vec<ForensicsRemediationAction>,
}

/// Complete Causal Disk & Bandwidth Forensics Graph returned to `broomie-core` / UI.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CausalForensicsGraph {
    /// UTC timestamp when the graph was built.
    pub generated_at: DateTime<Utc>,
    /// Lookback window in hours.
    pub window_hours: i64,
    /// Graph vertices (processes, directories, remote hosts, flight sessions, volumes, audits).
    pub nodes: Vec<CausalNode>,
    /// Directed causal attribution edges.
    pub edges: Vec<CausalEdge>,
    /// Ranked temporal disk/bandwidth spikes with human-readable explanations and remediations.
    pub spikes: Vec<CausalSpikeAttribution>,
    /// Total attributed disk growth/write bytes across spikes.
    pub total_attributed_growth_bytes: u64,
}

/// Queries `storage` (if provided) and correlates live `agent_tree` and `bandwidth`
/// into a [`CausalForensicsGraph`] over the trailing `window_hours`.
pub fn build_causal_forensics_graph(
    storage: Option<&StorageDb>,
    agent_tree: Option<&AgentTreeSnapshot>,
    bandwidth: Option<&ProcessBandwidthSnapshot>,
    window_hours: i64,
) -> Result<CausalForensicsGraph, MonitorError> {
    let clamped_hours = window_hours.clamp(1, 24 * 30);
    let now = Utc::now();
    let since = now - Duration::hours(clamped_hours);

    let mut input = CausalForensicsInput {
        now,
        window_hours: clamped_hours,
        agent_tree: agent_tree.cloned(),
        bandwidth: bandwidth.cloned(),
        ..Default::default()
    };

    if let Some(db) = storage {
        input.dir_growth = db.query_dir_growth(since)?;
        input.top_writers = db.query_top_writers_since(since, 64)?;
        input.disk_snapshots = db.list_disk_snapshots(None, 64)?;
        input.flight_sessions = db.list_agent_flight_sessions(64)?;
        input.audit_logs = db.list_audit_logs(128)?;
        input.network_rollups = db.query_network_flow_rollups(
            since.timestamp_millis(),
            now.timestamp_millis(),
            None,
            None,
            4096,
        )?;

        if let Some(db_path) = db.db_path() {
            let (dir_snaps, proc_writes) = read_raw_temporal_rows_readonly(db_path, since);
            input.dir_snapshots = dir_snaps;
            input.process_writes = proc_writes;
        }
    }

    Ok(build_causal_forensics_graph_from_input(&input))
}

fn read_raw_temporal_rows_readonly(
    db_path: &Path,
    since: DateTime<Utc>,
) -> (Vec<TimestampedDirSnapshot>, Vec<ProcessWriteSample>) {
    let Ok(conn) = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return (Vec::new(), Vec::new());
    };
    if conn
        .busy_timeout(std::time::Duration::from_millis(250))
        .is_err()
        || conn.pragma_update(None, "query_only", "ON").is_err()
    {
        return (Vec::new(), Vec::new());
    }

    let since_ms = since.timestamp_millis();
    let mut dir_snaps = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT captured_at_ms, dir_path, category, size_bytes, file_count
         FROM dir_snapshots
         WHERE captured_at_ms >= ?1
         ORDER BY captured_at_ms ASC, id ASC
         LIMIT 4096",
    ) && let Ok(rows) = stmt.query_map(params![since_ms], |row| {
        let ts_ms: i64 = row.get(0)?;
        let dir_path: String = row.get(1)?;
        let category: String = row.get(2)?;
        let size_i64: i64 = row.get(3)?;
        let count_i64: i64 = row.get(4)?;
        Ok(TimestampedDirSnapshot {
            captured_at: DateTime::from_timestamp_millis(ts_ms).unwrap_or(DateTime::UNIX_EPOCH),
            dir_path,
            category,
            size_bytes: u64::try_from(size_i64).unwrap_or(0),
            file_count: u64::try_from(count_i64).unwrap_or(0),
        })
    }) {
        dir_snaps.extend(rows.flatten());
    }

    let mut proc_writes = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT captured_at_ms, pid, process_name, app_group, bytes_written_delta, rate_bytes_per_sec
         FROM process_write_samples
         WHERE captured_at_ms >= ?1
         ORDER BY captured_at_ms ASC, id ASC
         LIMIT 4096",
    ) && let Ok(rows) = stmt.query_map(params![since_ms], |row| {
        let ts_ms: i64 = row.get(0)?;
        let pid_i64: i64 = row.get(1)?;
        let process_name: String = row.get(2)?;
        let app_group: String = row.get(3)?;
        let delta_i64: i64 = row.get(4)?;
        let rate: f64 = row.get(5)?;
        Ok(ProcessWriteSample {
            captured_at: DateTime::from_timestamp_millis(ts_ms).unwrap_or(DateTime::UNIX_EPOCH),
            pid: u32::try_from(pid_i64).unwrap_or(0),
            process_name,
            app_group,
            bytes_written_delta: u64::try_from(delta_i64).unwrap_or(0),
            rate_bytes_per_sec: rate,
        })
    }) {
        proc_writes.extend(rows.flatten());
    }

    (dir_snaps, proc_writes)
}

#[derive(Default)]
struct BucketAccumulator {
    dir_deltas: HashMap<String, (String, u64)>, // dir_path -> (category, delta_bytes)
    proc_writes: HashMap<String, (u32, String, u64, f64)>, // app_group -> (pid, proc_name, bytes, peak_rate)
    volume_deltas: HashMap<String, u64>,                   // root_path -> delta_bytes
    audit_reclaimed: HashMap<String, u64>,                 // path -> bytes
    net_rx_bytes: u64,
    net_tx_bytes: u64,
    net_procs: HashMap<String, (u32, String, u64, u64)>, // group -> (pid, proc_name, rx, tx)
}

/// Pure, deterministic Causal Forensics correlation engine operating on [`CausalForensicsInput`].
pub fn build_causal_forensics_graph_from_input(
    input: &CausalForensicsInput,
) -> CausalForensicsGraph {
    let window_hours = input.window_hours.max(1);
    let since = input.now - Duration::hours(window_hours);
    let since_ms = since.timestamp_millis();

    let mut nodes: HashMap<String, CausalNode> = HashMap::new();
    let mut edges: Vec<CausalEdge> = Vec::new();
    let mut edge_keys: HashSet<(String, String, CausalEdgeKind)> = HashSet::new();
    let mut buckets: BTreeMap<i64, BucketAccumulator> = BTreeMap::new();

    // 1. Bucket directory growth deltas from raw `dir_snapshots` if available, else `dir_growth`.
    let mut dirs_from_snapshots: HashSet<&str> = HashSet::new();
    if !input.dir_snapshots.is_empty() {
        let mut by_dir: HashMap<&str, Vec<&TimestampedDirSnapshot>> = HashMap::new();
        for snap in &input.dir_snapshots {
            by_dir.entry(snap.dir_path.as_str()).or_default().push(snap);
        }
        for (dir_path, mut series) in by_dir {
            series.sort_by_key(|s| s.captured_at);
            for pair in series.windows(2) {
                let prev = pair[0];
                let curr = pair[1];
                if curr.captured_at < since {
                    continue;
                }
                let delta = curr.size_bytes.saturating_sub(prev.size_bytes);
                if delta > 0 {
                    dirs_from_snapshots.insert(dir_path);
                    let b_key = bucket_start_secs(curr.captured_at);
                    let entry = buckets
                        .entry(b_key)
                        .or_default()
                        .dir_deltas
                        .entry(dir_path.to_string())
                        .or_insert_with(|| (curr.category.clone(), 0));
                    entry.1 = entry.1.saturating_add(delta);

                    let dir_id = format!("dir:{dir_path}");
                    upsert_node(
                        &mut nodes,
                        CausalNode {
                            id: dir_id,
                            kind: CausalNodeKind::Directory,
                            label: short_path_label(dir_path),
                            subtitle: Some(curr.category.clone()),
                            bytes_impact: delta,
                            rate_bytes_per_sec: 0,
                            pid: None,
                            path: Some(PathBuf::from(dir_path)),
                            timestamp: Some(curr.captured_at),
                        },
                    );
                }
            }
        }
    }

    for g in &input.dir_growth {
        if g.delta_bytes > 0 && !dirs_from_snapshots.contains(g.dir_path.as_str()) {
            let b_key = bucket_start_secs(g.current_at);
            let bucket = buckets.entry(b_key).or_default();
            let entry = bucket
                .dir_deltas
                .entry(g.dir_path.clone())
                .or_insert_with(|| (g.category.clone(), 0));
            if entry.1 == 0 {
                entry.1 = g.delta_bytes as u64;
            }
            let dir_id = format!("dir:{}", g.dir_path);
            upsert_node(
                &mut nodes,
                CausalNode {
                    id: dir_id,
                    kind: CausalNodeKind::Directory,
                    label: short_path_label(&g.dir_path),
                    subtitle: Some(g.category.clone()),
                    bytes_impact: g.delta_bytes as u64,
                    rate_bytes_per_sec: 0,
                    pid: None,
                    path: Some(PathBuf::from(&g.dir_path)),
                    timestamp: Some(g.current_at),
                },
            );
        }
    }

    // 2. Bucket `process_write_samples` or fallback `top_writers`.
    for w in &input.process_writes {
        if w.captured_at < since || w.bytes_written_delta == 0 {
            continue;
        }
        let b_key = bucket_start_secs(w.captured_at);
        let group_key = if w.app_group.trim().is_empty() {
            w.process_name.clone()
        } else {
            w.app_group.clone()
        };
        let acc = buckets
            .entry(b_key)
            .or_default()
            .proc_writes
            .entry(group_key.clone())
            .or_insert_with(|| (w.pid, w.process_name.clone(), 0, 0.0));
        acc.2 = acc.2.saturating_add(w.bytes_written_delta);
        acc.3 = acc.3.max(w.rate_bytes_per_sec);

        let proc_id = format!("proc:{}", group_key.to_ascii_lowercase());
        upsert_node(
            &mut nodes,
            CausalNode {
                id: proc_id,
                kind: CausalNodeKind::Process,
                label: w.process_name.clone(),
                subtitle: Some(group_key),
                bytes_impact: w.bytes_written_delta,
                rate_bytes_per_sec: w.rate_bytes_per_sec.max(0.0) as u64,
                pid: Some(w.pid),
                path: None,
                timestamp: Some(w.captured_at),
            },
        );
    }

    if input.process_writes.is_empty() {
        let fallback_bucket = bucket_start_secs(input.now);
        for tw in &input.top_writers {
            if tw.total_written_bytes == 0 {
                continue;
            }
            let group_key = if tw.app_group.trim().is_empty() {
                tw.process_name.clone()
            } else {
                tw.app_group.clone()
            };
            buckets
                .entry(fallback_bucket)
                .or_default()
                .proc_writes
                .entry(group_key.clone())
                .or_insert_with(|| {
                    (
                        0,
                        tw.process_name.clone(),
                        tw.total_written_bytes,
                        tw.peak_rate_bytes_per_sec,
                    )
                });
            let proc_id = format!("proc:{}", group_key.to_ascii_lowercase());
            upsert_node(
                &mut nodes,
                CausalNode {
                    id: proc_id,
                    kind: CausalNodeKind::Process,
                    label: tw.process_name.clone(),
                    subtitle: Some(group_key),
                    bytes_impact: tw.total_written_bytes,
                    rate_bytes_per_sec: tw.peak_rate_bytes_per_sec.max(0.0) as u64,
                    pid: None,
                    path: None,
                    timestamp: Some(input.now),
                },
            );
        }
    }

    // 3. Bucket `disk_snapshots` growth across root paths.
    {
        let mut by_root: HashMap<&str, Vec<&DiskSnapshotSummary>> = HashMap::new();
        for ds in &input.disk_snapshots {
            by_root.entry(ds.root_path.as_str()).or_default().push(ds);
        }
        for (root, mut list) in by_root {
            list.sort_by_key(|d| d.captured_at_ms);
            for pair in list.windows(2) {
                if pair[1].captured_at_ms < since_ms {
                    continue;
                }
                let delta = pair[1].total_bytes.saturating_sub(pair[0].total_bytes);
                if delta > 0 {
                    let ts = DateTime::from_timestamp_millis(pair[1].captured_at_ms)
                        .unwrap_or(input.now);
                    let b_key = bucket_start_secs(ts);
                    let entry = buckets
                        .entry(b_key)
                        .or_default()
                        .volume_deltas
                        .entry(root.to_string())
                        .or_insert(0);
                    *entry = entry.saturating_add(delta);

                    upsert_node(
                        &mut nodes,
                        CausalNode {
                            id: format!("vol:{root}"),
                            kind: CausalNodeKind::DiskVolume,
                            label: short_path_label(root),
                            subtitle: Some("Disk Snapshot Volume".to_string()),
                            bytes_impact: delta,
                            rate_bytes_per_sec: 0,
                            pid: None,
                            path: Some(PathBuf::from(root)),
                            timestamp: Some(ts),
                        },
                    );
                }
            }
        }
    }

    // 4. Register `agent_flight_sessions` and link to `cwd` / volumes.
    for flight in &input.flight_sessions {
        let flight_id = format!("flight:{}", flight.session_id);
        let cwd_path = flight.cwd.as_deref().map(PathBuf::from);
        upsert_node(
            &mut nodes,
            CausalNode {
                id: flight_id.clone(),
                kind: CausalNodeKind::AgentSession,
                label: format!("{} (PID {})", flight.harness_id, flight.pid),
                subtitle: Some(format!(
                    "{} · {} tok · ${:.2}",
                    flight.status, flight.total_tokens, flight.estimated_usd
                )),
                bytes_impact: flight.disk_written_bytes,
                rate_bytes_per_sec: 0,
                pid: Some(flight.pid),
                path: cwd_path.clone(),
                timestamp: Some(flight.started_at),
            },
        );
        if let Some(ref cwd) = flight.cwd {
            let dir_id = format!("dir:{cwd}");
            upsert_node(
                &mut nodes,
                CausalNode {
                    id: dir_id.clone(),
                    kind: CausalNodeKind::Directory,
                    label: short_path_label(cwd),
                    subtitle: Some("Agent Flight Workspace".to_string()),
                    bytes_impact: flight.disk_written_bytes,
                    rate_bytes_per_sec: 0,
                    pid: None,
                    path: Some(PathBuf::from(cwd)),
                    timestamp: Some(flight.started_at),
                },
            );
            push_edge(
                &mut edges,
                &mut edge_keys,
                CausalEdge {
                    from_id: flight_id,
                    to_id: dir_id,
                    kind: CausalEdgeKind::MutatedDuringFlight,
                    weight_bytes: flight.disk_written_bytes,
                    confidence: 0.92,
                    label: format!("{} files mutated", flight.files_mutated),
                },
            );
        }
    }

    // 5. Register `audit_logs` clean/reclaim events.
    for audit in &input.audit_logs {
        if audit.timestamp < since || audit.size_bytes == 0 {
            continue;
        }
        let b_key = bucket_start_secs(audit.timestamp);
        let entry = buckets
            .entry(b_key)
            .or_default()
            .audit_reclaimed
            .entry(audit.path.clone())
            .or_insert(0);
        *entry = entry.saturating_add(audit.size_bytes);

        let audit_id = format!("audit:{}", audit.session_id);
        upsert_node(
            &mut nodes,
            CausalNode {
                id: audit_id.clone(),
                kind: CausalNodeKind::AuditAction,
                label: format!("Clean ({})", audit.cleaner_id),
                subtitle: Some(audit.outcome.clone()),
                bytes_impact: audit.size_bytes,
                rate_bytes_per_sec: 0,
                pid: None,
                path: Some(PathBuf::from(&audit.path)),
                timestamp: Some(audit.timestamp),
            },
        );
        if let Some(dir_node_id) = find_matching_dir_node_id(&nodes, &audit.path) {
            push_edge(
                &mut edges,
                &mut edge_keys,
                CausalEdge {
                    from_id: audit_id,
                    to_id: dir_node_id,
                    kind: CausalEdgeKind::CleanedBy,
                    weight_bytes: audit.size_bytes,
                    confidence: 0.95,
                    label: format!("{} ({})", audit.outcome, format_bytes(audit.size_bytes)),
                },
            );
        }
    }

    // 6. Correlate live `ProcessBandwidthSnapshot` (network RX/TX -> process -> remote hosts).
    let mut proc_rx_by_name: HashMap<String, (u64, Vec<String>)> = HashMap::new();
    let mut total_rx_bps = 0_u64;
    if let Some(bw) = &input.bandwidth {
        total_rx_bps = bw.total_rx_bytes_per_sec;
        for proc_bw in &bw.processes {
            let key = proc_bw.process_name.to_ascii_lowercase();
            let proc_id = format!("proc:{key}");
            upsert_node(
                &mut nodes,
                CausalNode {
                    id: proc_id.clone(),
                    kind: CausalNodeKind::Process,
                    label: proc_bw.process_name.clone(),
                    subtitle: Some(format!("{} active sockets", proc_bw.active_sockets)),
                    bytes_impact: proc_bw
                        .rx_bytes_total
                        .saturating_add(proc_bw.tx_bytes_total),
                    rate_bytes_per_sec: proc_bw
                        .rx_bytes_per_sec
                        .saturating_add(proc_bw.tx_bytes_per_sec),
                    pid: Some(proc_bw.pid),
                    path: None,
                    timestamp: Some(bw.captured_at),
                },
            );

            let mut host_labels = Vec::new();
            for host in proc_bw.top_hosts.iter().take(3) {
                let host_id = format!("host:{}", host.remote_host);
                host_labels.push(host.remote_host.clone());
                upsert_node(
                    &mut nodes,
                    CausalNode {
                        id: host_id.clone(),
                        kind: CausalNodeKind::RemoteHost,
                        label: host.remote_host.clone(),
                        subtitle: host.remote_port.map(|p| format!("port {p}")),
                        bytes_impact: host.rx_bytes.saturating_add(host.tx_bytes),
                        rate_bytes_per_sec: host
                            .rx_bytes_per_sec
                            .saturating_add(host.tx_bytes_per_sec),
                        pid: None,
                        path: None,
                        timestamp: Some(bw.captured_at),
                    },
                );
                push_edge(
                    &mut edges,
                    &mut edge_keys,
                    CausalEdge {
                        from_id: host_id,
                        to_id: proc_id.clone(),
                        kind: CausalEdgeKind::DownloadedFrom,
                        weight_bytes: host.rx_bytes,
                        confidence: 0.9,
                        label: format!("{}/s RX", format_bytes(host.rx_bytes_per_sec)),
                    },
                );
            }

            let entry = proc_rx_by_name.entry(key).or_insert((0, Vec::new()));
            entry.0 = entry.0.saturating_add(proc_bw.rx_bytes_per_sec);
            entry.1.extend(host_labels);
        }
    }

    // 6b. Correlate persisted `network_flow_rollups` into temporal buckets, nodes & edges.
    for nr in &input.network_rollups {
        if nr.bucket_start_ms < since_ms || (nr.rx_bytes == 0 && nr.tx_bytes == 0) {
            continue;
        }
        let ts = DateTime::from_timestamp_millis(nr.bucket_start_ms).unwrap_or(input.now);
        let b_key = bucket_start_secs(ts);
        let b_acc = buckets.entry(b_key).or_default();
        b_acc.net_rx_bytes = b_acc.net_rx_bytes.saturating_add(nr.rx_bytes);
        b_acc.net_tx_bytes = b_acc.net_tx_bytes.saturating_add(nr.tx_bytes);

        let group_key = if nr.app_group.trim().is_empty() {
            nr.process_name.clone()
        } else {
            nr.app_group.clone()
        };
        let np = b_acc
            .net_procs
            .entry(group_key.clone())
            .or_insert_with(|| (nr.pid, nr.process_name.clone(), 0, 0));
        np.2 = np.2.saturating_add(nr.rx_bytes);
        np.3 = np.3.saturating_add(nr.tx_bytes);

        let proc_id = format!("proc:{}", group_key.to_ascii_lowercase());
        let rate_bps = nr
            .rx_bytes
            .saturating_add(nr.tx_bytes)
            .checked_div(u64::from(nr.bucket_secs.max(1)))
            .unwrap_or(0);
        upsert_node(
            &mut nodes,
            CausalNode {
                id: proc_id.clone(),
                kind: CausalNodeKind::Process,
                label: nr.process_name.clone(),
                subtitle: Some(group_key),
                bytes_impact: nr.rx_bytes.saturating_add(nr.tx_bytes),
                rate_bytes_per_sec: rate_bps,
                pid: (nr.pid > 0).then_some(nr.pid),
                path: None,
                timestamp: Some(ts),
            },
        );

        let host_ip = nr.remote_ip.trim();
        if !host_ip.is_empty() {
            let host_id = format!("host:{host_ip}");
            let mut sub_parts = Vec::new();
            if let Some(ref svc) = nr.service_name {
                sub_parts.push(svc.clone());
            } else if nr.remote_port > 0 {
                sub_parts.push(format!("port {}", nr.remote_port));
            }
            if let Some(ref cc) = nr.country_code {
                sub_parts.push(cc.clone());
            }
            if let Some(ref org) = nr.asn_org {
                sub_parts.push(org.clone());
            }
            upsert_node(
                &mut nodes,
                CausalNode {
                    id: host_id.clone(),
                    kind: CausalNodeKind::RemoteHost,
                    label: host_ip.to_string(),
                    subtitle: (!sub_parts.is_empty()).then(|| sub_parts.join(" · ")),
                    bytes_impact: nr.rx_bytes.saturating_add(nr.tx_bytes),
                    rate_bytes_per_sec: rate_bps,
                    pid: None,
                    path: None,
                    timestamp: Some(ts),
                },
            );
            push_edge(
                &mut edges,
                &mut edge_keys,
                CausalEdge {
                    from_id: host_id,
                    to_id: proc_id,
                    kind: CausalEdgeKind::DownloadedFrom,
                    weight_bytes: nr.rx_bytes.max(nr.tx_bytes),
                    confidence: 0.90,
                    label: format!("{} RX", format_bytes(nr.rx_bytes)),
                },
            );
        }
    }

    // 7. Collect live AgentTreeSnapshot anomalies (orphan MCPs + git worktrees).
    let mut orphan_mcps: Vec<(u32, String, u64)> = Vec::new();
    let mut worktrees: Vec<(PathBuf, Option<String>, u64, String)> = Vec::new();
    if let Some(tree) = &input.agent_tree {
        collect_agent_tree_forensics(
            tree,
            &mut nodes,
            &mut edges,
            &mut edge_keys,
            &mut orphan_mcps,
            &mut worktrees,
        );
    }

    // 8. Correlate temporal buckets into spikes + Process -> Directory / Volume edges.
    let mut spikes = Vec::new();
    let mut total_attributed_growth_bytes = 0_u64;

    let mut attached_live_remediation = false;
    for (b_start_secs, acc) in &buckets {
        let dir_sum: u64 = acc.dir_deltas.values().map(|(_, b)| *b).sum();
        let proc_sum: u64 = acc.proc_writes.values().map(|(_, _, b, _)| *b).sum();
        let vol_sum: u64 = acc.volume_deltas.values().sum();
        let net_sum: u64 = acc.net_rx_bytes.saturating_add(acc.net_tx_bytes);
        let spike_bytes = dir_sum.max(proc_sum).max(vol_sum).max(net_sum);
        if spike_bytes == 0 {
            continue;
        }

        // Correlate writers to growing directories in the same bucket.
        let mut best_pair: Option<(String, String, u64, f64, String)> = None;
        for (app_group, (pid, proc_name, written_bytes, peak_rate)) in &acc.proc_writes {
            let proc_id = format!("proc:{}", app_group.to_ascii_lowercase());
            nodes.entry(proc_id.clone()).or_insert_with(|| CausalNode {
                id: proc_id.clone(),
                kind: CausalNodeKind::Process,
                label: proc_name.clone(),
                subtitle: Some(app_group.clone()),
                bytes_impact: *written_bytes,
                rate_bytes_per_sec: peak_rate.max(0.0) as u64,
                pid: if *pid > 0 { Some(*pid) } else { None },
                path: None,
                timestamp: DateTime::from_timestamp(*b_start_secs, 0),
            });

            for (dir_path, (category, dir_delta)) in &acc.dir_deltas {
                let dir_id = format!("dir:{dir_path}");
                nodes.entry(dir_id.clone()).or_insert_with(|| CausalNode {
                    id: dir_id.clone(),
                    kind: CausalNodeKind::Directory,
                    label: short_path_label(dir_path),
                    subtitle: Some(category.clone()),
                    bytes_impact: *dir_delta,
                    rate_bytes_per_sec: 0,
                    pid: None,
                    path: Some(PathBuf::from(dir_path)),
                    timestamp: DateTime::from_timestamp(*b_start_secs, 0),
                });

                let confidence = process_dir_affinity(app_group, proc_name, dir_path, category);
                let weight = (*written_bytes).min(*dir_delta).max((*dir_delta) / 2);
                push_edge(
                    &mut edges,
                    &mut edge_keys,
                    CausalEdge {
                        from_id: proc_id.clone(),
                        to_id: dir_id.clone(),
                        kind: CausalEdgeKind::WroteTo,
                        weight_bytes: weight,
                        confidence,
                        label: format!("+{}", format_bytes(weight)),
                    },
                );

                let score = (weight as f64) * confidence;
                if best_pair
                    .as_ref()
                    .is_none_or(|(_, _, best_w, best_c, _)| score > (*best_w as f64) * (*best_c))
                {
                    best_pair = Some((
                        proc_id.clone(),
                        dir_id.clone(),
                        weight,
                        confidence,
                        format!("{proc_name} ({app_group}) -> {dir_path}"),
                    ));
                }
            }

            for (vol_root, vol_delta) in &acc.volume_deltas {
                let vol_id = format!("vol:{vol_root}");
                let weight = (*written_bytes).min(*vol_delta);
                push_edge(
                    &mut edges,
                    &mut edge_keys,
                    CausalEdge {
                        from_id: proc_id.clone(),
                        to_id: vol_id.clone(),
                        kind: CausalEdgeKind::GrewVolume,
                        weight_bytes: weight,
                        confidence: 0.65,
                        label: format!("+{}", format_bytes(*vol_delta)),
                    },
                );
            }
        }

        // Emit spike attribution for significant spikes or any bucket with clear growth/writes.
        let bucket_start = DateTime::from_timestamp(*b_start_secs, 0).unwrap_or(input.now);
        let bucket_end = bucket_start + Duration::seconds(BUCKET_SECS);
        let is_near_now = (input.now - bucket_end).abs() <= Duration::minutes(45);
        let rollup_rx_bps = if acc.net_rx_bytes > 0 {
            (acc.net_rx_bytes / (BUCKET_SECS as u64)).max(1)
        } else {
            0
        };
        let correlated_rx_bps = if rollup_rx_bps > 0 {
            rollup_rx_bps
        } else if is_near_now {
            best_pair
                .as_ref()
                .and_then(|(pid_key, _, _, _, _)| {
                    let k = pid_key.strip_prefix("proc:").unwrap_or(pid_key.as_str());
                    proc_rx_by_name.get(k).map(|(rx, _)| *rx)
                })
                .unwrap_or(total_rx_bps)
        } else {
            0
        };

        let mut remediations = Vec::new();
        // Attach CleanCachePath for top growing directory in this bucket.
        if let Some((top_dir, (cat, dir_bytes))) =
            acc.dir_deltas.iter().max_by_key(|(_, (_, b))| *b)
            && is_cleanable_category_or_path(cat, top_dir)
        {
            remediations.push(ForensicsRemediationAction::CleanCachePath {
                path: PathBuf::from(top_dir),
                estimated_bytes: *dir_bytes,
                label: format!(
                    "Clean {} ({})",
                    short_path_label(top_dir),
                    format_bytes(*dir_bytes)
                ),
            });
        }
        // Attach ReapOrphanMcp if orphan MCP servers exist (only for live/near-now buckets).
        if is_near_now && let Some((mcp_pid, harness_id, rss)) = orphan_mcps.first() {
            attached_live_remediation = true;
            remediations.push(ForensicsRemediationAction::ReapOrphanMcp {
                pid: *mcp_pid,
                harness_id: harness_id.clone(),
                label: format!(
                    "Reap orphan MCP PID {mcp_pid} ({harness_id}, {} RSS)",
                    format_bytes(*rss)
                ),
            });
        }
        // Attach PruneWorktree if a linked Git worktree is active under an agent (only for live/near-now buckets).
        if is_near_now && let Some((wt_path, branch, _, harness_id)) = worktrees.first() {
            attached_live_remediation = true;
            remediations.push(ForensicsRemediationAction::PruneWorktree {
                worktree_path: wt_path.clone(),
                branch: branch.clone(),
                label: format!(
                    "Prune {harness_id} worktree {}",
                    short_path_label(&wt_path.to_string_lossy())
                ),
            });
        }

        if spike_bytes >= DEFAULT_SPIKE_MIN_BYTES
            || !acc.dir_deltas.is_empty()
            || !acc.proc_writes.is_empty()
            || acc.net_rx_bytes >= DEFAULT_SPIKE_MIN_BYTES
        {
            total_attributed_growth_bytes =
                total_attributed_growth_bytes.saturating_add(spike_bytes);
            let (cause_id, target_id, confidence, explanation) = build_spike_explanation(
                bucket_start,
                bucket_end,
                spike_bytes,
                correlated_rx_bps,
                acc,
                best_pair.as_ref(),
                &input.flight_sessions,
            );

            spikes.push(CausalSpikeAttribution {
                spike_id: format!("spike:{}", b_start_secs),
                bucket_start,
                bucket_end,
                spike_bytes,
                network_rx_bytes_per_sec: correlated_rx_bps,
                primary_cause_node_id: cause_id,
                target_node_id: target_id,
                explanation,
                confidence,
                remediations,
            });
        }
    }

    // If no near-now bucket attached live orphan-MCP / worktree remediations, surface a standalone live anomaly spike.
    if !attached_live_remediation && (!orphan_mcps.is_empty() || !worktrees.is_empty()) {
        let mut remediations = Vec::new();
        let mut summary_parts = Vec::new();
        let mut impact = 0_u64;
        if let Some((pid, harness_id, rss)) = orphan_mcps.first() {
            impact = impact.saturating_add(*rss);
            summary_parts.push(format!(
                "Orphaned MCP server PID {pid} ({harness_id}) holding {} RSS",
                format_bytes(*rss)
            ));
            remediations.push(ForensicsRemediationAction::ReapOrphanMcp {
                pid: *pid,
                harness_id: harness_id.clone(),
                label: format!("Reap orphan MCP PID {pid}"),
            });
        }
        if let Some((wt_path, branch, rss, harness_id)) = worktrees.first() {
            impact = impact.saturating_add(*rss);
            summary_parts.push(format!(
                "Agent {harness_id} running in linked worktree {}",
                wt_path.display()
            ));
            remediations.push(ForensicsRemediationAction::PruneWorktree {
                worktree_path: wt_path.clone(),
                branch: branch.clone(),
                label: format!(
                    "Prune worktree {}",
                    short_path_label(&wt_path.to_string_lossy())
                ),
            });
        }
        spikes.push(CausalSpikeAttribution {
            spike_id: format!("spike:{}", input.now.timestamp()),
            bucket_start: input.now - Duration::seconds(BUCKET_SECS),
            bucket_end: input.now,
            spike_bytes: impact,
            network_rx_bytes_per_sec: total_rx_bps,
            primary_cause_node_id: None,
            target_node_id: None,
            explanation: summary_parts.join("; "),
            confidence: 0.80,
            remediations,
        });
    }

    let mut node_list: Vec<CausalNode> = nodes.into_values().collect();
    node_list.sort_by(|a, b| {
        b.bytes_impact
            .cmp(&a.bytes_impact)
            .then_with(|| b.rate_bytes_per_sec.cmp(&a.rate_bytes_per_sec))
            .then_with(|| a.id.cmp(&b.id))
    });
    node_list.truncate(MAX_FORENSICS_NODES);
    let kept_node_ids: HashSet<&str> = node_list.iter().map(|n| n.id.as_str()).collect();

    edges.retain(|e| {
        kept_node_ids.contains(e.from_id.as_str()) && kept_node_ids.contains(e.to_id.as_str())
    });
    edges.sort_by(|a, b| {
        b.weight_bytes
            .cmp(&a.weight_bytes)
            .then_with(|| b.confidence.total_cmp(&a.confidence))
            .then_with(|| a.from_id.cmp(&b.from_id))
    });
    edges.truncate(MAX_FORENSICS_EDGES);

    spikes.sort_by(|a, b| {
        b.spike_bytes
            .cmp(&a.spike_bytes)
            .then_with(|| b.bucket_start.cmp(&a.bucket_start))
    });
    spikes.truncate(MAX_FORENSICS_SPIKES);
    for spike in &mut spikes {
        if spike
            .primary_cause_node_id
            .as_deref()
            .is_some_and(|id| !kept_node_ids.contains(id))
        {
            spike.primary_cause_node_id = None;
        }
        if spike
            .target_node_id
            .as_deref()
            .is_some_and(|id| !kept_node_ids.contains(id))
        {
            spike.target_node_id = None;
        }
    }

    CausalForensicsGraph {
        generated_at: input.now,
        window_hours,
        nodes: node_list,
        edges,
        spikes,
        total_attributed_growth_bytes,
    }
}

fn build_spike_explanation(
    bucket_start: DateTime<Utc>,
    bucket_end: DateTime<Utc>,
    spike_bytes: u64,
    rx_bps: u64,
    acc: &BucketAccumulator,
    best_pair: Option<&(String, String, u64, f64, String)>,
    flights: &[AgentFlightSessionRecord],
) -> (Option<String>, Option<String>, f64, String) {
    let time_range = format!(
        "{}–{} UTC",
        bucket_start.format("%H:%M"),
        bucket_end.format("%H:%M")
    );

    let active_flight = flights
        .iter()
        .find(|f| f.started_at <= bucket_end && f.ended_at.unwrap_or(bucket_end) >= bucket_start);

    let top_dir = acc.dir_deltas.iter().max_by_key(|(_, (_, b))| *b);
    let top_proc = acc.proc_writes.iter().max_by_key(|(_, (_, _, b, _))| *b);

    let (cause_id, target_id, confidence, base_desc) =
        if let Some((c_id, t_id, _, conf, _)) = best_pair {
            let proc_key = c_id.strip_prefix("proc:").unwrap_or(c_id.as_str());
            let proc_label = acc
                .proc_writes
                .iter()
                .find(|(grp, _)| grp.eq_ignore_ascii_case(proc_key))
                .map(|(grp, (_, pname, _, _))| format!("{pname} ({grp})"))
                .unwrap_or_else(|| proc_key.to_string());
            let dir_label = t_id.strip_prefix("dir:").unwrap_or(t_id.as_str());
            (
                Some(c_id.clone()),
                Some(t_id.clone()),
                *conf,
                format!(
                    "{proc_label} attributed for +{} growth in {dir_label}",
                    format_bytes(spike_bytes)
                ),
            )
        } else if let Some((dir_path, (cat, bytes))) = top_dir {
            (
                None,
                Some(format!("dir:{dir_path}")),
                0.70,
                format!(
                    "{cat} directory {dir_path} grew by +{}",
                    format_bytes(*bytes)
                ),
            )
        } else if let Some((grp, (_, pname, bytes, _))) = top_proc {
            (
                Some(format!("proc:{}", grp.to_ascii_lowercase())),
                None,
                0.72,
                format!("{pname} ({grp}) wrote {} to disk", format_bytes(*bytes)),
            )
        } else if let Some((grp, (_, pname, rx, tx))) = acc
            .net_procs
            .iter()
            .max_by_key(|(_, (_, _, r, t))| r.saturating_add(*t))
        {
            (
                Some(format!("proc:{}", grp.to_ascii_lowercase())),
                None,
                0.78,
                format!(
                    "{pname} ({grp}) transferred {} RX / {} TX",
                    format_bytes(*rx),
                    format_bytes(*tx)
                ),
            )
        } else {
            (
                None,
                None,
                0.55,
                format!("Volume grew by +{}", format_bytes(spike_bytes)),
            )
        };

    let mut extras = Vec::new();
    if rx_bps > 0 {
        extras.push(format!("downloading at {}/s", format_bytes(rx_bps)));
    }
    if let Some(flight) = active_flight {
        extras.push(format!(
            "during {} flight session (PID {}, {} tok, ${:.2})",
            flight.harness_id, flight.pid, flight.total_tokens, flight.estimated_usd
        ));
    }

    let explanation = if extras.is_empty() {
        format!("[{time_range}] {base_desc}.")
    } else {
        format!("[{time_range}] {base_desc} while {}.", extras.join(" "))
    };

    (cause_id, target_id, confidence, explanation)
}

fn collect_agent_tree_forensics(
    tree: &AgentTreeSnapshot,
    nodes: &mut HashMap<String, CausalNode>,
    edges: &mut Vec<CausalEdge>,
    edge_keys: &mut HashSet<(String, String, CausalEdgeKind)>,
    orphan_mcps: &mut Vec<(u32, String, u64)>,
    worktrees: &mut Vec<(PathBuf, Option<String>, u64, String)>,
) {
    fn walk_node(
        node: &AgentNode,
        parent_id: Option<&str>,
        captured_at: DateTime<Utc>,
        nodes: &mut HashMap<String, CausalNode>,
        edges: &mut Vec<CausalEdge>,
        edge_keys: &mut HashSet<(String, String, CausalEdgeKind)>,
        orphan_mcps: &mut Vec<(u32, String, u64)>,
        worktrees: &mut Vec<(PathBuf, Option<String>, u64, String)>,
    ) {
        let node_id = format!("agent:{}:{}", node.harness_id, node.pid);
        upsert_node(
            nodes,
            CausalNode {
                id: node_id.clone(),
                kind: CausalNodeKind::Process,
                label: format!("{} (PID {})", node.name, node.pid),
                subtitle: Some(format!("{:?} · {:?}", node.role, node.state)),
                bytes_impact: node.memory_bytes,
                rate_bytes_per_sec: 0,
                pid: Some(node.pid),
                path: node.cwd.clone(),
                timestamp: Some(captured_at),
            },
        );
        if let Some(pid_parent) = parent_id {
            push_edge(
                edges,
                edge_keys,
                CausalEdge {
                    from_id: pid_parent.to_string(),
                    to_id: node_id.clone(),
                    kind: CausalEdgeKind::SpawnedBy,
                    weight_bytes: node.memory_bytes,
                    confidence: 0.98,
                    label: format!("{:?}", node.role),
                },
            );
        }
        if node.role == AgentRole::McpServer
            && matches!(
                node.state,
                AgentState::OrphanedHelper | AgentState::TrueZombie | AgentState::Runaway
            )
        {
            orphan_mcps.push((node.pid, node.harness_id.clone(), node.memory_bytes));
        }
        if node.is_git_worktree
            && let Some(ref cwd) = node.cwd
        {
            worktrees.push((
                cwd.clone(),
                node.git_branch.clone(),
                node.memory_bytes,
                node.harness_id.clone(),
            ));
        }
        for child in &node.children {
            walk_node(
                child,
                Some(&node_id),
                captured_at,
                nodes,
                edges,
                edge_keys,
                orphan_mcps,
                worktrees,
            );
        }
    }

    for root in &tree.roots {
        walk_node(
            root,
            None,
            tree.captured_at,
            nodes,
            edges,
            edge_keys,
            orphan_mcps,
            worktrees,
        );
    }
}

fn process_dir_affinity(app_group: &str, proc_name: &str, dir_path: &str, category: &str) -> f64 {
    let app = app_group.to_ascii_lowercase();
    let proc_l = proc_name.to_ascii_lowercase();
    let dir_l = dir_path.replace('\\', "/").to_ascii_lowercase();
    let cat_l = category.to_ascii_lowercase();

    let matches_pair =
        ((app.contains("cargo") || proc_l.contains("cargo") || proc_l.contains("rustc"))
            && (dir_l.contains(".cargo") || dir_l.contains("/target")))
            || ((app.contains("npm") || app.contains("pnpm") || proc_l.contains("node"))
                && (dir_l.contains(".npm")
                    || dir_l.contains("pnpm")
                    || dir_l.contains("node_modules")))
            || ((app.contains("pip") || app.contains("uv") || proc_l.contains("python"))
                && (dir_l.contains("/pip") || dir_l.contains("/uv") || dir_l.contains(".venv")))
            || (app.contains("docker") && (dir_l.contains(".docker") || cat_l == "container"))
            || (app.contains("gradle") && dir_l.contains(".gradle"))
            || ((app.contains("claude") || proc_l.contains("claude")) && dir_l.contains(".claude"))
            || ((app.contains("codex") || proc_l.contains("codex")) && dir_l.contains(".codex"))
            || ((app.contains("cursor") || proc_l.contains("cursor")) && dir_l.contains(".cursor"))
            || ((app.contains("gemini") || proc_l.contains("gemini")) && dir_l.contains(".gemini"))
            || ((app.contains("opencode") || proc_l.contains("opencode"))
                && dir_l.contains("opencode"));

    if matches_pair { 0.94 } else { 0.65 }
}

fn is_cleanable_category_or_path(category: &str, dir_path: &str) -> bool {
    let cat = category.trim().to_ascii_lowercase();
    if matches!(
        cat.as_str(),
        "cache" | "devcache" | "temp" | "logs" | "trash" | "container" | "aiagent"
    ) {
        return true;
    }

    let dir = dir_path.replace('\\', "/").to_ascii_lowercase();
    let segs: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return false;
    }

    if segs.iter().any(|&seg| {
        matches!(
            seg,
            "node_modules"
                | "__pycache__"
                | ".pytest_cache"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".cache"
                | ".trash"
                | "caches"
                | "cache"
        )
    }) {
        return true;
    }

    let has_toolchain_pair = segs.windows(2).any(|w| {
        matches!(
            w,
            [".cargo", "registry" | "git"]
                | [".npm", "_cacache"]
                | [".gradle", "caches"]
                | [".yarn", "cache"]
                | ["library", "caches" | "logs"]
                | ["var", "tmp"]
                | ["private", "tmp"]
                | ["target", "debug" | "release" | "tmp"]
        )
    });
    let has_windows_temp = segs
        .windows(3)
        .any(|w| matches!(w, ["appdata", "local", "temp"]));
    let is_posix_tmp = segs.first().copied() == Some("tmp") && dir.starts_with("/tmp");

    has_toolchain_pair || has_windows_temp || is_posix_tmp
}

fn find_matching_dir_node_id(
    nodes: &HashMap<String, CausalNode>,
    target_path: &str,
) -> Option<String> {
    let norm_target = target_path.replace('\\', "/");
    nodes
        .iter()
        .filter(|(_, n)| n.kind == CausalNodeKind::Directory)
        .filter_map(|(id, n)| {
            let dir_str = n.path.as_ref()?.to_string_lossy().replace('\\', "/");
            if norm_target == dir_str || norm_target.starts_with(&format!("{dir_str}/")) {
                Some((dir_str.len(), id.clone()))
            } else {
                None
            }
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, id)| id)
}

fn bucket_start_secs(ts: DateTime<Utc>) -> i64 {
    ts.timestamp().div_euclid(BUCKET_SECS) * BUCKET_SECS
}

fn upsert_node(nodes: &mut HashMap<String, CausalNode>, candidate: CausalNode) {
    match nodes.get_mut(&candidate.id) {
        Some(existing) => {
            existing.bytes_impact = existing.bytes_impact.saturating_add(candidate.bytes_impact);
            existing.rate_bytes_per_sec = existing
                .rate_bytes_per_sec
                .max(candidate.rate_bytes_per_sec);
            if existing.pid.is_none() {
                existing.pid = candidate.pid;
            }
            if existing.path.is_none() {
                existing.path = candidate.path;
            }
            if let Some(ts) = candidate.timestamp {
                existing.timestamp = Some(existing.timestamp.map_or(ts, |prev| prev.max(ts)));
            }
        }
        None => {
            nodes.insert(candidate.id.clone(), candidate);
        }
    }
}

fn push_edge(
    edges: &mut Vec<CausalEdge>,
    seen: &mut HashSet<(String, String, CausalEdgeKind)>,
    edge: CausalEdge,
) {
    if seen.insert((edge.from_id.clone(), edge.to_id.clone(), edge.kind)) {
        edges.push(edge);
    }
}

fn short_path_label(path: &str) -> String {
    let p = Path::new(path);
    let comps: Vec<String> = p
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if comps.len() <= 3 {
        path.to_string()
    } else {
        format!("…/{}", comps[comps.len() - 2..].join("/"))
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mon11_graph_avoids_byte_inflation_prefix_mangling_and_dangling_ids() {
        let now = Utc::now();
        let t_prev = now - Duration::minutes(10);
        // Include > MAX_FORENSICS_NODES directories + multiple writers like `cargo`, `rustc`, `opencode`.
        let mut dir_snapshots = Vec::new();
        let mut dir_growth = Vec::new();
        for i in 0..80usize {
            let path = format!("/workspace/d{i:02}");
            dir_snapshots.push(TimestampedDirSnapshot {
                dir_path: path.clone(),
                category: "CargoTarget".into(),
                size_bytes: 1_000,
                file_count: 1,
                captured_at: t_prev,
            });
            let delta = ((80 - i) as u64) * 1_000_000;
            dir_snapshots.push(TimestampedDirSnapshot {
                dir_path: path.clone(),
                category: "CargoTarget".into(),
                size_bytes: 1_000 + delta,
                file_count: 2,
                captured_at: now,
            });
            dir_growth.push(DirGrowthRecord {
                dir_path: path,
                category: "CargoTarget".into(),
                baseline_bytes: 1_000,
                current_bytes: 1_000 + delta,
                delta_bytes: delta as i64,
                baseline_at: t_prev,
                current_at: now,
            });
        }

        let input = CausalForensicsInput {
            now,
            window_hours: 24,
            dir_snapshots,
            dir_growth,
            process_writes: vec![
                ProcessWriteSample {
                    captured_at: now,
                    pid: 10,
                    process_name: "cargo".into(),
                    app_group: "cargo".into(),
                    bytes_written_delta: 50_000_000,
                    rate_bytes_per_sec: 100.0,
                },
                ProcessWriteSample {
                    captured_at: now,
                    pid: 11,
                    process_name: "rustc".into(),
                    app_group: "rustc".into(),
                    bytes_written_delta: 40_000_000,
                    rate_bytes_per_sec: 100.0,
                },
                ProcessWriteSample {
                    captured_at: now,
                    pid: 12,
                    process_name: "opencode".into(),
                    app_group: "opencode".into(),
                    bytes_written_delta: 30_000_000,
                    rate_bytes_per_sec: 100.0,
                },
            ],
            ..Default::default()
        };

        let graph = build_causal_forensics_graph_from_input(&input);
        let d00 = graph
            .nodes
            .iter()
            .find(|n| n.id == "dir:/workspace/d00")
            .unwrap_or_else(|| panic!("missing dir:/workspace/d00"));
        assert_eq!(
            d00.bytes_impact, 80_000_000,
            "directory impact must NOT be inflated by dir_growth or proc_writes cross-product"
        );
        let cargo_node = graph
            .nodes
            .iter()
            .find(|n| n.id == "proc:cargo")
            .unwrap_or_else(|| panic!("missing proc:cargo"));
        assert_eq!(cargo_node.bytes_impact, 50_000_000);

        let kept: HashSet<&str> = graph.nodes.iter().map(|n| n.id.as_str()).collect();
        for edge in &graph.edges {
            assert!(kept.contains(edge.from_id.as_str()));
            assert!(kept.contains(edge.to_id.as_str()));
        }
        for spike in &graph.spikes {
            if let Some(ref c) = spike.primary_cause_node_id {
                assert!(kept.contains(c.as_str()));
            }
            if let Some(ref t) = spike.target_node_id {
                assert!(kept.contains(t.as_str()));
            }
            assert!(!spike.explanation.starts_with("argo "));
            assert!(!spike.explanation.contains(" argo "));
            assert!(!spike.explanation.starts_with("ustc "));
            assert!(!spike.explanation.contains(" ustc "));
        }
    }

    #[test]
    fn mon22_avoids_overbroad_cache_substrings_and_stale_live_remediations() {
        assert!(!is_cleanable_category_or_path(
            "source",
            "/home/user/src/cache_engine"
        ));
        assert!(!is_cleanable_category_or_path(
            "docs",
            "/home/user/docs/target_plan"
        ));
        assert!(!is_cleanable_category_or_path(
            "backup",
            "/tmp_backup/archive"
        ));
        assert!(is_cleanable_category_or_path(
            "unknown",
            "/home/user/app/node_modules"
        ));
        assert!(is_cleanable_category_or_path(
            "unknown",
            "/home/user/.cargo/registry"
        ));
        assert!(is_cleanable_category_or_path("Cache", "/var/custom"));

        let now = Utc::now();
        let old_t0 = now - Duration::hours(6);
        let old_t1 = old_t0 + Duration::minutes(5);
        let input = CausalForensicsInput {
            now,
            window_hours: 12,
            dir_snapshots: vec![
                TimestampedDirSnapshot {
                    dir_path: "/home/user/src/cache_engine".into(),
                    category: "source".into(),
                    size_bytes: 1_000,
                    file_count: 1,
                    captured_at: old_t0,
                },
                TimestampedDirSnapshot {
                    dir_path: "/home/user/src/cache_engine".into(),
                    category: "source".into(),
                    size_bytes: 200_000_000,
                    file_count: 20,
                    captured_at: old_t1,
                },
            ],
            agent_tree: Some(AgentTreeSnapshot {
                captured_at: now,
                roots: vec![crate::agents::AgentNode {
                    pid: 4242,
                    ppid: Some(1),
                    pgid: Some(4242),
                    harness_id: "claude".into(),
                    name: "mcp-server".into(),
                    role: crate::agents::AgentRole::McpServer,
                    state: crate::agents::AgentState::OrphanedHelper,
                    reason: "ppid == 1".into(),
                    cwd: None,
                    git_branch: None,
                    is_git_worktree: false,
                    listening_ports: Vec::new(),
                    cpu_percent: 0.0,
                    memory_bytes: 64 * 1024 * 1024,
                    age_secs: 600,
                    start_time_secs: 1,
                    children: Vec::new(),
                }],
                total_agents: 1,
                orphan_count: 1,
                ..Default::default()
            }),
            ..Default::default()
        };

        let graph = build_causal_forensics_graph_from_input(&input);
        let historical_spike = graph
            .spikes
            .iter()
            .find(|s| (input.now - s.bucket_end).abs() > Duration::minutes(45))
            .expect("historical spike present");
        assert!(
            !historical_spike
                .remediations
                .iter()
                .any(|r| matches!(r, ForensicsRemediationAction::CleanCachePath { .. })),
            "must not emit CleanCachePath for source dir cache_engine"
        );
        assert!(
            !historical_spike
                .remediations
                .iter()
                .any(|r| matches!(r, ForensicsRemediationAction::ReapOrphanMcp { .. })),
            "must not attach live ReapOrphanMcp onto historical spike"
        );
        assert!(
            graph.spikes.iter().any(
                |s| (input.now - s.bucket_end).abs() <= Duration::minutes(45)
                    && s.remediations
                        .iter()
                        .any(|r| matches!(r, ForensicsRemediationAction::ReapOrphanMcp { .. }))
            ),
            "live orphan MCP must still surface on near-now live anomaly spike"
        );
    }
}
