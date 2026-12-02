use broomie_core::cleaners::dev::docker::deduplicate_overlapping_prune_items;
use broomie_core::cleaners::{CleanItem, CleanerCategory, ProjectActivityStatus};
use broomie_core::monitor::{
    AgentNode, AgentState, AgentTreeSnapshot, JunkReport, ReapReport, ResourceSnapshot,
};
use broomie_core::platform::{OsKind, PlatformProfile};
use broomie_core::{BroomieConfig, CleanSummary, CoreBackend, CoreEvent, ScanProfile, ScanSummary};
use serde::{Deserialize, Serialize};

/// Top-level navigation sections rendered in the `broomie` desktop GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GuiSection {
    Dashboard,
    Cleaner,
    DevCaches,
    Monitor,
    Agents,
    JunkRadar,
}

impl GuiSection {
    /// Ordered list of all GUI navigation sections.
    pub const ALL: [GuiSection; 6] = [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::JunkRadar,
    ];

    /// Human-readable section title shown in the sidebar and content header.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Cleaner => "Cleaner",
            Self::DevCaches => "Dev Caches",
            Self::Monitor => "Monitor",
            Self::Agents => "Agents",
            Self::JunkRadar => "Junk Radar",
        }
    }

    /// Stable Rune element key for this section's navigation item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav-dashboard",
            Self::Cleaner => "nav-cleaner",
            Self::DevCaches => "nav-dev-caches",
            Self::Monitor => "nav-monitor",
            Self::Agents => "nav-agents",
            Self::JunkRadar => "nav-junk-radar",
        }
    }
}

/// Flattened coding-agent row used for rendering the agent tree in a table.
#[derive(Debug, Clone)]
pub struct FlatAgentRow {
    pub depth: usize,
    pub pid: u32,
    pub name: String,
    pub harness_id: String,
    pub role_label: String,
    pub state: AgentState,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub git_branch: Option<String>,
    pub listening_ports: Vec<u16>,
    pub reason: String,
}

/// UI-framework-agnostic state model synchronized from `broomie-core` [`CoreEvent`]s.
#[derive(Debug, Clone)]
pub struct GuiState {
    pub section: GuiSection,
    pub profile: PlatformProfile,
    pub config: BroomieConfig,
    pub scan_summary: Option<ScanSummary>,
    pub clean_summary: Option<CleanSummary>,
    pub resources: Option<ResourceSnapshot>,
    pub agents: Option<AgentTreeSnapshot>,
    pub junk_report: Option<JunkReport>,
    pub last_reap: Option<ReapReport>,
    pub status_message: String,
    pub busy: bool,
}

impl GuiState {
    /// Creates an initial [`GuiState`] from a detected [`PlatformProfile`] and [`BroomieConfig`].
    pub fn new(profile: PlatformProfile, config: BroomieConfig) -> Self {
        Self {
            section: GuiSection::Dashboard,
            profile,
            config,
            scan_summary: None,
            clean_summary: None,
            resources: None,
            agents: None,
            junk_report: None,
            last_reap: None,
            status_message: "Ready".to_string(),
            busy: false,
        }
    }

    /// Creates an initial [`GuiState`] from an existing [`CoreBackend`].
    pub fn from_backend(backend: &dyn CoreBackend) -> Self {
        Self::new(backend.profile(), backend.config())
    }

    /// Applies a single [`CoreEvent`] emitted by [`CoreBackend::execute`] to this state.
    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                self.status_message = format!("Platform detected: {}", format_os(&profile.os));
                self.profile = profile;
            }
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => {
                self.status_message = format!(
                    "Scanning {module_id}: {scanned_files} files ({})",
                    format_bytes(found_bytes)
                );
            }
            CoreEvent::ScanCompleted(summary) => {
                let merged = merge_scan_summary(self.scan_summary.take(), summary);
                self.status_message = format!(
                    "Scan complete ({:?}): {} items, {} reclaimable",
                    merged.profile,
                    merged.items.len(),
                    format_bytes(merged.total_bytes)
                );
                self.scan_summary = Some(merged);
                self.busy = false;
            }
            CoreEvent::CleanProgress {
                completed,
                total,
                freed_bytes,
            } => {
                self.status_message = format!(
                    "Cleaning {completed}/{total} ({} freed)",
                    format_bytes(freed_bytes)
                );
            }
            CoreEvent::CleanCompleted(summary) => {
                self.status_message = format!(
                    "Clean complete ({:?}): {} freed, {} succeeded, {} skipped, {} failed",
                    summary.mode,
                    format_bytes(summary.freed_bytes),
                    summary.succeeded_count,
                    summary.skipped_count,
                    summary.failed_count
                );
                self.clean_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::ResourceTick(snapshot) => {
                self.status_message = format!(
                    "Resources: CPU {:.1}%, RAM {}/{}",
                    snapshot.cpu_total_percent,
                    format_bytes(snapshot.mem_used_bytes),
                    format_bytes(snapshot.mem_total_bytes)
                );
                self.resources = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::AgentTick(snapshot) => {
                let anomalies =
                    snapshot.zombie_count + snapshot.orphan_count + snapshot.runaway_count;
                self.status_message = format!(
                    "Agents: {} total ({} active, {anomalies} anomalies)",
                    snapshot.total_agents, snapshot.active_count
                );
                self.agents = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::AgentsReaped(report) => {
                self.status_message = format!(
                    "Agent reap{}: {} reaped, {} skipped, {} failed",
                    if report.dry_run { " (dry-run)" } else { "" },
                    report.reaped_pids.len(),
                    report.skipped_protected_pids.len(),
                    report.failed.len()
                );
                self.last_reap = Some(report);
                self.busy = false;
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                self.status_message = format!("Saved {count} hot directory snapshots");
                self.busy = false;
            }
            CoreEvent::JunkReportReady(report) => {
                self.status_message = format!(
                    "Junk Radar: {} top writers, {} tracked dirs ({} net growth)",
                    report.top_writers.len(),
                    report.dir_growth.len(),
                    format_signed_bytes(report.total_growth_bytes)
                );
                self.junk_report = Some(report);
                self.busy = false;
            }
            CoreEvent::ConfigUpdated(config) => {
                self.status_message = format!(
                    "Configuration saved (idle threshold {}d, profile {:?})",
                    config.idle_days, config.default_profile
                );
                self.config = config;
                self.busy = false;
            }
            CoreEvent::DiskTreeReady(tree) => {
                self.status_message = format!(
                    "Disk scan ready: {} ({})",
                    tree.name,
                    format_bytes(tree.size_bytes)
                );
                self.busy = false;
            }
            CoreEvent::LargeOldReady(entries) => {
                self.status_message = format!("Found {} large/old files", entries.len());
                self.busy = false;
            }
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => {
                self.status_message = format!(
                    "Duplicates: {} groups ({} wasted), {} empty dirs, {} broken symlinks",
                    duplicates.groups.len(),
                    format_bytes(duplicates.total_wasted_bytes),
                    hygiene.empty_dirs.len(),
                    hygiene.broken_symlinks.len()
                );
                self.busy = false;
            }
            CoreEvent::RadarTimerUpdated(status) => {
                self.status_message =
                    format!("Radar timer ({}): {}", status.backend, status.detail);
                self.busy = false;
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.status_message = format!("Loaded {} audit records", logs.len());
                self.busy = false;
            }
            CoreEvent::StartupListReady(entries) => {
                self.status_message = format!("Loaded {} startup entries", entries.len());
                self.busy = false;
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                self.status_message = format!(
                    "Startup entry {id} {}",
                    if enabled { "enabled" } else { "disabled" }
                );
                self.busy = false;
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                self.status_message = format!(
                    "Uninstaller: {} apps, {} remnants",
                    apps.len(),
                    remnants.len()
                );
                self.busy = false;
            }
            CoreEvent::Error(msg) => {
                self.status_message = format!("Error: {msg}");
                self.busy = false;
            }
        }
    }

    /// Returns items belonging to general cleaner categories (System, Browser, App, Privacy, etc.).
    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .items
                    .iter()
                    .filter(|item| !is_dev_category(item.category))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns items belonging to developer caches and AI agent caches.
    pub fn dev_cache_items(&self) -> Vec<&CleanItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .items
                    .iter()
                    .filter(|item| is_dev_category(item.category))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Flattens the current [`AgentTreeSnapshot`] into display rows preserving tree depth.
    pub fn flattened_agents(&self) -> Vec<FlatAgentRow> {
        let mut rows = Vec::new();
        if let Some(snapshot) = &self.agents {
            for root in &snapshot.roots {
                push_agent_rows(root, 0, &mut rows);
            }
        }
        rows
    }
}

fn merge_scan_summary(existing: Option<ScanSummary>, incoming: ScanSummary) -> ScanSummary {
    let Some(prev) = existing else {
        return incoming;
    };

    let mut merged_items = match incoming.profile {
        ScanProfile::Deep => return incoming,
        ScanProfile::Quick => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
        ScanProfile::Dev => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| !is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
    };

    let mut dedup_all = merged_items.clone();
    deduplicate_overlapping_prune_items(&mut dedup_all);
    let total_bytes = dedup_all
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut dedup_selected: Vec<CleanItem> = merged_items
        .iter()
        .filter(|item| item.selected_by_default)
        .cloned()
        .collect();
    deduplicate_overlapping_prune_items(&mut dedup_selected);
    let selected_bytes = dedup_selected
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    merged_items.sort_by(|a, b| a.id.cmp(&b.id));

    ScanSummary {
        profile: incoming.profile,
        items: merged_items,
        total_bytes,
        selected_bytes,
        duration_ms: incoming.duration_ms,
    }
}

fn is_dev_category(category: CleanerCategory) -> bool {
    matches!(
        category,
        CleanerCategory::DevGlobal | CleanerCategory::DevProject | CleanerCategory::AiAgent
    )
}

fn push_agent_rows(node: &AgentNode, depth: usize, out: &mut Vec<FlatAgentRow>) {
    out.push(FlatAgentRow {
        depth,
        pid: node.pid,
        name: node.name.clone(),
        harness_id: node.harness_id.clone(),
        role_label: format!("{:?}", node.role),
        state: node.state,
        cpu_percent: node.cpu_percent,
        memory_bytes: node.memory_bytes,
        git_branch: node.git_branch.clone(),
        listening_ports: node.listening_ports.clone(),
        reason: node.reason.clone(),
    });
    for child in &node.children {
        push_agent_rows(child, depth + 1, out);
    }
}

/// Formats an OS kind into a concise label.
pub fn format_os(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => format!("Linux ({distro:?})"),
        OsKind::MacOs { version } => format!("macOS {version}"),
        OsKind::Windows { build } => format!("Windows {build}"),
    }
}

/// Formats a byte count into human-readable IEC units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a signed byte delta with explicit sign prefix.
pub fn format_signed_bytes(delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    } else if delta > 0 {
        format!("+{}", format_bytes(delta.unsigned_abs()))
    } else {
        "0 B".to_string()
    }
}

/// Formats a byte rate per second into human-readable units.
pub fn format_rate(bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    format!("{}/s", format_bytes(clamped as u64))
}

/// Formats a [`ProjectActivityStatus`] badge when present.
pub fn format_activity(activity: Option<&ProjectActivityStatus>) -> &'static str {
    match activity {
        Some(ProjectActivityStatus::Stale { .. }) => "Stale",
        Some(ProjectActivityStatus::Recent { .. }) => "Recent",
        Some(ProjectActivityStatus::Active { .. }) => "Active",
        None => "Standard",
    }
}

/// Formats an [`AgentState`] into a readable badge string.
pub fn format_agent_state(state: AgentState) -> &'static str {
    match state {
        AgentState::Active => "Active",
        AgentState::TrueZombie => "TrueZombie",
        AgentState::OrphanedHelper => "OrphanedHelper",
        AgentState::Runaway => "Runaway",
    }
}
