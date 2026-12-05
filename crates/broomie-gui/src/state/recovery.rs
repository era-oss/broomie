//! UI-framework-agnostic state model for the 4-tier Data Recovery & Disk Imaging view.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use broomie_core::RecoverySessionSummary;
use broomie_core::monitor::{SmartPredictiveReport, SmartTrendDelta};
use broomie_core::recovery::{
    AuditUndoSession, ConflictPolicy, DdrescueOptions, DdrescueProgress, DdrescueSummary,
    DestinationCheck, DiskImageProgress, DiskImageSummary, DriveEntry, DriveInspection,
    DrivePermissionNotice, EmptyTrashSummary, EncryptionStatus, LostPartitionReport, MediaCategory,
    Mp4RepairReport, PreviewPayload, Recoverability, RecoveryCandidate, RecoveryExportSummary,
    RecoveryScanProgress, RecoveryScanSummary, ScanMode, SnapshotEntry, SnapshotInfo, TrashItem,
    TrashPermissionNotice, VaultProtectOutcome, VaultPruneSummary, VaultRestoreOutcome,
    VirtualTreeNode,
};

/// Preset block/skip size options for the 4-phase `ddrescue` imager (`None` = engine default 64 KiB).
pub const DDRESCUE_SIZE_PRESETS: [Option<&str>; 5] = [
    None,
    Some("512B"),
    Some("4KiB"),
    Some("64KiB"),
    Some("1MiB"),
];

/// Parses human-readable `ddrescue` size specs (`"512B"`, `"4KiB"`, `"64KiB"`, `"1MiB"`, etc.)
/// into byte counts.
pub fn parse_ddrescue_size_bytes(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (digits, mult) = if let Some(prefix) = lower.strip_suffix("mib") {
        (prefix, 1024_u64 * 1024)
    } else if let Some(prefix) = lower.strip_suffix("kib") {
        (prefix, 1024_u64)
    } else if let Some(prefix) = lower.strip_suffix("mb") {
        (prefix, 1000_u64 * 1000)
    } else if let Some(prefix) = lower.strip_suffix("kb") {
        (prefix, 1000_u64)
    } else if let Some(prefix) = lower.strip_suffix('m') {
        (prefix, 1024_u64 * 1024)
    } else if let Some(prefix) = lower.strip_suffix('k') {
        (prefix, 1024_u64)
    } else if let Some(prefix) = lower.strip_suffix('b') {
        (prefix, 1_u64)
    } else {
        (lower.as_str(), 1_u64)
    };
    let n: u64 = digits.trim().parse().ok()?;
    if n == 0 {
        return None;
    }
    n.checked_mul(mult)
}

/// Formats an optional `ddrescue` size preset label for human-readable status badges.
pub fn format_ddrescue_size_label(spec: Option<&str>) -> String {
    match spec.and_then(parse_ddrescue_size_bytes) {
        Some(bytes) if bytes >= 1024 * 1024 && bytes.is_multiple_of(1024 * 1024) => {
            format!("{} MiB", bytes / (1024 * 1024))
        }
        Some(bytes) if bytes >= 1024 && bytes.is_multiple_of(1024) => {
            format!("{} KiB", bytes / 1024)
        }
        Some(bytes) => format!("{bytes} B"),
        None => "64 KiB".to_string(),
    }
}
use broomie_core::storage::VaultEntryRecord;

/// Top-level sub-tabs inside the Recovery view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoverySubTab {
    #[default]
    TrashUndo,
    Vault,
    Snapshots,
    DeepScan,
    Imaging,
}

impl RecoverySubTab {
    pub const ALL: [Self; 5] = [
        Self::TrashUndo,
        Self::Vault,
        Self::Snapshots,
        Self::DeepScan,
        Self::Imaging,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::TrashUndo => "recovery.tab.trash_undo",
            Self::Vault => "vault.title",
            Self::Snapshots => "recovery.tab.snapshots",
            Self::DeepScan => "recovery.tab.deep_scan",
            Self::Imaging => "recovery.tab.imaging",
        }
    }
}

/// Toggle between reconstructed virtual directory hierarchy and flat type-grouped list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoveryViewMode {
    #[default]
    VirtualTree,
    TypeList,
}

impl RecoveryViewMode {
    pub const ALL: [Self; 2] = [Self::VirtualTree, Self::TypeList];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::VirtualTree => "recovery.scan.view_tree",
            Self::TypeList => "recovery.scan.view_list",
        }
    }
}

/// Item currently targeted in the Global Right Inspector while inside Recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryInspectorTarget {
    TrashItem(String),
    VaultEntry(String),
    Snapshot(String),
    DeepScanCandidate(u64),
}

/// Complete state for all 4 tiers of `broomie-recovery` in the GUI.
#[derive(Debug, Clone)]
pub struct RecoveryState {
    pub sub_tab: RecoverySubTab,
    pub view_mode: RecoveryViewMode,
    pub dry_run: bool,
    pub conflict_policy: ConflictPolicy,
    pub loaded_once: bool,

    // Tier 1: Trash & Broomie Audit 1-Click Undo
    pub audit_undo_sessions: Vec<AuditUndoSession>,
    pub trash_items: Vec<TrashItem>,
    pub trash_permission_notices: Vec<TrashPermissionNotice>,
    pub selected_trash_ids: BTreeSet<String>,
    pub trash_search: String,
    pub trash_restore_dest: Option<PathBuf>,
    pub trash_dest_check: Option<(PathBuf, PathBuf, DestinationCheck)>,
    pub last_export_summary: Option<RecoveryExportSummary>,
    pub last_empty_trash_summary: Option<EmptyTrashSummary>,

    // Tier 2: Read-Only CoW Snapshots
    pub snapshots: Vec<SnapshotInfo>,
    pub selected_snapshot_id: Option<String>,
    pub snapshot_rel_path: PathBuf,
    pub snapshot_entries: Vec<SnapshotEntry>,
    pub selected_snapshot_paths: BTreeSet<PathBuf>,
    pub snapshot_restore_dest: Option<PathBuf>,

    // Tier 3 & 4: Drives, Inspection, Deep Scan, Carving, Preview & Export
    pub drives: Vec<DriveEntry>,
    pub selected_source_path: Option<PathBuf>,
    pub inspection: Option<DriveInspection>,
    pub scan_mode: ScanMode,
    pub selected_categories: BTreeSet<MediaCategory>,
    pub candidate_search: String,
    pub recoverability_filter: Option<String>,
    pub active_session_id: Option<String>,
    pub scanning: bool,
    pub allow_failing_drive: bool,
    pub scan_progress: Option<RecoveryScanProgress>,
    pub scan_summary: Option<RecoveryScanSummary>,
    pub candidates: Vec<RecoveryCandidate>,
    pub candidate_index: HashMap<u64, usize>,
    pub virtual_tree: Vec<VirtualTreeNode>,
    pub selected_candidate_ids: BTreeSet<u64>,
    pub focused_candidate_id: Option<u64>,
    pub preview: Option<PreviewPayload>,
    pub export_dest_dir: Option<PathBuf>,
    pub dest_check: Option<(PathBuf, PathBuf, DestinationCheck)>,
    pub allow_unknown_destination: bool,
    pub exporting: bool,

    // Tier 4: Byte-to-Byte Disk Imaging, Saved Sessions & Sector Hex Viewer
    pub image_dest_path: Option<PathBuf>,
    pub image_resume_map_path: Option<PathBuf>,
    pub image_dest_check: Option<(PathBuf, PathBuf, DestinationCheck)>,
    pub image_allow_unknown_dest: bool,
    pub imaging: bool,
    pub image_progress: Option<DiskImageProgress>,
    pub image_summary: Option<DiskImageSummary>,
    pub ddrescue_mode: bool,
    pub ddrescue_retries: u32,
    pub ddrescue_block_size: Option<String>,
    pub ddrescue_skip_size: Option<String>,
    pub ddrescue_force: bool,
    pub ddrescue_progress: Option<DdrescueProgress>,
    pub ddrescue_summary: Option<DdrescueSummary>,
    pub lost_partitions: Option<LostPartitionReport>,
    pub sessions: Vec<RecoverySessionSummary>,
    pub sector_hex_offset: u64,
    pub sector_hex_bytes: Vec<u8>,

    // F18: Opt-In CoW Recovery Vault
    pub vault_entries: Vec<VaultEntryRecord>,
    pub vault_protect_path: Option<PathBuf>,
    pub last_vault_protect: Option<VaultProtectOutcome>,
    pub last_vault_restore: Option<VaultRestoreOutcome>,
    pub last_vault_prune: Option<VaultPruneSummary>,

    // F19: Reference-Guided MP4/MOV Header Repair
    pub mp4_broken_path: Option<PathBuf>,
    pub mp4_reference_path: Option<PathBuf>,
    pub mp4_output_path: Option<PathBuf>,
    pub last_mp4_repair: Option<Mp4RepairReport>,
}

impl Default for RecoveryState {
    fn default() -> Self {
        Self {
            sub_tab: RecoverySubTab::TrashUndo,
            view_mode: RecoveryViewMode::VirtualTree,
            dry_run: false,
            conflict_policy: ConflictPolicy::Rename,
            loaded_once: false,
            audit_undo_sessions: Vec::new(),
            trash_items: Vec::new(),
            trash_permission_notices: Vec::new(),
            selected_trash_ids: BTreeSet::new(),
            trash_search: String::new(),
            trash_restore_dest: None,
            trash_dest_check: None,
            last_export_summary: None,
            last_empty_trash_summary: None,
            snapshots: Vec::new(),
            selected_snapshot_id: None,
            snapshot_rel_path: PathBuf::new(),
            snapshot_entries: Vec::new(),
            selected_snapshot_paths: BTreeSet::new(),
            snapshot_restore_dest: None,
            drives: Vec::new(),
            selected_source_path: None,
            inspection: None,
            scan_mode: ScanMode::UnusedOnly,
            selected_categories: BTreeSet::new(),
            candidate_search: String::new(),
            recoverability_filter: None,
            active_session_id: None,
            scanning: false,
            allow_failing_drive: false,
            scan_progress: None,
            scan_summary: None,
            candidates: Vec::new(),
            candidate_index: HashMap::new(),
            virtual_tree: Vec::new(),
            selected_candidate_ids: BTreeSet::new(),
            focused_candidate_id: None,
            preview: None,
            export_dest_dir: None,
            dest_check: None,
            allow_unknown_destination: false,
            exporting: false,
            image_dest_path: None,
            image_resume_map_path: None,
            image_dest_check: None,
            image_allow_unknown_dest: false,
            imaging: false,
            image_progress: None,
            image_summary: None,
            ddrescue_mode: false,
            ddrescue_retries: 2,
            ddrescue_block_size: None,
            ddrescue_skip_size: None,
            ddrescue_force: false,
            ddrescue_progress: None,
            ddrescue_summary: None,
            lost_partitions: None,
            sessions: Vec::new(),
            sector_hex_offset: 0,
            sector_hex_bytes: Vec::new(),
            vault_entries: Vec::new(),
            vault_protect_path: None,
            last_vault_protect: None,
            last_vault_restore: None,
            last_vault_prune: None,
            mp4_broken_path: None,
            mp4_reference_path: None,
            mp4_output_path: None,
            last_mp4_repair: None,
        }
    }
}

impl RecoveryState {
    /// Returns filtered Trash items matching `trash_search` (and global `search_query` if passed).
    pub fn filtered_trash_items(&self, global_search: &str) -> Vec<&TrashItem> {
        let local_q = self.trash_search.trim().to_ascii_lowercase();
        let global_q = global_search.trim().to_ascii_lowercase();
        self.trash_items
            .iter()
            .filter(|item| {
                let name = item.name.to_ascii_lowercase();
                let orig = item
                    .original_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                let matches_local =
                    local_q.is_empty() || name.contains(&local_q) || orig.contains(&local_q);
                let matches_global =
                    global_q.is_empty() || name.contains(&global_q) || orig.contains(&global_q);
                matches_local && matches_global
            })
            .collect()
    }

    /// Returns filtered Recovery candidates matching category, recoverability, and search text.
    pub fn filtered_candidates(&self, global_search: &str) -> Vec<&RecoveryCandidate> {
        let local_q = self.candidate_search.trim().to_ascii_lowercase();
        let global_q = global_search.trim().to_ascii_lowercase();
        self.candidates
            .iter()
            .filter(|c| {
                if !self.selected_categories.is_empty()
                    && !self.selected_categories.contains(&c.category)
                {
                    return false;
                }
                if let Some(rf) = &self.recoverability_filter {
                    let key = recoverability_filter_key(c.recoverability);
                    if key != rf {
                        return false;
                    }
                }
                let name = c
                    .original_name
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let vpath = c.virtual_path.as_deref().unwrap_or("").to_ascii_lowercase();
                let kind = c.kind.to_ascii_lowercase();
                let matches_local = local_q.is_empty()
                    || name.contains(&local_q)
                    || vpath.contains(&local_q)
                    || kind.contains(&local_q);
                let matches_global = global_q.is_empty()
                    || name.contains(&global_q)
                    || vpath.contains(&global_q)
                    || kind.contains(&global_q);
                matches_local && matches_global
            })
            .collect()
    }

    /// Returns the currently selected [`DriveEntry`] if present in `drives` or `inspection`.
    pub fn active_drive(&self) -> Option<&DriveEntry> {
        let path = self.selected_source_path.as_ref()?;
        if let Some(insp) = &self.inspection
            && &insp.drive.device_path == path
        {
            return Some(&insp.drive);
        }
        self.drives.iter().find(|d| &d.device_path == path)
    }

    /// Returns the non-fatal raw-device permission notice for the active source, if any.
    pub fn active_permission_notice(&self) -> Option<&DrivePermissionNotice> {
        let path = self.selected_source_path.as_ref()?;
        self.inspection
            .as_ref()
            .filter(|insp| &insp.drive.device_path == path)
            .and_then(|insp| insp.permission_notice.as_ref())
    }

    /// `true` if the active source reports a locked full-disk encryption container.
    pub fn is_source_locked_encrypted(&self) -> bool {
        self.active_drive().is_some_and(|d| {
            matches!(
                d.encryption,
                EncryptionStatus::Luks { .. }
                    | EncryptionStatus::BitLocker
                    | EncryptionStatus::FileVault
            )
        })
    }

    /// Clears all discovered recovery candidates and their `O(1)` lookup index.
    pub fn clear_candidates(&mut self) {
        self.candidates.clear();
        self.candidate_index.clear();
    }

    /// Replaces all recovery candidates and rebuilds [`Self::candidate_index`] in `O(N)`.
    pub fn set_candidates(&mut self, candidates: Vec<RecoveryCandidate>) {
        self.candidates = candidates;
        self.candidate_index.clear();
        self.candidate_index.reserve(self.candidates.len());
        for (idx, candidate) in self.candidates.iter().enumerate() {
            self.candidate_index.insert(candidate.id, idx);
        }
    }

    /// Inserts or updates a single recovery candidate in `O(1)` amortized time.
    pub fn upsert_candidate(&mut self, candidate: RecoveryCandidate) {
        if let Some(&idx) = self.candidate_index.get(&candidate.id)
            && let Some(slot) = self.candidates.get_mut(idx)
        {
            *slot = candidate;
            return;
        }
        let idx = self.candidates.len();
        self.candidate_index.insert(candidate.id, idx);
        self.candidates.push(candidate);
    }

    /// Returns the currently focused [`RecoveryCandidate`].
    pub fn focused_candidate(&self) -> Option<&RecoveryCandidate> {
        let id = self.focused_candidate_id?;
        self.candidate_index
            .get(&id)
            .and_then(|&idx| self.candidates.get(idx))
            .filter(|c| c.id == id)
            .or_else(|| self.candidates.iter().find(|c| c.id == id))
    }

    /// Returns the destination check verdict matching `trash_restore_dest`, if available.
    pub fn current_trash_dest_check(&self) -> Option<&DestinationCheck> {
        let dst = self.trash_restore_dest.as_ref()?;
        self.trash_dest_check
            .as_ref()
            .filter(|(_, checked_dst, _)| checked_dst == dst)
            .map(|(_, _, chk)| chk)
    }

    /// Returns the destination check verdict matching the current `(selected_source_path, export_dest_dir)`.
    pub fn current_export_dest_check(&self) -> Option<&DestinationCheck> {
        let src = self.selected_source_path.as_ref()?;
        let dst = self.export_dest_dir.as_ref()?;
        self.dest_check
            .as_ref()
            .filter(|(s, d, _)| s == src && d == dst)
            .map(|(_, _, chk)| chk)
    }

    /// `true` when export can proceed under the Different-Volume Destination Guard.
    pub fn can_export_candidates(&self) -> bool {
        if self.selected_candidate_ids.is_empty()
            || self.active_session_id.is_none()
            || self.exporting
        {
            return false;
        }
        match self.current_export_dest_check() {
            Some(DestinationCheck::Separate) => true,
            Some(DestinationCheck::Unknown { .. }) => self.allow_unknown_destination,
            Some(DestinationCheck::SameDrive { .. }) | None => false,
        }
    }

    /// Returns the destination check verdict for imaging `(selected_source_path, image_dest_path)`.
    pub fn current_image_dest_check(&self) -> Option<&DestinationCheck> {
        let src = self.selected_source_path.as_ref()?;
        let dst = self.image_dest_path.as_ref()?;
        self.image_dest_check
            .as_ref()
            .filter(|(s, d, _)| s == src && d == dst)
            .map(|(_, _, chk)| chk)
    }

    /// `true` when disk imaging can start under the Different-Volume Destination Guard.
    pub fn can_start_imaging(&self) -> bool {
        if self.selected_source_path.is_none() || self.imaging {
            return false;
        }
        match self.current_image_dest_check() {
            Some(DestinationCheck::Separate) => true,
            Some(DestinationCheck::Unknown { .. }) => {
                self.image_allow_unknown_dest || (self.ddrescue_mode && self.ddrescue_force)
            }
            Some(DestinationCheck::SameDrive { .. }) | None => false,
        }
    }

    /// `true` when 4-phase `ddrescue` imaging can start under the Different-Volume Destination Guard.
    pub fn can_start_ddrescue(&self) -> bool {
        if self.selected_source_path.is_none() || self.imaging {
            return false;
        }
        match self.current_image_dest_check() {
            Some(DestinationCheck::Separate) => true,
            Some(DestinationCheck::Unknown { .. }) => {
                self.image_allow_unknown_dest || self.ddrescue_force
            }
            Some(DestinationCheck::SameDrive { .. }) | None => false,
        }
    }

    /// Builds [`DdrescueOptions`] from the active `RecoveryState` settings.
    pub fn ddrescue_options(&self) -> DdrescueOptions {
        let def = DdrescueOptions::default();
        DdrescueOptions {
            block_size: self
                .ddrescue_block_size
                .as_deref()
                .and_then(parse_ddrescue_size_bytes)
                .unwrap_or(def.block_size),
            skip_size: self
                .ddrescue_skip_size
                .as_deref()
                .and_then(parse_ddrescue_size_bytes)
                .unwrap_or(def.skip_size),
            max_retries: self.ddrescue_retries,
            allow_unknown_destination: self.image_allow_unknown_dest || self.ddrescue_force,
        }
    }

    /// Finds the predictive S.M.A.R.T. report (and optional trend delta) matching `selected_source_path`.
    pub fn matching_smart_report<'a>(
        &self,
        reports: &'a [SmartPredictiveReport],
        trends: &'a [SmartTrendDelta],
    ) -> Option<(&'a SmartPredictiveReport, Option<&'a SmartTrendDelta>)> {
        let src = self.selected_source_path.as_ref()?;
        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if matches!(ext.as_deref(), Some("img" | "raw" | "dd" | "iso" | "bin")) {
            return None;
        }
        let src_str = src.to_string_lossy();
        let active_drive_id = self.active_drive().map(|d| d.id.as_str());

        if let Some((idx, rep)) = reports
            .iter()
            .enumerate()
            .find(|(_, r)| r.device_id == src_str)
        {
            return Some((
                rep,
                match_smart_trend_for_report(rep, idx, reports.len(), trends),
            ));
        }

        let mut best: Option<(usize, usize, &SmartPredictiveReport)> = None;
        for (idx, rep) in reports.iter().enumerate() {
            let dev = rep.device_id.as_str();
            let dev_base = dev.rsplit(['/', '\\']).next().unwrap_or(dev);
            let matched = src_str.starts_with(dev)
                || active_drive_id.is_some_and(|id| id == dev_base || id.starts_with(dev_base));
            if matched {
                let score = dev.len();
                if best.is_none_or(|(best_len, _, _)| score > best_len) {
                    best = Some((score, idx, rep));
                }
            }
        }
        best.map(|(_, idx, rep)| {
            (
                rep,
                match_smart_trend_for_report(rep, idx, reports.len(), trends),
            )
        })
    }

    /// Resolves the effective output path for MP4/MOV `moov` repair, defaulting to
    /// `<broken_stem>.repaired.mp4` beside `mp4_broken_path`.
    pub fn effective_mp4_output_path(&self) -> Option<PathBuf> {
        if let Some(out) = &self.mp4_output_path
            && !out.as_os_str().is_empty()
        {
            return Some(out.clone());
        }
        let broken = self.mp4_broken_path.as_ref()?;
        let stem = broken
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("video");
        let ext = broken
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| !e.is_empty())
            .unwrap_or("mp4");
        Some(broken.with_file_name(format!("{stem}.repaired.{ext}")))
    }
}

/// Canonical filter key for [`Recoverability`].
/// Matches a [`SmartTrendDelta`] to a [`SmartPredictiveReport`].
///
/// `broomie_monitor::SmartTrendDelta` does not currently carry a `device_id` field, so this
/// matches by `apply_smart_trend_to_report`'s reason summary first and only falls back to
/// index alignment when `trends.len() == report_count` and counter domains do not conflict.
pub(crate) fn match_smart_trend_for_report<'a>(
    rep: &SmartPredictiveReport,
    report_idx: usize,
    report_count: usize,
    trends: &'a [SmartTrendDelta],
) -> Option<&'a SmartTrendDelta> {
    if let Some(matched) = trends
        .iter()
        .find(|t| !t.summary.is_empty() && rep.reasons.iter().any(|r| r == &t.summary))
    {
        return Some(matched);
    }
    if trends.len() != report_count {
        return None;
    }
    let cand = trends.get(report_idx)?;
    if cand.worsening {
        let ata_delta =
            cand.reallocated_delta > 0 || cand.pending_delta > 0 || cand.uncorrectable_delta > 0;
        let ata_present = rep.reallocated_sectors.is_some()
            || rep.pending_sectors.is_some()
            || rep.uncorrectable_sectors.is_some();
        if ata_delta && !ata_present {
            return None;
        }
        if cand.nvme_media_errors_delta > 0 && rep.nvme_media_errors.is_none() {
            return None;
        }
    }
    Some(cand)
}

pub fn recoverability_filter_key(r: Recoverability) -> &'static str {
    match r {
        Recoverability::High => "high",
        Recoverability::Partial { .. } => "partial",
        Recoverability::Overwritten => "overwritten",
        Recoverability::TrimSuspected => "trim",
        Recoverability::Unverified => "unverified",
    }
}

/// Human-readable label for a [`MediaCategory`].
pub const fn media_category_label(cat: MediaCategory) -> &'static str {
    match cat {
        MediaCategory::Image => "Images",
        MediaCategory::Document => "Documents",
        MediaCategory::Archive => "Archives",
        MediaCategory::Audio => "Audio",
        MediaCategory::Video => "Video",
        MediaCategory::Database => "Database",
        MediaCategory::Other => "Other",
    }
}

/// Ordered list of all [`MediaCategory`] variants for filter chips.
pub const ALL_MEDIA_CATEGORIES: [MediaCategory; 7] = [
    MediaCategory::Image,
    MediaCategory::Document,
    MediaCategory::Archive,
    MediaCategory::Audio,
    MediaCategory::Video,
    MediaCategory::Database,
    MediaCategory::Other,
];

/// Formats raw bytes into a classic 16-bytes-per-line hex + ASCII dump.
pub fn format_sector_hex_dump(offset: u64, bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let addr = offset.saturating_add((row_idx * 16) as u64);
        out.push_str(&format!("{addr:08x}  "));
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    out
}
