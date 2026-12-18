//! UI-framework-agnostic state model for the 4-tier Data Recovery & Disk Imaging view.

use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

use broomie_core::RecoverySessionSummary;
use broomie_core::monitor::{SmartHealthGrade, SmartPredictiveReport, SmartTrendDelta};
use broomie_core::recovery::{
    AcrStitchOptions, AcrStitchReport, AuditUndoSession, ConflictPolicy, DdrescueMapRange,
    DdrescueMapfile, DdrescueOptions, DdrescuePhase, DdrescueProgress, DdrescueRangeStatus,
    DdrescueSummary, DestinationCheck, DiskImageProgress, DiskImageSummary, DriveEntry,
    DriveInspection, DrivePermissionNotice, EmergencyEvacuationPlan, EmergencyEvacuationSummary,
    EmptyTrashSummary, EncryptionStatus, EntropyBin, FileCorruptionReport, FillModeReport,
    HexSearchHit, KeywordSearchReport, LostPartitionReport, MacbTimelineReport, MdatStrategy,
    MediaCategory, Mp4RepairReport, NsrlFilterReport, PreviewPayload, Recoverability,
    RecoveryCandidate, RecoveryExportSummary, RecoveryScanProgress, RecoveryScanSummary, ScanMode,
    SnapperDiffReport, SnapperRollbackResult, SnapshotEntry, SnapshotHistoryReport, SnapshotInfo,
    StructureOverlay, TrashItem, TrashPermissionNotice, UnifiedSnapshotDiffReport,
    UnlockVolumeInfo, VaultProtectOutcome, VaultPruneSummary, VaultRestoreOutcome,
    VirtualRaidConfig, VirtualRaidInspection, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec, VirtualTreeNode, analyze_bad_sector_impact, classify_entropy,
    decode_structure_overlays, format_entropy_sparkline, shannon_entropy_bytes,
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
    QuarantineVault,
    Snapshots,
    DeepScan,
    Imaging,
}

impl RecoverySubTab {
    pub const ALL: [Self; 6] = [
        Self::TrashUndo,
        Self::Vault,
        Self::QuarantineVault,
        Self::Snapshots,
        Self::DeepScan,
        Self::Imaging,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::TrashUndo => "recovery.tab.trash_undo",
            Self::Vault => "vault.title",
            Self::QuarantineVault => "quarantine.tab_label",
            Self::Snapshots => "recovery.tab.snapshots",
            Self::DeepScan => "recovery.tab.deep_scan",
            Self::Imaging => "recovery.tab.imaging",
        }
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::QuarantineVault | Self::DeepScan | Self::Imaging)
    }

    #[must_use]
    pub const fn visible_in(self, mode: super::GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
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
    QuarantineEntry(String),
    Snapshot(String),
    DeepScanCandidate(u64),
}

/// Alert payload recorded when predictive S.M.A.R.T. health transitions to a worse grade.
pub type SmartTransitionAlert = (String, SmartHealthGrade, SmartHealthGrade, Vec<String>);

/// Complete state for all 4 tiers of `broomie-recovery` in the GUI.
type CandidateFilterKey = (
    u64,
    usize,
    usize,
    u64,
    BTreeSet<MediaCategory>,
    String,
    Option<String>,
    bool,
    String,
);

#[derive(Debug, Default)]
struct CandidateFilterCacheInner {
    entry: Option<(CandidateFilterKey, Vec<usize>)>,
    #[cfg(test)]
    recompute_count: u64,
}

#[derive(Debug, Default)]
pub struct CandidateFilterCache {
    inner: RefCell<CandidateFilterCacheInner>,
}

impl Clone for CandidateFilterCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl CandidateFilterCache {
    pub fn invalidate(&self) {
        let mut inner = self.inner.borrow_mut();
        inner.entry = None;
    }

    #[cfg(test)]
    pub(crate) fn recompute_count(&self) -> u64 {
        self.inner.borrow().recompute_count
    }
}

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
    pub cached_filtered_trash_indices: Vec<usize>,
    pub cached_trash_filter_key: (usize, String, String),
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
    pub snapshot_history_pattern: String,
    pub snapshot_history_regex: bool,
    pub snapshot_history_report: Option<Box<SnapshotHistoryReport>>,
    pub unified_diff_base_id: String,
    pub unified_diff_target_id: String,
    pub unified_snapshot_diff: Option<Box<UnifiedSnapshotDiffReport>>,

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
    pub candidates_version: u64,
    pub candidate_index: HashMap<u64, usize>,
    pub cached_filtered_candidate_indices: CandidateFilterCache,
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
    pub mp4_mdat_strategy: MdatStrategy,

    // v0.14.0 Stage A: ddrescue Domain Mapfile, Fill-Mode, Bad-Sector Impact & Thermal Pause
    pub ddrescue_domain_mapfile_enabled: bool,
    pub ddrescue_domain_mapfile_path: Option<PathBuf>,
    pub ddrescue_use_allocated_domain_from_fs: bool,
    pub ddrescue_fill_mode_marker: String,
    pub ddrescue_thermal_pause_celsius: Option<i32>,
    pub ddrescue_thermal_resume_celsius: Option<i32>,
    pub last_domain_mapfile_report: Option<Box<(PathBuf, usize, u64, u64)>>,
    pub last_fill_mode_report: Option<Box<FillModeReport>>,
    pub bad_sector_impact_reports: Vec<FileCorruptionReport>,

    // v0.14.0 Stage B/C: Snapper Diff/Rollback, Forensics, Carving Rules, Unlock, ACR, RAID & Evacuation
    pub snapper_config_name: String,
    pub snapper_pre_id_draft: String,
    pub snapper_post_id_draft: String,
    pub snapper_diff_report: Option<Box<SnapperDiffReport>>,
    pub snapper_rollback_result: Option<Box<SnapperRollbackResult>>,

    pub acr_output_dir: Option<PathBuf>,
    pub acr_include_lrv_proxy: bool,
    pub acr_stitch_report: Option<Box<AcrStitchReport>>,

    pub macb_cluster_window_secs: i64,
    pub macb_timeline: Option<Box<MacbTimelineReport>>,
    pub macb_csv: Option<String>,

    pub keyword_query: String,
    pub keyword_use_regex: bool,
    pub keyword_use_free_map: bool,
    pub keyword_search_report: Option<Box<KeywordSearchReport>>,

    pub nsrl_skip_known_good: bool,
    pub nsrl_filter_report: Option<Box<NsrlFilterReport>>,

    pub external_carving_rule_count: usize,
    pub external_carving_rules_path: Option<PathBuf>,

    pub active_unlocked_session_id: Option<String>,
    pub unlocked_volume_info: Option<Box<UnlockVolumeInfo>>,
    pub unlock_passphrase_draft: String,
    pub unlock_use_recovery_key: bool,

    pub raid_level: VirtualRaidLevel,
    pub raid_layout: VirtualRaidLayout,
    pub raid_chunk_size_bytes: u64,
    pub raid_sector_size: u32,
    pub raid_member_paths: Vec<Option<PathBuf>>,
    pub raid_member_stashed_paths: Vec<Option<PathBuf>>,
    pub raid_new_member_draft: String,
    pub raid_session_id: Option<String>,
    pub raid_inspection: Option<Box<VirtualRaidInspection>>,

    pub smart_transition_alert: Option<Box<SmartTransitionAlert>>,
    pub evacuation_wizard_open: bool,
    pub evacuation_dest_dir: Option<PathBuf>,
    pub evacuation_include_disk_image_fallback: bool,
    pub evacuation_plan: Option<Box<EmergencyEvacuationPlan>>,
    pub evacuation_summary: Option<Box<EmergencyEvacuationSummary>>,

    // PR 4.2: Triage-First Entry, Interactive Hex/Structure Inspector, Noise Filter, Heatmap & Custody Manifest
    pub triage_guide_open: bool,
    pub hide_noise_and_corrupt: bool,
    pub write_custody_manifest: bool,
    pub last_custody_manifest_path: Option<PathBuf>,
    pub inline_unlock_drawer_open: bool,
    pub selected_heatmap_bin: Option<usize>,
    pub hex_search_query: String,
    pub hex_search_is_hex: bool,
    pub hex_search_hits: Vec<HexSearchHit>,
    pub hex_entropy_bins: Vec<EntropyBin>,
    pub hex_entropy_sparkline: String,
    pub hex_overlays: Vec<StructureOverlay>,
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
            cached_filtered_trash_indices: Vec::new(),
            cached_trash_filter_key: (0, String::new(), String::new()),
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
            snapshot_history_pattern: "*".to_string(),
            snapshot_history_regex: false,
            snapshot_history_report: None,
            unified_diff_base_id: String::new(),
            unified_diff_target_id: String::new(),
            unified_snapshot_diff: None,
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
            candidates_version: 0,
            candidate_index: HashMap::new(),
            cached_filtered_candidate_indices: CandidateFilterCache::default(),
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
            mp4_mdat_strategy: MdatStrategy::InterleavedAvScan,
            ddrescue_domain_mapfile_enabled: false,
            ddrescue_domain_mapfile_path: None,
            ddrescue_use_allocated_domain_from_fs: false,
            ddrescue_fill_mode_marker: String::new(),
            ddrescue_thermal_pause_celsius: Some(55),
            ddrescue_thermal_resume_celsius: Some(48),
            last_domain_mapfile_report: None,
            last_fill_mode_report: None,
            bad_sector_impact_reports: Vec::new(),
            snapper_config_name: "root".to_string(),
            snapper_pre_id_draft: "1".to_string(),
            snapper_post_id_draft: "2".to_string(),
            snapper_diff_report: None,
            snapper_rollback_result: None,
            acr_output_dir: None,
            acr_include_lrv_proxy: false,
            acr_stitch_report: None,
            macb_cluster_window_secs: 60,
            macb_timeline: None,
            macb_csv: None,
            keyword_query: String::new(),
            keyword_use_regex: false,
            keyword_use_free_map: true,
            keyword_search_report: None,
            nsrl_skip_known_good: false,
            nsrl_filter_report: None,
            external_carving_rule_count: 0,
            external_carving_rules_path: None,
            active_unlocked_session_id: None,
            unlocked_volume_info: None,
            unlock_passphrase_draft: String::new(),
            unlock_use_recovery_key: false,
            raid_level: VirtualRaidLevel::Raid5,
            raid_layout: VirtualRaidLayout::LeftSymmetric,
            raid_chunk_size_bytes: 64 * 1024,
            raid_sector_size: 512,
            raid_member_paths: Vec::new(),
            raid_member_stashed_paths: Vec::new(),
            raid_new_member_draft: String::new(),
            raid_session_id: None,
            raid_inspection: None,
            smart_transition_alert: None,
            evacuation_wizard_open: false,
            evacuation_dest_dir: None,
            evacuation_include_disk_image_fallback: false,
            evacuation_plan: None,
            evacuation_summary: None,
            triage_guide_open: true,
            hide_noise_and_corrupt: false,
            write_custody_manifest: false,
            last_custody_manifest_path: None,
            inline_unlock_drawer_open: true,
            selected_heatmap_bin: None,
            hex_search_query: String::new(),
            hex_search_is_hex: true,
            hex_search_hits: Vec::new(),
            hex_entropy_bins: Vec::new(),
            hex_entropy_sparkline: String::new(),
            hex_overlays: Vec::new(),
        }
    }
}

impl RecoveryState {
    pub(crate) fn select_snapshot_root(&mut self, id: Option<String>) {
        self.selected_snapshot_id = id;
        self.snapshot_rel_path.clear();
        self.snapshot_entries.clear();
        self.selected_snapshot_paths.clear();
    }

    /// Rebuilds cached filtered trash item indices on [`RecoveryState`].
    pub fn rebuild_trash_cache(&mut self, global_search: &str) {
        self.cached_filtered_trash_indices = self.compute_filtered_trash_indices(global_search);
        self.cached_trash_filter_key = (
            self.trash_items.len(),
            self.trash_search.clone(),
            global_search.to_string(),
        );
    }

    fn is_trash_cache_valid(&self, global_search: &str) -> bool {
        self.cached_trash_filter_key.0 == self.trash_items.len()
            && self.cached_trash_filter_key.1 == self.trash_search
            && self.cached_trash_filter_key.2 == global_search
    }

    fn compute_filtered_trash_indices(&self, global_search: &str) -> Vec<usize> {
        let local_q = self.trash_search.trim().to_ascii_lowercase();
        let global_q = global_search.trim().to_ascii_lowercase();
        self.trash_items
            .iter()
            .enumerate()
            .filter_map(|(idx, item)| {
                if local_q.is_empty() && global_q.is_empty() {
                    return Some(idx);
                }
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
                (matches_local && matches_global).then_some(idx)
            })
            .collect()
    }

    /// Returns count of filtered Trash items in `O(1)` when cache is warm.
    pub fn filtered_trash_items_len(&self, global_search: &str) -> usize {
        if self.is_trash_cache_valid(global_search) {
            self.cached_filtered_trash_indices.len()
        } else {
            self.compute_filtered_trash_indices(global_search).len()
        }
    }

    /// Returns filtered Trash item at `idx` in `O(1)` when cache is warm.
    pub fn filtered_trash_item_at(&self, global_search: &str, idx: usize) -> Option<&TrashItem> {
        if self.is_trash_cache_valid(global_search) {
            self.cached_filtered_trash_indices
                .get(idx)
                .and_then(|&src| self.trash_items.get(src))
        } else {
            let indices = self.compute_filtered_trash_indices(global_search);
            indices.get(idx).and_then(|&src| self.trash_items.get(src))
        }
    }

    /// Returns filtered Trash items matching `trash_search` (and global `search_query` if passed).
    pub fn filtered_trash_items(&self, global_search: &str) -> Vec<&TrashItem> {
        if self.is_trash_cache_valid(global_search) {
            return self
                .cached_filtered_trash_indices
                .iter()
                .filter_map(|&idx| self.trash_items.get(idx))
                .collect();
        }
        self.compute_filtered_trash_indices(global_search)
            .into_iter()
            .filter_map(|idx| self.trash_items.get(idx))
            .collect()
    }

    fn candidate_filter_key(&self, global_search: &str) -> CandidateFilterKey {
        let mut h = DefaultHasher::new();
        if let Some(first) = self.candidates.first() {
            first.id.hash(&mut h);
            first.size_bytes.hash(&mut h);
            first.original_name.hash(&mut h);
        }
        if let Some(last) = self.candidates.last() {
            last.id.hash(&mut h);
            last.size_bytes.hash(&mut h);
            last.original_name.hash(&mut h);
        }
        (
            self.candidates_version,
            self.candidates.as_ptr() as usize,
            self.candidates.len(),
            h.finish(),
            self.selected_categories.clone(),
            self.candidate_search.clone(),
            self.recoverability_filter.clone(),
            self.hide_noise_and_corrupt,
            global_search.to_string(),
        )
    }

    fn compute_filtered_candidate_indices(&self, global_search: &str) -> Vec<usize> {
        let local_q = self.candidate_search.trim().to_ascii_lowercase();
        let global_q = global_search.trim().to_ascii_lowercase();
        let has_text_query = !local_q.is_empty() || !global_q.is_empty();
        self.candidates
            .iter()
            .enumerate()
            .filter_map(|(idx, c)| {
                if !self.selected_categories.is_empty()
                    && !self.selected_categories.contains(&c.category)
                {
                    return None;
                }
                if self.hide_noise_and_corrupt && is_noise_or_corrupt_candidate(c) {
                    return None;
                }
                if let Some(rf) = &self.recoverability_filter {
                    let key = recoverability_filter_key(c.recoverability);
                    if key != rf {
                        return None;
                    }
                }
                if !has_text_query {
                    return Some(idx);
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
                (matches_local && matches_global).then_some(idx)
            })
            .collect()
    }

    fn ensure_filtered_candidate_indices(&self, global_search: &str) -> Vec<usize> {
        let key = self.candidate_filter_key(global_search);
        {
            let cache = self.cached_filtered_candidate_indices.inner.borrow();
            if let Some((k, indices)) = &cache.entry
                && *k == key
            {
                return indices.clone();
            }
        }
        let indices = self.compute_filtered_candidate_indices(global_search);
        let mut cache = self.cached_filtered_candidate_indices.inner.borrow_mut();
        #[cfg(test)]
        {
            cache.recompute_count = cache.recompute_count.saturating_add(1);
        }
        cache.entry = Some((key, indices.clone()));
        indices
    }

    /// Returns count of filtered Recovery candidates in `O(1)` when cache is warm.
    pub fn filtered_candidates_len(&self, global_search: &str) -> usize {
        let key = self.candidate_filter_key(global_search);
        {
            let cache = self.cached_filtered_candidate_indices.inner.borrow();
            if let Some((k, indices)) = &cache.entry
                && *k == key
            {
                return indices.len();
            }
        }
        self.ensure_filtered_candidate_indices(global_search).len()
    }

    /// Returns filtered Recovery candidates matching category, recoverability, and search text.
    pub fn filtered_candidates(&self, global_search: &str) -> Vec<&RecoveryCandidate> {
        self.ensure_filtered_candidate_indices(global_search)
            .into_iter()
            .filter_map(|idx| self.candidates.get(idx))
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

    /// `true` when the active source is an encrypted container without an open in-RAM unlock session.
    pub fn blocks_deep_scan_until_unlocked(&self) -> bool {
        self.is_source_locked_encrypted() && self.active_unlocked_session_id.is_none()
    }

    /// Clears all discovered recovery candidates and their `O(1)` lookup index.
    pub fn clear_candidates(&mut self) {
        self.candidates.clear();
        self.candidate_index.clear();
        self.candidates_version = self.candidates_version.wrapping_add(1);
        self.cached_filtered_candidate_indices.invalidate();
    }

    /// Replaces all recovery candidates and rebuilds [`Self::candidate_index`] in `O(N)`.
    pub fn set_candidates(&mut self, candidates: Vec<RecoveryCandidate>) {
        self.candidates = candidates;
        self.candidate_index.clear();
        self.candidate_index.reserve(self.candidates.len());
        for (idx, candidate) in self.candidates.iter().enumerate() {
            self.candidate_index.insert(candidate.id, idx);
        }
        self.candidates_version = self.candidates_version.wrapping_add(1);
        self.cached_filtered_candidate_indices.invalidate();
    }

    /// Inserts or updates a single recovery candidate in `O(1)` amortized time.
    pub fn upsert_candidate(&mut self, candidate: RecoveryCandidate) {
        self.candidates_version = self.candidates_version.wrapping_add(1);
        self.cached_filtered_candidate_indices.invalidate();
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

    /// Recomputes byte-entropy sparkline bins and decoded structural overlays from
    /// `sector_hex_bytes` at `sector_hex_offset`.
    pub fn refresh_hex_overlays_from_bytes(&mut self) {
        self.hex_overlays =
            decode_structure_overlays(&self.sector_hex_bytes, self.sector_hex_offset);
        if self.sector_hex_bytes.is_empty() {
            self.hex_entropy_bins.clear();
            self.hex_entropy_sparkline.clear();
            return;
        }
        let count = 16usize.min(self.sector_hex_bytes.len()).max(1);
        let chunk_sz = (self.sector_hex_bytes.len() / count).max(1);
        let mut bins = Vec::with_capacity(count);
        for i in 0..count {
            let s = i * chunk_sz;
            let e = if i + 1 == count {
                self.sector_hex_bytes.len()
            } else {
                (s + chunk_sz).min(self.sector_hex_bytes.len())
            };
            let ent = shannon_entropy_bytes(&self.sector_hex_bytes[s..e]);
            bins.push(EntropyBin {
                offset: self.sector_hex_offset.saturating_add(s as u64),
                length: (e - s) as u64,
                shannon_entropy: ent,
                classification: classify_entropy(ent),
            });
        }
        self.hex_entropy_sparkline = format_entropy_sparkline(&bins);
        self.hex_entropy_bins = bins;
    }

    /// Computes bad-sector impact reports against `candidates` directly from the active
    /// `ddrescue_summary` bad ranges so clicking any heatmap bin immediately displays affected
    /// files even before or without a persisted session database.
    pub fn compute_local_bad_sector_impact(&mut self) {
        let Some(ref sum) = self.ddrescue_summary else {
            return;
        };
        if self.candidates.is_empty() || sum.bad_ranges.is_empty() {
            return;
        }
        let map = DdrescueMapfile {
            current_pos: sum.total_bytes,
            current_phase: DdrescuePhase::Finished,
            current_pass: 1,
            total_bytes: sum.total_bytes,
            sector_size: 512,
            ranges: sum
                .bad_ranges
                .iter()
                .map(|ext| DdrescueMapRange {
                    offset: ext.offset,
                    length: ext.length,
                    status: DdrescueRangeStatus::BadSector,
                })
                .collect(),
            comments: Vec::new(),
        };
        self.bad_sector_impact_reports = analyze_bad_sector_impact(&map, &self.candidates);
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
        let domain_mapfile_path = if self.ddrescue_domain_mapfile_enabled {
            self.ddrescue_domain_mapfile_path.clone()
        } else {
            None
        };
        let fill_mode_marker = {
            let trimmed = self.ddrescue_fill_mode_marker.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };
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
            domain_mapfile_path,
            use_allocated_domain_from_fs: self.ddrescue_use_allocated_domain_from_fs,
            fill_mode_marker,
            thermal_pause_celsius: self.ddrescue_thermal_pause_celsius,
            thermal_resume_celsius: self.ddrescue_thermal_resume_celsius,
        }
    }

    /// Clears and zeroizes any pending unlock passphrase draft in memory.
    pub fn clear_unlock_secret(&mut self) {
        #[cfg(feature = "rune-ui")]
        {
            use zeroize::Zeroize;
            self.unlock_passphrase_draft.zeroize();
        }
        #[cfg(not(feature = "rune-ui"))]
        {
            // Overwrite capacity before clearing even without the `zeroize` optional dep.
            self.unlock_passphrase_draft.replace_range(.., "");
            self.unlock_passphrase_draft.clear();
        }
    }

    /// Builds a [`VirtualRaidConfig`] from the current RAID builder fields.
    pub fn virtual_raid_config(&self) -> VirtualRaidConfig {
        let members = self
            .raid_member_paths
            .iter()
            .enumerate()
            .map(|(slot_index, path)| VirtualRaidMemberSpec {
                slot_index,
                path: path.clone(),
                data_offset_bytes: 0,
                member_size_bytes: None,
            })
            .collect();
        VirtualRaidConfig {
            level: self.raid_level,
            layout: self.raid_layout,
            chunk_size_bytes: self.raid_chunk_size_bytes.max(512),
            sector_size: self.raid_sector_size.max(512),
            members,
            raid10_copies: 2,
            array_size_bytes: None,
        }
    }

    /// Builds [`AcrStitchOptions`] for reference-free ACR camera video stitching.
    pub fn acr_stitch_options(&self) -> AcrStitchOptions {
        AcrStitchOptions {
            dry_run: self.dry_run,
            include_lrv_proxy: self.acr_include_lrv_proxy,
            allow_unknown_destination: self.allow_unknown_destination,
            ..AcrStitchOptions::default()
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

/// Returns `true` when `c` is likely OS/NSRL noise or `<50%` intact/corrupted (used by the
/// 1-click "Hide OS/NSRL noise & <50% corrupt" triage filter).
#[must_use]
pub fn is_noise_or_corrupt_candidate(c: &RecoveryCandidate) -> bool {
    match c.recoverability {
        Recoverability::Overwritten | Recoverability::TrimSuspected => return true,
        Recoverability::Partial { intact_pct } if intact_pct < 50 => return true,
        _ => {}
    }
    let ext = c.extension.to_ascii_lowercase();
    if matches!(
        ext.as_str(),
        "dll" | "sys" | "mui" | "cat" | "so" | "dylib" | "o" | "obj" | "tmp" | "bak"
    ) {
        return true;
    }
    if let Some(ref name) = c.original_name {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "pagefile.sys"
                | "hiberfil.sys"
                | "swapfile.sys"
                | "thumbs.db"
                | "desktop.ini"
                | ".ds_store"
        ) {
            return true;
        }
    }
    if let Some(ref vpath) = c.virtual_path {
        let lower = vpath.to_ascii_lowercase();
        if lower.contains("system volume information")
            || lower.contains("/windows/winsxs/")
            || lower.contains("/windows/system32/")
            || lower.contains("/usr/lib/")
            || lower.contains("/system/library/")
        {
            return true;
        }
    }
    false
}

/// Human-readable fallback label for a [`MediaCategory`].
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

/// Localized label for a [`MediaCategory`].
pub fn media_category_label_localized(
    lang: broomie_core::Language,
    cat: MediaCategory,
) -> &'static str {
    let key = match cat {
        MediaCategory::Image => "recovery.media_cat.image",
        MediaCategory::Document => "recovery.media_cat.document",
        MediaCategory::Archive => "recovery.media_cat.archive",
        MediaCategory::Audio => "recovery.media_cat.audio",
        MediaCategory::Video => "recovery.media_cat.video",
        MediaCategory::Database => "recovery.media_cat.database",
        MediaCategory::Other => "recovery.media_cat.other",
    };
    broomie_i18n::tr(lang, key)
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

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_core::recovery::{
        Extent, RecoveryCandidate, RecoveryTier, RecoveryTimestamps, ValidationLevel,
    };

    fn mk_candidate(
        id: u64,
        name: &str,
        category: MediaCategory,
        recoverability: Recoverability,
    ) -> RecoveryCandidate {
        RecoveryCandidate {
            id,
            tier: RecoveryTier::RawCarving,
            kind: "png".to_string(),
            category,
            extension: "png".to_string(),
            original_name: Some(name.to_string()),
            virtual_path: Some(format!("/recovered/{name}")),
            offset: id * 4096,
            size_bytes: 4096,
            extents: vec![Extent {
                offset: id * 4096,
                length: 4096,
            }],
            validation: ValidationLevel::Validated,
            recoverability,
            timestamps: RecoveryTimestamps {
                modified: None,
                created: None,
                accessed: None,
                mft_changed: None,
            },
            resident_data: None,
        }
    }

    #[test]
    fn filtered_candidates_cache_hits_and_invalidates_on_mutations() {
        let mut rec = RecoveryState::default();
        rec.set_candidates(vec![
            mk_candidate(1, "Alpha.png", MediaCategory::Image, Recoverability::High),
            mk_candidate(
                2,
                "Report.pdf",
                MediaCategory::Document,
                Recoverability::Overwritten,
            ),
        ]);

        assert_eq!(rec.filtered_candidates("").len(), 2);
        assert_eq!(rec.cached_filtered_candidate_indices.recompute_count(), 1);
        assert_eq!(rec.filtered_candidates_len(""), 2);
        assert_eq!(rec.filtered_candidates("").len(), 2);
        assert_eq!(
            rec.cached_filtered_candidate_indices.recompute_count(),
            1,
            "repeated filtered_candidates calls must hit index cache"
        );

        // Search filter change invalidates cache.
        rec.candidate_search = "report".to_string();
        let matched = rec.filtered_candidates("");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, 2);
        assert_eq!(rec.cached_filtered_candidate_indices.recompute_count(), 2);

        // Global search change invalidates cache.
        rec.candidate_search.clear();
        assert_eq!(rec.filtered_candidates("alpha").len(), 1);
        assert_eq!(rec.cached_filtered_candidate_indices.recompute_count(), 3);

        // Category filter change invalidates cache.
        rec.selected_categories.insert(MediaCategory::Image);
        assert_eq!(rec.filtered_candidates("").len(), 1);
        assert_eq!(rec.cached_filtered_candidate_indices.recompute_count(), 4);

        // Upserting a new candidate invalidates cache.
        rec.selected_categories.clear();
        rec.upsert_candidate(mk_candidate(
            3,
            "Video.mp4",
            MediaCategory::Video,
            Recoverability::High,
        ));
        assert_eq!(rec.filtered_candidates("").len(), 3);
        assert_eq!(rec.cached_filtered_candidate_indices.recompute_count(), 5);

        // Direct Vec push (bypassing upsert_candidate) is still caught by slice signature.
        rec.candidates.push(mk_candidate(
            4,
            "Direct.jpg",
            MediaCategory::Image,
            Recoverability::Unverified,
        ));
        assert_eq!(rec.filtered_candidates("").len(), 4);
        assert_eq!(rec.cached_filtered_candidate_indices.recompute_count(), 6);
    }
}
