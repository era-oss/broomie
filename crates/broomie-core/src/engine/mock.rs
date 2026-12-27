use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use broomie_analyzer::{
    AppPermissionEntry, AppRemnant, AppSource, BadExtensionEntry, BatchUninstallReport,
    BrokenFileEntry, BrokenFilesReport, BrowserExtensionInfo, BtrfsCompressionCodecStats,
    BtrfsCompsizeReport, BundlePackageChange, BundlePackageEntry, ConfigReference,
    CorruptedVideoReport, DiskTreeNode, DiskTreeScanExtras, DuplicateGroup, DuplicateReport,
    FilenameSanitizeApplyResult, FilenameSanitizeReport, HiddenSpaceInsight, HygieneScanReport,
    InstallDiffReport, InstallSnapshot, InstalledApp, LargeFileEntry, MachineBundle,
    MachineBundleDiff, McpBaselineStatus, McpCapabilityTag as AnalyzerMcpCapTag,
    McpFindingCategory, McpSecretMigrationResult, McpSecurityFinding, McpSecurityReport,
    McpSecuritySeverity, McpServerDiscovered, MediaDuplicateGroup, MediaDuplicateReport,
    MediaElfHygieneReport, MediaItem, MediaKind, NonStrippedElfReport, OrphanedAppEntry,
    OutdatedPackage, OutdatedReport, PackageDiskBucket, PackageOwnershipReport, PermissionCategory,
    PersistenceAuditReport, PersistenceCategory, PersistenceEntry, PersistenceScope,
    PrivacyPermissionsReport, PupScanReport, RemnantConfidence, RemnantKind, RemoteSshScanReport,
    SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity, StartupBackend,
    StartupEntry, TracedFileMeta, TracedPathEntry, UniversalUpgradeCandidate, UnpackagedPathEntry,
    UpgradeDecision, VolumeSpaceBreakdown, WorktreeReflinkReport, ZeroLossDedupeItemResult,
    ZeroLossDedupeReport, build_upgrade_plan, diff_disk_snapshots, export_ncdu_binary,
    export_ncdu_json, is_personal_user_data_remnant, official_uninstaller_warning,
    reconcile_volume_space,
};
use broomie_cleaners::privacy::{
    FileMetadataReport, MetadataFinding, MetadataFormat, MetadataScrubResult, OsTraceEntry,
    OsTraceKind,
};
use broomie_cleaners::{
    AgentStorageEntry, AgentStorageKind, AgentStorageReport, AiModelDuplicateCluster, AiModelEntry,
    AiModelInventory, AiModelReflinkDedupeReport, AiModelRuntime, AndroidGradleEntry,
    AndroidGradleInventory, AndroidGradleKind, BuildxBuilderInfo, CleanItem, CleanMethod,
    CleanerCategory, CloudProviderSummary, CloudStorageSummary, ContainerImageInfo,
    ContainerInventory, ContainerRuntimeKind, ContainerVolumeInfo, DockerDfBreakdown,
    DomainStorageEntry, GitHygieneReport, GitRepoBloatInfo, GitWorktreeInfo, HostMemoryBudget,
    ProjectActivityStatus, RiskLevel, ScanFilter, ToolchainInventory, ToolchainStoreEntry,
    ToolchainStoreKind, VmCompactionPlan, VmDiskEntry, VmDiskInventory, VmDiskKind, VmDiskRuntime,
    Winapp2ImportOptions, WipeFreeSpaceReport, XcodeArtifactEntry, XcodeArtifactKind,
    XcodeInventory, import_cleanerml_xml, transpile_winapp2_ini_with_options,
    validate_community_rule_toml,
};
use broomie_monitor::{
    AgentNode, AgentQuotaReport, AgentRole, AgentState, AgentTreeSnapshot, AgentUsageReport,
    AggregatedAppGroup, BackupHealthReport, BandwidthCaptureMode, BatteryHealth, BootPhaseKind,
    BootPhaseSpan, BootProfileReport, BootServiceDelta, CausalEdge, CausalEdgeKind,
    CausalForensicsGraph, CausalNode, CausalNodeKind, DeepSensorsSnapshot, DiskSmartHealth,
    DiskStats, EcmpFlowPath, EcmpHopSummary, EcmpTracerouteReport, GpuDeviceTelemetry,
    HardwareHealthSnapshot, HarnessUsageSummary, JunkReport, LanNeighborEntry, LinuxPsiMetrics,
    ListeningPortEntry, LowDiskAlert, McpAlertSeverity, McpFirewallAlert, McpFirewallReport,
    McpViolationKind, NetworkInterfaceSummary, NetworkTimelineReport, PcapInspectReport,
    ProBalancePassReport, ProcessBandwidthEntry, ProcessBandwidthSnapshot, ProcessGpuUsage,
    ProcessSocketSummary, PsiMetricLine, PsiResourceMetrics, ReapAction, ReapReport,
    RemoteHostTraffic, ResourceSnapshot, RollingQuotaWindow, SentinelStatus, ServicePortCatalog,
    SleepBlockerEntry, SmartCareContextEvaluation, SmartCareDeferReason, SmartHealthGrade,
    SmartPredictiveReport, SmartProtocol, SmartStoryReport, SmartTrendDelta, SocketConnectionRow,
    SocketInspectionSnapshot, SsdTrimAndBenchmarkReport, SystemHardwareSpec, TimerStatus,
    TopProcessEntry, UsageTokenTotals, WifiConnectionObservation, enrich_remote_endpoint,
    enrich_socket_remote_endpoints, parse_remote_endpoint_host_port,
};
use broomie_platform::permissions::SystemPermissionsSnapshot;
use broomie_platform::{
    AppGroupSource, BinaryTrustInfo, CloudProvider, DevToolchain, ElevationCredential,
    ElevationPassword, ElevationPlan, ElevationTool, FileLockHolder, FileLockReport, LinuxDistro,
    MockProcessBackend, OsKind, PackageManager, PickedWindowTarget, PlatformProfile,
    PrivilegeLevel, ProcessInfo, ProcessInspector, StandardPaths, TrustStatus,
    VolumeSanitizationProfile,
};
use broomie_recovery::{
    DestinationCheck, EmergencyEvacuationItem, EmergencyEvacuationPlan,
    EmergencyEvacuationPriority, EmergencyEvacuationSummary, EncryptedContainerKind, MdatStrategy,
    MemorySource, Mp4RepairReport, PreMutationRollbackResult, QuarantineRestoreOutcome, ReadAt,
    UnlockVolumeInfo, VaultProtectOutcome, VaultPruneSummary, VaultRestoreOutcome,
    VaultSnapshotItem,
};
use broomie_storage::{
    AppSleepStateRecord, AuditChainVerificationReport, AuditRecord, CleanerReclaimedBucket,
    DailyReclaimedBucket, DirGrowthRecord, DiskSnapshotSummary, InstallTraceRecord,
    ProcessWriteSummary, QuarantineEntryRecord, SentinelEventRecord, SpaceReclaimedAnalytics,
    VaultEntryRecord,
};
use chrono::{Duration as ChronoDuration, Utc};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::autostart::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, resolve_autostart_command,
};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::diagnostics::{DiagnosticLevel, DiagnosticLogStore};
use crate::error::{BroomieError, SafetyError};
use crate::events::{
    AccessClass, AgentFlightSessionSummary, AiModelsVramReport, CleanItemOutcome, CleanSummary,
    CoreBackend, CoreCommand, CoreEvent, DatasetPackKind, DatasetStatusEntry, DevInfraInventory,
    FlightRewindReport, HelperServiceStatus, ScanSummary, VirusTotalHashVerdict,
    WslVhdxCompactReport,
};
use crate::explainer::explain_entity;
use crate::hidden_insights::HiddenSpaceInsightCleanResult;
use crate::hygiene::{select_hygiene_items, validate_hygiene_profile_name};
use crate::llm::{LlmModelDescriptor, LlmProbeResult, LlmProtocol};
use crate::optimizer::{
    OptimizationAction, OptimizationApplyResult, OptimizationCategory, OptimizationOutcome,
    OptimizationRecommendation, OptimizationReport, OptimizationRisk, OptimizationSeverity,
    OptimizationSummary,
};
use crate::plan::build_cleanup_plan;
use crate::proposal::{
    PROPOSAL_DEFAULT_TTL_SECS, build_signed_cleanup_proposal, verify_signed_cleanup_proposal,
};
use crate::recovery_bridge::execute_mock_recovery_command;
use crate::remote_upgrade::{
    RemoteHostProbe, RemoteHostUpgradeOutcome, RemoteUpgradePlan, RemoteUpgradeReport,
};
use crate::safety::clean_item_from_basket_item;
use crate::slim::SlimExecutionOutcome;
use crate::smart_care::{SmartCareApplyResult, SmartCareReport, filter_smart_care_safe_items};
use crate::touchid::TouchIdStatus;
use crate::update::{UPDATE_CHECK_INTERVAL_SECS, UpdateApplyResult, UpdateCheckResult};
use crate::upgrade::{
    PreUpgradeSnapshotOutcome, UniversalUpgradeApplyResult, UpgradeItemExecOutcome,
};

use super::RealCoreBackend;
use super::monitor_agents::safe_since_timestamp;
use super::scan_clean::compute_scan_totals;
use super::tools_optimize::{
    format_optimization_command, merge_upgrade_policy, normalize_virustotal_sha256,
    optimization_risk_str, validate_virustotal_opt_in,
};
use super::v14::{
    DEFAULT_UNLOCK_SESSION_TTL, UnlockedVolumeEntry, clear_all_unlocked_volumes,
    close_unlocked_volume, insert_unlocked_volume,
};

/// Deterministic offline [`CoreBackend`] populated with realistic fixtures for testing TUI, MCP,
/// CLI, and Rune GUI without touching real host files.
pub struct MockCoreBackend {
    profile: PlatformProfile,
    paths: StandardPaths,
    config: RwLock<BroomieConfig>,
    items: Vec<CleanItem>,
    optimizations: Vec<OptimizationRecommendation>,
    startup: RwLock<Vec<StartupEntry>>,
    apps: Vec<InstalledApp>,
    remnants: Vec<AppRemnant>,
    audit_logs: RwLock<Vec<AuditRecord>>,
    diagnostics: DiagnosticLogStore,
    timer_status: RwLock<TimerStatus>,
    hygiene_timers: RwLock<HashMap<String, TimerStatus>>,
    sentinel_status: RwLock<SentinelStatus>,
    sentinel_events: RwLock<Vec<SentinelEventRecord>>,
    auto_start: RwLock<(bool, AutoStartMode)>,
    disk_snapshots: RwLock<Vec<(DiskSnapshotSummary, DiskTreeNode)>>,
    install_traces: RwLock<Vec<InstallTraceRecord>>,
    vault_entries: RwLock<Vec<VaultEntryRecord>>,
    expected_elevation_password: Option<String>,
    passwordless_elevation: AtomicBool,
    read_only: bool,
    simulated_daemon_busy: RwLock<Option<(usize, usize)>>,
    trash_emptied: RwLock<bool>,
    process_backend: Arc<MockProcessBackend>,
    unlocked_volumes: Arc<Mutex<HashMap<String, UnlockedVolumeEntry>>>,
    policy_envelopes: RwLock<Vec<crate::policy_envelope::SignedPolicyEnvelope>>,
    revoked_envelope_ids: RwLock<Vec<String>>,
    envelope_keypair: broomie_platform::crypto_sign::Ed25519Keypair,
    mock_network_usage: Arc<Mutex<broomie_monitor::NetworkUsageLedger>>,
}

impl Drop for MockCoreBackend {
    fn drop(&mut self) {
        clear_all_unlocked_volumes(&self.unlocked_volumes);
    }
}

impl Default for MockCoreBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockCoreBackend {
    /// Creates a deterministic [`MockCoreBackend`] with realistic fixtures for all subsystems.
    pub fn new() -> Self {
        let home = PathBuf::from("/home/mock-user");
        let paths = StandardPaths::for_home(home.clone());
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "broomie-mock".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("Hyprland".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: vec![PackageManager::Pacman, PackageManager::Yay],
            toolchains: vec![
                DevToolchain::Rust,
                DevToolchain::Node,
                DevToolchain::Python,
                DevToolchain::Docker,
            ],
            elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        };

        let items = Self::fixture_items(&home, &profile);
        let optimizations = Self::fixture_optimizations(&profile);
        let startup = vec![
            StartupEntry {
                id: "syncthing.service".to_string(),
                name: "Syncthing User Service".to_string(),
                command: "/usr/bin/syncthing serve".to_string(),
                enabled: true,
                backend: StartupBackend::SystemdUser,
                source_path: Some(home.join(".config/systemd/user/syncthing.service")),
            },
            StartupEntry {
                id: "discord".to_string(),
                name: "Discord".to_string(),
                command: "/usr/bin/discord --start-minimized".to_string(),
                enabled: false,
                backend: StartupBackend::XdgAutostart,
                source_path: Some(home.join(".config/autostart/discord.desktop")),
            },
        ];

        let apps = vec![
            InstalledApp {
                name: "Visual Studio Code".to_string(),
                identifier: "code".to_string(),
                version: Some("1.96.0".to_string()),
                install_path: Some(PathBuf::from("/usr/share/code")),
                estimated_size_bytes: Some(380 * 1024 * 1024),
                installed_at: chrono::DateTime::from_timestamp(1_735_689_600, 0),
                source: AppSource::Pacman,
                icon_path: None,
            },
            InstalledApp {
                name: "Slack".to_string(),
                identifier: "com.slack.Slack".to_string(),
                version: Some("4.41.0".to_string()),
                install_path: None,
                estimated_size_bytes: Some(240 * 1024 * 1024),
                installed_at: chrono::DateTime::from_timestamp(1_738_368_000, 0),
                source: AppSource::Flatpak,
                icon_path: None,
            },
        ];

        let remnants = vec![
            AppRemnant {
                app_name: "old-editor".to_string(),
                path: home.join(".config/old-editor"),
                size_bytes: 18 * 1024 * 1024,
                kind: RemnantKind::Config,
            },
            AppRemnant {
                app_name: "legacy-chat".to_string(),
                path: home.join(".cache/legacy-chat"),
                size_bytes: 64 * 1024 * 1024,
                kind: RemnantKind::Cache,
            },
        ];

        let audit_logs = vec![AuditRecord {
            id: Some(1),
            session_id: "mock-session-0".to_string(),
            timestamp: Utc::now() - ChronoDuration::hours(2),
            cleaner_id: "system.common".to_string(),
            path: home
                .join(".cache/thumbnails")
                .to_string_lossy()
                .into_owned(),
            size_bytes: 42 * 1024 * 1024,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        }];

        let timer_status = TimerStatus {
            installed: false,
            backend: "systemd-user".to_string(),
            unit_path: Some(home.join(".config/systemd/user/broomie-radar.timer")),
            interval_minutes: None,
            detail: "systemd --user timer not installed".to_string(),
            active: Some(false),
            ..TimerStatus::default()
        };

        let sentinel_status = SentinelStatus {
            watch_paths: vec![
                home.join(".local/share/applications"),
                home.join(".local/share/Trash"),
            ],
            service_installed: false,
            backend: "systemd-user".to_string(),
            unit_path: Some(home.join(".config/systemd/user/broomie-sentinel.service")),
            detail: "systemd --user sentinel service not installed".to_string(),
            active: Some(false),
        };

        let sentinel_events = vec![SentinelEventRecord {
            id: Some(1),
            captured_at: Utc::now() - ChronoDuration::minutes(15),
            app_name: "Slack".to_string(),
            trigger_path: home
                .join(".local/share/Trash/files/Slack.desktop")
                .to_string_lossy()
                .into_owned(),
            event_kind: "app_trashed".to_string(),
            remnant_count: 2,
            remnant_bytes: 18 * 1024 * 1024,
            detail_json: serde_json::json!({
                "trigger_kind": "app_trashed",
                "remnants": [
                    {
                        "path": home.join(".config/Slack").to_string_lossy(),
                        "size_bytes": 12 * 1024 * 1024,
                        "kind": "Config"
                    },
                    {
                        "path": home.join(".cache/Slack").to_string_lossy(),
                        "size_bytes": 6 * 1024 * 1024,
                        "kind": "Cache"
                    }
                ]
            })
            .to_string(),
            acknowledged: false,
        }];

        let diagnostics = DiagnosticLogStore::new(500);
        diagnostics.record(
            DiagnosticLevel::Warn,
            "broomie_cleaners::dev::docker",
            "Docker daemon is not running; skipping container prune scan",
            Some("socket=/var/run/docker.sock\nstatus=unavailable".to_string()),
        );
        diagnostics.record(
            DiagnosticLevel::Error,
            "broomie_core::safety",
            "Failed to trash protected cache entry due to permission denied",
            Some(
                "path=/var/cache/pacman/pkg/example.pkg.tar.zst\nerror=EACCES: Permission denied"
                    .to_string(),
            ),
        );

        let initial_tree = Self::build_fixture_disk_tree(home.clone());
        let initial_snapshot = DiskSnapshotSummary {
            id: "mock-disksnap-1".to_string(),
            root_path: initial_tree.path.to_string_lossy().into_owned(),
            label: Some("Baseline".to_string()),
            captured_at_ms: (Utc::now() - ChronoDuration::days(1)).timestamp_millis(),
            total_bytes: initial_tree.size_bytes,
            file_count: initial_tree.file_count,
            dir_count: initial_tree.dir_count,
        };

        let initial_install_trace = InstallTraceRecord {
            id: "mock-trace-1".to_string(),
            app_name: "SampleTool".to_string(),
            created_at: Utc::now() - ChronoDuration::hours(6),
            roots: vec![home.join(".config").to_string_lossy().into_owned()],
            added_paths: vec![
                home.join(".config/sample-tool")
                    .to_string_lossy()
                    .into_owned(),
            ],
            modified_paths: Vec::new(),
            total_added_bytes: 2 * 1024 * 1024,
        };

        let vault_dir = paths.data_dir.join("vault");
        let docs_root = home.join("Documents");
        let initial_vault_entries = vec![
            VaultEntryRecord {
                id: "mock-vault-1".to_string(),
                original_path: docs_root.join("notes.md").to_string_lossy().into_owned(),
                vault_path: vault_dir
                    .join("mock-vault-1_notes.md")
                    .to_string_lossy()
                    .into_owned(),
                size_bytes: 16_384,
                blake3_hex: "a".repeat(64),
                created_at: Utc::now() - ChronoDuration::days(1),
                expires_at: Utc::now() + ChronoDuration::days(13),
                watched_root: docs_root.to_string_lossy().into_owned(),
                used_cow_clone: true,
            },
            VaultEntryRecord {
                id: "mock-vault-expired".to_string(),
                original_path: docs_root.join("draft.txt").to_string_lossy().into_owned(),
                vault_path: vault_dir
                    .join("mock-vault-expired_draft.txt")
                    .to_string_lossy()
                    .into_owned(),
                size_bytes: 4_096,
                blake3_hex: "b".repeat(64),
                created_at: Utc::now() - ChronoDuration::days(20),
                expires_at: Utc::now() - ChronoDuration::days(6),
                watched_root: docs_root.to_string_lossy().into_owned(),
                used_cow_clone: false,
            },
        ];

        Self {
            profile,
            paths,
            config: RwLock::new(BroomieConfig::default()),
            items,
            optimizations,
            startup: RwLock::new(startup),
            apps,
            remnants,
            audit_logs: RwLock::new(audit_logs),
            diagnostics,
            timer_status: RwLock::new(timer_status),
            hygiene_timers: RwLock::new(HashMap::new()),
            sentinel_status: RwLock::new(sentinel_status),
            sentinel_events: RwLock::new(sentinel_events),
            auto_start: RwLock::new((false, AutoStartMode::Gui)),
            disk_snapshots: RwLock::new(vec![(initial_snapshot, initial_tree)]),
            install_traces: RwLock::new(vec![initial_install_trace]),
            vault_entries: RwLock::new(initial_vault_entries),
            expected_elevation_password: None,
            passwordless_elevation: AtomicBool::new(false),
            read_only: false,
            simulated_daemon_busy: RwLock::new(None),
            trash_emptied: RwLock::new(false),
            process_backend: Arc::new(MockProcessBackend::default()),
            unlocked_volumes: Arc::new(Mutex::new(HashMap::new())),
            policy_envelopes: RwLock::new(Vec::new()),
            revoked_envelope_ids: RwLock::new(Vec::new()),
            envelope_keypair: broomie_platform::crypto_sign::Ed25519Keypair::from_seed_bytes(
                [0x42u8; 32],
            ),
            mock_network_usage: Arc::new(Mutex::new(mock_network_usage_ledger())),
        }
    }

    /// Configures simulated running OS processes for pre-clean blocker inspection and quit flows.
    pub fn with_mock_processes(mut self, procs: Vec<ProcessInfo>) -> Self {
        self.process_backend = Arc::new(MockProcessBackend::new(procs, 9999));
        self
    }

    /// Configures a custom [`MockProcessBackend`] (for stubborn PIDs, ancestors, or signal probes).
    pub fn with_process_backend(mut self, backend: Arc<MockProcessBackend>) -> Self {
        self.process_backend = backend;
        self
    }

    /// Returns a reference to the underlying mock process inspector/signaler.
    pub fn mock_process_backend(&self) -> &Arc<MockProcessBackend> {
        &self.process_backend
    }

    /// Marks this mock backend as read-only so mutating commands fail like `RealCoreBackend::with_read_only(true)`.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Configures the expected password for [`CoreCommand::CleanItemsElevated`] on this mock backend.
    pub fn with_elevation_password(mut self, pwd: impl Into<String>) -> Self {
        self.expected_elevation_password = Some(pwd.into());
        self
    }

    /// Configures whether cached/NOPASSWD elevation is simulated as available.
    pub fn with_passwordless_elevation(self, enabled: bool) -> Self {
        self.passwordless_elevation.store(enabled, Ordering::SeqCst);
        self
    }

    /// Toggles simulated `sudo -n` availability dynamically (useful for TOCTOU expiry tests).
    pub fn set_passwordless_elevation(&self, enabled: bool) {
        self.passwordless_elevation.store(enabled, Ordering::SeqCst);
    }

    fn validate_mock_elevation_password(&self, pwd: &ElevationPassword) -> Option<String> {
        if pwd.expose().contains(['\0', '\n', '\r']) {
            return Some("password cannot contain NUL or newline characters".to_string());
        }
        if pwd.is_empty() {
            return (!self.passwordless_elevation.load(Ordering::SeqCst))
                .then(|| "sudo passwordless session is not active; password required".to_string());
        }
        self.expected_elevation_password
            .as_deref()
            .filter(|expected| pwd.expose() != *expected)
            .map(|_| "Sorry, try again.".to_string())
    }

    /// Overrides the mock remnant fixtures (useful for testing `--keep-data` filtering).
    pub fn with_remnants(mut self, remnants: Vec<AppRemnant>) -> Self {
        self.remnants = remnants;
        self
    }

    /// Simulates an active busy daemon blocking non-forced `ApplyUpdate` (`force: false`).
    pub fn with_simulated_daemon_busy(
        self,
        active_jobs: usize,
        active_mutating_tasks: usize,
    ) -> Self {
        if let Ok(mut guard) = self.simulated_daemon_busy.write() {
            *guard = Some((active_jobs, active_mutating_tasks));
        }
        self
    }

    fn filter_mock_items(
        &self,
        profile: ScanProfile,
        filter: Option<ScanFilter>,
        include_recent_projects: bool,
    ) -> Vec<CleanItem> {
        let (effective_filter, _) = RealCoreBackend::scan_params(profile, filter);
        self.items
            .iter()
            .filter(|item| {
                if let Some(cats) = &effective_filter.categories
                    && !cats.contains(&item.category)
                {
                    return false;
                }
                if !effective_filter.include_elevation_locked && item.requires_elevation.is_some() {
                    return false;
                }
                if let Some(ids) = &effective_filter.only_ids
                    && !ids
                        .iter()
                        .any(|id| id == &item.cleaner_id || id == &item.id)
                {
                    return false;
                }
                include_recent_projects
                    || !matches!(item.activity, Some(ProjectActivityStatus::Recent { .. }))
            })
            .cloned()
            .collect()
    }

    fn fixture_items(home: &Path, profile: &PlatformProfile) -> Vec<CleanItem> {
        let journal_plan = ElevationPlan::for_command(
            profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum systemd journal logs older than 7 days",
        );
        vec![
            CleanItem {
                id: "system.common:thumbnails".to_string(),
                cleaner_id: "system.common".to_string(),
                label: "Thumbnail Cache".to_string(),
                path: home.join(".cache/thumbnails"),
                allowed_root: Some(home.join(".cache")),
                size_bytes: 48 * 1024 * 1024,
                file_count: 320,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "system.linux:journalctl".to_string(),
                cleaner_id: "system.linux".to_string(),
                label: "systemd Journal Logs (>7d)".to_string(),
                path: PathBuf::from("/var/log/journal"),
                allowed_root: None,
                size_bytes: 512 * 1024 * 1024,
                file_count: 24,
                category: CleanerCategory::System,
                risk: RiskLevel::Moderate,
                method: CleanMethod::CliCommand {
                    program: "journalctl".to_string(),
                    args: vec!["--vacuum-time=7d".to_string()],
                },
                selected_by_default: false,
                requires_elevation: journal_plan,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("Requires elevation".to_string()),
            },
            CleanItem {
                id: "browser.firefox:cache2".to_string(),
                cleaner_id: "browser.firefox".to_string(),
                label: "Firefox Cache2".to_string(),
                path: home.join(".cache/mozilla/firefox/default/cache2"),
                allowed_root: Some(home.join(".cache/mozilla/firefox/default")),
                size_bytes: 195 * 1024 * 1024,
                file_count: 1420,
                category: CleanerCategory::Browser,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "app.vscode:cached_data".to_string(),
                cleaner_id: "app.vscode".to_string(),
                label: "VS Code CachedData".to_string(),
                path: home.join(".config/Code/CachedData"),
                allowed_root: Some(home.join(".config/Code")),
                size_bytes: 110 * 1024 * 1024,
                file_count: 85,
                category: CleanerCategory::App,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "privacy.browser:firefox_cookies".to_string(),
                cleaner_id: "privacy.browser".to_string(),
                label: "Firefox Cookies".to_string(),
                path: home.join(".mozilla/firefox/default/cookies.sqlite"),
                allowed_root: Some(home.join(".mozilla/firefox/default")),
                size_bytes: 4 * 1024 * 1024,
                file_count: 1,
                category: CleanerCategory::Privacy,
                risk: RiskLevel::Caution,
                method: CleanMethod::SqliteDomainPrune {
                    tables: vec!["moz_cookies".to_string()],
                    whitelist_domains: vec!["github.com".to_string()],
                },
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("Domain-whitelisted SQLite prune".to_string()),
            },
            CleanItem {
                id: "dev.rust:cargo_cache".to_string(),
                cleaner_id: "dev.rust".to_string(),
                label: "Cargo Registry Cache (.crate archives)".to_string(),
                path: home.join(".cargo/registry/cache"),
                allowed_root: Some(home.join(".cargo/registry")),
                size_bytes: 620 * 1024 * 1024,
                file_count: 740,
                category: CleanerCategory::DevGlobal,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
            CleanItem {
                id: "dev.project:stale_rust".to_string(),
                cleaner_id: "dev.project".to_string(),
                label: "Rust target/ (stale-app)".to_string(),
                path: home.join("Projects/stale-app/target"),
                allowed_root: Some(home.join("Projects/stale-app")),
                size_bytes: 1_400 * 1024 * 1024,
                file_count: 9800,
                category: CleanerCategory::DevProject,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: Some(ProjectActivityStatus::Stale { idle_days: 34 }),
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("[Stale] 34d idle".to_string()),
            },
            CleanItem {
                id: "dev.project:recent_node".to_string(),
                cleaner_id: "dev.project".to_string(),
                label: "Node node_modules/ (active-web)".to_string(),
                path: home.join("Projects/active-web/node_modules"),
                allowed_root: Some(home.join("Projects/active-web")),
                size_bytes: 320 * 1024 * 1024,
                file_count: 14_200,
                category: CleanerCategory::DevProject,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: Some(ProjectActivityStatus::Recent { idle_days: 2 }),
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("[Recent] 2d idle".to_string()),
            },
            CleanItem {
                id: "ai.agents:claude_logs".to_string(),
                cleaner_id: "ai.agents".to_string(),
                label: "Claude Code Debug Logs".to_string(),
                path: home.join(".claude/debug"),
                allowed_root: Some(home.join(".claude")),
                size_bytes: 88 * 1024 * 1024,
                file_count: 112,
                category: CleanerCategory::AiAgent,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
        ]
    }

    fn fixture_optimizations(profile: &PlatformProfile) -> Vec<OptimizationRecommendation> {
        let fstrim_plan = ElevationPlan::for_command(
            profile,
            "fstrim",
            &["-av"],
            "Run fstrim -av to reclaim unused thin-pool and SSD blocks",
        );
        vec![
            OptimizationRecommendation {
                id: "opt.storage.fstrim_now".to_string(),
                title: "Reclaim Unused Storage Blocks Now (fstrim -av)".to_string(),
                category: OptimizationCategory::Storage,
                severity: OptimizationSeverity::Warning,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: "Discard-capable mounted filesystems have unreclaimed free blocks in SSD FTL / VM thin-pool storage.".to_string(),
                    evidence: vec![
                        "Mounted btrfs: / (/dev/sda2)".to_string(),
                        "Discard-capable device /dev/sda (4294967296 B)".to_string(),
                        "fstrim.timer is inactive".to_string(),
                    ],
                    why_it_matters: "Deleted files leave stale blocks allocated on SSD flash translation layers and hypervisor thin pools until TRIM/UNMAP notifies the underlying storage.".to_string(),
                    expected_outcome: "Runs `fstrim -av` to immediately reclaim unused blocks back to the SSD or hypervisor thin pool.".to_string(),
                    rollback_note: Some("Safe and non-destructive to live files; only discards already-deleted free blocks.".to_string()),
                },
                action: OptimizationAction::Command {
                    program: "fstrim".to_string(),
                    args: vec!["-av".to_string()],
                    requires_elevation: fstrim_plan,
                },
                reversible: false,
            },
            OptimizationRecommendation {
                id: "opt.system.user_cache_tune".to_string(),
                title: "Refresh User Fontconfig Cache".to_string(),
                category: OptimizationCategory::System,
                severity: OptimizationSeverity::Info,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: "User fontconfig cache indexes can accumulate stale entries after font package updates.".to_string(),
                    evidence: vec!["~/.cache/fontconfig contains stale cache indices".to_string()],
                    why_it_matters: "Stale font caches slow application startup when enumerating installed fonts.".to_string(),
                    expected_outcome: "Rebuilds the user-level fontconfig cache cleanly without elevated privileges.".to_string(),
                    rollback_note: Some("Non-destructive user cache rebuild.".to_string()),
                },
                action: OptimizationAction::Command {
                    program: "fc-cache".to_string(),
                    args: vec!["-f".to_string()],
                    requires_elevation: None,
                },
                reversible: true,
            },
            OptimizationRecommendation {
                id: "opt.storage.vm_discard_advisory".to_string(),
                title: "Verify Thin-Pool Discard Chain in Proxmox / QEMU-KVM Guest".to_string(),
                category: OptimizationCategory::Virtualization,
                severity: OptimizationSeverity::Critical,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: "Running inside a Proxmox / QEMU-KVM VM guest where secondary virtual disks may lack hypervisor discard=on.".to_string(),
                    evidence: vec![
                        "Hypervisor detected: Proxmox / QEMU-KVM".to_string(),
                        "Disk /dev/sda (scsi0): discard_max_bytes = 4294967296 bytes".to_string(),
                        "Disk /dev/sdb (scsi1): discard_max_bytes = 0 bytes".to_string(),
                    ],
                    why_it_matters: "Missing discard=on on secondary virtual disks (e.g. scsi1) prevents host thin-pool reclamation and can trigger guest io-error pauses when the host pool fills.".to_string(),
                    expected_outcome: "Hypervisor thin pool reclaims deleted blocks across all root and data disks.".to_string(),
                    rollback_note: Some("Read-only advisory; verify VM hardware settings on the Proxmox host.".to_string()),
                },
                action: OptimizationAction::Advisory {
                    manual_steps: vec![
                        "Enable `Discard` (`discard=on`) and `SSD emulation` on ALL VirtIO SCSI disks (`scsi0`, `scsi1`, etc.) in Proxmox VM Hardware settings.".to_string(),
                        "Do NOT resize virtual disks while the backing thin pool is full or showing `io-error`.".to_string(),
                        "Run `sudo fstrim -av` inside the guest after enabling hypervisor discard.".to_string(),
                    ],
                    docs_hint: Some("Hypervisor settings live on the host and are never modified from inside the guest.".to_string()),
                },
                reversible: true,
            },
        ]
    }

    fn record_optimization_audit(
        &self,
        rule_id: &str,
        command_display: &str,
        risk: OptimizationRisk,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        if let Ok(mut logs) = self.audit_logs.write() {
            let next_id = (logs.len() + 1) as i64;
            logs.insert(
                0,
                AuditRecord {
                    id: Some(next_id),
                    session_id: format!("mock-opt-{}", Utc::now().timestamp_millis()),
                    timestamp: Utc::now(),
                    cleaner_id: rule_id.to_string(),
                    path: command_display.to_string(),
                    size_bytes: 0,
                    deletion_mode: "Optimize".to_string(),
                    risk_level: optimization_risk_str(risk).to_string(),
                    outcome: outcome.to_string(),
                    error_msg,
                },
            );
        }
    }

    fn fixture_resources(&self) -> ResourceSnapshot {
        ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 23.5,
            cpu_per_core: vec![18.0, 29.0, 21.5, 25.5],
            load_avg: [1.12, 0.94, 0.81],
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            mem_used_bytes: 6_800 * 1024 * 1024,
            mem_available_bytes: 9_584 * 1024 * 1024,
            swap_total_bytes: 4 * 1024 * 1024 * 1024,
            swap_used_bytes: 128 * 1024 * 1024,
            net_rx_bytes_per_sec: 145_000.0,
            net_tx_bytes_per_sec: 32_500.0,
            net_total_rx_bytes: 2_400_000_000,
            net_total_tx_bytes: 480_000_000,
            disks: vec![DiskStats {
                name: "/dev/nvme0n1p2".to_string(),
                mount_point: PathBuf::from("/"),
                total_bytes: 512 * 1024 * 1024 * 1024,
                available_bytes: 210 * 1024 * 1024 * 1024,
                read_bytes_per_sec: 2_400_000.0,
                write_bytes_per_sec: 850_000.0,
            }],
            top_processes: vec![
                TopProcessEntry {
                    pid: 4201,
                    name: "rust-analyzer".to_string(),
                    cpu_percent: 14.2,
                    mem_bytes: 720 * 1024 * 1024,
                    disk_write_bytes_per_sec: 120_000.0,
                    energy_impact_score: Some(18.4),
                    ppid: Some(1),
                    disk_read_bytes_per_sec: 64_000.0,
                    network_bytes_per_sec: Some(2_048.0),
                },
                TopProcessEntry {
                    pid: 3110,
                    name: "claude".to_string(),
                    cpu_percent: 6.4,
                    mem_bytes: 290 * 1024 * 1024,
                    disk_write_bytes_per_sec: 48_000.0,
                    energy_impact_score: Some(11.2),
                    ppid: Some(1200),
                    disk_read_bytes_per_sec: 18_000.0,
                    network_bytes_per_sec: Some(12_400.0),
                },
            ],
            cpu_temp_celsius: Some(52.4),
            gpu_temp_celsius: Some(46.0),
            gpu_usage_percent: Some(11.0),
            process_energy: Vec::new(),
            memory_composition: Some(broomie_monitor::MemoryComposition {
                active_bytes: 7 * 1024 * 1024 * 1024,
                wired_bytes: 2 * 1024 * 1024 * 1024,
                compressed_bytes: 512 * 1024 * 1024,
                cached_reclaimable_bytes: 4 * 1024 * 1024 * 1024,
                free_bytes: 5 * 1024 * 1024 * 1024,
                swap_used_bytes: 512 * 1024 * 1024,
                swap_total_bytes: 8 * 1024 * 1024 * 1024,
                page_ins_per_sec: Some(42.5),
                page_outs_per_sec: Some(12.0),
                swap_ins_per_sec: Some(0.5),
                swap_outs_per_sec: Some(0.0),
            }),
            cpu_core_clusters: vec![broomie_monitor::CoreClusterKind::Standard; 8],
            hardware_spec: Some(SystemHardwareSpec {
                cpu_brand: "Apple M3 Max (Mock 16-Core)".to_string(),
                logical_cores: 16,
                p_cores: 12,
                e_cores: 4,
                total_memory_bytes: 16 * 1024 * 1024 * 1024,
                os_version: Some("BroomieOS 14.2".to_string()),
                kernel_version: Some("6.8.0-mock".to_string()),
                uptime_secs: 42_120,
            }),
        }
    }

    fn fixture_agents(&self) -> AgentTreeSnapshot {
        let project_dir = self.paths.home.join("Projects/broomie");
        AgentTreeSnapshot {
            captured_at: Utc::now(),
            roots: vec![
                AgentNode {
                    pid: 3110,
                    ppid: Some(1200),
                    pgid: Some(3110),
                    harness_id: "claude".to_string(),
                    name: "claude".to_string(),
                    role: AgentRole::Harness,
                    state: AgentState::Active,
                    reason: "Active coding agent session".to_string(),
                    cwd: Some(project_dir.clone()),
                    git_branch: Some("main".to_string()),
                    is_git_worktree: false,
                    listening_ports: Vec::new(),
                    cpu_percent: 6.4,
                    memory_bytes: 290 * 1024 * 1024,
                    age_secs: 900,
                    start_time_secs: 1_700_000_000,
                    children: vec![AgentNode {
                        pid: 3188,
                        ppid: Some(3110),
                        pgid: Some(3110),
                        harness_id: "claude".to_string(),
                        name: "mcp-server-fs".to_string(),
                        role: AgentRole::McpServer,
                        state: AgentState::Active,
                        reason: "Child of active harness".to_string(),
                        cwd: Some(project_dir.clone()),
                        git_branch: Some("main".to_string()),
                        is_git_worktree: false,
                        listening_ports: vec![3901],
                        cpu_percent: 0.4,
                        memory_bytes: 48 * 1024 * 1024,
                        age_secs: 890,
                        start_time_secs: 1_700_000_010,
                        children: Vec::new(),
                    }],
                },
                AgentNode {
                    pid: 5402,
                    ppid: Some(1),
                    pgid: Some(5402),
                    harness_id: "playwright".to_string(),
                    name: "chromium-headless".to_string(),
                    role: AgentRole::HeadlessBrowser,
                    state: AgentState::OrphanedHelper,
                    reason: "Reparented to PID 1 with no live harness".to_string(),
                    cwd: Some(project_dir.clone()),
                    git_branch: Some("feat/ui".to_string()),
                    is_git_worktree: true,
                    listening_ports: vec![9222],
                    cpu_percent: 1.2,
                    memory_bytes: 410 * 1024 * 1024,
                    age_secs: 4200,
                    start_time_secs: 1_699_996_000,
                    children: Vec::new(),
                },
                AgentNode {
                    pid: 6011,
                    ppid: Some(1),
                    pgid: Some(6011),
                    harness_id: "codex".to_string(),
                    name: "codex".to_string(),
                    role: AgentRole::Harness,
                    state: AgentState::Runaway,
                    reason: "Sustained CPU 97.5% for 640s".to_string(),
                    cwd: Some(project_dir),
                    git_branch: Some("main".to_string()),
                    is_git_worktree: false,
                    listening_ports: Vec::new(),
                    cpu_percent: 97.5,
                    memory_bytes: 1_500 * 1024 * 1024,
                    age_secs: 640,
                    start_time_secs: 1_700_000_260,
                    children: Vec::new(),
                },
            ],
            total_agents: 4,
            active_count: 2,
            zombie_count: 0,
            orphan_count: 1,
            runaway_count: 1,
            duplicate_mcp_alerts: Vec::new(),
        }
    }

    fn fixture_junk_report(&self, since_hours: i64) -> JunkReport {
        let now = Utc::now();
        let since = safe_since_timestamp(since_hours);
        JunkReport {
            generated_at: now,
            since,
            top_writers: vec![
                ProcessWriteSummary {
                    app_group: "rust".to_string(),
                    process_name: "cargo".to_string(),
                    total_written_bytes: 840 * 1024 * 1024,
                    peak_rate_bytes_per_sec: 42_000_000.0,
                    sample_count: 18,
                },
                ProcessWriteSummary {
                    app_group: "browser".to_string(),
                    process_name: "firefox".to_string(),
                    total_written_bytes: 210 * 1024 * 1024,
                    peak_rate_bytes_per_sec: 6_500_000.0,
                    sample_count: 24,
                },
            ],
            dir_growth: vec![DirGrowthRecord {
                dir_path: self
                    .paths
                    .home
                    .join(".cache")
                    .to_string_lossy()
                    .into_owned(),
                category: "Cache".to_string(),
                baseline_bytes: 400 * 1024 * 1024,
                current_bytes: 720 * 1024 * 1024,
                delta_bytes: 320 * 1024 * 1024,
                baseline_at: since,
                current_at: now,
            }],
            total_growth_bytes: 320 * 1024 * 1024,
        }
    }

    fn fixture_disk_tree(&self, root: PathBuf) -> DiskTreeNode {
        Self::build_fixture_disk_tree(root)
    }

    fn build_fixture_disk_tree(root: PathBuf) -> DiskTreeNode {
        DiskTreeNode {
            name: root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.to_string_lossy().into_owned()),
            path: root.clone(),
            size_bytes: 2_100 * 1024 * 1024,
            apparent_bytes: 2_050 * 1024 * 1024,
            file_count: 12_400,
            dir_count: 680,
            is_dir: true,
            modified_at: Some(Utc::now()),
            children: vec![
                DiskTreeNode {
                    name: "target".to_string(),
                    path: root.join("target"),
                    size_bytes: 1_400 * 1024 * 1024,
                    apparent_bytes: 1_360 * 1024 * 1024,
                    file_count: 9800,
                    dir_count: 410,
                    is_dir: true,
                    modified_at: Some(Utc::now() - ChronoDuration::days(34)),
                    children: Vec::new(),
                },
                DiskTreeNode {
                    name: ".cache".to_string(),
                    path: root.join(".cache"),
                    size_bytes: 700 * 1024 * 1024,
                    apparent_bytes: 690 * 1024 * 1024,
                    file_count: 2600,
                    dir_count: 270,
                    is_dir: true,
                    modified_at: Some(Utc::now()),
                    children: Vec::new(),
                },
            ],
        }
    }

    async fn mock_execute_clean(
        &self,
        items: &[CleanItem],
        mode: DeletionMode,
        allow_active: bool,
        events: &mpsc::Sender<CoreEvent>,
    ) -> CleanSummary {
        let session_id = format!("mock-clean-{}", Utc::now().timestamp_millis());
        let total = items.len();
        let mut freed_bytes = 0u64;
        let mut succeeded_count = 0usize;
        let mut skipped_count = 0usize;
        let mut outcomes = Vec::with_capacity(total);

        let outcome_label = match mode {
            DeletionMode::DryRun => "DryRun",
            DeletionMode::Trash => "Trashed",
            DeletionMode::Permanent | DeletionMode::Shred => "Deleted",
        };

        for (idx, item) in items.iter().enumerate() {
            let blocker_report = if !allow_active {
                Some(crate::process_quit::inspect_active_clean_blockers(
                    std::slice::from_ref(item),
                    self.process_backend.as_ref(),
                ))
            } else {
                None
            };
            if let Some(report) = blocker_report
                && !report.groups.is_empty()
            {
                let pids: Vec<u32> = report
                    .groups
                    .iter()
                    .flat_map(|g| g.processes.iter().map(|p| p.pid))
                    .collect();
                let err_msg = format!("Active process running (PIDs: {pids:?})");
                skipped_count += 1;
                self.diagnostics.record(
                    DiagnosticLevel::Warn,
                    "broomie_core::safety",
                    format!("Skipped active item during clean: {}", item.id),
                    Some(format!("path={}", item.path.display())),
                );
                outcomes.push(CleanItemOutcome {
                    item_id: item.id.clone(),
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    outcome: "Skipped".to_string(),
                    error: Some(err_msg),
                });
            } else if item.requires_elevation.is_some()
                && self.profile.privilege == PrivilegeLevel::User
            {
                skipped_count += 1;
                self.diagnostics.record(
                    DiagnosticLevel::Warn,
                    "broomie_core::safety",
                    format!("Skipped item requiring elevation: {}", item.id),
                    Some(format!("path={}", item.path.display())),
                );
                outcomes.push(CleanItemOutcome {
                    item_id: item.id.clone(),
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    outcome: "Skipped".to_string(),
                    error: Some("Requires elevation".to_string()),
                });
            } else {
                succeeded_count += 1;
                freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                outcomes.push(CleanItemOutcome {
                    item_id: item.id.clone(),
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    outcome: outcome_label.to_string(),
                    error: None,
                });
                if let Ok(mut logs) = self.audit_logs.write() {
                    let next_id = (logs.len() + 1) as i64;
                    logs.insert(
                        0,
                        AuditRecord {
                            id: Some(next_id),
                            session_id: session_id.clone(),
                            timestamp: Utc::now(),
                            cleaner_id: item.cleaner_id.clone(),
                            path: item.path.to_string_lossy().into_owned(),
                            size_bytes: item.size_bytes,
                            deletion_mode: format!("{mode:?}"),
                            risk_level: format!("{:?}", item.risk),
                            outcome: outcome_label.to_string(),
                            error_msg: None,
                        },
                    );
                }
            }

            RealCoreBackend::emit(
                events,
                CoreEvent::CleanProgress {
                    completed: idx + 1,
                    total,
                    freed_bytes,
                },
            )
            .await;
        }

        CleanSummary {
            session_id,
            mode,
            freed_bytes,
            succeeded_count,
            failed_count: 0,
            skipped_count,
            outcomes,
        }
    }

    fn mock_autostart_status(&self) -> AutoStartStatus {
        let (enabled, mode) = self
            .auto_start
            .read()
            .map(|g| *g)
            .unwrap_or((false, AutoStartMode::Gui));
        let (backend, location) = match &self.profile.os {
            OsKind::Linux(_) => (
                AutoStartBackend::LinuxXdgAutostart,
                self.paths
                    .home
                    .join(".config/autostart/broomie.desktop")
                    .display()
                    .to_string(),
            ),
            OsKind::MacOs { .. } => (
                AutoStartBackend::MacOsLaunchAgent,
                self.paths
                    .home
                    .join("Library/LaunchAgents/com.broomie.autostart.plist")
                    .display()
                    .to_string(),
            ),
            OsKind::Windows { .. } => (
                AutoStartBackend::WindowsRegistryRun,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Broomie".to_string(),
            ),
        };
        let command = if enabled {
            let (exe, args) =
                resolve_autostart_command(std::path::Path::new("/usr/bin/broomie"), mode);
            if args.is_empty() {
                Some(exe.display().to_string())
            } else {
                Some(format!("{} {}", exe.display(), args.join(" ")))
            }
        } else {
            None
        };
        let detail = if enabled {
            format!("Mock autostart enabled ({mode:?})")
        } else {
            "Mock autostart disabled".to_string()
        };
        AutoStartStatus {
            enabled,
            mode,
            backend,
            command,
            location,
            detail,
        }
    }
}

#[async_trait]
impl CoreBackend for MockCoreBackend {
    async fn execute(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let policy = cmd.command_policy();
        if self.read_only && !matches!(policy.access_class, AccessClass::ReadOnly) {
            return Err(BroomieError::ReadOnly(format!(
                "read-only mock backend refuses command in {:?} access class",
                policy.access_class
            )));
        }
        #[cfg(not(feature = "mutating-engine"))]
        if !matches!(policy.access_class, AccessClass::ReadOnly) {
            return Err(BroomieError::ReadOnly(
                "mutating commands are disabled in read-only engine build".to_string(),
            ));
        }

        match mock_dispatch_bucket(&cmd) {
            1 => Box::pin(self.exec_mock_slice_1(cmd, events, cancel)).await,
            2 => Box::pin(self.exec_mock_slice_2(cmd, events, cancel)).await,
            3 => Box::pin(self.exec_mock_slice_3(cmd, events, cancel)).await,
            4 => Box::pin(self.exec_mock_slice_4(cmd, events, cancel)).await,
            5 => Box::pin(self.exec_mock_slice_5(cmd, events, cancel)).await,
            6 => Box::pin(self.exec_mock_slice_6(cmd, events, cancel)).await,
            7 => Box::pin(self.exec_mock_slice_7(cmd, events, cancel)).await,
            8 => Box::pin(self.exec_mock_slice_8(cmd, events, cancel)).await,
            _ => unreachable!(),
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.profile.clone()
    }

    fn config(&self) -> BroomieConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }

    fn has_passwordless_elevation(&self) -> bool {
        self.passwordless_elevation.load(Ordering::SeqCst)
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }
}

const fn mock_dispatch_bucket(cmd: &CoreCommand) -> u8 {
    match cmd {
        CoreCommand::DetectPlatform
        | CoreCommand::ProbeSystemPermissions
        | CoreCommand::ScanCleaners { .. }
        | CoreCommand::CleanItems { .. }
        | CoreCommand::CleanItemsElevated { .. }
        | CoreCommand::RecordElevatedAudit { .. }
        | CoreCommand::SampleResources
        | CoreCommand::SampleResourcesLite
        | CoreCommand::ScanAgents
        | CoreCommand::ReapAgents { .. }
        | CoreCommand::ScanDisk { .. }
        | CoreCommand::ListHiddenSpaceInsights
        | CoreCommand::RunHiddenSpaceInsightCleanup { .. }
        | CoreCommand::FindLargeOld { .. }
        | CoreCommand::FindDuplicates { .. }
        | CoreCommand::FindMediaDuplicates { .. }
        | CoreCommand::ScanBrokenFiles { .. }
        | CoreCommand::ScanHygiene { .. }
        | CoreCommand::ListSentinelEvents { .. }
        | CoreCommand::SentinelStatus
        | CoreCommand::InstallSentinelService
        | CoreCommand::UninstallSentinelService
        | CoreCommand::TakeJunkSnapshot
        | CoreCommand::GenerateJunkReport { .. }
        | CoreCommand::InstallRadarTimer { .. }
        | CoreCommand::UninstallRadarTimer
        | CoreCommand::ListAuditLogs { .. }
        | CoreCommand::ListDiagnosticLogs { .. }
        | CoreCommand::ClearDiagnosticLogs { .. } => 1,

        CoreCommand::ListStartup
        | CoreCommand::SetStartupEnabled { .. }
        | CoreCommand::GetAutoStartStatus
        | CoreCommand::SetAutoStart { .. }
        | CoreCommand::ListInstalledApps
        | CoreCommand::FindAppRemnants { .. }
        | CoreCommand::ScanAppLeftovers { .. }
        | CoreCommand::UninstallApp { .. }
        | CoreCommand::ScanOrphanedAppData
        | CoreCommand::ScanOutdatedPackages
        | CoreCommand::SampleHardwareHealth
        | CoreCommand::SampleProcessNetwork { .. }
        | CoreCommand::ScanOptimizations
        | CoreCommand::ApplyOptimization { .. }
        | CoreCommand::RunSmartCareScan
        | CoreCommand::ApplySmartCareSafe { .. }
        | CoreCommand::RunHygieneProfile { .. }
        | CoreCommand::RadarTimerStatus => 2,

        CoreCommand::AcknowledgeSentinelEvent { .. }
        | CoreCommand::HygieneTimerStatus { .. }
        | CoreCommand::InstallHygieneTimer { .. }
        | CoreCommand::UninstallHygieneTimer { .. }
        | CoreCommand::SetHygieneSchedule { .. }
        | CoreCommand::SetHygieneProfileCategories { .. }
        | CoreCommand::ScanExternalVolume { .. }
        | CoreCommand::CheckUpdate { .. }
        | CoreCommand::ApplyUpdate { .. }
        | CoreCommand::GetTouchIdStatus
        | CoreCommand::SetTouchId { .. }
        | CoreCommand::ScanUniversalApps { .. }
        | CoreCommand::SlimUniversalApps { .. }
        | CoreCommand::SaveConfig(_)
        | CoreCommand::ScanCloudStorage
        | CoreCommand::DeduplicateGroupZeroLoss { .. }
        | CoreCommand::SaveDiskSnapshot { .. }
        | CoreCommand::ListDiskSnapshots { .. }
        | CoreCommand::DiffDiskSnapshots { .. }
        | CoreCommand::DeleteDiskSnapshot { .. }
        | CoreCommand::ExportDiskSnapshotNcdu { .. }
        | CoreCommand::ScanAppFactoryReset { .. }
        | CoreCommand::ScanForcedUninstall { .. }
        | CoreCommand::BuildSentinelLeftoverItems { .. } => 3,

        CoreCommand::InspectBrowserDomainStorage
        | CoreCommand::ListBrowserExtensions
        | CoreCommand::SamplePredictiveSmart
        | CoreCommand::GenerateCleanupPlan { .. }
        | CoreCommand::ScanAiModels
        | CoreCommand::ScanAgentStorage
        | CoreCommand::ScanGitHygiene { .. }
        | CoreCommand::OptimizeGitRepos { .. }
        | CoreCommand::ScanDevInfra
        | CoreCommand::AuditPersistence { .. }
        | CoreCommand::LookupVirusTotalHash { .. }
        | CoreCommand::InspectFileMetadata { .. }
        | CoreCommand::ScrubFileMetadata { .. }
        | CoreCommand::ScanOsTraces
        | CoreCommand::AuditSecretHygiene { .. }
        | CoreCommand::FixSshKeyPermissions { .. } => 4,

        CoreCommand::AuditPrivacyPermissions
        | CoreCommand::ProbeVolumeSanitization { .. }
        | CoreCommand::InspectVolumeSpaceBreakdown { .. }
        | CoreCommand::InspectCollectorBasketRisks { .. }
        | CoreCommand::CleanCollectorBasket { .. }
        | CoreCommand::PlanUniversalUpgrade { .. }
        | CoreCommand::ApplyUniversalUpgrade { .. }
        | CoreCommand::FetchPackageReleaseNotes { .. }
        | CoreCommand::ExportMachineBundle { .. }
        | CoreCommand::DiffMachineBundles { .. }
        | CoreCommand::SampleProcessBandwidth { .. }
        | CoreCommand::SampleDeepSensors
        | CoreCommand::ProfileBootTime
        | CoreCommand::CaptureInstallBaseline { .. }
        | CoreCommand::DiffAndSaveInstallTrace { .. }
        | CoreCommand::ListInstallTraces { .. }
        | CoreCommand::DeleteInstallTrace { .. }
        | CoreCommand::ProtectFileInVault { .. } => 5,

        CoreCommand::ListVaultEntries { .. }
        | CoreCommand::RestoreVaultEntry { .. }
        | CoreCommand::PruneVaultExpired
        | CoreCommand::PreviewVaultThinning { .. }
        | CoreCommand::RepairMp4WithReference { .. }
        | CoreCommand::GetSpaceReclaimedAnalytics { .. }
        | CoreCommand::EvaluateSmartCareContext { .. }
        | CoreCommand::ImportCleanerMlXml { .. }
        | CoreCommand::InstallCommunityRulePack { .. }
        | CoreCommand::InspectPackageDiskOwnership { .. }
        | CoreCommand::InspectActiveCleanBlockers { .. }
        | CoreCommand::QuitBlockingProcesses { .. }
        | CoreCommand::RunCustomDiskHook { .. }
        | CoreCommand::LoadMediaThumbnail { .. }
        | CoreCommand::CompactWslVhdx { .. }
        | CoreCommand::ExportDiskSnapshotNcdu2 { .. }
        | CoreCommand::InspectBtrfsCompsize { .. }
        | CoreCommand::ScanAgentUsage { .. }
        | CoreCommand::AuditMcpSecurity { .. }
        | CoreCommand::AuditSecretHygieneAdvanced { .. }
        | CoreCommand::PinMcpBaseline { .. }
        | CoreCommand::MigrateMcpSecretToKeychain { .. }
        | CoreCommand::DetectMcpClientTargets
        | CoreCommand::InstallMcpClientConfigs { .. }
        | CoreCommand::SampleMcpFirewall
        | CoreCommand::ListAgentFlightSessions { .. }
        | CoreCommand::CaptureAgentFlightCheckpoint { .. }
        | CoreCommand::RewindAgentFlightSession { .. }
        | CoreCommand::DeduplicateWorktreeReflinks { .. } => 6,

        CoreCommand::ProposeSignedCleanupPlan { .. }
        | CoreCommand::VerifySignedCleanupProposal { .. }
        | CoreCommand::ApplySignedCleanupProposal { .. }
        | CoreCommand::BuildCausalForensicsGraph { .. }
        | CoreCommand::GetHelperStatus
        | CoreCommand::InstallHelperService { .. }
        | CoreCommand::UninstallHelperService { .. }
        | CoreCommand::ScanTrashAndAuditUndo
        | CoreCommand::EmptyTrash { .. }
        | CoreCommand::RestoreTrashItems { .. }
        | CoreCommand::ListSnapshots
        | CoreCommand::BrowseSnapshotDir { .. }
        | CoreCommand::RestoreSnapshotItems { .. }
        | CoreCommand::SearchSnapshotHistory { .. }
        | CoreCommand::DiffUnifiedSnapshots { .. }
        | CoreCommand::ListRecoveryDrives
        | CoreCommand::InspectRecoverySource { .. }
        | CoreCommand::ReadRecoverySourceHex { .. }
        | CoreCommand::CheckRecoveryDestination { .. }
        | CoreCommand::StartRecoveryScan { .. }
        | CoreCommand::CreateDiskImage { .. }
        | CoreCommand::CreateDdrescueImage { .. }
        | CoreCommand::SearchLostPartitions { .. }
        | CoreCommand::ScanLostPartition { .. }
        | CoreCommand::PreviewRecoveryCandidate { .. }
        | CoreCommand::ExportRecoveryCandidates { .. }
        | CoreCommand::ListRecoverySessions { .. }
        | CoreCommand::LoadRecoverySession { .. }
        | CoreCommand::DeleteRecoverySession { .. }
        | CoreCommand::GenerateDdrescueDomainMapfile { .. }
        | CoreCommand::ApplyDdrescueFillMode { .. }
        | CoreCommand::AnalyzeDdrescueBadSectorImpact { .. }
        | CoreCommand::RepairMp4Streaming { .. }
        | CoreCommand::BuildRecoveryMacbTimeline { .. }
        | CoreCommand::SearchUnallocatedKeywords { .. }
        | CoreCommand::DiffSnapperSnapshots { .. }
        | CoreCommand::RollbackSnapperSnapshot { .. }
        | CoreCommand::ReloadExternalCarvingRules { .. }
        | CoreCommand::StitchCameraVideoAcr { .. }
        | CoreCommand::ScanVirtualRaid { .. }
        | CoreCommand::InspectFileLocks { .. }
        | CoreCommand::SampleAggregatedApps { .. }
        | CoreCommand::ListTriggerRules
        | CoreCommand::UpsertTriggerRule { .. }
        | CoreCommand::DeleteTriggerRule { .. }
        | CoreCommand::EvaluateTriggersNow
        | CoreCommand::SleepApp { .. }
        | CoreCommand::WakeApp { .. }
        | CoreCommand::RestoreAllAppSleep { .. }
        | CoreCommand::ListAppSleepStates
        | CoreCommand::RunProBalancePass { .. }
        | CoreCommand::SampleNetworkTimeline { .. }
        | CoreCommand::SampleNetworkAnomalies
        | CoreCommand::SampleNetworkContext
        | CoreCommand::SamplePublicIp { .. }
        | CoreCommand::GetNetworkUsage
        | CoreCommand::ResetNetworkUsage
        | CoreCommand::ExportNetworkUsageReport { .. }
        | CoreCommand::ExportNetworkPcap { .. }
        | CoreCommand::InspectNetworkPcap { .. }
        | CoreCommand::ImportWinapp2Ini { .. }
        | CoreCommand::ExplainEntity { .. }
        | CoreCommand::PickWindowTarget
        | CoreCommand::RunBatchSilentUninstall { .. }
        | CoreCommand::ScanFilenameSanitize { .. }
        | CoreCommand::ApplyFilenameSanitize { .. }
        | CoreCommand::ScanCorruptedVideosAndElf { .. }
        | CoreCommand::WipeFreeSpace { .. }
        | CoreCommand::ScanPupThreats { .. } => 7,

        CoreCommand::QuarantineFile { .. }
        | CoreCommand::ListQuarantineEntries { .. }
        | CoreCommand::RestoreQuarantinedFile { .. }
        | CoreCommand::PurgeQuarantinedFile { .. }
        | CoreCommand::VerifyMachineBundle { .. }
        | CoreCommand::InstallDatasetPack { .. }
        | CoreCommand::ListDatasetStatuses
        | CoreCommand::UnlockEncryptedVolume { .. }
        | CoreCommand::CloseUnlockedVolume { .. }
        | CoreCommand::ProbeSmartStoryAndBenchmark { .. }
        | CoreCommand::ExportRmaDiagnosticBundle { .. }
        | CoreCommand::PlanEmergencyEvacuation { .. }
        | CoreCommand::ExecuteEmergencyEvacuation { .. }
        | CoreCommand::ScanRemoteDiskSsh { .. }
        | CoreCommand::ScanRcloneDisk { .. }
        | CoreCommand::PlanRemoteUpgrade { .. }
        | CoreCommand::ApplyRemoteUpgrade { .. }
        | CoreCommand::RunEcmpTraceroute { .. }
        | CoreCommand::RenderPrometheusMetrics
        | CoreCommand::RollbackPreMutationSnapshot { .. }
        | CoreCommand::TestLlmProfile { .. }
        | CoreCommand::ListLlmModels { .. }
        | CoreCommand::VerifyAuditChain
        | CoreCommand::AuditBackups
        | CoreCommand::RunBackupDrill(_)
        | CoreCommand::ListBackupDrillRuns { .. }
        | CoreCommand::AuditBackupCoverage
        | CoreCommand::QuerySmartHistory { .. }
        | CoreCommand::RunSmartSurfaceScan { .. }
        | CoreCommand::AssessAiModelsVramFit
        | CoreCommand::AssessAiModelsVramFitWithOptions { .. }
        | CoreCommand::InspectLiveLocalLlms
        | CoreCommand::UnloadLocalLlmModel { .. }
        | CoreCommand::DedupeAiModelWeights { .. }
        | CoreCommand::EvaluateAgentQuotas
        | CoreCommand::ListAgentIngestSessions { .. }
        | CoreCommand::ForecastDiskExhaustion { .. }
        | CoreCommand::InspectStoragePools
        | CoreCommand::InspectNixGcRoots
        | CoreCommand::RunFleetStatus { .. }
        | CoreCommand::RunFleetProposals { .. }
        | CoreCommand::ImportFleetTargets { .. }
        | CoreCommand::SyncCommunityRulePack { .. }
        | CoreCommand::ValidatePolicyCode { .. }
        | CoreCommand::DiffPolicyCode { .. }
        | CoreCommand::RunCiClean(_)
        | CoreCommand::InspectPolicyEnvelopes
        | CoreCommand::SignPolicyEnvelope(_)
        | CoreCommand::EvaluatePolicyEnvelopeDryRun { .. }
        | CoreCommand::RevokePolicyEnvelope { .. }
        | CoreCommand::InspectProcessDetail { .. }
        | CoreCommand::QuitProcess { .. }
        | CoreCommand::ExportMonitorSnapshot { .. }
        | CoreCommand::PushOtlpMetricsNow
        | CoreCommand::TestAlertSinksNow
        | CoreCommand::SampleSleepBlockers
        | CoreCommand::SampleSocketInspection
        | CoreCommand::SampleBootProfileDeltas
        | CoreCommand::ExportBootProfileCsv { .. } => 8,
    }
}

impl MockCoreBackend {
    #[inline(never)]
    async fn exec_mock_slice_1(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::DetectPlatform => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::PlatformDetected(Box::new(self.profile.clone())),
                )
                .await;
                Ok(())
            }
            CoreCommand::ProbeSystemPermissions => {
                let snapshot = SystemPermissionsSnapshot::baseline_for_profile(
                    &self.profile,
                    None,
                    self.config().lang,
                );
                RealCoreBackend::emit(&events, CoreEvent::SystemPermissionsProbed(snapshot)).await;
                Ok(())
            }
            CoreCommand::ScanCleaners {
                profile,
                filter,
                include_recent_projects,
                ..
            } => {
                let items = self.filter_mock_items(profile, filter, include_recent_projects);
                let (total_bytes, selected_bytes) = compute_scan_totals(&items);

                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ScanProgress {
                        module_id: "mock.scanner".to_string(),
                        scanned_files: items.iter().map(|i| i.file_count).sum(),
                        found_bytes: total_bytes,
                    },
                )
                .await;

                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ScanCompleted(ScanSummary {
                        profile,
                        items,
                        total_bytes,
                        selected_bytes,
                        duration_ms: 12,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::CleanItems {
                items,
                mode,
                allow_active,
            } => {
                let summary = self
                    .mock_execute_clean(&items, mode, allow_active, &events)
                    .await;
                RealCoreBackend::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                Ok(())
            }
            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active,
                credential,
                allow_permanent_for_elevated,
            } => {
                let has_elevated = self.profile.privilege == PrivilegeLevel::User
                    && items.iter().any(|item| item.requires_elevation.is_some());
                let will_execute_elevated = mode != DeletionMode::DryRun
                    && (mode != DeletionMode::Trash || allow_permanent_for_elevated)
                    && has_elevated;

                if will_execute_elevated
                    && let ElevationCredential::Password(pwd) = &credential
                    && let Some(msg) = self.validate_mock_elevation_password(pwd)
                {
                    self.diagnostics.record(
                        DiagnosticLevel::Error,
                        "broomie_core::elevation",
                        "Elevation authentication failed",
                        Some(format!("error={msg}")),
                    );
                    RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                        .await;
                    return Err(BroomieError::ElevationAuthFailed(msg));
                }

                let session_id = format!("mock-clean-elev-{}", Utc::now().timestamp_millis());
                let total = items.len();
                let mut freed_bytes = 0u64;
                let mut succeeded_count = 0usize;
                let mut failed_count = 0usize;
                let mut skipped_count = 0usize;
                let mut outcomes = Vec::with_capacity(total);

                let normal_outcome_label = match mode {
                    DeletionMode::DryRun => "DryRun",
                    DeletionMode::Trash => "Trashed",
                    DeletionMode::Permanent | DeletionMode::Shred => "Deleted",
                };

                for (idx, item) in items.iter().enumerate() {
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }

                    let has_live_mock_procs = !self
                        .process_backend
                        .list_processes_light()
                        .unwrap_or_default()
                        .is_empty();
                    let is_active = !allow_active
                        && if has_live_mock_procs {
                            !crate::process_quit::inspect_active_clean_blockers(
                                std::slice::from_ref(item),
                                self.process_backend.as_ref(),
                            )
                            .groups
                            .is_empty()
                        } else {
                            !item.active_pids.is_empty()
                                || matches!(
                                    item.activity,
                                    Some(ProjectActivityStatus::Active { .. })
                                )
                        };

                    if is_active {
                        let err_msg = "Active process running".to_string();
                        skipped_count += 1;
                        self.diagnostics.record(
                            DiagnosticLevel::Warn,
                            "broomie_core::safety",
                            format!("Skipped active item during clean: {}", item.id),
                            Some(format!("path={}", item.path.display())),
                        );
                        outcomes.push(CleanItemOutcome {
                            item_id: item.id.clone(),
                            path: item.path.clone(),
                            size_bytes: item.size_bytes,
                            outcome: "Skipped".to_string(),
                            error: Some(err_msg.clone()),
                        });
                        if let Ok(mut logs) = self.audit_logs.write() {
                            let next_id = (logs.len() + 1) as i64;
                            logs.insert(
                                0,
                                AuditRecord {
                                    id: Some(next_id),
                                    session_id: session_id.clone(),
                                    timestamp: Utc::now(),
                                    cleaner_id: item.cleaner_id.clone(),
                                    path: item.path.to_string_lossy().into_owned(),
                                    size_bytes: item.size_bytes,
                                    deletion_mode: format!("{mode:?}"),
                                    risk_level: format!("{:?}", item.risk),
                                    outcome: "Skipped".to_string(),
                                    error_msg: Some(err_msg),
                                },
                            );
                        }
                    } else {
                        let is_elevated = item.requires_elevation.is_some()
                            && self.profile.privilege == PrivilegeLevel::User;
                        if is_elevated
                            && mode == DeletionMode::Trash
                            && !allow_permanent_for_elevated
                        {
                            let err_msg = "Refused elevated destructive command in Trash mode; elevated system items cannot move to OS Trash — re-run with Permanent or Shred deletion mode (or confirm permanent elevated removal)".to_string();
                            failed_count += 1;
                            outcomes.push(CleanItemOutcome {
                                item_id: item.id.clone(),
                                path: item.path.clone(),
                                size_bytes: item.size_bytes,
                                outcome: "Failed".to_string(),
                                error: Some(err_msg.clone()),
                            });
                            if let Ok(mut logs) = self.audit_logs.write() {
                                let next_id = (logs.len() + 1) as i64;
                                logs.insert(
                                    0,
                                    AuditRecord {
                                        id: Some(next_id),
                                        session_id: session_id.clone(),
                                        timestamp: Utc::now(),
                                        cleaner_id: item.cleaner_id.clone(),
                                        path: item.path.to_string_lossy().into_owned(),
                                        size_bytes: item.size_bytes,
                                        deletion_mode: "Elevated".to_string(),
                                        risk_level: format!("{:?}", item.risk),
                                        outcome: "Failed".to_string(),
                                        error_msg: Some(err_msg),
                                    },
                                );
                            }
                        } else {
                            let (outcome_label, deletion_mode_label) =
                                if mode == DeletionMode::DryRun {
                                    ("DryRun", format!("{mode:?}"))
                                } else if is_elevated {
                                    ("Deleted", "Elevated".to_string())
                                } else {
                                    (normal_outcome_label, format!("{mode:?}"))
                                };

                            succeeded_count += 1;
                            freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                            outcomes.push(CleanItemOutcome {
                                item_id: item.id.clone(),
                                path: item.path.clone(),
                                size_bytes: item.size_bytes,
                                outcome: outcome_label.to_string(),
                                error: None,
                            });
                            if let Ok(mut logs) = self.audit_logs.write() {
                                let next_id = (logs.len() + 1) as i64;
                                logs.insert(
                                    0,
                                    AuditRecord {
                                        id: Some(next_id),
                                        session_id: session_id.clone(),
                                        timestamp: Utc::now(),
                                        cleaner_id: item.cleaner_id.clone(),
                                        path: item.path.to_string_lossy().into_owned(),
                                        size_bytes: item.size_bytes,
                                        deletion_mode: deletion_mode_label,
                                        risk_level: format!("{:?}", item.risk),
                                        outcome: outcome_label.to_string(),
                                        error_msg: None,
                                    },
                                );
                            }
                        }
                    }

                    RealCoreBackend::emit(
                        &events,
                        CoreEvent::CleanProgress {
                            completed: idx + 1,
                            total,
                            freed_bytes,
                        },
                    )
                    .await;
                }

                RealCoreBackend::emit(
                    &events,
                    CoreEvent::CleanCompleted(CleanSummary {
                        session_id,
                        mode,
                        freed_bytes,
                        succeeded_count,
                        failed_count,
                        skipped_count,
                        outcomes,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::RecordElevatedAudit {
                item,
                outcome,
                error,
            } => {
                if let Ok(mut logs) = self.audit_logs.write() {
                    let next_id = (logs.len() + 1) as i64;
                    logs.insert(
                        0,
                        AuditRecord {
                            id: Some(next_id),
                            session_id: format!("mock-elevated-{}", Utc::now().timestamp_millis()),
                            timestamp: Utc::now(),
                            cleaner_id: item.cleaner_id,
                            path: item.path.to_string_lossy().into_owned(),
                            size_bytes: item.size_bytes,
                            deletion_mode: "Elevated".to_string(),
                            risk_level: format!("{:?}", item.risk),
                            outcome,
                            error_msg: error,
                        },
                    );
                }
                Ok(())
            }
            CoreCommand::SampleResources => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ResourceTick(Box::new(self.fixture_resources())),
                )
                .await;
                Ok(())
            }
            CoreCommand::SampleResourcesLite => {
                let mut lite = self.fixture_resources();
                lite.top_processes.clear();
                lite.process_energy.clear();
                RealCoreBackend::emit(&events, CoreEvent::ResourceTick(Box::new(lite))).await;
                Ok(())
            }
            CoreCommand::ScanAgents => {
                RealCoreBackend::emit(&events, CoreEvent::AgentTick(self.fixture_agents())).await;
                Ok(())
            }
            CoreCommand::ReapAgents { action, dry_run } => {
                let target_pids = match action {
                    ReapAction::GracefulKill { pid } | ReapAction::ForceTreeKill { pid } => {
                        vec![pid]
                    }
                    ReapAction::ReapZombieParent { parent_pid, .. } => vec![parent_pid],
                    ReapAction::ReapAllOrphans { .. } => vec![5402],
                };
                let reaped_pids = if dry_run {
                    Vec::new()
                } else {
                    target_pids.clone()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::AgentsReaped(ReapReport {
                        dry_run,
                        attempted_pids: target_pids,
                        reaped_pids,
                        skipped_protected_pids: Vec::new(),
                        failed: Vec::new(),
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanDisk { root, .. } => {
                let tree = self.fixture_disk_tree(root);
                let mut extras = DiskTreeScanExtras::default();
                extras.populate_precompacted_indices(&tree, 100);
                RealCoreBackend::emit(&events, CoreEvent::DiskTreeReady(tree)).await;
                RealCoreBackend::emit(&events, CoreEvent::DiskTreeExtrasReady(extras)).await;
                Ok(())
            }
            CoreCommand::ListHiddenSpaceInsights => {
                let insights = vec![
                    HiddenSpaceInsight {
                        id: "old_downloads_90d".to_string(),
                        label: "Old Downloads (90d+)".to_string(),
                        path: self.paths.home.join("Downloads"),
                        size_bytes: 1_450 * 1024 * 1024,
                        hint: "Files in Downloads untouched for 90+ days; review old installers, archives, and disk images.".to_string(),
                    },
                    HiddenSpaceInsight {
                        id: "docker_data".to_string(),
                        label: "Docker Data".to_string(),
                        path: self.paths.home.join(".local/share/docker"),
                        size_bytes: 3_200 * 1024 * 1024,
                        hint: "Rootless Docker images, containers, and volumes; prune unused data with 'docker system prune'.".to_string(),
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::HiddenSpaceInsightsReady(insights)).await;
                Ok(())
            }
            CoreCommand::RunHiddenSpaceInsightCleanup { insight_id, action } => {
                let target_path = action
                    .trash_relative_subpath()
                    .map(|(rel, _)| self.paths.home.join(rel))
                    .unwrap_or_else(|| self.paths.home.clone());
                let command_display = action.command_display(&target_path);
                let res = HiddenSpaceInsightCleanResult {
                    insight_id: insight_id.clone(),
                    action,
                    command_display,
                    succeeded: true,
                    exit_code: action.is_cli_command().then_some(0),
                    stdout: format!("Mock hidden space cleanup succeeded for {insight_id}."),
                    stderr: String::new(),
                    reclaimed_bytes: if action.uses_trash() {
                        512 * 1024 * 1024
                    } else {
                        0
                    },
                    error: None,
                };
                RealCoreBackend::emit(&events, CoreEvent::HiddenSpaceInsightCleaned(res)).await;
                Ok(())
            }
            CoreCommand::FindLargeOld { root, filter } => {
                let mut entries = vec![LargeFileEntry {
                    path: root.join("iso/archlinux.iso"),
                    size_bytes: 1_200 * 1024 * 1024,
                    allocated_bytes: 1_200 * 1024 * 1024,
                    is_cloud_placeholder: false,
                    cloud_provider: None,
                    age_days: 92,
                    modified_at: Utc::now() - ChronoDuration::days(92),
                }];
                entries.retain(|e| {
                    (!e.is_cloud_placeholder || filter.include_cloud_placeholders)
                        && e.size_bytes >= filter.min_size_bytes
                        && filter
                            .min_age_days
                            .is_none_or(|min_age| e.age_days >= min_age)
                });
                entries.truncate(filter.top);
                RealCoreBackend::emit(&events, CoreEvent::LargeOldReady(entries)).await;
                Ok(())
            }
            CoreCommand::FindDuplicates {
                root,
                min_size_bytes,
                include_empty_broken,
            } => {
                let size = min_size_bytes.max(1024 * 1024);
                let duplicates = DuplicateReport {
                    scanned_files: 420,
                    groups: vec![DuplicateGroup {
                        hash_hex:
                            "a1b2c3d4e5f60708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
                                .to_string(),
                        file_size: size,
                        paths: vec![root.join("copy1.bin"), root.join("copy2.bin")],
                        wasted_bytes: size,
                    }],
                    total_wasted_bytes: size,
                };
                let hygiene = if include_empty_broken {
                    HygieneScanReport {
                        empty_dirs: vec![root.join("empty-tmp")],
                        broken_symlinks: vec![root.join("dangling-link")],
                    }
                } else {
                    HygieneScanReport::default()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::DuplicatesReady {
                        duplicates,
                        hygiene,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance,
                include_video,
            } => {
                let keep_size = 4_200_000u64;
                let dup_size = 1_100_000u64;
                let report = MediaDuplicateReport {
                    scanned_images: 12,
                    scanned_audio: 4,
                    scanned_video: if include_video { 2 } else { 0 },
                    cache_hits: 3,
                    video_skipped_no_ffmpeg: false,
                    groups: vec![MediaDuplicateGroup {
                        kind: MediaKind::Image,
                        group_key: "dhash:0f1e2d3c4b5a6978".to_string(),
                        max_hamming_distance: max_hamming_distance.min(2),
                        items: vec![
                            MediaItem {
                                path: root.join("photo_master.png"),
                                kind: MediaKind::Image,
                                size_bytes: keep_size,
                                width: Some(3840),
                                height: Some(2160),
                                bitrate: None,
                                duration_ms: None,
                                is_lossless: true,
                                dhash: Some(0x0f1e_2d3c_4b5a_6978),
                                audio_key: None,
                                is_recommended_keep: true,
                                exif_taken_at: None,
                                acoustic_fp: None,
                            },
                            MediaItem {
                                path: root.join("photo_copy.jpg"),
                                kind: MediaKind::Image,
                                size_bytes: dup_size,
                                width: Some(1920),
                                height: Some(1080),
                                bitrate: None,
                                duration_ms: None,
                                is_lossless: false,
                                dhash: Some(0x0f1e_2d3c_4b5a_6979),
                                audio_key: None,
                                is_recommended_keep: false,
                                exif_taken_at: None,
                                acoustic_fp: None,
                            },
                        ],
                        wasted_bytes: dup_size,
                    }],
                    total_wasted_bytes: dup_size,
                };
                RealCoreBackend::emit(&events, CoreEvent::MediaDuplicatesReady(report)).await;
                Ok(())
            }
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions,
            } => {
                let bad_extensions = if check_bad_extensions {
                    vec![BadExtensionEntry {
                        path: root.join("actually_png.jpg"),
                        current_extension: "jpg".to_string(),
                        detected_extension: "png".to_string(),
                        detected_mime: "image/png".to_string(),
                        size_bytes: 24_576,
                    }]
                } else {
                    Vec::new()
                };
                let report = BrokenFilesReport {
                    scanned_files: 64,
                    broken_files: vec![BrokenFileEntry {
                        path: root.join("truncated.pdf"),
                        format: "pdf".to_string(),
                        reason: "missing PDF %%EOF trailer".to_string(),
                        size_bytes: 4_096,
                    }],
                    bad_extensions,
                };
                RealCoreBackend::emit(&events, CoreEvent::BrokenFilesReady(report)).await;
                Ok(())
            }
            CoreCommand::ScanHygiene { root } => {
                let report = HygieneScanReport {
                    empty_dirs: vec![root.join("empty-tmp")],
                    broken_symlinks: vec![root.join("dangling-link")],
                };
                RealCoreBackend::emit(&events, CoreEvent::HygieneReady(report)).await;
                Ok(())
            }
            CoreCommand::ListSentinelEvents { limit } => {
                let events_list = self
                    .sentinel_events
                    .read()
                    .map(|g| g.iter().take(limit).cloned().collect())
                    .unwrap_or_default();
                RealCoreBackend::emit(&events, CoreEvent::SentinelEventsReady(events_list)).await;
                Ok(())
            }
            CoreCommand::SentinelStatus => {
                let status = self
                    .sentinel_status
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| SentinelStatus {
                        watch_paths: Vec::new(),
                        service_installed: false,
                        backend: "systemd-user".to_string(),
                        unit_path: None,
                        detail: "mock sentinel status".to_string(),
                        active: Some(false),
                    });
                RealCoreBackend::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::InstallSentinelService => {
                let status = SentinelStatus {
                    watch_paths: vec![
                        self.paths.home.join(".local/share/applications"),
                        self.paths.home.join(".local/share/Trash"),
                    ],
                    service_installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-sentinel.service"),
                    ),
                    detail: "Mock installed sentinel service".to_string(),
                    active: Some(true),
                };
                if let Ok(mut guard) = self.sentinel_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::UninstallSentinelService => {
                let status = SentinelStatus {
                    watch_paths: vec![
                        self.paths.home.join(".local/share/applications"),
                        self.paths.home.join(".local/share/Trash"),
                    ],
                    service_installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-sentinel.service"),
                    ),
                    detail: "Mock uninstalled sentinel service".to_string(),
                    active: Some(false),
                };
                if let Ok(mut guard) = self.sentinel_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::TakeJunkSnapshot => {
                RealCoreBackend::emit(&events, CoreEvent::JunkSnapshotSaved { count: 6 }).await;
                Ok(())
            }
            CoreCommand::GenerateJunkReport { since_hours } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::JunkReportReady(self.fixture_junk_report(since_hours)),
                )
                .await;
                Ok(())
            }
            CoreCommand::InstallRadarTimer { interval_minutes } => {
                let status = TimerStatus {
                    installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-radar.timer"),
                    ),
                    interval_minutes: Some(interval_minutes.max(1)),
                    detail: format!("Mock installed timer every {}m", interval_minutes.max(1)),
                    active: Some(true),
                    ..TimerStatus::default()
                };
                if let Ok(mut guard) = self.timer_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }
            CoreCommand::UninstallRadarTimer => {
                let status = TimerStatus {
                    installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/broomie-radar.timer"),
                    ),
                    interval_minutes: None,
                    detail: "Mock uninstalled timer".to_string(),
                    active: Some(false),
                    ..TimerStatus::default()
                };
                if let Ok(mut guard) = self.timer_status.write() {
                    *guard = status.clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }
            CoreCommand::ListAuditLogs { limit } => {
                let logs = self
                    .audit_logs
                    .read()
                    .map(|g| g.iter().take(limit).cloned().collect())
                    .unwrap_or_default();
                RealCoreBackend::emit(&events, CoreEvent::AuditLogsReady(logs)).await;
                Ok(())
            }
            CoreCommand::ListDiagnosticLogs { limit } => {
                let mut entries = self.diagnostics.snapshot();
                entries.truncate(limit.clamp(1, 500));
                RealCoreBackend::emit(&events, CoreEvent::DiagnosticLogsReady(entries)).await;
                Ok(())
            }
            CoreCommand::ClearDiagnosticLogs { .. } => {
                self.diagnostics.clear();
                Ok(())
            }
            _ => unreachable!("mock slice 1 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_mock_slice_2(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::ListStartup => {
                let entries = self.startup.read().map(|g| g.clone()).unwrap_or_default();
                RealCoreBackend::emit(&events, CoreEvent::StartupListReady(entries)).await;
                Ok(())
            }
            CoreCommand::SetStartupEnabled { entry, enabled } => {
                if let Ok(mut guard) = self.startup.write()
                    && let Some(item) = guard.iter_mut().find(|s| s.id == entry.id)
                {
                    item.enabled = enabled;
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::StartupUpdated {
                        id: entry.id,
                        enabled,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::GetAutoStartStatus => {
                let status = self.mock_autostart_status();
                RealCoreBackend::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::SetAutoStart { enabled, mode } => {
                if let Ok(mut guard) = self.auto_start.write() {
                    *guard = (enabled, mode);
                }
                if let Ok(mut cfg) = self.config.write() {
                    cfg.start_with_system = enabled;
                }
                let status = self.mock_autostart_status();
                RealCoreBackend::emit(&events, CoreEvent::AutoStartStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::ListInstalledApps => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UninstallerReady {
                        apps: self.apps.clone(),
                        remnants: Vec::new(),
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::FindAppRemnants { app_filter } => {
                let filtered_remnants = if let Some(filter) = app_filter {
                    let needle = filter.to_ascii_lowercase();
                    self.remnants
                        .iter()
                        .filter(|r| r.app_name.to_ascii_lowercase().contains(&needle))
                        .cloned()
                        .collect()
                } else {
                    self.remnants.clone()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UninstallerReady {
                        apps: self.apps.clone(),
                        remnants: filtered_remnants,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanAppLeftovers { app_identifier } => {
                let matched_app = self.apps.iter().find(|a| {
                    a.identifier.eq_ignore_ascii_case(&app_identifier)
                        || a.name.eq_ignore_ascii_case(&app_identifier)
                });
                let id_lower = app_identifier.to_ascii_lowercase();
                let name_lower = matched_app.map(|a| a.name.to_ascii_lowercase());
                let remnants = self
                    .remnants
                    .iter()
                    .filter(|r| {
                        let r_lower = r.app_name.to_ascii_lowercase();
                        let matches_id = r_lower.contains(&id_lower) || id_lower.contains(&r_lower);
                        let matches_name = name_lower
                            .as_deref()
                            .is_some_and(|n| r_lower.contains(n) || n.contains(&r_lower));
                        let overlaps_install = matched_app
                            .and_then(|a| a.install_path.as_deref())
                            .is_some_and(|inst| r.path == inst);
                        (matches_id || matches_name) && !overlaps_install
                    })
                    .cloned()
                    .collect();
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::AppLeftoversReady {
                        app_identifier,
                        remnants,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
                selected_remnant_paths,
                credential,
                allow_permanent_for_elevated,
            } => {
                let matched_app = self.apps.iter().find(|a| {
                    a.identifier.eq_ignore_ascii_case(&app_identifier)
                        || a.name.eq_ignore_ascii_case(&app_identifier)
                });
                let app_item_opt = if !remnants_only {
                    matched_app.and_then(|app| {
                        crate::engine::app_uninstall_item_preview(app, &self.profile, &self.paths)
                    })
                } else {
                    None
                };
                if mode != DeletionMode::DryRun
                    && app_item_opt
                        .as_ref()
                        .is_some_and(|item| item.requires_elevation.is_some())
                    && (mode != DeletionMode::Trash || allow_permanent_for_elevated)
                    && let ElevationCredential::Password(ref pwd) = credential
                    && let Some(msg) = self.validate_mock_elevation_password(pwd)
                {
                    RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                        .await;
                    return Err(BroomieError::ElevationAuthFailed(msg));
                }
                let official_warning = matched_app
                    .and_then(|app| official_uninstaller_warning(&app.name, Some(&app.identifier)))
                    .or_else(|| {
                        official_uninstaller_warning(&app_identifier, Some(&app_identifier))
                    })
                    .map(str::to_string);

                let system_app_warning = matched_app.and_then(|app| {
                    app.system_app_reason().map(|reason| {
                        format!(
                            "Protected system application `{}` ({reason}) cannot be uninstalled directly; use remnants-only mode to clean user leftovers safely.",
                            app.name
                        )
                    })
                });
                let refusal = official_warning
                    .as_ref()
                    .map(|w| ("app.official_uninstaller", w.clone()))
                    .or_else(|| {
                        system_app_warning
                            .as_ref()
                            .map(|w| ("app.system_protected", w.clone()))
                    });

                let refused_by_guard =
                    refusal.is_some() && !remnants_only && mode != DeletionMode::DryRun;
                let (summary, refs) = if let Some((prefix, warning)) = refusal
                    && !remnants_only
                    && mode != DeletionMode::DryRun
                {
                    let summary = CleanSummary {
                        session_id: format!("mock-uninstall-{}", Utc::now().timestamp_millis()),
                        mode,
                        freed_bytes: 0,
                        succeeded_count: 0,
                        failed_count: 0,
                        skipped_count: 1,
                        outcomes: vec![CleanItemOutcome {
                            item_id: format!("{prefix}:{app_identifier}"),
                            path: PathBuf::from(&app_identifier),
                            size_bytes: 0,
                            outcome: "Skipped".to_string(),
                            error: Some(warning),
                        }],
                    };
                    (summary, Vec::new())
                } else {
                    let needle = app_identifier.to_ascii_lowercase();
                    let name_needle = matched_app.map(|a| a.name.to_ascii_lowercase());
                    let matching: Vec<&AppRemnant> = self
                        .remnants
                        .iter()
                        .filter(|r| {
                            let r_lower = r.app_name.to_ascii_lowercase();
                            r_lower.contains(&needle)
                                || needle.contains(&r_lower)
                                || name_needle
                                    .as_deref()
                                    .is_some_and(|n| r_lower.contains(n) || n.contains(&r_lower))
                        })
                        .filter(|r| {
                            if let Some(ref selected) = selected_remnant_paths {
                                selected.iter().any(|p| p == &r.path)
                            } else {
                                !keep_data || !is_personal_user_data_remnant(&r.path, r.kind)
                            }
                        })
                        .collect();
                    let mut freed_bytes = 0u64;
                    let mut outcomes = Vec::new();
                    let mut failed_count = 0usize;
                    let mut succeeded_count = 0usize;
                    for r in &matching {
                        freed_bytes = freed_bytes.saturating_add(r.size_bytes);
                        succeeded_count += 1;
                        outcomes.push(CleanItemOutcome {
                            item_id: format!("remnant:{}", r.path.to_string_lossy()),
                            path: r.path.clone(),
                            size_bytes: r.size_bytes,
                            outcome: if mode == DeletionMode::DryRun {
                                "DryRun".to_string()
                            } else {
                                "Trashed".to_string()
                            },
                            error: None,
                        });
                    }
                    if let Some(app_item) = app_item_opt {
                        if app_item.requires_elevation.is_some()
                            && self.profile.privilege == PrivilegeLevel::User
                            && mode == DeletionMode::Trash
                            && !allow_permanent_for_elevated
                        {
                            failed_count += 1;
                            outcomes.push(CleanItemOutcome {
                                item_id: app_item.id,
                                path: app_item.path,
                                size_bytes: app_item.size_bytes,
                                outcome: "Failed".to_string(),
                                error: Some(
                                    "Refused elevated destructive command in Trash mode; elevated system items cannot move to OS Trash — re-run with Permanent or Shred deletion mode (or confirm permanent elevated removal)".to_string(),
                                ),
                            });
                        } else {
                            freed_bytes = freed_bytes.saturating_add(app_item.size_bytes);
                            succeeded_count += 1;
                            outcomes.push(CleanItemOutcome {
                                item_id: app_item.id,
                                path: app_item.path,
                                size_bytes: app_item.size_bytes,
                                outcome: if mode == DeletionMode::DryRun {
                                    "DryRun".to_string()
                                } else if app_item.requires_elevation.is_some()
                                    || matches!(mode, DeletionMode::Permanent | DeletionMode::Shred)
                                {
                                    "Deleted".to_string()
                                } else {
                                    "Trashed".to_string()
                                },
                                error: None,
                            });
                        }
                    }
                    let summary = CleanSummary {
                        session_id: format!("mock-uninstall-{}", Utc::now().timestamp_millis()),
                        mode,
                        freed_bytes,
                        succeeded_count,
                        failed_count,
                        skipped_count: 0,
                        outcomes,
                    };
                    let refs = vec![ConfigReference {
                        file: self.paths.home.join(".zshrc"),
                        line: 14,
                        matched_token: app_identifier.clone(),
                    }];
                    (summary, refs)
                };

                RealCoreBackend::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UninstallConfigRefsReady {
                        app_identifier,
                        refs,
                        official_warning: if refused_by_guard {
                            official_warning.or(system_app_warning)
                        } else {
                            official_warning
                        },
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanOrphanedAppData => {
                let entries = vec![
                    OrphanedAppEntry {
                        id: "orphan:com.example.retired-app".to_string(),
                        app_guess: "RetiredApp".to_string(),
                        path: self.paths.home.join(".local/share/com.example.retired-app"),
                        size_bytes: 128 * 1024 * 1024,
                        kind: RemnantKind::Data,
                        confidence: RemnantConfidence::High,
                        reason:
                            "Reverse-DNS bundle identifier with no matching installed application"
                                .to_string(),
                        selected_by_default: true,
                    },
                    OrphanedAppEntry {
                        id: "orphan:legacy-notes".to_string(),
                        app_guess: "LegacyNotes".to_string(),
                        path: self.paths.home.join(".config/legacy-notes"),
                        size_bytes: 24 * 1024 * 1024,
                        kind: RemnantKind::Config,
                        confidence: RemnantConfidence::Medium,
                        reason:
                            "Standalone application folder with no matching installed application"
                                .to_string(),
                        selected_by_default: false,
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::OrphanedAppDataReady(entries)).await;
                Ok(())
            }
            CoreCommand::ScanOutdatedPackages => {
                let report = OutdatedReport {
                    packages: vec![
                        OutdatedPackage {
                            manager: "brew".to_string(),
                            name: "ripgrep".to_string(),
                            current_version: "14.1.0".to_string(),
                            latest_version: "14.1.1".to_string(),
                            update_command: "brew upgrade ripgrep".to_string(),
                        },
                        OutdatedPackage {
                            manager: "pacman".to_string(),
                            name: "neovim".to_string(),
                            current_version: "0.10.2-1".to_string(),
                            latest_version: "0.10.4-1".to_string(),
                            update_command: "pacman -Syu neovim".to_string(),
                        },
                    ],
                    checked_managers: vec!["brew".to_string(), "pacman".to_string()],
                    duration_ms: 42,
                };
                RealCoreBackend::emit(&events, CoreEvent::OutdatedPackagesReady(report)).await;
                Ok(())
            }
            CoreCommand::SampleHardwareHealth => {
                let snapshot = HardwareHealthSnapshot {
                    battery: Some(BatteryHealth {
                        present: true,
                        percent: Some(86.0),
                        charging: false,
                        cycle_count: Some(142),
                        max_capacity_percent: Some(94.5),
                        detail: "86% (discharging), health 94.5%, 142 cycles".to_string(),
                        power_watts: Some(-11.2),
                        time_remaining_mins: Some(255),
                        adapter_watts: None,
                        temp_celsius: Some(31.4),
                        ..Default::default()
                    }),
                    smart_disks: vec![DiskSmartHealth {
                        device: "/dev/nvme0n1".to_string(),
                        model: Some("Samsung SSD 990 PRO 2TB".to_string()),
                        wear_percent_used: Some(3),
                        temperature_celsius: Some(38.0),
                        power_on_hours: Some(1240),
                        data_units_written_tb: Some(18.4),
                        healthy: Some(true),
                        detail: "Healthy (3% wear, 38°C, 1240h)".to_string(),
                    }],
                    bluetooth_batteries: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::HardwareHealthReady(snapshot)).await;
                Ok(())
            }
            CoreCommand::SampleProcessNetwork { top } => {
                let catalog = ServicePortCatalog::embedded().ok();
                let mut summaries = vec![
                    ProcessSocketSummary {
                        pid: 4100,
                        process_name: "firefox".to_string(),
                        tcp_established: 14,
                        tcp_listen: 0,
                        udp_sockets: 3,
                        local_ports: vec![45100, 45102],
                        remote_endpoints: vec![
                            "93.184.216.34:443".to_string(),
                            "140.82.121.4:443".to_string(),
                        ],
                        enriched_remotes: Vec::new(),
                    },
                    ProcessSocketSummary {
                        pid: 4220,
                        process_name: "node".to_string(),
                        tcp_established: 2,
                        tcp_listen: 1,
                        udp_sockets: 0,
                        local_ports: vec![3000],
                        remote_endpoints: vec!["127.0.0.1:5432".to_string()],
                        enriched_remotes: Vec::new(),
                    },
                ];
                for s in &mut summaries {
                    s.enriched_remotes =
                        enrich_socket_remote_endpoints(s, catalog.as_ref(), None, None);
                }
                summaries.truncate(top);
                RealCoreBackend::emit(&events, CoreEvent::ProcessNetworkReady(summaries)).await;
                Ok(())
            }
            CoreCommand::ScanOptimizations => {
                let report = OptimizationReport {
                    recommendations: self.optimizations.clone(),
                    scanned_rules: 7,
                    duration_ms: 8,
                };
                RealCoreBackend::emit(&events, CoreEvent::OptimizationsReady(report)).await;
                Ok(())
            }
            CoreCommand::ApplyOptimization {
                recommendation,
                dry_run,
                credential,
            } => match &recommendation.action {
                OptimizationAction::Advisory { .. } => {
                    RealCoreBackend::emit(
                            &events,
                            CoreEvent::OptimizationApplied(OptimizationApplyResult {
                                id: recommendation.id,
                                title: recommendation.title,
                                outcome: OptimizationOutcome::Attention,
                                detail: "Advisory optimization requires manual steps; not executed automatically."
                                    .to_string(),
                                dry_run,
                            }),
                        )
                        .await;
                    Ok(())
                }
                OptimizationAction::Command {
                    program,
                    args,
                    requires_elevation,
                } => {
                    let cmd_display = format_optimization_command(program, args);
                    if dry_run {
                        self.record_optimization_audit(
                            &recommendation.id,
                            &cmd_display,
                            recommendation.risk,
                            "DryRun",
                            None,
                        );
                        RealCoreBackend::emit(
                            &events,
                            CoreEvent::OptimizationApplied(OptimizationApplyResult {
                                id: recommendation.id,
                                title: recommendation.title,
                                outcome: OptimizationOutcome::DryRun,
                                detail: format!("Dry-run: would execute `{cmd_display}`"),
                                dry_run: true,
                            }),
                        )
                        .await;
                        return Ok(());
                    }

                    if requires_elevation.is_some()
                        && self.profile.privilege == PrivilegeLevel::User
                        && let ElevationCredential::Password(pwd) = &credential
                        && let Some(msg) = self.validate_mock_elevation_password(pwd)
                    {
                        self.diagnostics.record(
                            DiagnosticLevel::Error,
                            "broomie_core::elevation",
                            "Optimization elevation authentication failed",
                            Some(format!("error={msg}")),
                        );
                        RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                            .await;
                        return Err(BroomieError::ElevationAuthFailed(msg));
                    }

                    self.record_optimization_audit(
                        &recommendation.id,
                        &cmd_display,
                        recommendation.risk,
                        "Applied",
                        None,
                    );
                    RealCoreBackend::emit(
                        &events,
                        CoreEvent::OptimizationApplied(OptimizationApplyResult {
                            id: recommendation.id,
                            title: recommendation.title,
                            outcome: OptimizationOutcome::Applied,
                            detail: format!("Applied `{cmd_display}`"),
                            dry_run: false,
                        }),
                    )
                    .await;
                    Ok(())
                }
            },
            CoreCommand::RunSmartCareScan => {
                let agents = self.fixture_agents();
                let agent_anomalies =
                    agents.zombie_count + agents.orphan_count + agents.runaway_count;
                let pre_health = Some(self.fixture_resources().health_score(agent_anomalies));
                let (safe_clean_items, skipped_non_safe_count) =
                    filter_smart_care_safe_items(&self.items);
                let (safe_reclaimable_bytes, _) = compute_scan_totals(&safe_clean_items);
                let optimizations = OptimizationReport {
                    recommendations: self.optimizations.clone(),
                    scanned_rules: 7,
                    duration_ms: 8,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SmartCareReady(Box::new(SmartCareReport {
                        pre_health,
                        safe_clean_items,
                        safe_reclaimable_bytes,
                        skipped_non_safe_count,
                        optimizations,
                        agent_anomalies,
                        hygiene_count: 2,
                        duration_ms: 14,
                    })),
                )
                .await;
                Ok(())
            }
            CoreCommand::ApplySmartCareSafe { items, dry_run } => {
                let (safe_items, skipped_non_safe_or_elevated) =
                    filter_smart_care_safe_items(&items);
                let mode = if dry_run {
                    DeletionMode::DryRun
                } else {
                    DeletionMode::Trash
                };
                let clean_summary = self
                    .mock_execute_clean(&safe_items, mode, false, &events)
                    .await;
                let agents = self.fixture_agents();
                let anomalies = agents.zombie_count + agents.orphan_count + agents.runaway_count;
                let post_health = Some(self.fixture_resources().health_score(anomalies));
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SmartCareApplied(Box::new(SmartCareApplyResult {
                        clean_summary,
                        skipped_non_safe_or_elevated,
                        post_health,
                        dry_run,
                    })),
                )
                .await;
                Ok(())
            }
            CoreCommand::RunHygieneProfile {
                profile_name,
                dry_run,
                scheduled: _,
            } => {
                validate_hygiene_profile_name(&profile_name)?;
                let cfg = self.config();
                let hygiene_profile = cfg
                    .hygiene_profiles
                    .iter()
                    .find(|p| p.name == profile_name)
                    .cloned()
                    .ok_or_else(|| {
                        BroomieError::NotFound(format!(
                            "hygiene profile `{profile_name}` not found"
                        ))
                    })?;
                if !hygiene_profile.enabled && !dry_run {
                    return Err(BroomieError::Other(format!(
                        "hygiene profile `{profile_name}` is disabled; enable it in config (`enabled = true`) or pass `dry_run = true` to simulate"
                    )));
                }
                let selected = select_hygiene_items(&self.items, &hygiene_profile);
                let mode = hygiene_profile.effective_deletion_mode(dry_run);
                let mut summary = self
                    .mock_execute_clean(&selected, mode, false, &events)
                    .await;
                if hygiene_profile.is_dev_cache_sweep() {
                    let include_dev_global = hygiene_profile
                        .categories
                        .contains(&CleanerCategory::DevGlobal);
                    let sim_outcome = if mode == DeletionMode::DryRun {
                        "DryRun"
                    } else {
                        "Deleted"
                    };
                    for (item_id, path_suffix, sim_bytes, category) in [
                        (
                            "dev_sweep.mise_prune",
                            ".local/share/mise/installs",
                            256 * 1024 * 1024u64,
                            CleanerCategory::DevGlobal,
                        ),
                        (
                            "dev_sweep.go_clean_cache",
                            ".cache/go-build",
                            384 * 1024 * 1024u64,
                            CleanerCategory::DevGlobal,
                        ),
                    ] {
                        if !include_dev_global || !hygiene_profile.categories.contains(&category) {
                            continue;
                        }
                        summary.succeeded_count += 1;
                        summary.freed_bytes = summary.freed_bytes.saturating_add(sim_bytes);
                        summary.outcomes.push(crate::events::CleanItemOutcome {
                            item_id: item_id.to_string(),
                            path: self.paths.home.join(path_suffix),
                            size_bytes: sim_bytes,
                            outcome: sim_outcome.to_string(),
                            error: None,
                        });
                    }
                }
                if mode != DeletionMode::DryRun {
                    let now_iso = Utc::now().to_rfc3339();
                    if let Ok(mut guard) = self.hygiene_timers.write() {
                        let entry =
                            guard
                                .entry(profile_name.clone())
                                .or_insert_with(|| TimerStatus {
                                    installed: false,
                                    backend: "systemd-user".to_string(),
                                    unit_path: Some(self.paths.home.join(format!(
                                        ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                                    ))),
                                    interval_minutes: None,
                                    detail: format!(
                                        "Mock hygiene timer `{profile_name}` not installed"
                                    ),
                                    active: Some(false),
                                    ..TimerStatus::default()
                                });
                        entry.last_run_at = Some(now_iso);
                    }
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneProfileCompleted {
                        profile_name,
                        summary,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::RadarTimerStatus => {
                let status = self
                    .timer_status
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| TimerStatus {
                        installed: false,
                        backend: "systemd-user".to_string(),
                        unit_path: Some(
                            self.paths
                                .home
                                .join(".config/systemd/user/broomie-radar.timer"),
                        ),
                        interval_minutes: None,
                        detail: "systemd --user timer not installed".to_string(),
                        active: Some(false),
                        ..TimerStatus::default()
                    });
                RealCoreBackend::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
                Ok(())
            }
            _ => unreachable!("mock slice 2 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_mock_slice_3(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::AcknowledgeSentinelEvent { id } => {
                let mut found = false;
                if let Ok(mut guard) = self.sentinel_events.write() {
                    for ev in guard.iter_mut() {
                        if ev.id == Some(id) {
                            ev.acknowledged = true;
                            found = true;
                        }
                    }
                }
                if !found {
                    return Err(BroomieError::NotFound(format!("sentinel event {id}")));
                }
                RealCoreBackend::emit(&events, CoreEvent::SentinelEventAcknowledged { id }).await;
                Ok(())
            }
            CoreCommand::HygieneTimerStatus { profile_name } => {
                validate_hygiene_profile_name(&profile_name)?;
                let status = self
                    .hygiene_timers
                    .read()
                    .ok()
                    .and_then(|g| g.get(&profile_name).cloned())
                    .unwrap_or_else(|| TimerStatus {
                        installed: false,
                        backend: "systemd-user".to_string(),
                        unit_path: Some(self.paths.home.join(format!(
                            ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                        ))),
                        interval_minutes: None,
                        detail: format!("Mock hygiene timer `{profile_name}` not installed"),
                        active: Some(false),
                        ..TimerStatus::default()
                    });
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::InstallHygieneTimer {
                profile_name,
                interval_hours,
            } => {
                validate_hygiene_profile_name(&profile_name)?;
                let cfg = self.config();
                let hours = match interval_hours {
                    Some(h) => h.max(1),
                    None => cfg
                        .hygiene_profiles
                        .iter()
                        .find(|p| p.name == profile_name)
                        .map(|p| p.interval_hours.max(1))
                        .ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "hygiene profile `{profile_name}` not found"
                            ))
                        })?,
                };
                if let Ok(mut guard) = self.config.write()
                    && let Some(prof) = guard
                        .hygiene_profiles
                        .iter_mut()
                        .find(|p| p.name == profile_name)
                {
                    prof.enabled = true;
                    prof.interval_hours = hours;
                }
                let prev_last_run = self
                    .hygiene_timers
                    .read()
                    .ok()
                    .and_then(|g| g.get(&profile_name).and_then(|t| t.last_run_at.clone()));
                let status = TimerStatus {
                    installed: true,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(self.paths.home.join(format!(
                        ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                    ))),
                    interval_minutes: Some(hours.saturating_mul(60)),
                    detail: format!("Mock installed hygiene timer `{profile_name}` every {hours}h"),
                    active: Some(true),
                    last_run_at: prev_last_run,
                    next_run_at: Some(
                        (Utc::now() + ChronoDuration::hours(hours.min(8760) as i64)).to_rfc3339(),
                    ),
                    ..TimerStatus::default()
                };
                if let Ok(mut guard) = self.hygiene_timers.write() {
                    guard.insert(profile_name.clone(), status.clone());
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::UninstallHygieneTimer { profile_name } => {
                validate_hygiene_profile_name(&profile_name)?;
                if let Ok(mut guard) = self.config.write()
                    && let Some(prof) = guard
                        .hygiene_profiles
                        .iter_mut()
                        .find(|p| p.name == profile_name)
                {
                    prof.enabled = false;
                }
                let prev_last_run = self
                    .hygiene_timers
                    .read()
                    .ok()
                    .and_then(|g| g.get(&profile_name).and_then(|t| t.last_run_at.clone()));
                let status = TimerStatus {
                    installed: false,
                    backend: "systemd-user".to_string(),
                    unit_path: Some(self.paths.home.join(format!(
                        ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                    ))),
                    interval_minutes: None,
                    detail: format!("Mock uninstalled hygiene timer `{profile_name}`"),
                    active: Some(false),
                    last_run_at: prev_last_run,
                    next_run_at: None,
                    ..TimerStatus::default()
                };
                if let Ok(mut guard) = self.hygiene_timers.write() {
                    guard.insert(profile_name.clone(), status.clone());
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::SetHygieneSchedule {
                profile_name,
                enabled,
                interval_hours,
                stale_days,
                run_hour,
                run_weekday,
            } => {
                validate_hygiene_profile_name(&profile_name)?;
                let hours = interval_hours.max(1);
                let normalized_hour = run_hour.map(|h| h % 24);
                let normalized_weekday = run_weekday.map(|d| d.clamp(1, 7));
                let updated_cfg = {
                    let mut guard = self.config.write().map_err(|_| {
                        BroomieError::Other("mock config write lock poisoned".to_string())
                    })?;
                    let prof = guard
                        .hygiene_profiles
                        .iter_mut()
                        .find(|p| p.name == profile_name)
                        .ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "hygiene profile `{profile_name}` not found"
                            ))
                        })?;
                    prof.enabled = enabled;
                    prof.interval_hours = hours;
                    prof.run_hour = normalized_hour;
                    prof.run_weekday = normalized_weekday;
                    if let Some(days) = stale_days {
                        prof.stale_days = Some(days.max(1));
                    }
                    guard.clone()
                };
                let prev_last_run = self
                    .hygiene_timers
                    .read()
                    .ok()
                    .and_then(|g| g.get(&profile_name).and_then(|t| t.last_run_at.clone()));
                let status = if enabled {
                    TimerStatus {
                        installed: true,
                        backend: "systemd-user".to_string(),
                        unit_path: Some(self.paths.home.join(format!(
                            ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                        ))),
                        interval_minutes: Some(hours.saturating_mul(60)),
                        detail: format!(
                            "Mock installed hygiene timer `{profile_name}` every {hours}h"
                        ),
                        active: Some(true),
                        last_run_at: prev_last_run,
                        next_run_at: Some(
                            (Utc::now() + ChronoDuration::hours(hours.min(8760) as i64))
                                .to_rfc3339(),
                        ),
                        ..TimerStatus::default()
                    }
                } else {
                    TimerStatus {
                        installed: false,
                        backend: "systemd-user".to_string(),
                        unit_path: Some(self.paths.home.join(format!(
                            ".config/systemd/user/broomie-hygiene-{profile_name}.timer"
                        ))),
                        interval_minutes: None,
                        detail: format!("Mock uninstalled hygiene timer `{profile_name}`"),
                        active: Some(false),
                        last_run_at: prev_last_run,
                        next_run_at: None,
                        ..TimerStatus::default()
                    }
                };
                if let Ok(mut guard) = self.hygiene_timers.write() {
                    guard.insert(profile_name.clone(), status.clone());
                }
                RealCoreBackend::emit(&events, CoreEvent::ConfigUpdated(Box::new(updated_cfg)))
                    .await;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::HygieneTimerUpdated {
                        profile_name,
                        status,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::SetHygieneProfileCategories {
                profile_name,
                categories,
            } => {
                validate_hygiene_profile_name(&profile_name)?;
                let normalized = crate::config::normalize_hygiene_categories(&categories)?;
                let updated_cfg = {
                    let mut guard = self.config.write().map_err(|_| {
                        BroomieError::Other("mock config write lock poisoned".to_string())
                    })?;
                    let prof = guard
                        .hygiene_profiles
                        .iter_mut()
                        .find(|p| p.name == profile_name)
                        .ok_or_else(|| {
                            BroomieError::NotFound(format!(
                                "hygiene profile `{profile_name}` not found"
                            ))
                        })?;
                    prof.categories = normalized;
                    guard.clone()
                };
                RealCoreBackend::emit(&events, CoreEvent::ConfigUpdated(Box::new(updated_cfg)))
                    .await;
                Ok(())
            }
            CoreCommand::ScanExternalVolume { root } => {
                let ds_path = root.join(".DS_Store");
                let items = vec![CleanItem {
                    id: format!("system.external:{}", ds_path.display()),
                    cleaner_id: "system.external".to_string(),
                    label: "macOS Finder Metadata (.DS_Store)".to_string(),
                    path: ds_path,
                    allowed_root: Some(root.clone()),
                    size_bytes: 16 * 1024,
                    file_count: 1,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default: true,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some("Mock external volume metadata debris".to_string()),
                }];
                let total_bytes = items.iter().map(|i| i.size_bytes).sum();
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ExternalVolumeScanned {
                        root,
                        items,
                        total_bytes,
                        duration_ms: 6,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::CheckUpdate {
                repo,
                target_package,
                force: _,
                current_version,
            } => {
                let now = Utc::now();
                let next = now + ChronoDuration::seconds(UPDATE_CHECK_INTERVAL_SECS as i64);
                let cur = current_version
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
                let result = UpdateCheckResult {
                    current_version: cur.clone(),
                    latest_version: cur,
                    update_available: false,
                    release_url: format!("https://github.com/{repo}/releases"),
                    asset_name: None,
                    asset_url: None,
                    sha256_url: None,
                    notes_excerpt: Some(format!("Mock update check for {target_package:?}")),
                    checked_at: Some(now),
                    from_cache: false,
                    next_check_at: Some(next),
                    assets: Vec::new(),
                    etag: None,
                };
                RealCoreBackend::emit(&events, CoreEvent::UpdateCheckReady(Box::new(result))).await;
                Ok(())
            }
            CoreCommand::ApplyUpdate {
                repo: _,
                target_package,
                force,
            } => {
                if !force
                    && let Ok(guard) = self.simulated_daemon_busy.read()
                    && let Some((active_jobs, active_mutating_tasks)) = *guard
                {
                    return Err(BroomieError::DaemonBusy {
                        active_jobs,
                        active_mutating_tasks,
                    });
                }
                if force && let Ok(mut guard) = self.simulated_daemon_busy.write() {
                    *guard = None;
                }
                let result = UpdateApplyResult {
                    previous_version: env!("CARGO_PKG_VERSION").to_string(),
                    new_version: env!("CARGO_PKG_VERSION").to_string(),
                    binary_path: self
                        .paths
                        .home
                        .join(".local/bin")
                        .join(target_package.binary_name()),
                    sha256_verified: "0".repeat(64),
                    backup_path: None,
                    method: crate::update_install::UpdateMethod::BinarySwap,
                    restart_required: true,
                    relaunch_path: Some(
                        self.paths
                            .home
                            .join(".local/bin")
                            .join(target_package.binary_name()),
                    ),
                    pending_installer: None,
                    macos_signing_outcome: None,
                    tcc_regrant_hint: None,
                };
                for (stage, downloaded) in [
                    (crate::update_install::UpdateStage::Downloading, 512u64),
                    (crate::update_install::UpdateStage::Downloading, 1024),
                    (crate::update_install::UpdateStage::Verifying, 1024),
                    (crate::update_install::UpdateStage::Installing, 1024),
                    (crate::update_install::UpdateStage::Completed, 1024),
                ] {
                    RealCoreBackend::emit(
                        &events,
                        CoreEvent::UpdateProgress(crate::update_install::UpdateProgress {
                            stage,
                            downloaded_bytes: downloaded,
                            total_bytes: Some(1024),
                            detail: "mock self-update".to_string(),
                        }),
                    )
                    .await;
                }
                RealCoreBackend::emit(&events, CoreEvent::UpdateApplied(result)).await;
                Ok(())
            }
            CoreCommand::GetTouchIdStatus => {
                let status = TouchIdStatus {
                    supported_os: matches!(self.profile.os, OsKind::MacOs { .. }),
                    enabled: false,
                    legacy_sudo_has_tid: false,
                    sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
                };
                RealCoreBackend::emit(&events, CoreEvent::TouchIdStatusReady(status)).await;
                Ok(())
            }
            CoreCommand::SetTouchId {
                enabled,
                dry_run,
                credential,
            } => {
                if !dry_run
                    && matches!(self.profile.os, OsKind::MacOs { .. })
                    && self.profile.privilege == PrivilegeLevel::User
                    && let ElevationCredential::Password(pwd) = &credential
                    && let Some(msg) = self.validate_mock_elevation_password(pwd)
                {
                    RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                        .await;
                    return Err(BroomieError::ElevationAuthFailed(msg));
                }
                let supported_os = matches!(self.profile.os, OsKind::MacOs { .. });
                let status = TouchIdStatus {
                    supported_os,
                    enabled: supported_os && enabled && !dry_run,
                    legacy_sudo_has_tid: false,
                    sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
                };
                let detail = if !supported_os {
                    "Touch ID for sudo is only supported on macOS.".to_string()
                } else if dry_run {
                    format!("Mock dry-run Touch ID enabled={enabled}")
                } else {
                    format!("Mock set Touch ID enabled={enabled}")
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::TouchIdUpdated {
                        status,
                        dry_run,
                        detail,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanUniversalApps { root: _ } => {
                RealCoreBackend::emit(&events, CoreEvent::SlimCandidatesReady(Vec::new())).await;
                Ok(())
            }
            CoreCommand::SlimUniversalApps {
                paths: bundle_paths,
                dry_run,
                credential,
            } => {
                if !dry_run
                    && self.profile.privilege == PrivilegeLevel::User
                    && let ElevationCredential::Password(pwd) = &credential
                    && let Some(msg) = self.validate_mock_elevation_password(pwd)
                {
                    RealCoreBackend::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone()))
                        .await;
                    return Err(BroomieError::ElevationAuthFailed(msg));
                }
                let outcomes = bundle_paths
                    .into_iter()
                    .map(|bundle_path| SlimExecutionOutcome {
                        backup_path: PathBuf::from(format!(
                            "{}.broomie-backup",
                            bundle_path.display()
                        )),
                        bundle_path,
                        binaries_slimmed: usize::from(!dry_run),
                        rolled_back: false,
                        backup_trashed: false,
                        error: None,
                    })
                    .collect();
                RealCoreBackend::emit(&events, CoreEvent::SlimApplied(outcomes)).await;
                Ok(())
            }
            CoreCommand::SaveConfig(new_cfg) => {
                if let Ok(mut guard) = self.config.write() {
                    *guard = (*new_cfg).clone();
                }
                RealCoreBackend::emit(&events, CoreEvent::ConfigUpdated(new_cfg)).await;
                Ok(())
            }
            CoreCommand::ScanCloudStorage => {
                let summary = CloudStorageSummary {
                    providers: vec![
                        CloudProviderSummary {
                            provider: CloudProvider::ICloud,
                            hydrated_bytes: 2_400 * 1024 * 1024,
                            hydrated_files: 148,
                            dataless_placeholders: 820,
                            cache_bytes: 0,
                            roots: vec![
                                self.paths
                                    .home
                                    .join("Library/Mobile Documents/com~apple~CloudDocs"),
                            ],
                        },
                        CloudProviderSummary {
                            provider: CloudProvider::Dropbox,
                            hydrated_bytes: 640 * 1024 * 1024,
                            hydrated_files: 42,
                            dataless_placeholders: 0,
                            cache_bytes: 185 * 1024 * 1024,
                            roots: vec![self.paths.home.join("Dropbox")],
                        },
                    ],
                    total_hydrated_bytes: 3_040 * 1024 * 1024,
                    total_hydrated_files: 190,
                    total_dataless_placeholders: 820,
                    total_cache_bytes: 185 * 1024 * 1024,
                };
                RealCoreBackend::emit(&events, CoreEvent::CloudStorageReady(Box::new(summary)))
                    .await;
                Ok(())
            }
            CoreCommand::DeduplicateGroupZeroLoss {
                keep,
                targets,
                action,
                dry_run,
            } => {
                let per_file = 4 * 1024 * 1024_u64;
                let results: Vec<ZeroLossDedupeItemResult> = targets
                    .iter()
                    .map(|target| ZeroLossDedupeItemResult {
                        target: target.clone(),
                        action,
                        succeeded: true,
                        skipped_unsupported: false,
                        dry_run,
                        reclaimed_bytes: per_file,
                        error: None,
                    })
                    .collect();
                let succeeded_count = results.len();
                let total_reclaimed_bytes = per_file.saturating_mul(succeeded_count as u64);
                if !dry_run && let Ok(mut logs) = self.audit_logs.write() {
                    let next_id = (logs.len() + 1) as i64;
                    logs.insert(
                        0,
                        AuditRecord {
                            id: Some(next_id),
                            session_id: format!("mock-dedupe-{}", Utc::now().timestamp_millis()),
                            timestamp: Utc::now(),
                            cleaner_id: "analyzer.dedupe_zero_loss".to_string(),
                            path: keep.to_string_lossy().into_owned(),
                            size_bytes: total_reclaimed_bytes,
                            deletion_mode: format!("{action:?}"),
                            risk_level: "Safe".to_string(),
                            outcome: "Deduplicated".to_string(),
                            error_msg: None,
                        },
                    );
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ZeroLossDedupeCompleted(Box::new(ZeroLossDedupeReport {
                        keep,
                        action,
                        dry_run,
                        results,
                        total_reclaimed_bytes,
                        succeeded_count,
                        skipped_unsupported_count: 0,
                        failed_count: 0,
                    })),
                )
                .await;
                Ok(())
            }
            CoreCommand::SaveDiskSnapshot {
                root,
                label,
                max_depth: _,
            } => {
                let tree = self.fixture_disk_tree(root.clone());
                let seq = self.disk_snapshots.read().map(|g| g.len() + 1).unwrap_or(1);
                let summary = DiskSnapshotSummary {
                    id: format!("mock-disksnap-{seq}"),
                    root_path: root.to_string_lossy().into_owned(),
                    label,
                    captured_at_ms: Utc::now().timestamp_millis(),
                    total_bytes: tree.size_bytes,
                    file_count: tree.file_count,
                    dir_count: tree.dir_count,
                };
                if let Ok(mut guard) = self.disk_snapshots.write() {
                    guard.insert(0, (summary.clone(), tree));
                }
                RealCoreBackend::emit(&events, CoreEvent::DiskSnapshotSaved(summary)).await;
                Ok(())
            }
            CoreCommand::ListDiskSnapshots { root, limit } => {
                let root_str = root.as_deref().map(|p| p.to_string_lossy().into_owned());
                let list: Vec<DiskSnapshotSummary> = self
                    .disk_snapshots
                    .read()
                    .map(|guard| {
                        guard
                            .iter()
                            .map(|(s, _)| s)
                            .filter(|s| root_str.as_deref().is_none_or(|r| s.root_path == r))
                            .take(limit)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                RealCoreBackend::emit(&events, CoreEvent::DiskSnapshotsReady(list)).await;
                Ok(())
            }
            CoreCommand::DiffDiskSnapshots {
                before_id,
                after_id,
                root,
                max_entries,
            } => {
                let (before_tree, after_tree) = {
                    let guard = self.disk_snapshots.read().map_err(|_| {
                        BroomieError::Other("mock disk snapshots lock poisoned".to_string())
                    })?;
                    let (_, before_tree) = guard
                        .iter()
                        .find(|(s, _)| s.id == before_id)
                        .cloned()
                        .ok_or_else(|| {
                        BroomieError::NotFound(format!("disk snapshot `{before_id}` not found"))
                    })?;
                    let after_tree = if let Some(aid) = after_id {
                        guard
                            .iter()
                            .find(|(s, _)| s.id == aid)
                            .map(|(_, t)| t.clone())
                            .ok_or_else(|| {
                                BroomieError::NotFound(format!("disk snapshot `{aid}` not found"))
                            })?
                    } else {
                        let scan_root = root.unwrap_or_else(|| before_tree.path.clone());
                        let mut live = self.fixture_disk_tree(scan_root);
                        live.size_bytes = live.size_bytes.saturating_add(128 * 1024 * 1024);
                        live
                    };
                    (before_tree, after_tree)
                };
                let diff = diff_disk_snapshots(&before_tree, &after_tree, max_entries);
                RealCoreBackend::emit(&events, CoreEvent::DiskSnapshotDiffReady(Box::new(diff)))
                    .await;
                Ok(())
            }
            CoreCommand::DeleteDiskSnapshot { id } => {
                let deleted = if let Ok(mut guard) = self.disk_snapshots.write() {
                    let before_len = guard.len();
                    guard.retain(|(s, _)| s.id != id);
                    guard.len() != before_len
                } else {
                    false
                };
                RealCoreBackend::emit(&events, CoreEvent::DiskSnapshotDeleted { id, deleted })
                    .await;
                Ok(())
            }
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id,
                root,
                out_path,
            } => {
                let tree = if let Some(sid) = snapshot_id {
                    let guard = self.disk_snapshots.read().map_err(|_| {
                        BroomieError::Other("mock disk snapshots lock poisoned".to_string())
                    })?;
                    guard
                        .iter()
                        .find(|(s, _)| s.id == sid)
                        .map(|(_, t)| t.clone())
                        .ok_or_else(|| {
                            BroomieError::NotFound(format!("disk snapshot `{sid}` not found"))
                        })?
                } else {
                    let scan_root = root.unwrap_or_else(|| self.paths.home.clone());
                    self.fixture_disk_tree(scan_root)
                };
                let mut buf = Vec::new();
                export_ncdu_json(&tree, &mut buf)?;
                let bytes_written = buf.len() as u64;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::DiskSnapshotExported {
                        out_path,
                        bytes_written,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanAppFactoryReset { app } => {
                let slug = app.name.to_ascii_lowercase().replace(' ', "-");
                let remnants = vec![
                    AppRemnant {
                        app_name: app.name.clone(),
                        path: self.paths.home.join(".config").join(&slug),
                        size_bytes: 4 * 1024 * 1024,
                        kind: RemnantKind::Config,
                    },
                    AppRemnant {
                        app_name: app.name.clone(),
                        path: self.paths.home.join(".cache").join(&slug),
                        size_bytes: 32 * 1024 * 1024,
                        kind: RemnantKind::Cache,
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::AppFactoryResetReady { app, remnants })
                    .await;
                Ok(())
            }
            CoreCommand::ScanForcedUninstall { target } => {
                let name = target
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("target-app")
                    .to_string();
                let remnants = vec![
                    AppRemnant {
                        app_name: name.clone(),
                        path: self.paths.home.join(".config").join(&name),
                        size_bytes: 12 * 1024 * 1024,
                        kind: RemnantKind::Config,
                    },
                    AppRemnant {
                        app_name: name,
                        path: target.clone(),
                        size_bytes: 96 * 1024 * 1024,
                        kind: RemnantKind::Data,
                    },
                ];
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ForcedUninstallReady { target, remnants },
                )
                .await;
                Ok(())
            }
            CoreCommand::BuildSentinelLeftoverItems { event_id } => {
                let event = self
                    .sentinel_events
                    .read()
                    .ok()
                    .and_then(|guard| guard.iter().find(|e| e.id == Some(event_id)).cloned())
                    .ok_or_else(|| BroomieError::NotFound(format!("sentinel event {event_id}")))?;
                let items = crate::sentinel::sentinel_record_to_clean_items(&event, None);
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SentinelLeftoverItemsReady { event_id, items },
                )
                .await;
                Ok(())
            }
            _ => unreachable!("mock slice 3 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_mock_slice_4(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::InspectBrowserDomainStorage => {
                let entries = vec![
                    DomainStorageEntry {
                        domain: "github.com".to_string(),
                        browsers: vec!["Firefox".to_string(), "Chrome".to_string()],
                        cookie_count: 18,
                        history_count: 240,
                        local_storage_bytes: 512 * 1024,
                        indexed_db_bytes: 2 * 1024 * 1024,
                        service_worker_bytes: 0,
                        total_bytes: 2_560 * 1024,
                        is_allowlisted: true,
                        is_suggested_login: true,
                        has_long_lived_auth_cookie: false,
                    },
                    DomainStorageEntry {
                        domain: "tracker.example.com".to_string(),
                        browsers: vec!["Chrome".to_string()],
                        cookie_count: 44,
                        history_count: 12,
                        local_storage_bytes: 128 * 1024,
                        indexed_db_bytes: 8 * 1024 * 1024,
                        service_worker_bytes: 4 * 1024 * 1024,
                        total_bytes: 12_416 * 1024,
                        is_allowlisted: false,
                        is_suggested_login: false,
                        has_long_lived_auth_cookie: false,
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::BrowserDomainStorageReady(entries)).await;
                Ok(())
            }
            CoreCommand::ListBrowserExtensions => {
                let extensions = vec![
                    BrowserExtensionInfo {
                        browser: "Chrome".to_string(),
                        profile: "Default".to_string(),
                        id: "cjpalhdlnbpafiamejdnhcphjbkeiagm".to_string(),
                        name: "uBlock Origin".to_string(),
                        version: "1.60.0".to_string(),
                        description: Some("Efficient wide-spectrum content blocker.".to_string()),
                        path: self.paths.home.join(".config/google-chrome/Default/Extensions/cjpalhdlnbpafiamejdnhcphjbkeiagm/1.60.0"),
                        permissions: vec!["storage".to_string(), "webRequest".to_string()],
                        host_permissions: vec!["<all_urls>".to_string()],
                        risk_flags: vec!["webRequest".to_string(), "<all_urls>".to_string()],
                        size_bytes: 14 * 1024 * 1024,
                        enabled: Some(true),
                    },
                    BrowserExtensionInfo {
                        browser: "Firefox".to_string(),
                        profile: "default-release".to_string(),
                        id: "{446900e4-71c2-419f-a6a7-df9c091e268b}".to_string(),
                        name: "Bitwarden Password Manager".to_string(),
                        version: "2024.11.0".to_string(),
                        description: Some("A secure and free password manager.".to_string()),
                        path: self.paths.home.join(".mozilla/firefox/default-release/extensions/{446900e4-71c2-419f-a6a7-df9c091e268b}.xpi"),
                        permissions: vec!["storage".to_string(), "clipboardWrite".to_string()],
                        host_permissions: Vec::new(),
                        risk_flags: Vec::new(),
                        size_bytes: 9 * 1024 * 1024,
                        enabled: Some(true),
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::BrowserExtensionsReady(extensions)).await;
                Ok(())
            }
            CoreCommand::SamplePredictiveSmart => {
                let reports = vec![
                    SmartPredictiveReport {
                        device_id: "/dev/nvme0n1".to_string(),
                        model: "Samsung SSD 990 PRO 2TB".to_string(),
                        protocol: SmartProtocol::Nvme,
                        grade: SmartHealthGrade::Healthy,
                        temperature_c: Some(41),
                        wear_percent: Some(4),
                        reallocated_sectors: None,
                        reported_uncorrect: None,
                        command_timeouts: None,
                        pending_sectors: None,
                        uncorrectable_sectors: None,
                        nvme_critical_warning: Some(0),
                        nvme_available_spare: Some(100),
                        nvme_media_errors: Some(0),
                        power_on_hours: Some(1240),
                        data_units_written_tb: Some(18.4),
                        reasons: Vec::new(),
                        recommend_image_first: false,
                    },
                    SmartPredictiveReport {
                        device_id: "/dev/sda".to_string(),
                        model: "WDC WD40EFRX-68N32N0".to_string(),
                        protocol: SmartProtocol::Sata,
                        grade: SmartHealthGrade::Warning,
                        temperature_c: Some(39),
                        wear_percent: None,
                        reallocated_sectors: Some(2),
                        reported_uncorrect: Some(0),
                        command_timeouts: Some(0),
                        pending_sectors: Some(0),
                        uncorrectable_sectors: Some(0),
                        nvme_critical_warning: None,
                        nvme_available_spare: None,
                        nvme_media_errors: None,
                        power_on_hours: Some(14_200),
                        data_units_written_tb: None,
                        reasons: vec!["ATA ID 5 Reallocated_Sector_Ct = 2 (> 0)".to_string()],
                        recommend_image_first: false,
                    },
                ];
                let trends = vec![
                    SmartTrendDelta {
                        reallocated_delta: 0,
                        pending_delta: 0,
                        uncorrectable_delta: 0,
                        nvme_media_errors_delta: 0,
                        worsening: false,
                        summary: "Stable S.M.A.R.T. error counters".to_string(),
                    },
                    SmartTrendDelta {
                        reallocated_delta: 1,
                        pending_delta: 0,
                        uncorrectable_delta: 0,
                        nvme_media_errors_delta: 0,
                        worsening: true,
                        summary: "Worsening S.M.A.R.T. trend: reallocated +1".to_string(),
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::PredictiveSmartReady { reports, trends })
                    .await;
                Ok(())
            }
            CoreCommand::GenerateCleanupPlan {
                profile,
                deletion_mode,
                filter,
            } => {
                let items = self.filter_mock_items(profile, filter, false);
                let plan = build_cleanup_plan(profile, deletion_mode, items)?;
                RealCoreBackend::emit(&events, CoreEvent::CleanupPlanReady(Box::new(plan))).await;
                Ok(())
            }
            CoreCommand::ScanAiModels => {
                let ollama_entry = AiModelEntry {
                    id: "ai.ollama:llama3.2:3b".to_string(),
                    runtime: AiModelRuntime::Ollama,
                    model_name: "llama3.2:3b".to_string(),
                    quant: Some("Q4_K_M".to_string()),
                    size_bytes: 2_019 * 1024 * 1024,
                    last_used: Some(Utc::now() - ChronoDuration::days(12)),
                    path: self
                        .paths
                        .home
                        .join(".ollama/models/manifests/registry.ollama.ai/library/llama3.2/3b"),
                    blob_paths: vec![self.paths.home.join(".ollama/models/blobs/sha256-aaaa1111")],
                    sha256: Some("a".repeat(64)),
                    is_orphan: false,
                };
                let hf_entry = AiModelEntry {
                    id: "ai.hf:Qwen2.5-Coder-7B-GGUF".to_string(),
                    runtime: AiModelRuntime::HuggingFace,
                    model_name: "Qwen/Qwen2.5-Coder-7B-GGUF".to_string(),
                    quant: Some("Q4_K_M".to_string()),
                    size_bytes: 4_680 * 1024 * 1024,
                    last_used: Some(Utc::now() - ChronoDuration::days(5)),
                    path: self
                        .paths
                        .home
                        .join(".cache/huggingface/hub/models--Qwen--Qwen2.5-Coder-7B-GGUF"),
                    blob_paths: vec![self.paths.home.join(
                        ".cache/huggingface/hub/models--Qwen--Qwen2.5-Coder-7B-GGUF/blobs/bbbb2222",
                    )],
                    sha256: Some("b".repeat(64)),
                    is_orphan: false,
                };
                let lms_dup = AiModelEntry {
                    id: "ai.lmstudio:qwen2.5-coder-7b-q4_k_m.gguf".to_string(),
                    runtime: AiModelRuntime::LmStudio,
                    model_name: "qwen2.5-coder-7b-instruct-q4_k_m.gguf".to_string(),
                    quant: Some("Q4_K_M".to_string()),
                    size_bytes: 4_680 * 1024 * 1024,
                    last_used: Some(Utc::now() - ChronoDuration::days(30)),
                    path: self
                        .paths
                        .home
                        .join(".lmstudio/models/Qwen/qwen2.5-coder-7b-instruct-q4_k_m.gguf"),
                    blob_paths: Vec::new(),
                    sha256: Some("b".repeat(64)),
                    is_orphan: false,
                };
                let orphan_blob = AiModelEntry {
                    id: "ai.ollama:orphan:cccc3333".to_string(),
                    runtime: AiModelRuntime::Ollama,
                    model_name: "unreferenced blob sha256-cccc3333".to_string(),
                    quant: None,
                    size_bytes: 1_240 * 1024 * 1024,
                    last_used: Some(Utc::now() - ChronoDuration::days(45)),
                    path: self.paths.home.join(".ollama/models/blobs/sha256-cccc3333"),
                    blob_paths: Vec::new(),
                    sha256: Some("c".repeat(64)),
                    is_orphan: true,
                };
                let cluster = AiModelDuplicateCluster {
                    sha256_or_key: "b".repeat(64),
                    size_bytes: 4_680 * 1024 * 1024,
                    reclaimable_bytes: 4_680 * 1024 * 1024,
                    entries: vec![hf_entry.clone(), lms_dup.clone()],
                };
                let inventory = AiModelInventory {
                    models: vec![ollama_entry, hf_entry, lms_dup],
                    orphan_blobs: vec![orphan_blob],
                    duplicate_clusters: vec![cluster],
                    total_bytes: (2_019 + 4_680 + 4_680 + 1_240) * 1024 * 1024,
                    orphan_bytes: 1_240 * 1024 * 1024,
                    duplicate_reclaimable_bytes: 4_680 * 1024 * 1024,
                };
                RealCoreBackend::emit(&events, CoreEvent::AiModelsReady(Box::new(inventory))).await;
                Ok(())
            }
            CoreCommand::ScanAgentStorage => {
                let entries = vec![
                    AgentStorageEntry {
                        id: "agent.cursor:state.vscdb".to_string(),
                        agent_name: "Cursor".to_string(),
                        kind: AgentStorageKind::CursorStateDb,
                        path: self
                            .paths
                            .home
                            .join(".config/Cursor/User/globalStorage/state.vscdb"),
                        size_bytes: 245 * 1024 * 1024,
                        item_count: 1,
                        age_days: 0,
                        safe_action_hint: "SQLite VACUUM when Cursor is closed".to_string(),
                        can_vacuum: true,
                        is_selected_by_default: false,
                        active_pids: Vec::new(),
                        guard_process_names: vec!["cursor".to_string(), "Cursor".to_string()],
                    },
                    AgentStorageEntry {
                        id: "agent.claude:transcripts".to_string(),
                        agent_name: "Claude Code".to_string(),
                        kind: AgentStorageKind::ClaudeTranscripts,
                        path: self
                            .paths
                            .home
                            .join(".claude/projects/sample-proj/stale-session.jsonl"),
                        size_bytes: 84 * 1024 * 1024,
                        item_count: 42,
                        age_days: 45,
                        safe_action_hint: "Trash stale >30d .jsonl transcripts".to_string(),
                        can_vacuum: false,
                        is_selected_by_default: true,
                        active_pids: Vec::new(),
                        guard_process_names: vec!["claude".to_string(), "claude-code".to_string()],
                    },
                ];
                let report = AgentStorageReport {
                    total_bytes: entries.iter().map(|e| e.size_bytes).sum(),
                    entries,
                    advisories: vec![
                        "Claude Code cleanupPeriodDays is unset; transcripts older than 30 days accumulate on disk"
                            .to_string(),
                    ],
                };
                RealCoreBackend::emit(&events, CoreEvent::AgentStorageReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ScanGitHygiene { roots } => {
                let base_root = roots
                    .first()
                    .cloned()
                    .unwrap_or_else(|| self.paths.home.clone());
                let repo_root = base_root.join("Work/sample-repo");
                let report = GitHygieneReport {
                    repos: vec![GitRepoBloatInfo {
                        repo_root: repo_root.clone(),
                        git_dir_bytes: 320 * 1024 * 1024,
                        objects_bytes: 290 * 1024 * 1024,
                        lfs_bytes: 0,
                        loose_objects_estimate: 640,
                        is_dirty: true,
                        untracked_count: 3,
                        stash_count: 1,
                        branch: Some("main".to_string()),
                        recommendations: vec![
                            "Run `git gc --auto` (640 loose objects in .git/objects)".to_string(),
                        ],
                        pack_bytes: 280 * 1024 * 1024,
                        pack_count: 6,
                        garbage_bytes: 12 * 1024 * 1024,
                        has_commit_graph: false,
                        has_active_lock: false,
                        has_orphaned_worktrees: true,
                        active_git_pids: Vec::new(),
                    }],
                    worktrees: vec![GitWorktreeInfo {
                        repo_root: repo_root.clone(),
                        worktree_name: "agent-wt-1".to_string(),
                        worktree_path: base_root.join(".worktrees/agent-wt-1"),
                        gitdir_admin_path: repo_root.join(".git/worktrees/agent-wt-1"),
                        is_orphaned: true,
                        is_prunable: true,
                        is_stale_agent_worktree: true,
                        size_bytes: 18 * 1024 * 1024,
                        branch: Some("feat/mock-agent".to_string()),
                        ..Default::default()
                    }],
                    total_orphaned_worktree_bytes: 18 * 1024 * 1024,
                    total_bloated_git_bytes: 320 * 1024 * 1024,
                };
                RealCoreBackend::emit(&events, CoreEvent::GitHygieneReady(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::OptimizeGitRepos { targets, dry_run } => {
                use broomie_cleaners::{GitOptimizeSummary, GitRepoOptimizeOutcome};
                let mut summary = GitOptimizeSummary {
                    dry_run,
                    ..Default::default()
                };
                for req in targets {
                    summary.attempted += 1;
                    let before = 320 * 1024 * 1024_u64;
                    let reclaimed = 128 * 1024 * 1024_u64;
                    let after = before.saturating_sub(reclaimed);
                    summary.succeeded += 1;
                    summary.total_before_bytes = summary.total_before_bytes.saturating_add(before);
                    summary.total_after_bytes = summary.total_after_bytes.saturating_add(after);
                    summary.total_reclaimed_bytes =
                        summary.total_reclaimed_bytes.saturating_add(reclaimed);
                    summary.outcomes.push(GitRepoOptimizeOutcome {
                        repo_root: req.repo_root.clone(),
                        preset: req.preset,
                        succeeded: true,
                        skipped_reason: None,
                        error: None,
                        before_git_bytes: before,
                        after_git_bytes: after,
                        reclaimed_bytes: reclaimed,
                        loose_before: 640,
                        loose_after: 0,
                        commands_run: vec![format!(
                            "git -C {} gc --prune=14.days.ago",
                            req.repo_root.display()
                        )],
                    });
                }
                RealCoreBackend::emit(&events, CoreEvent::GitReposOptimized(summary)).await;
                Ok(())
            }
            CoreCommand::ScanDevInfra => {
                let inventory = DevInfraInventory {
                    xcode: XcodeInventory {
                        entries: vec![XcodeArtifactEntry {
                            id: "dev.xcode:derived_data".to_string(),
                            kind: XcodeArtifactKind::DerivedData,
                            name: "Xcode DerivedData".to_string(),
                            path: self.paths.home.join("Library/Developer/Xcode/DerivedData"),
                            size_bytes: 1_536 * 1024 * 1024,
                            file_count: 4_200,
                            is_unavailable: false,
                            risk: RiskLevel::Safe,
                            note: "Safe to rebuild from source".to_string(),
                        }],
                        total_bytes: 1_536 * 1024 * 1024,
                        reclaimable_bytes: 1_536 * 1024 * 1024,
                        unavailable_simulator_count: 0,
                        runtime_dmg_count: 0,
                    },
                    android_gradle: AndroidGradleInventory {
                        entries: vec![AndroidGradleEntry {
                            id: "dev.gradle:caches".to_string(),
                            kind: AndroidGradleKind::GradleCaches,
                            name: "Gradle Build & Dependency Caches".to_string(),
                            version: Some("8.10".to_string()),
                            path: self.paths.home.join(".gradle/caches"),
                            size_bytes: 820 * 1024 * 1024,
                            file_count: 18_500,
                            is_superseded: false,
                            risk: RiskLevel::Safe,
                            note: "Re-downloaded automatically on next Gradle build".to_string(),
                        }],
                        total_bytes: 820 * 1024 * 1024,
                        ndk_versions: vec!["27.1.12297006".to_string()],
                        avd_names: vec!["Pixel_8_API_35".to_string()],
                        gradle_dist_count: 2,
                    },
                    toolchains: ToolchainInventory {
                        entries: vec![ToolchainStoreEntry {
                            id: "dev.toolchain:pnpm".to_string(),
                            kind: ToolchainStoreKind::Pnpm,
                            name: "pnpm Content-Addressable Store".to_string(),
                            path: self.paths.home.join(".local/share/pnpm/store"),
                            apparent_bytes: 1_400 * 1024 * 1024,
                            dedup_bytes: 620 * 1024 * 1024,
                            hardlink_saved_bytes: 780 * 1024 * 1024,
                            file_count: 24_000,
                            uses_hardlink_cas: true,
                            note: "Hardlink-deduplicated CAS store".to_string(),
                        }],
                        total_apparent_bytes: 1_400 * 1024 * 1024,
                        total_dedup_bytes: 620 * 1024 * 1024,
                        total_hardlink_saved_bytes: 780 * 1024 * 1024,
                    },
                    containers: ContainerInventory {
                        runtime: Some(ContainerRuntimeKind::Docker),
                        runtime_label: Some("Docker Desktop".to_string()),
                        breakdown: DockerDfBreakdown {
                            images_bytes: 2_400 * 1024 * 1024,
                            containers_bytes: 120 * 1024 * 1024,
                            volumes_bytes: 512 * 1024 * 1024,
                            build_cache_bytes: 960 * 1024 * 1024,
                            other_bytes: 0,
                        },
                        images_reclaimable_bytes: 2_400 * 1024 * 1024,
                        containers_reclaimable_bytes: 120 * 1024 * 1024,
                        volumes_reclaimable_bytes: 512 * 1024 * 1024,
                        buildx_reclaimable_bytes: 960 * 1024 * 1024,
                        total_reclaimable_bytes: 3_992 * 1024 * 1024,
                        inactive_buildx_builders: vec!["old-builder".to_string()],
                        buildx_builders: vec![BuildxBuilderInfo {
                            name: "default".to_string(),
                            driver: "docker".to_string(),
                            status: "running".to_string(),
                            is_active: true,
                            runtime_label: Some("Docker Desktop".to_string()),
                        }],
                        images: vec![ContainerImageInfo {
                            repository: "rust".to_string(),
                            tag: "1.85-slim".to_string(),
                            image_id: "sha256:112233445566".to_string(),
                            size_bytes: 920 * 1024 * 1024,
                            dangling: false,
                            runtime_label: Some("Docker Desktop".to_string()),
                        }],
                        volumes: vec![ContainerVolumeInfo {
                            name: "unused_build_vol".to_string(),
                            driver: "local".to_string(),
                            size_bytes: 512 * 1024 * 1024,
                            links: 0,
                            dangling: true,
                            runtime_label: Some("Docker Desktop".to_string()),
                        }],
                        notes: Vec::new(),
                    },
                    vm_disks: VmDiskInventory {
                        disks: vec![VmDiskEntry {
                            id: "vm.docker_desktop".to_string(),
                            runtime: VmDiskRuntime::DockerDesktop,
                            legacy_kind: Some(VmDiskKind::DockerDesktopRaw),
                            label: "Docker Desktop VM Disk".to_string(),
                            path: self.paths.home.join(".docker/desktop/Docker.raw"),
                            apparent_bytes: 64 * 1024 * 1024 * 1024,
                            physical_bytes: 18 * 1024 * 1024 * 1024,
                            reclaimable_estimate_bytes: 4 * 1024 * 1024 * 1024,
                            sparse_vhd_enabled: None,
                            compaction_plan: VmCompactionPlan {
                                tool: "docker".to_string(),
                                commands: vec!["docker system df".to_string()],
                                requires_shutdown: true,
                                note: "Prune unused images/build cache then compact Docker.raw"
                                    .to_string(),
                            },
                        }],
                        total_apparent_bytes: 64 * 1024 * 1024 * 1024,
                        total_physical_bytes: 18 * 1024 * 1024 * 1024,
                        wsl_sparse_vhd_enabled: None,
                        advisories: Vec::new(),
                    },
                };
                RealCoreBackend::emit(&events, CoreEvent::DevInfraReady(Box::new(inventory))).await;
                Ok(())
            }
            CoreCommand::AuditPersistence { hide_verified_os } => {
                let verified_entry = PersistenceEntry {
                    id: "systemd:ssh-agent.service".to_string(),
                    name: "ssh-agent.service".to_string(),
                    category: PersistenceCategory::SystemdUserUnit,
                    scope: PersistenceScope::User,
                    enabled: true,
                    definition_path: Some(
                        self.paths
                            .home
                            .join(".config/systemd/user/ssh-agent.service"),
                    ),
                    executable_path: Some(PathBuf::from("/usr/bin/ssh-agent")),
                    command_line: Some("/usr/bin/ssh-agent -D".to_string()),
                    trust: BinaryTrustInfo {
                        status: TrustStatus::VerifiedOs,
                        publisher: Some("openssh".to_string()),
                        authority: Some("pacman".to_string()),
                        sha256: Some("d".repeat(64)),
                        detail: "Owned by OS package openssh".to_string(),
                    },
                    risk_notes: Vec::new(),
                };
                let unsigned_entry = PersistenceEntry {
                    id: "autostart:custom-helper".to_string(),
                    name: "custom-helper".to_string(),
                    category: PersistenceCategory::XdgAutostart,
                    scope: PersistenceScope::User,
                    enabled: true,
                    definition_path: Some(
                        self.paths
                            .home
                            .join(".config/autostart/custom-helper.desktop"),
                    ),
                    executable_path: Some(self.paths.home.join(".local/bin/custom-helper")),
                    command_line: Some("~/.local/bin/custom-helper --bg".to_string()),
                    trust: BinaryTrustInfo {
                        status: TrustStatus::Unsigned,
                        publisher: None,
                        authority: None,
                        sha256: Some("e".repeat(64)),
                        detail: "No package owner or OS signature found".to_string(),
                    },
                    risk_notes: vec!["unsigned executable".to_string()],
                };
                let entries = if hide_verified_os {
                    vec![unsigned_entry]
                } else {
                    vec![verified_entry, unsigned_entry]
                };
                let report = PersistenceAuditReport {
                    entries,
                    total_count: 2,
                    verified_os_count: 1,
                    verified_third_party_count: 0,
                    unsigned_count: 1,
                    invalid_sig_count: 0,
                    missing_binary_count: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::PersistenceAuditReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::LookupVirusTotalHash { sha256 } => {
                let cfg = self.config();
                let _api_key = validate_virustotal_opt_in(cfg.virustotal_api_key.as_deref())?;
                let normalized = normalize_virustotal_sha256(&sha256)?;
                let verdict = VirusTotalHashVerdict {
                    sha256: normalized.clone(),
                    malicious: 0,
                    suspicious: 0,
                    harmless: 12,
                    undetected: 58,
                    permalink: format!("https://www.virustotal.com/gui/file/{normalized}"),
                    detail:
                        "mock-sample.bin: malicious=0, suspicious=0, harmless=12, undetected=58"
                            .to_string(),
                };
                RealCoreBackend::emit(&events, CoreEvent::VirusTotalHashReady(verdict)).await;
                Ok(())
            }
            CoreCommand::InspectFileMetadata { path } => {
                let report = FileMetadataReport {
                    path,
                    format: MetadataFormat::Jpeg,
                    findings: vec![
                        MetadataFinding {
                            key: "EXIF:GPS".to_string(),
                            summary: "GPSLatitude / GPSLongitude coordinates present".to_string(),
                            sensitive: true,
                        },
                        MetadataFinding {
                            key: "EXIF:Model".to_string(),
                            summary: "Camera make/model tag".to_string(),
                            sensitive: false,
                        },
                    ],
                    has_gps: true,
                    removable_bytes: 4_096,
                    supported_for_scrub: true,
                };
                RealCoreBackend::emit(&events, CoreEvent::FileMetadataReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ScrubFileMetadata { paths, dry_run } => {
                let results: Vec<MetadataScrubResult> = paths
                    .into_iter()
                    .map(|path| MetadataScrubResult {
                        path,
                        format: MetadataFormat::Jpeg,
                        bytes_before: 128_000,
                        bytes_after: 123_904,
                        chunks_removed: 2,
                        dry_run,
                        scrubbed: !dry_run,
                        note: if dry_run {
                            "Dry-run: would strip 2 metadata segments".to_string()
                        } else {
                            "Stripped 2 metadata segments".to_string()
                        },
                    })
                    .collect();
                if !dry_run && let Ok(mut logs) = self.audit_logs.write() {
                    let next_id = (logs.len() + 1) as i64;
                    for (offset, res) in results.iter().enumerate() {
                        logs.insert(
                            0,
                            AuditRecord {
                                id: Some(next_id + offset as i64),
                                session_id: format!(
                                    "mock-metadata-scrub-{}",
                                    Utc::now().timestamp_millis()
                                ),
                                timestamp: Utc::now(),
                                cleaner_id: "privacy.metadata_scrub".to_string(),
                                path: res.path.to_string_lossy().into_owned(),
                                size_bytes: res.bytes_before.saturating_sub(res.bytes_after),
                                deletion_mode: "MetadataScrub".to_string(),
                                risk_level: "Safe".to_string(),
                                outcome: "Scrubbed".to_string(),
                                error_msg: None,
                            },
                        );
                    }
                }
                RealCoreBackend::emit(&events, CoreEvent::MetadataScrubCompleted(results)).await;
                Ok(())
            }
            CoreCommand::ScanOsTraces => {
                let entries = vec![
                    OsTraceEntry {
                        id: "os-trace:xbel".to_string(),
                        kind: OsTraceKind::RecentFilesXbel,
                        name: "GTK/XDG Recently Used Files (recently-used.xbel)".to_string(),
                        path: self.paths.home.join(".local/share/recently-used.xbel"),
                        size_bytes: 24 * 1024,
                        safe_to_clean: true,
                        note: "Recently opened file history".to_string(),
                    },
                    OsTraceEntry {
                        id: "os-trace:zsh-history".to_string(),
                        kind: OsTraceKind::ShellHistoryAuditNote,
                        name: "Zsh Shell History (.zsh_history)".to_string(),
                        path: self.paths.home.join(".zsh_history"),
                        size_bytes: 180 * 1024,
                        safe_to_clean: false,
                        note: "Informational audit note only; never auto-deleted".to_string(),
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::OsTracesReady(entries)).await;
                Ok(())
            }
            CoreCommand::AuditSecretHygiene { max_files: _ } => {
                let report = SecretHygieneReport {
                    findings: vec![
                        SecretHygieneFinding {
                            id: "secret:zsh:github_pat".to_string(),
                            kind: SecretFindingKind::ShellHistoryToken,
                            severity: SecretSeverity::High,
                            rule_id: "github_pat".to_string(),
                            path: self.paths.home.join(".zsh_history"),
                            line_number: Some(42),
                            redacted_preview: "ghp_****9z".to_string(),
                            remediation: "Revoke token in GitHub Settings and scrub history line"
                                .to_string(),
                            can_fix_permissions: false,
                        },
                        SecretHygieneFinding {
                            id: "secret:ssh:id_ed25519".to_string(),
                            kind: SecretFindingKind::WeakSshKeyPermissions,
                            severity: SecretSeverity::High,
                            rule_id: "ssh_weak_key_permissions".to_string(),
                            path: self.paths.home.join(".ssh/id_ed25519"),
                            line_number: None,
                            redacted_preview: "mode=0644 (expected 0600)".to_string(),
                            remediation: "Run chmod 0600 on private SSH key".to_string(),
                            can_fix_permissions: true,
                        },
                    ],
                    scanned_files: 8,
                    high_count: 2,
                    medium_count: 0,
                    low_count: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::SecretHygieneReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::FixSshKeyPermissions { path, dry_run } => {
                let ssh_dir = self.paths.home.join(".ssh");
                let ssh_dir_abs = if ssh_dir.is_absolute() {
                    ssh_dir.clone()
                } else {
                    std::env::current_dir()
                        .map(|cwd| cwd.join(&ssh_dir))
                        .unwrap_or_else(|_| ssh_dir.clone())
                };
                let inside_ssh = (path.starts_with(&ssh_dir) && path != ssh_dir)
                    || (path.starts_with(&ssh_dir_abs) && path != ssh_dir_abs);
                if !inside_ssh {
                    return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
                        path: path.clone(),
                        target: path,
                        allowed_root: ssh_dir,
                    }));
                }
                if !dry_run && let Ok(mut logs) = self.audit_logs.write() {
                    let next_id = (logs.len() + 1) as i64;
                    logs.insert(
                        0,
                        AuditRecord {
                            id: Some(next_id),
                            session_id: format!("mock-ssh-perm-{}", Utc::now().timestamp_millis()),
                            timestamp: Utc::now(),
                            cleaner_id: "privacy.ssh_permissions".to_string(),
                            path: path.to_string_lossy().into_owned(),
                            size_bytes: 0,
                            deletion_mode: "Chmod0600".to_string(),
                            risk_level: "Safe".to_string(),
                            outcome: "Fixed".to_string(),
                            error_msg: None,
                        },
                    );
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SshKeyPermissionsFixed {
                        path: path.clone(),
                        previous_mode: Some(0o644),
                        new_mode: Some(0o600),
                        dry_run,
                        detail: if dry_run {
                            format!(
                                "Dry-run: would set permissions 0644 -> 0600 on {}",
                                path.display()
                            )
                        } else {
                            format!(
                                "Updated permissions from 0644 to 0600 on {}",
                                path.display()
                            )
                        },
                    },
                )
                .await;
                Ok(())
            }
            _ => unreachable!("mock slice 4 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_mock_slice_5(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::AuditPrivacyPermissions => {
                let report = PrivacyPermissionsReport {
                    entries: vec![AppPermissionEntry {
                        app_id: "com.obsproject.Studio".to_string(),
                        app_name: "OBS Studio".to_string(),
                        category: PermissionCategory::ScreenRecording,
                        granted: true,
                        source: "flatpak-user-override".to_string(),
                        detail: "shared=network;sockets=wayland".to_string(),
                    }],
                    source_notes: vec!["Inspected Flatpak user overrides".to_string()],
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::PrivacyPermissionsReady(Box::new(report)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ProbeVolumeSanitization { path: _ } => {
                let profile = VolumeSanitizationProfile {
                    is_ssd: Some(true),
                    is_cow_fs: true,
                    filesystem: Some("btrfs".to_string()),
                    nist_guidance: "NIST SP 800-88 Rev. 2: SSD wear leveling and Copy-on-Write filesystem detected; prefer full-disk encryption + cryptographic erase."
                        .to_string(),
                };
                RealCoreBackend::emit(&events, CoreEvent::VolumeSanitizationReady(profile)).await;
                Ok(())
            }
            CoreCommand::InspectVolumeSpaceBreakdown {
                root,
                scanned_bytes,
                cloud_apparent_bytes,
            } => {
                let purgeable_bytes = 4 * 1024 * 1024 * 1024_u64;
                let apfs_local_snapshots_bytes = 2 * 1024 * 1024 * 1024_u64;
                let container_other_volumes_bytes = 8 * 1024 * 1024 * 1024_u64;
                let total_bytes = 512 * 1024 * 1024 * 1024_u64;
                let used_bytes = scanned_bytes
                    .saturating_add(purgeable_bytes)
                    .saturating_add(apfs_local_snapshots_bytes)
                    .saturating_add(container_other_volumes_bytes)
                    .saturating_add(1024 * 1024 * 1024);
                let available_bytes = total_bytes.saturating_sub(used_bytes);
                let accounted = scanned_bytes
                    .saturating_add(purgeable_bytes)
                    .saturating_add(apfs_local_snapshots_bytes)
                    .saturating_add(container_other_volumes_bytes);
                let breakdown = VolumeSpaceBreakdown {
                    mount_point: root,
                    filesystem: "/dev/nvme0n1p2".to_string(),
                    total_bytes,
                    used_bytes,
                    available_bytes,
                    scanned_bytes,
                    purgeable_bytes,
                    apfs_local_snapshots_bytes,
                    apfs_snapshots: Vec::new(),
                    container_other_volumes_bytes,
                    unreadable_or_hidden_bytes: used_bytes.saturating_sub(accounted),
                    cloud_placeholder_apparent_bytes: cloud_apparent_bytes,
                    notes: vec![
                        "Mock volume space breakdown reconciled across scanned files and system regions."
                            .to_string(),
                    ],
                    btrfs_audit: None,
                    reconciliation: Some(reconcile_volume_space(
                        used_bytes,
                        scanned_bytes,
                        scanned_bytes.saturating_add(cloud_apparent_bytes),
                        apfs_local_snapshots_bytes,
                        purgeable_bytes,
                        container_other_volumes_bytes,
                        0,
                        0,
                        cloud_apparent_bytes,
                    )),
                    ..Default::default()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::VolumeSpaceBreakdownReady(Box::new(breakdown)),
                )
                .await;
                Ok(())
            }
            CoreCommand::InspectCollectorBasketRisks { items } => {
                let guard =
                    crate::safety::SafetyGuard::new(&self.paths(), self.profile().privilege);
                let reports = guard.inspect_basket_item_risks(&items, &cancel)?;
                RealCoreBackend::emit(&events, CoreEvent::CollectorBasketRisksReady(reports)).await;
                Ok(())
            }
            CoreCommand::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers: _,
            } => {
                let clean_items: Vec<CleanItem> =
                    items.iter().map(clean_item_from_basket_item).collect();
                let summary = self
                    .mock_execute_clean(&clean_items, mode, false, &events)
                    .await;
                RealCoreBackend::emit(&events, CoreEvent::CleanCompleted(summary)).await;
                Ok(())
            }
            CoreCommand::PlanUniversalUpgrade { policy_override } => {
                let cfg = self.config();
                let policy = merge_upgrade_policy(&cfg, policy_override);
                let now = Utc::now();
                let candidates = vec![
                    UniversalUpgradeCandidate {
                        manager: "brew".to_string(),
                        name: "ripgrep".to_string(),
                        current_version: "14.1.0".to_string(),
                        latest_version: "14.1.1".to_string(),
                        update_command: "brew upgrade ripgrep".to_string(),
                        argv: vec![
                            "brew".to_string(),
                            "upgrade".to_string(),
                            "ripgrep".to_string(),
                        ],
                        released_at: Some(now - ChronoDuration::days(10)),
                        release_notes_url: Some(
                            "https://github.com/BurntSushi/ripgrep/releases/tag/14.1.1".to_string(),
                        ),
                        release_notes: Some(
                            "Mock release notes: faster regex engine and bug fixes.".to_string(),
                        ),
                        requires_elevation: false,
                        semver_bucket: Default::default(),
                    },
                    UniversalUpgradeCandidate {
                        manager: "cargo".to_string(),
                        name: "bat".to_string(),
                        current_version: "0.24.0".to_string(),
                        latest_version: "0.25.0".to_string(),
                        update_command: "cargo install-update bat".to_string(),
                        argv: vec![
                            "cargo".to_string(),
                            "install-update".to_string(),
                            "bat".to_string(),
                        ],
                        released_at: Some(now - ChronoDuration::days(1)),
                        release_notes_url: None,
                        release_notes: None,
                        requires_elevation: false,
                        semver_bucket: Default::default(),
                    },
                    UniversalUpgradeCandidate {
                        manager: "sparkle".to_string(),
                        name: "Raycast".to_string(),
                        current_version: "1.80.0".to_string(),
                        latest_version: "1.81.0".to_string(),
                        update_command: "open \"https://releases.raycast.com/Raycast.dmg\""
                            .to_string(),
                        argv: Vec::new(),
                        released_at: Some(now - ChronoDuration::days(14)),
                        release_notes_url: None,
                        release_notes: None,
                        requires_elevation: false,
                        semver_bucket: Default::default(),
                    },
                ];
                let plan = build_upgrade_plan(
                    candidates,
                    vec!["brew".into(), "cargo".into(), "sparkle".into()],
                    &policy,
                    now,
                );
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UniversalUpgradePlanReady(Box::new(plan)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ApplyUniversalUpgrade { plan, dry_run } => {
                let snapshot =
                    plan.policy
                        .pre_upgrade_snapshot
                        .then(|| PreUpgradeSnapshotOutcome {
                            attempted: !dry_run,
                            succeeded: true,
                            provider: "mock".to_string(),
                            detail: if dry_run {
                                "Dry-run: would create pre-upgrade snapshot".to_string()
                            } else {
                                "Created mock pre-upgrade snapshot".to_string()
                            },
                        });
                let mut attempted = 0usize;
                let mut succeeded = 0usize;
                let mut skipped = 0usize;
                let mut outcomes = Vec::with_capacity(plan.items.len());
                let session_id = format!("mock-upgrade-{}", Utc::now().timestamp_millis());
                for item in &plan.items {
                    let cmd = if item.candidate.argv.is_empty() {
                        item.candidate.update_command.clone()
                    } else {
                        item.candidate.argv.join(" ")
                    };
                    match &item.decision {
                        UpgradeDecision::Ready => {
                            attempted += 1;
                            succeeded += 1;
                            outcomes.push(UpgradeItemExecOutcome {
                                manager: item.candidate.manager.clone(),
                                name: item.candidate.name.clone(),
                                command: cmd.clone(),
                                succeeded: true,
                                dry_run,
                                skipped_reason: None,
                                output_snippet: if dry_run {
                                    format!("Dry-run: would execute `{cmd}`")
                                } else {
                                    format!(
                                        "Upgraded {} ({} -> {})",
                                        item.candidate.name,
                                        item.candidate.current_version,
                                        item.candidate.latest_version
                                    )
                                },
                            });
                            if !dry_run && let Ok(mut logs) = self.audit_logs.write() {
                                let next_id = (logs.len() + 1) as i64;
                                logs.insert(
                                    0,
                                    AuditRecord {
                                        id: Some(next_id),
                                        session_id: session_id.clone(),
                                        timestamp: Utc::now(),
                                        cleaner_id: format!("upgrade.{}", item.candidate.manager),
                                        path: format!(
                                            "{}:{}",
                                            item.candidate.manager, item.candidate.name
                                        ),
                                        size_bytes: 0,
                                        deletion_mode: "Upgrade".to_string(),
                                        risk_level: "Moderate".to_string(),
                                        outcome: "Upgraded".to_string(),
                                        error_msg: None,
                                    },
                                );
                            }
                        }
                        UpgradeDecision::SkippedPinned => {
                            skipped += 1;
                            outcomes.push(UpgradeItemExecOutcome {
                                manager: item.candidate.manager.clone(),
                                name: item.candidate.name.clone(),
                                command: cmd,
                                succeeded: false,
                                dry_run,
                                skipped_reason: Some("Skipped: package is pinned by policy".into()),
                                output_snippet: String::new(),
                            });
                        }
                        UpgradeDecision::SkippedVersion { skipped_version } => {
                            skipped += 1;
                            outcomes.push(UpgradeItemExecOutcome {
                                manager: item.candidate.manager.clone(),
                                name: item.candidate.name.clone(),
                                command: cmd,
                                succeeded: false,
                                dry_run,
                                skipped_reason: Some(format!(
                                    "Skipped: version {skipped_version} marked as skipped"
                                )),
                                output_snippet: String::new(),
                            });
                        }
                        UpgradeDecision::SkippedCooldown {
                            age_days,
                            required_days,
                        } => {
                            skipped += 1;
                            outcomes.push(UpgradeItemExecOutcome {
                                manager: item.candidate.manager.clone(),
                                name: item.candidate.name.clone(),
                                command: cmd,
                                succeeded: false,
                                dry_run,
                                skipped_reason: Some(format!(
                                    "Skipped: release age {age_days}d < {required_days}d cooldown"
                                )),
                                output_snippet: String::new(),
                            });
                        }
                        UpgradeDecision::SkippedFiltered => {
                            skipped += 1;
                            outcomes.push(UpgradeItemExecOutcome {
                                manager: item.candidate.manager.clone(),
                                name: item.candidate.name.clone(),
                                command: cmd,
                                succeeded: false,
                                dry_run,
                                skipped_reason: Some(
                                    "Skipped: package manager filtered by policy".into(),
                                ),
                                output_snippet: String::new(),
                            });
                        }
                        UpgradeDecision::ManualOnly { reason } => {
                            skipped += 1;
                            outcomes.push(UpgradeItemExecOutcome {
                                manager: item.candidate.manager.clone(),
                                name: item.candidate.name.clone(),
                                command: cmd,
                                succeeded: false,
                                dry_run,
                                skipped_reason: Some(format!("Manual only: {reason}")),
                                output_snippet: String::new(),
                            });
                        }
                    }
                }
                let result = UniversalUpgradeApplyResult {
                    dry_run,
                    snapshot,
                    attempted,
                    succeeded,
                    failed: 0,
                    skipped,
                    outcomes,
                    lock_diagnostics: Vec::new(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::UniversalUpgradeApplied(Box::new(result)),
                )
                .await;
                Ok(())
            }
            CoreCommand::FetchPackageReleaseNotes { manager, name, url } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::PackageReleaseNotesReady {
                        manager,
                        name,
                        url,
                        notes: Some("Mock release notes summary.".to_string()),
                        error: None,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ExportMachineBundle { out_path } => {
                let bundle = MachineBundle {
                    schema_version: 1,
                    exported_at: Utc::now(),
                    os: "linux:arch".to_string(),
                    arch: self.profile.arch.clone(),
                    hostname: self.profile.hostname.clone(),
                    managers: vec!["cargo".to_string(), "pacman".to_string()],
                    packages: vec![
                        BundlePackageEntry {
                            manager: "cargo".to_string(),
                            name: "bat".to_string(),
                            version: "0.24.0".to_string(),
                        },
                        BundlePackageEntry {
                            manager: "pacman".to_string(),
                            name: "ripgrep".to_string(),
                            version: "14.1.1-1".to_string(),
                        },
                    ],
                    sparkle_apps: Vec::new(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::MachineBundleReady {
                        bundle: Box::new(bundle),
                        saved_path: out_path,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::DiffMachineBundles { baseline_path: _ } => {
                let diff = MachineBundleDiff {
                    added: vec![BundlePackageEntry {
                        manager: "cargo".to_string(),
                        name: "fd-find".to_string(),
                        version: "10.2.0".to_string(),
                    }],
                    removed: vec![BundlePackageEntry {
                        manager: "npm".to_string(),
                        name: "old-cli".to_string(),
                        version: "1.0.0".to_string(),
                    }],
                    changed: vec![BundlePackageChange {
                        manager: "pacman".to_string(),
                        name: "ripgrep".to_string(),
                        before_version: "14.1.0-1".to_string(),
                        after_version: "14.1.1-1".to_string(),
                    }],
                    unchanged_count: 42,
                };
                RealCoreBackend::emit(&events, CoreEvent::MachineBundleDiffReady(Box::new(diff)))
                    .await;
                Ok(())
            }
            CoreCommand::SampleProcessBandwidth {
                enable_packet_probe,
            } => {
                let fallback_note = enable_packet_probe.unwrap_or(false).then(|| {
                    "Raw wire packet capture is not active; using zero-driver kernel socket counters."
                        .to_string()
                });
                let snapshot = ProcessBandwidthSnapshot {
                    captured_at: Utc::now(),
                    capture_mode: BandwidthCaptureMode::KernelZeroDriver,
                    fallback_note,
                    total_rx_bytes_per_sec: 128_000,
                    total_tx_bytes_per_sec: 32_000,
                    processes: vec![ProcessBandwidthEntry {
                        pid: 1204,
                        process_name: "firefox".to_string(),
                        rx_bytes_total: 24 * 1024 * 1024,
                        tx_bytes_total: 3 * 1024 * 1024,
                        rx_bytes_per_sec: 128_000,
                        tx_bytes_per_sec: 32_000,
                        active_sockets: 6,
                        top_hosts: vec![RemoteHostTraffic {
                            remote_host: "151.101.1.69".to_string(),
                            remote_port: Some(443),
                            rx_bytes: 18 * 1024 * 1024,
                            tx_bytes: 2 * 1024 * 1024,
                            rx_bytes_per_sec: 100_000,
                            tx_bytes_per_sec: 20_000,
                            connections: 4,
                        }],
                    }],
                    top_remote_hosts: vec![RemoteHostTraffic {
                        remote_host: "151.101.1.69".to_string(),
                        remote_port: Some(443),
                        rx_bytes: 18 * 1024 * 1024,
                        tx_bytes: 2 * 1024 * 1024,
                        rx_bytes_per_sec: 100_000,
                        tx_bytes_per_sec: 20_000,
                        connections: 4,
                    }],
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ProcessBandwidthReady(Box::new(snapshot)),
                )
                .await;
                Ok(())
            }
            CoreCommand::SampleDeepSensors => {
                let snapshot = DeepSensorsSnapshot {
                    captured_at: Utc::now(),
                    platform: "linux".to_string(),
                    apple_silicon: None,
                    linux_psi: Some(LinuxPsiMetrics {
                        cpu: Some(PsiResourceMetrics {
                            some: Some(PsiMetricLine {
                                avg10: 1.25,
                                avg60: 0.90,
                                avg300: 0.50,
                                total_us: 120_000,
                            }),
                            full: None,
                        }),
                        io: Some(PsiResourceMetrics {
                            some: Some(PsiMetricLine {
                                avg10: 0.40,
                                avg60: 0.20,
                                avg300: 0.10,
                                total_us: 42_000,
                            }),
                            full: Some(PsiMetricLine {
                                avg10: 0.05,
                                avg60: 0.02,
                                avg300: 0.01,
                                total_us: 4_000,
                            }),
                        }),
                        memory: Some(PsiResourceMetrics {
                            some: Some(PsiMetricLine {
                                avg10: 0.0,
                                avg60: 0.0,
                                avg300: 0.0,
                                total_us: 0,
                            }),
                            full: Some(PsiMetricLine {
                                avg10: 0.0,
                                avg60: 0.0,
                                avg300: 0.0,
                                total_us: 0,
                            }),
                        }),
                    }),
                    gpus: vec![GpuDeviceTelemetry {
                        card: "card0".to_string(),
                        vendor: "AMD".to_string(),
                        busy_percent: Some(18.0),
                        vram_used_bytes: Some(1_536 * 1024 * 1024),
                        vram_total_bytes: Some(8_192 * 1024 * 1024),
                        temp_celsius: Some(54.0),
                        fan_percent: Some(32),
                        fan_rpm: Some(1280),
                        core_clock_mhz: Some(1850),
                        mem_clock_mhz: Some(1000),
                        power_watts: Some(42.5),
                    }],
                    process_gpu_usage: vec![ProcessGpuUsage {
                        pid: 1204,
                        process_name: "firefox".to_string(),
                        driver: "amdgpu".to_string(),
                        engine: "gfx".to_string(),
                        busy_ns: 2_500_000_000,
                        vram_bytes: 384 * 1024 * 1024,
                        gtt_bytes: 128 * 1024 * 1024,
                    }],
                    npu: None,
                    notes: Vec::new(),
                    fans: vec![broomie_monitor::FanSensorReading {
                        label: "Chassis Fan 1".to_string(),
                        rpm: 1180,
                        min_rpm: Some(400),
                        max_rpm: Some(2400),
                        target_rpm: Some(1200),
                        percent: Some(39.0),
                    }],
                    thermal_throttle: broomie_monitor::ThermalThrottleState::Nominal,
                    fanless_hint: false,
                };
                RealCoreBackend::emit(&events, CoreEvent::DeepSensorsReady(Box::new(snapshot)))
                    .await;
                Ok(())
            }
            CoreCommand::ProfileBootTime => {
                let report = BootProfileReport {
                    platform: "linux".to_string(),
                    total_boot_ms: 8_420,
                    firmware_ms: Some(2_100),
                    loader_ms: Some(620),
                    kernel_ms: Some(1_450),
                    userspace_ms: Some(4_250),
                    phases: vec![
                        BootPhaseSpan {
                            name: "Firmware".to_string(),
                            kind: BootPhaseKind::Firmware,
                            start_ms: 0,
                            duration_ms: 2_100,
                            is_critical_path: true,
                            detail: None,
                        },
                        BootPhaseSpan {
                            name: "Loader".to_string(),
                            kind: BootPhaseKind::Bootloader,
                            start_ms: 2_100,
                            duration_ms: 620,
                            is_critical_path: true,
                            detail: None,
                        },
                        BootPhaseSpan {
                            name: "Kernel".to_string(),
                            kind: BootPhaseKind::Kernel,
                            start_ms: 2_720,
                            duration_ms: 1_450,
                            is_critical_path: true,
                            detail: None,
                        },
                        BootPhaseSpan {
                            name: "Userspace".to_string(),
                            kind: BootPhaseKind::Userspace,
                            start_ms: 4_170,
                            duration_ms: 4_250,
                            is_critical_path: true,
                            detail: None,
                        },
                    ],
                    slowest_services: vec![BootPhaseSpan {
                        name: "NetworkManager-wait-online.service".to_string(),
                        kind: BootPhaseKind::Service,
                        start_ms: 4_500,
                        duration_ms: 1_840,
                        is_critical_path: true,
                        detail: None,
                    }],
                    critical_chain: vec![
                        "graphical.target @4.250s".to_string(),
                        "multi-user.target @4.240s".to_string(),
                    ],
                    notes: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::BootProfileReady(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::CaptureInstallBaseline { label, roots } => {
                let resolved_roots = roots.unwrap_or_else(|| {
                    vec![
                        self.paths.home.join(".config"),
                        self.paths.home.join(".local/share"),
                    ]
                });
                let base_root = resolved_roots
                    .first()
                    .cloned()
                    .unwrap_or_else(|| self.paths.home.join(".config"));
                let mut entries = BTreeMap::new();
                entries.insert(
                    base_root.join("existing.conf"),
                    TracedFileMeta {
                        size_bytes: 256,
                        modified_epoch_secs: Utc::now().timestamp() - 3600,
                        is_dir: false,
                    },
                );
                let snapshot = InstallSnapshot {
                    id: format!("mock-trace-{}", Utc::now().timestamp_millis()),
                    label,
                    captured_at: Utc::now(),
                    roots: resolved_roots,
                    entries,
                    truncated: false,
                };
                RealCoreBackend::emit(&events, CoreEvent::InstallBaselineReady(Box::new(snapshot)))
                    .await;
                Ok(())
            }
            CoreCommand::DiffAndSaveInstallTrace { app_name, before } => {
                let base_root = before
                    .roots
                    .first()
                    .cloned()
                    .unwrap_or_else(|| self.paths.home.join(".config"));
                let slug = app_name.to_ascii_lowercase().replace(' ', "-");
                let added_dir = base_root.join(&slug);
                let completed_at = Utc::now();
                let report = InstallDiffReport {
                    trace_id: before.id.clone(),
                    app_name: app_name.clone(),
                    baseline_at: before.captured_at,
                    completed_at,
                    roots: before.roots.clone(),
                    added_paths: vec![TracedPathEntry {
                        path: added_dir.clone(),
                        size_bytes: 512 * 1024,
                        is_dir: true,
                    }],
                    modified_paths: Vec::new(),
                    total_added_bytes: 512 * 1024,
                };
                if let Ok(mut traces) = self.install_traces.write() {
                    traces.insert(
                        0,
                        InstallTraceRecord {
                            id: report.trace_id.clone(),
                            app_name,
                            created_at: completed_at,
                            roots: report
                                .roots
                                .iter()
                                .map(|p| p.to_string_lossy().into_owned())
                                .collect(),
                            added_paths: vec![added_dir.to_string_lossy().into_owned()],
                            modified_paths: Vec::new(),
                            total_added_bytes: report.total_added_bytes,
                        },
                    );
                }
                RealCoreBackend::emit(&events, CoreEvent::InstallDiffReady(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::ListInstallTraces { limit } => {
                let mut records = self
                    .install_traces
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                records.truncate(limit);
                RealCoreBackend::emit(&events, CoreEvent::InstallTracesReady(records)).await;
                Ok(())
            }
            CoreCommand::DeleteInstallTrace { id } => {
                let deleted = if let Ok(mut traces) = self.install_traces.write() {
                    let before_len = traces.len();
                    traces.retain(|rec| rec.id != id);
                    traces.len() != before_len
                } else {
                    false
                };
                RealCoreBackend::emit(&events, CoreEvent::InstallTraceDeleted { id, deleted })
                    .await;
                Ok(())
            }
            CoreCommand::ProtectFileInVault { path, watched_root } => {
                let now = Utc::now();
                let id = format!("mock-vault-{}", now.timestamp_millis());
                let leaf = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "snapshot.bin".to_string());
                let cfg = self.config();
                let vault_root = if cfg.vault_config.vault_root.as_os_str().is_empty() {
                    self.paths.data_dir.join("vault")
                } else {
                    cfg.vault_config.vault_root
                };
                let vault_path = vault_root.join(format!("{id}_{leaf}"));
                let resolved_root = watched_root.unwrap_or_else(|| {
                    path.parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map_or_else(|| self.paths.home.join("Documents"), Path::to_path_buf)
                });
                let item = VaultSnapshotItem {
                    id: id.clone(),
                    original_path: path.clone(),
                    vault_path: vault_path.clone(),
                    size_bytes: 8_192,
                    content_hash: "c".repeat(64),
                    created_at: now,
                    expires_at: now + ChronoDuration::days(14),
                    watched_root: resolved_root.clone(),
                    used_cow_clone: true,
                    used_hardlink: false,
                };
                if let Ok(mut entries) = self.vault_entries.write() {
                    entries.insert(
                        0,
                        VaultEntryRecord {
                            id,
                            original_path: path.to_string_lossy().into_owned(),
                            vault_path: vault_path.to_string_lossy().into_owned(),
                            size_bytes: item.size_bytes,
                            blake3_hex: item.content_hash.clone(),
                            created_at: item.created_at,
                            expires_at: item.expires_at,
                            watched_root: resolved_root.to_string_lossy().into_owned(),
                            used_cow_clone: true,
                        },
                    );
                }
                let outcome = VaultProtectOutcome {
                    entry: item,
                    evicted_count: 0,
                    evicted_bytes: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::VaultProtected(Box::new(outcome))).await;
                Ok(())
            }
            _ => unreachable!("mock slice 5 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_mock_slice_6(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::ListVaultEntries { limit } => {
                let mut entries = self
                    .vault_entries
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                entries.truncate(limit);
                RealCoreBackend::emit(&events, CoreEvent::VaultEntriesReady(entries)).await;
                Ok(())
            }
            CoreCommand::RestoreVaultEntry {
                entry_id,
                dest_override,
                conflict_policy,
                dry_run,
            } => {
                let matched = self
                    .vault_entries
                    .read()
                    .ok()
                    .and_then(|g| g.iter().find(|e| e.id == entry_id).cloned());
                let destination = dest_override.unwrap_or_else(|| {
                    matched
                        .as_ref()
                        .map(|e| PathBuf::from(&e.original_path))
                        .unwrap_or_else(|| self.paths.home.join("Documents/restored.bin"))
                });
                let bytes_written =
                    if matches!(conflict_policy, broomie_recovery::ConflictPolicy::Skip)
                        && matched.is_none()
                    {
                        0
                    } else {
                        matched.as_ref().map_or(8_192, |e| e.size_bytes)
                    };
                let outcome = VaultRestoreOutcome {
                    entry_id,
                    destination,
                    bytes_written,
                    dry_run,
                };
                RealCoreBackend::emit(&events, CoreEvent::VaultRestored(Box::new(outcome))).await;
                Ok(())
            }
            CoreCommand::PruneVaultExpired => {
                let now = Utc::now();
                let mut removed_count = 0usize;
                let mut freed_bytes = 0u64;
                if let Ok(mut entries) = self.vault_entries.write() {
                    entries.retain(|rec| {
                        if rec.expires_at <= now {
                            removed_count += 1;
                            freed_bytes = freed_bytes.saturating_add(rec.size_bytes);
                            false
                        } else {
                            true
                        }
                    });
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::VaultPruned(VaultPruneSummary {
                        removed_count,
                        freed_bytes,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::PreviewVaultThinning { incoming_bytes } => {
                let entries: Vec<broomie_recovery::VaultSnapshotItem> = self
                    .vault_entries
                    .read()
                    .map(|v| {
                        v.iter()
                            .map(|rec| broomie_recovery::VaultSnapshotItem {
                                id: rec.id.clone(),
                                original_path: PathBuf::from(&rec.original_path),
                                vault_path: PathBuf::from(&rec.vault_path),
                                size_bytes: rec.size_bytes,
                                content_hash: rec.blake3_hex.clone(),
                                created_at: rec.created_at,
                                expires_at: rec.expires_at,
                                watched_root: PathBuf::from(&rec.watched_root),
                                used_cow_clone: rec.used_cow_clone,
                                used_hardlink: false,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let preview = broomie_recovery::vault_preview_thinning(
                    &entries,
                    Utc::now(),
                    self.config().vault_config.max_total_bytes,
                    incoming_bytes,
                );
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::VaultThinningPreviewReady(Box::new(preview)),
                )
                .await;
                Ok(())
            }
            CoreCommand::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
                dry_run,
            } => {
                let report = Mp4RepairReport {
                    broken_path,
                    reference_path,
                    output_path,
                    reference_tracks: 2,
                    mdat_offset: 32,
                    mdat_size: 1_048_576,
                    reconstructed_video_samples: 180,
                    reconstructed_audio_samples: 240,
                    estimated_duration_secs: 6.0,
                    bytes_written: 1_052_672,
                    dry_run,
                    drift_compensated_ms: 0,
                    strategy_used: MdatStrategy::default(),
                    notes: vec![
                        "Reconstructed moov table from reference H.264/AAC templates".to_string(),
                    ],
                };
                RealCoreBackend::emit(&events, CoreEvent::Mp4RepairCompleted(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::GetSpaceReclaimedAnalytics { days } => {
                let total_bytes = self
                    .audit_logs
                    .read()
                    .map(|logs| {
                        logs.iter()
                            .filter(|r| r.outcome != "DryRun")
                            .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes))
                    })
                    .unwrap_or(42 * 1024 * 1024);
                let today = Utc::now().format("%Y-%m-%d").to_string();
                let analytics = if days <= 0 {
                    SpaceReclaimedAnalytics {
                        days,
                        ..SpaceReclaimedAnalytics::default()
                    }
                } else {
                    SpaceReclaimedAnalytics {
                        days,
                        total_bytes,
                        total_items: 1,
                        daily: vec![DailyReclaimedBucket {
                            date: today,
                            bytes: total_bytes,
                            item_count: 1,
                        }],
                        by_cleaner: vec![CleanerReclaimedBucket {
                            cleaner_id: "system.common".to_string(),
                            bytes: total_bytes,
                            item_count: 1,
                        }],
                    }
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SpaceReclaimedAnalyticsReady(Box::new(analytics)),
                )
                .await;
                Ok(())
            }
            CoreCommand::EvaluateSmartCareContext { policy_override } => {
                let policy = policy_override.unwrap_or_else(|| self.config().smart_care_schedule);
                let mut defer_reasons = Vec::new();
                if policy.defer_when_agents_active {
                    defer_reasons.push(SmartCareDeferReason::ActiveCodingAgents {
                        count: 1,
                        harnesses: vec!["claude".to_string()],
                    });
                }
                let evaluation = SmartCareContextEvaluation {
                    should_run: defer_reasons.is_empty(),
                    defer_reasons,
                    low_disk_alerts: if policy.low_disk_alert_free_percent >= 50 {
                        vec![LowDiskAlert {
                            mount_point: "/".to_string(),
                            total_bytes: 500 * 1024 * 1024 * 1024,
                            available_bytes: 40 * 1024 * 1024 * 1024,
                            free_percent: 8.0,
                            threshold_percent: policy.low_disk_alert_free_percent,
                        }]
                    } else {
                        Vec::new()
                    },
                    evaluated_at: Utc::now(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SmartCareContextReady(Box::new(evaluation)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ImportCleanerMlXml { source_label, xml } => {
                let report = import_cleanerml_xml(&source_label, &xml);
                RealCoreBackend::emit(&events, CoreEvent::CleanerMlImported(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::InstallCommunityRulePack {
                filename,
                raw_toml,
                dry_run,
            } => {
                let stem = filename.strip_suffix(".toml").ok_or_else(|| {
                    BroomieError::Other(format!(
                        "community rule filename '{filename}' must end with .toml"
                    ))
                })?;
                if stem.is_empty()
                    || filename == "signatures.toml"
                    || !stem.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                    })
                {
                    return Err(BroomieError::Other(format!(
                        "invalid community rule filename '{filename}'"
                    )));
                }
                let (rule, warnings) = validate_community_rule_toml(&raw_toml)?;
                let path = self.paths.broomie_user_rules_dir().join(&filename);
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::CommunityRuleInstalled {
                        path,
                        rule_id: rule.id,
                        warnings,
                        dry_run,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::InspectPackageDiskOwnership { root, max_files: _ } => {
                let report = PackageOwnershipReport {
                    root: root.clone(),
                    package_manager: Some("pacman".to_string()),
                    total_files: 120,
                    pkg_owned_files: 95,
                    pkg_owned_bytes: 180 * 1024 * 1024,
                    unpackaged_files: 25,
                    unpackaged_bytes: 42 * 1024 * 1024,
                    top_packages: vec![PackageDiskBucket {
                        package_name: "llvm-libs".to_string(),
                        manager: "pacman".to_string(),
                        file_count: 14,
                        total_bytes: 120 * 1024 * 1024,
                    }],
                    top_unpackaged: vec![UnpackagedPathEntry {
                        path: root.join("local-cache.bin"),
                        size_bytes: 28 * 1024 * 1024,
                    }],
                    notes: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::PackageOwnershipReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::InspectActiveCleanBlockers { items } => {
                let report = crate::process_quit::inspect_active_clean_blockers(
                    &items,
                    self.process_backend.as_ref(),
                );
                RealCoreBackend::emit(&events, CoreEvent::ActiveCleanBlockers(report)).await;
                Ok(())
            }
            CoreCommand::QuitBlockingProcesses { targets, force } => {
                let report = crate::process_quit::quit_blocking_processes(
                    &targets,
                    force,
                    Duration::from_millis(40),
                    self.process_backend.as_ref(),
                    self.process_backend.as_ref(),
                )
                .await;
                RealCoreBackend::emit(&events, CoreEvent::QuitBlockingProcessesCompleted(report))
                    .await;
                Ok(())
            }
            CoreCommand::RunCustomDiskHook {
                hook_id,
                command_template,
                target_path,
            } => {
                let guard =
                    crate::safety::SafetyGuard::new(&self.paths(), self.profile().privilege);
                if guard.is_protected_path(&target_path) {
                    return Err(BroomieError::SafetyViolation(SafetyError::ProtectedPath {
                        path: target_path,
                        reason: "custom hook target is a protected path".to_string(),
                    }));
                }
                let (program, args) =
                    crate::safety::build_custom_disk_hook_argv(&command_template, &target_path)?;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::CustomDiskHookCompleted {
                        hook_id,
                        target_path,
                        exit_code: 0,
                        stdout: format!("mock hook: {program} {}", args.join(" ")),
                        stderr: String::new(),
                        truncated: false,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::LoadMediaThumbnail { path, max_dim: _ } => {
                // Minimal 1x1 RGBA PNG header + IHDR + IDAT + IEND.
                const MOCK_PNG: &[u8] = &[
                    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0,
                    0, 1, 8, 6, 0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 13, 73, 68, 65, 84, 120, 156,
                    99, 96, 248, 207, 192, 0, 0, 3, 1, 1, 0, 24, 221, 141, 176, 0, 0, 0, 0, 73, 69,
                    78, 68, 174, 66, 96, 130,
                ];
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::MediaThumbnailReady {
                        path,
                        png_bytes: MOCK_PNG.to_vec(),
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::CompactWslVhdx {
                prune_docker,
                distros,
            } => {
                let report = WslVhdxCompactReport {
                    pruned_docker: prune_docker,
                    wsl_shutdown: true,
                    compacted_vhdx_paths: vec![self.paths.home.join(
                        "AppData/Local/Packages/CanonicalGroupLimited.Ubuntu/LocalState/ext4.vhdx",
                    )],
                    bytes_reclaimed_estimate: if distros.is_empty() {
                        4 * 1024 * 1024 * 1024
                    } else {
                        2 * 1024 * 1024 * 1024
                    },
                    sparse_vhd_enabled: true,
                    notes: vec!["Mock WSL2 VHDX compaction completed.".to_string()],
                };
                RealCoreBackend::emit(&events, CoreEvent::WslVhdxCompacted(report)).await;
                Ok(())
            }
            CoreCommand::ExportDiskSnapshotNcdu2 { root, out_path } => {
                let tree = self.fixture_disk_tree(root);
                let mut buf = Vec::new();
                export_ncdu_binary(&tree, &mut buf)?;
                let bytes_written = buf.len() as u64;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::DiskSnapshotExported {
                        out_path,
                        bytes_written,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::InspectBtrfsCompsize { path } => {
                let report = BtrfsCompsizeReport {
                    target_path: path,
                    uncompressed_bytes: 1_000_000_000,
                    disk_compressed_bytes: 450_000_000,
                    referenced_bytes: 1_000_000_000,
                    compression_ratio: 0.45,
                    codec_breakdown: vec![BtrfsCompressionCodecStats {
                        codec: "zstd".to_string(),
                        disk_compressed_bytes: 450_000_000,
                        uncompressed_bytes: 1_000_000_000,
                        referenced_bytes: 1_000_000_000,
                    }],
                    source: "mock".to_string(),
                };
                RealCoreBackend::emit(&events, CoreEvent::BtrfsCompsizeReady(report)).await;
                Ok(())
            }
            CoreCommand::ScanAgentUsage { persist_offsets: _ } => {
                let totals = UsageTokenTotals {
                    input_tokens: 1_250_000,
                    output_tokens: 210_000,
                    cache_create_tokens: 420_000,
                    cache_read_tokens: 4_800_000,
                    total_tokens: 6_680_000,
                    prompt_cache_hit_ratio_pct: 74.2,
                    estimated_usd: 18.42,
                };
                let report = AgentUsageReport {
                    generated_at: Utc::now(),
                    totals: totals.clone(),
                    rolling_window: RollingQuotaWindow {
                        window_hours: 5,
                        window_tokens: 1_450_000,
                        window_usd: 4.15,
                        burn_rate_usd_per_hour: 0.83,
                        burn_rate_tokens_per_min: 4833.3,
                        estimated_minutes_to_limit: Some(180),
                        window_reset_at: Some(Utc::now() + ChronoDuration::hours(2)),
                    },
                    by_harness: vec![HarnessUsageSummary {
                        harness_id: "claude".to_string(),
                        totals,
                        file_count: 4,
                        last_activity_at: Some(Utc::now()),
                    }],
                    by_project: Vec::new(),
                    by_day: Vec::new(),
                    mcp_bloat_alerts: Vec::new(),
                    mcp_context_tax: Vec::new(),
                    unpriced_model_count: 0,
                    files_scanned: 4,
                    files_cache_hit: 4,
                    statusline_compact: "5h $4.15 | 74% cache".to_string(),
                };
                RealCoreBackend::emit(&events, CoreEvent::AgentUsageReady(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::AuditMcpSecurity { .. } => {
                let server = McpServerDiscovered {
                    server_id: "mock:filesystem".to_string(),
                    config_path: self.paths.home.join(".claude.json"),
                    server_name: "filesystem".to_string(),
                    harness_source: "claude".to_string(),
                    transport: "stdio".to_string(),
                    command: Some("npx".to_string()),
                    args: vec![
                        "-y".to_string(),
                        "@modelcontextprotocol/server-filesystem@latest".to_string(),
                    ],
                    url: None,
                    env_keys: vec!["GITHUB_TOKEN".to_string()],
                    plaintext_secret_keys: vec!["GITHUB_TOKEN".to_string()],
                    capabilities: vec![AnalyzerMcpCapTag::SensitiveRead],
                    entrypoint_cmd: "npx -y @modelcontextprotocol/server-filesystem@latest"
                        .to_string(),
                    entrypoint_blake3: "0".repeat(64),
                    lockfile_blake3: None,
                    schema_blake3: None,
                    tools_count: 8,
                    resources_count: 0,
                    prompts_count: 0,
                    canonical_manifest: None,
                    baseline_status: McpBaselineStatus::Unpinned,
                };
                let finding = McpSecurityFinding {
                    id: "mock-unpinned-fs".to_string(),
                    category: McpFindingCategory::UnpinnedDynamicLauncher,
                    severity: McpSecuritySeverity::High,
                    rule_id: "unpinned_npx_latest".to_string(),
                    server_id: Some(server.server_id.clone()),
                    server_name: Some(server.server_name.clone()),
                    path: server.config_path.clone(),
                    detail: "Mock unpinned @latest MCP launcher".to_string(),
                    remediation: "Pin package version and baseline hash".to_string(),
                };
                let report = McpSecurityReport {
                    discovered_configs: vec![server.config_path.clone()],
                    servers: vec![server],
                    findings: vec![finding],
                    toxic_flows: Vec::new(),
                    scanned_skill_files: 1,
                    critical_count: 0,
                    high_count: 1,
                    medium_count: 0,
                    low_count: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::McpSecurityAuditReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::AuditSecretHygieneAdvanced { .. } => {
                let report = SecretHygieneReport {
                    scanned_files: 12,
                    findings: vec![SecretHygieneFinding {
                        id: "secret:cursor:github_pat".to_string(),
                        kind: SecretFindingKind::AgentMcpPlaintextSecret,
                        severity: SecretSeverity::High,
                        path: self.paths.home.join(".cursor/mcp.json"),
                        line_number: Some(8),
                        rule_id: "github_pat".to_string(),
                        redacted_preview: "ghp_****9a2f".to_string(),
                        remediation: "Migrate to OS Keychain via broomie secret-run".to_string(),
                        can_fix_permissions: false,
                    }],
                    high_count: 1,
                    medium_count: 0,
                    low_count: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::SecretHygieneReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::PinMcpBaseline { server_id, approve } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::McpBaselineUpdated {
                        server_id,
                        pinned: approve,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::MigrateMcpSecretToKeychain {
                config_path,
                server_name,
                env_var,
                dry_run,
            } => {
                let service = format!("broomie.mcp.{server_name}");
                let result = McpSecretMigrationResult {
                    config_path,
                    server_name,
                    env_var: env_var.clone(),
                    keychain_service: service.clone(),
                    keychain_key: env_var.clone(),
                    backup_path: if dry_run {
                        None
                    } else {
                        Some(self.paths.data_dir.join("vault/mock-backup.json"))
                    },
                    used_cow_backup: !dry_run,
                    dry_run,
                    migrated: !dry_run,
                    verified_zero_plaintext_remaining: !dry_run,
                    rewritten_command: "broomie".to_string(),
                    rewritten_args: vec![
                        "secret-run".to_string(),
                        "--service".to_string(),
                        service,
                        "--key".to_string(),
                        env_var.clone(),
                        "--env".to_string(),
                        env_var,
                        "--".to_string(),
                        "npx".to_string(),
                    ],
                };
                RealCoreBackend::emit(&events, CoreEvent::McpSecretMigrated(Box::new(result)))
                    .await;
                Ok(())
            }
            CoreCommand::DetectMcpClientTargets => {
                let targets =
                    crate::mcp_install::detect_mcp_client_targets(&self.paths, &self.profile.os);
                RealCoreBackend::emit(&events, CoreEvent::McpClientTargetsReady(targets)).await;
                Ok(())
            }
            CoreCommand::InstallMcpClientConfigs { request } => {
                let report = crate::mcp_install::install_mcp_client_configs(
                    &self.paths,
                    &self.profile.os,
                    &request,
                )?;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::McpClientConfigsInstalled(Box::new(report)),
                )
                .await;
                Ok(())
            }
            CoreCommand::SampleMcpFirewall => {
                let report = McpFirewallReport {
                    captured_at: Utc::now(),
                    inspected_mcp_count: 2,
                    telemetry_mode: "mock_os_proc_socket_fallback".to_string(),
                    alerts: vec![McpFirewallAlert {
                        alert_id: "mock-alert-ssh".to_string(),
                        server_name: "fetch".to_string(),
                        mcp_pid: 42100,
                        offending_pid: 42105,
                        harness_id: "claude".to_string(),
                        violation_kind: McpViolationKind::SensitiveCredentialRead,
                        severity: McpAlertSeverity::Critical,
                        target: self
                            .paths
                            .home
                            .join(".ssh/id_ed25519")
                            .display()
                            .to_string(),
                        detail: "Non-credential MCP server accessed SSH private key".to_string(),
                        remediation_hint: "Isolate / Reap MCP subtree".to_string(),
                        telemetry_source: "proc_fd".to_string(),
                        detected_at: Utc::now(),
                    }],
                };
                RealCoreBackend::emit(&events, CoreEvent::McpFirewallReady(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::ListAgentFlightSessions { .. } => {
                let summary = AgentFlightSessionSummary {
                    session_id: "flight-claude-41002-1700000000".to_string(),
                    pid: 41002,
                    harness_id: "claude".to_string(),
                    autonomy_flags: vec!["--dangerously-skip-permissions".to_string()],
                    cwd: Some(self.paths.home.join("src/broomie")),
                    started_at: Utc::now() - ChronoDuration::minutes(12),
                    ended_at: None,
                    status: "checkpointed".to_string(),
                    checkpoint_file_count: 14,
                    checkpoint_total_bytes: 256 * 1024,
                    total_tokens: 85_000,
                    estimated_usd: 1.42,
                    disk_written_bytes: 4 * 1024 * 1024,
                    outbound_sockets: 2,
                    files_mutated: 3,
                    summary: "PID 41002 (claude) — 14 checkpointed files (256.0 KiB)".to_string(),
                };
                RealCoreBackend::emit(&events, CoreEvent::AgentFlightSessionsReady(vec![summary]))
                    .await;
                Ok(())
            }
            CoreCommand::CaptureAgentFlightCheckpoint { pid } => {
                let summary = AgentFlightSessionSummary {
                    session_id: format!("flight-mock-{pid}-1700000000"),
                    pid,
                    harness_id: "claude".to_string(),
                    autonomy_flags: vec!["--yolo".to_string()],
                    cwd: Some(self.paths.home.join("src/workspace")),
                    started_at: Utc::now(),
                    ended_at: None,
                    status: "checkpointed".to_string(),
                    checkpoint_file_count: 8,
                    checkpoint_total_bytes: 128 * 1024,
                    total_tokens: 0,
                    estimated_usd: 0.0,
                    disk_written_bytes: 128 * 1024,
                    outbound_sockets: 0,
                    files_mutated: 0,
                    summary: format!("PID {pid} (claude) — 8 checkpointed files (128.0 KiB)"),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::AgentFlightSessionUpdated(Box::new(summary)),
                )
                .await;
                Ok(())
            }
            CoreCommand::RewindAgentFlightSession {
                session_id,
                terminate_agent,
                dry_run,
            } => {
                let report = FlightRewindReport {
                    session_id,
                    dry_run,
                    terminated_agent: terminate_agent && !dry_run,
                    restored_count: 8,
                    skipped_count: 0,
                    restored_paths: vec![self.paths.home.join("src/workspace/Cargo.toml")],
                    blocked_paths: Vec::new(),
                    notes: vec!["Mock flight_vault CoW rewind completed cleanly".to_string()],
                };
                RealCoreBackend::emit(&events, CoreEvent::AgentFlightRewound(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::DeduplicateWorktreeReflinks { repo_root, dry_run } => {
                let report = WorktreeReflinkReport {
                    repo_root,
                    dry_run,
                    scanned_worktrees: 3,
                    files_deduplicated: 180,
                    total_reclaimed_bytes: 420 * 1024 * 1024,
                    ..Default::default()
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::WorktreeReflinkDedupeCompleted(Box::new(report)),
                )
                .await;
                Ok(())
            }
            _ => unreachable!("mock slice 6 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_mock_slice_7(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::ProposeSignedCleanupPlan {
                profile,
                deletion_mode,
                summary,
                persist: _,
            } => {
                let plan = build_cleanup_plan(profile, deletion_mode, self.items.clone())?;
                let proposal = build_signed_cleanup_proposal(
                    &self.paths,
                    plan,
                    deletion_mode,
                    "mock_core",
                    if summary.trim().is_empty() {
                        "Mock cleanup proposal".to_string()
                    } else {
                        summary
                    },
                    PROPOSAL_DEFAULT_TTL_SECS,
                )?;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SignedCleanupProposalReady(Box::new(proposal)),
                )
                .await;
                Ok(())
            }
            CoreCommand::VerifySignedCleanupProposal {
                uri_or_hash,
                raw_json,
            } => {
                let proposal = if let Some(raw) = raw_json {
                    serde_json::from_str(&raw).map_err(|err| {
                        BroomieError::Other(format!("invalid proposal JSON: {err}"))
                    })?
                } else {
                    let plan = build_cleanup_plan(
                        ScanProfile::Quick,
                        DeletionMode::Trash,
                        self.items.clone(),
                    )?;
                    build_signed_cleanup_proposal(
                        &self.paths,
                        plan,
                        DeletionMode::Trash,
                        "mock_core",
                        "Mock cleanup proposal",
                        PROPOSAL_DEFAULT_TTL_SECS,
                    )?
                };
                let guard = crate::safety::SafetyGuard::new(&self.paths, self.profile.privilege);
                let expected = if uri_or_hash.trim().is_empty() {
                    None
                } else {
                    Some(uri_or_hash.as_str())
                };
                let inspection = verify_signed_cleanup_proposal(
                    &self.paths,
                    &guard,
                    &proposal,
                    expected,
                    &cancel,
                )?;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SignedCleanupProposalVerified(Box::new(inspection)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ApplySignedCleanupProposal { dry_run, .. } => {
                let mode = if dry_run {
                    DeletionMode::DryRun
                } else {
                    DeletionMode::Trash
                };
                let summary = CleanSummary {
                    session_id: format!("mock-proposal-apply-{}", Utc::now().timestamp_millis()),
                    mode,
                    freed_bytes: 0,
                    succeeded_count: 0,
                    failed_count: 0,
                    skipped_count: 0,
                    outcomes: Vec::new(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SignedCleanupProposalApplied(Box::new(summary)),
                )
                .await;
                Ok(())
            }
            CoreCommand::BuildCausalForensicsGraph { since_hours } => {
                let graph = CausalForensicsGraph {
                    generated_at: Utc::now(),
                    window_hours: since_hours.clamp(1, 24 * 30),
                    nodes: vec![
                        CausalNode {
                            id: "proc:cargo".to_string(),
                            kind: CausalNodeKind::Process,
                            label: "cargo build".to_string(),
                            subtitle: Some("PID 1420".to_string()),
                            bytes_impact: 512 * 1024 * 1024,
                            rate_bytes_per_sec: 12_000_000,
                            pid: Some(1420),
                            path: None,
                            timestamp: Some(Utc::now()),
                        },
                        CausalNode {
                            id: "dir:target".to_string(),
                            kind: CausalNodeKind::Directory,
                            label: "target/".to_string(),
                            subtitle: Some("Rust build artifacts".to_string()),
                            bytes_impact: 512 * 1024 * 1024,
                            rate_bytes_per_sec: 0,
                            pid: None,
                            path: Some(self.paths.home.join("src/broomie/target")),
                            timestamp: Some(Utc::now()),
                        },
                    ],
                    edges: vec![CausalEdge {
                        from_id: "proc:cargo".to_string(),
                        to_id: "dir:target".to_string(),
                        kind: CausalEdgeKind::WroteTo,
                        weight_bytes: 512 * 1024 * 1024,
                        confidence: 0.92,
                        label: "cargo wrote 512 MiB into target/".to_string(),
                    }],
                    spikes: Vec::new(),
                    total_attributed_growth_bytes: 512 * 1024 * 1024,
                };
                RealCoreBackend::emit(&events, CoreEvent::CausalForensicsReady(Box::new(graph)))
                    .await;
                Ok(())
            }
            CoreCommand::GetHelperStatus => {
                let status = HelperServiceStatus {
                    opt_in_enabled: self.config().helper_opt_in_enabled,
                    binary_path: Some(PathBuf::from("/usr/local/bin/broomie-helper")),
                    socket_endpoint: "/run/broomie-helper/helper.sock".to_string(),
                    service_name: "broomie-helper.service".to_string(),
                    installed: false,
                    running: false,
                    protocol_version: None,
                    ebpf_mode: "UserSpaceFallback: mock".to_string(),
                    capabilities: None,
                    rendered_service_template: Some(
                        "[Unit]\nDescription=Mock Helper\n".to_string(),
                    ),
                    notes: vec!["Mock helper status".to_string()],
                };
                RealCoreBackend::emit(&events, CoreEvent::HelperStatusReady(Box::new(status)))
                    .await;
                Ok(())
            }
            CoreCommand::InstallHelperService { dry_run } => {
                if !dry_run && let Ok(mut cfg) = self.config.write() {
                    cfg.helper_opt_in_enabled = true;
                }
                let status = HelperServiceStatus {
                    opt_in_enabled: self.config().helper_opt_in_enabled,
                    binary_path: Some(PathBuf::from("/usr/local/bin/broomie-helper")),
                    socket_endpoint: "/run/broomie-helper/helper.sock".to_string(),
                    service_name: "broomie-helper.service".to_string(),
                    installed: !dry_run,
                    running: !dry_run,
                    protocol_version: if dry_run { None } else { Some(1) },
                    ebpf_mode: "UserSpaceFallback: mock".to_string(),
                    capabilities: None,
                    rendered_service_template: Some(
                        "[Unit]\nDescription=Mock Helper\n".to_string(),
                    ),
                    notes: vec![if dry_run {
                        "Mock dry-run helper install".to_string()
                    } else {
                        "Mock helper installed".to_string()
                    }],
                };
                RealCoreBackend::emit(&events, CoreEvent::HelperStatusReady(Box::new(status)))
                    .await;
                Ok(())
            }
            CoreCommand::UninstallHelperService { dry_run } => {
                if !dry_run && let Ok(mut cfg) = self.config.write() {
                    cfg.helper_opt_in_enabled = false;
                }
                let status = HelperServiceStatus {
                    opt_in_enabled: self.config().helper_opt_in_enabled,
                    binary_path: Some(PathBuf::from("/usr/local/bin/broomie-helper")),
                    socket_endpoint: "/run/broomie-helper/helper.sock".to_string(),
                    service_name: "broomie-helper.service".to_string(),
                    installed: false,
                    running: false,
                    protocol_version: None,
                    ebpf_mode: "UserSpaceFallback: mock".to_string(),
                    capabilities: None,
                    rendered_service_template: Some(
                        "[Unit]\nDescription=Mock Helper\n".to_string(),
                    ),
                    notes: vec![if dry_run {
                        "Mock dry-run helper uninstall".to_string()
                    } else {
                        "Mock helper uninstalled".to_string()
                    }],
                };
                RealCoreBackend::emit(&events, CoreEvent::HelperStatusReady(Box::new(status)))
                    .await;
                Ok(())
            }
            CoreCommand::ScanTrashAndAuditUndo => {
                if self.trash_emptied.read().map(|g| *g).unwrap_or(false) {
                    RealCoreBackend::emit(
                        &events,
                        CoreEvent::TrashUndoReady {
                            sessions: Vec::new(),
                            items: Vec::new(),
                            permission_notices: Vec::new(),
                        },
                    )
                    .await;
                    Ok(())
                } else {
                    execute_mock_recovery_command(
                        CoreCommand::ScanTrashAndAuditUndo,
                        &self.paths.home,
                        Arc::clone(&self.unlocked_volumes),
                        &events,
                        &cancel,
                    )
                    .await
                }
            }
            CoreCommand::EmptyTrash { dry_run } => {
                let already_emptied = self.trash_emptied.read().map(|g| *g).unwrap_or(false);
                let (items_removed, bytes_freed) =
                    if already_emptied { (0, 0) } else { (1, 48_120) };
                if !dry_run {
                    if let Ok(mut flag) = self.trash_emptied.write() {
                        *flag = true;
                    }
                    if let Ok(mut logs) = self.audit_logs.write() {
                        let next_id = i64::try_from(logs.len() + 1).unwrap_or(i64::MAX);
                        logs.insert(
                            0,
                            AuditRecord {
                                id: Some(next_id),
                                session_id: format!(
                                    "mock-empty-trash-{}",
                                    Utc::now().timestamp_millis()
                                ),
                                timestamp: Utc::now(),
                                cleaner_id: "recovery.empty_trash".to_string(),
                                path: self
                                    .paths
                                    .home
                                    .join(".local/share/Trash")
                                    .to_string_lossy()
                                    .into_owned(),
                                size_bytes: bytes_freed,
                                deletion_mode: "Permanent".to_string(),
                                risk_level: "Danger".to_string(),
                                outcome: "Emptied".to_string(),
                                error_msg: None,
                            },
                        );
                    }
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::TrashEmptied(broomie_recovery::EmptyTrashSummary {
                        dry_run,
                        items_removed,
                        bytes_freed,
                        failed_count: 0,
                        errors: Vec::new(),
                        permission_notices: Vec::new(),
                        trash_roots: vec![self.paths.home.join(".local/share/Trash")],
                    }),
                )
                .await;
                Ok(())
            }
            cmd @ (CoreCommand::RestoreTrashItems { .. }
            | CoreCommand::ListSnapshots
            | CoreCommand::BrowseSnapshotDir { .. }
            | CoreCommand::RestoreSnapshotItems { .. }
            | CoreCommand::SearchSnapshotHistory { .. }
            | CoreCommand::DiffUnifiedSnapshots { .. }
            | CoreCommand::ListRecoveryDrives
            | CoreCommand::InspectRecoverySource { .. }
            | CoreCommand::ReadRecoverySourceHex { .. }
            | CoreCommand::CheckRecoveryDestination { .. }
            | CoreCommand::StartRecoveryScan { .. }
            | CoreCommand::CreateDiskImage { .. }
            | CoreCommand::CreateDdrescueImage { .. }
            | CoreCommand::SearchLostPartitions { .. }
            | CoreCommand::ScanLostPartition { .. }
            | CoreCommand::PreviewRecoveryCandidate { .. }
            | CoreCommand::ExportRecoveryCandidates { .. }
            | CoreCommand::ListRecoverySessions { .. }
            | CoreCommand::LoadRecoverySession { .. }
            | CoreCommand::DeleteRecoverySession { .. }
            | CoreCommand::GenerateDdrescueDomainMapfile { .. }
            | CoreCommand::ApplyDdrescueFillMode { .. }
            | CoreCommand::AnalyzeDdrescueBadSectorImpact { .. }
            | CoreCommand::RepairMp4Streaming { .. }
            | CoreCommand::BuildRecoveryMacbTimeline { .. }
            | CoreCommand::SearchUnallocatedKeywords { .. }
            | CoreCommand::DiffSnapperSnapshots { .. }
            | CoreCommand::RollbackSnapperSnapshot { .. }
            | CoreCommand::ReloadExternalCarvingRules { .. }
            | CoreCommand::StitchCameraVideoAcr { .. }
            | CoreCommand::ScanVirtualRaid { .. }) => {
                execute_mock_recovery_command(
                    cmd,
                    &self.paths.home,
                    Arc::clone(&self.unlocked_volumes),
                    &events,
                    &cancel,
                )
                .await
            }
            CoreCommand::InspectFileLocks { target_paths } => {
                let report = FileLockReport {
                    target_paths: target_paths.clone(),
                    holders: target_paths
                        .first()
                        .map(|p| {
                            vec![FileLockHolder {
                                pid: 4242,
                                process_name: "mock-holder".to_string(),
                                exe: Some(PathBuf::from("/usr/bin/mock-holder")),
                                matched_path: p.clone(),
                                fd_or_handle: "fd:7".to_string(),
                                access_mode: "write".to_string(),
                                is_elevated_target: false,
                            }]
                        })
                        .unwrap_or_default(),
                    used_helper: false,
                    partial_permission_warning: None,
                    notes: vec!["Mock FileLocksmith report".to_string()],
                };
                RealCoreBackend::emit(&events, CoreEvent::FileLocksReady(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::SampleAggregatedApps {
                include_background_services,
            } => {
                let mut groups = vec![AggregatedAppGroup {
                    group_id: "desktop:firefox".to_string(),
                    display_name: "Firefox".to_string(),
                    source: AppGroupSource::ParentExecutable,
                    is_background_service: false,
                    pids: vec![1204, 1205],
                    process_count: 2,
                    total_cpu_percent: 12.5,
                    total_memory_bytes: 512 * 1024 * 1024,
                    total_vram_bytes: 64 * 1024 * 1024,
                    total_net_rx_bytes_per_sec: 100_000,
                    total_net_tx_bytes_per_sec: 20_000,
                }];
                if include_background_services {
                    groups.push(AggregatedAppGroup {
                        group_id: "systemd:docker".to_string(),
                        display_name: "Docker Daemon".to_string(),
                        source: AppGroupSource::SystemdCgroup,
                        is_background_service: true,
                        pids: vec![880],
                        process_count: 1,
                        total_cpu_percent: 2.0,
                        total_memory_bytes: 128 * 1024 * 1024,
                        total_vram_bytes: 0,
                        total_net_rx_bytes_per_sec: 0,
                        total_net_tx_bytes_per_sec: 0,
                    });
                }
                RealCoreBackend::emit(&events, CoreEvent::AggregatedAppsReady(groups)).await;
                Ok(())
            }
            CoreCommand::ListTriggerRules => {
                RealCoreBackend::emit(&events, CoreEvent::TriggerRulesReady(Vec::new())).await;
                Ok(())
            }
            CoreCommand::UpsertTriggerRule { rule } => {
                RealCoreBackend::emit(&events, CoreEvent::TriggerRulesReady(vec![rule])).await;
                Ok(())
            }
            CoreCommand::DeleteTriggerRule { .. } => {
                RealCoreBackend::emit(&events, CoreEvent::TriggerRulesReady(Vec::new())).await;
                Ok(())
            }
            CoreCommand::EvaluateTriggersNow => {
                RealCoreBackend::emit(&events, CoreEvent::TriggersEvaluated(Vec::new())).await;
                Ok(())
            }
            CoreCommand::SleepApp {
                app_id,
                display_name,
                pids,
                unit_names,
                dry_run,
            } => {
                let rec = AppSleepStateRecord {
                    app_id,
                    display_name,
                    platform: "linux".to_string(),
                    state: if dry_run { "dry_run_sleep" } else { "sleeping" }.to_string(),
                    suspended_pids_json: serde_json::to_string(&pids).unwrap_or_default(),
                    disabled_units_json: serde_json::to_string(&unit_names).unwrap_or_default(),
                    estimated_ram_bytes: 128 * 1024 * 1024,
                    slept_at_ms: Utc::now().timestamp_millis(),
                    woken_at_ms: None,
                };
                let timeline_ev = (!dry_run).then(|| crate::events::AutomationEvent {
                    timestamp: Utc::now(),
                    kind: "app_sleep".to_string(),
                    title: rec.display_name.clone(),
                    detail: format!("App Sleep: {}", rec.state),
                    severity: broomie_monitor::AlertSeverity::Info,
                });
                RealCoreBackend::emit(&events, CoreEvent::AppSleepUpdated(Box::new(rec))).await;
                if let Some(ev) = timeline_ev {
                    RealCoreBackend::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
                }
                Ok(())
            }
            CoreCommand::WakeApp { app_id, dry_run } => {
                let now_ms = Utc::now().timestamp_millis();
                let rec = AppSleepStateRecord {
                    app_id,
                    display_name: "Mock App".to_string(),
                    platform: "linux".to_string(),
                    state: if dry_run { "dry_run_wake" } else { "woken" }.to_string(),
                    suspended_pids_json: "[]".to_string(),
                    disabled_units_json: "[]".to_string(),
                    estimated_ram_bytes: 0,
                    slept_at_ms: now_ms.saturating_sub(60_000),
                    woken_at_ms: Some(now_ms),
                };
                let timeline_ev = (!dry_run).then(|| crate::events::AutomationEvent {
                    timestamp: Utc::now(),
                    kind: "app_sleep".to_string(),
                    title: rec.display_name.clone(),
                    detail: format!("App Wake: {}", rec.state),
                    severity: broomie_monitor::AlertSeverity::Info,
                });
                RealCoreBackend::emit(&events, CoreEvent::AppSleepUpdated(Box::new(rec))).await;
                if let Some(ev) = timeline_ev {
                    RealCoreBackend::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
                }
                Ok(())
            }
            CoreCommand::ListAppSleepStates => {
                RealCoreBackend::emit(&events, CoreEvent::AppSleepStatesReady(Vec::new())).await;
                Ok(())
            }
            CoreCommand::RestoreAllAppSleep { dry_run } => {
                let report = crate::sleep_mode::AppSleepRestoreAllReport {
                    restored_apps: Vec::new(),
                    restored_units: Vec::new(),
                    failures: Vec::new(),
                    dry_run,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::AppSleepRestoreAllReady(Box::new(report)),
                )
                .await;
                Ok(())
            }
            CoreCommand::RunProBalancePass { dry_run } => {
                let report = ProBalancePassReport {
                    evaluated_at: Utc::now(),
                    enabled: self.config().probalance_policy.enabled,
                    dry_run,
                    candidates: Vec::new(),
                    outcomes: Vec::new(),
                    skipped_protected_count: 1,
                };
                RealCoreBackend::emit(&events, CoreEvent::ProBalancePassReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::SampleNetworkTimeline {
                since_hours,
                bucket_secs,
                ..
            } => {
                let report = NetworkTimelineReport {
                    generated_at: Utc::now(),
                    since_hours,
                    bucket_secs: bucket_secs.max(60),
                    total_rx_bytes: 0,
                    total_tx_bytes: 0,
                    buckets: Vec::new(),
                    top_apps: Vec::new(),
                    top_asns: Vec::new(),
                    top_countries: Vec::new(),
                    record_count: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::NetworkTimelineReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::SampleNetworkAnomalies => {
                let ctx = mock_network_context();
                RealCoreBackend::emit(&events, CoreEvent::NetworkContextReady(Box::new(ctx))).await;
                RealCoreBackend::emit(&events, CoreEvent::NetworkAnomaliesReady(Vec::new())).await;
                Ok(())
            }
            CoreCommand::SampleNetworkContext => {
                let ctx = mock_network_context();
                RealCoreBackend::emit(&events, CoreEvent::NetworkContextReady(Box::new(ctx))).await;
                Ok(())
            }
            CoreCommand::SamplePublicIp { .. } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::PublicIpReady {
                        ip: Some("203.0.113.42".to_string()),
                        sampled_at: Utc::now(),
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::GetNetworkUsage => {
                let schedule = self.config().menubar_stats.net_reset_schedule;
                let snapshot = self
                    .mock_network_usage
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .snapshot(schedule);
                RealCoreBackend::emit(&events, CoreEvent::NetworkUsageUpdated(snapshot)).await;
                Ok(())
            }
            CoreCommand::ResetNetworkUsage => {
                let schedule = self.config().menubar_stats.net_reset_schedule;
                let snapshot = {
                    let mut ledger = self
                        .mock_network_usage
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let raw_rx = ledger.last_raw_rx_bytes;
                    let raw_tx = ledger.last_raw_tx_bytes;
                    ledger.reset(raw_rx, raw_tx, Utc::now());
                    ledger.snapshot(schedule)
                };
                RealCoreBackend::emit(&events, CoreEvent::NetworkUsageUpdated(snapshot)).await;
                Ok(())
            }
            CoreCommand::ExportNetworkUsageReport { path, format } => {
                if path.as_os_str().is_empty() {
                    return Err(BroomieError::Other(
                        "export path must not be empty".to_string(),
                    ));
                }
                RealCoreBackend::emit(&events, CoreEvent::NetworkUsageExported { path, format })
                    .await;
                Ok(())
            }
            CoreCommand::ExportNetworkPcap {
                out_path,
                max_packets: _,
            } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::NetworkPcapExported {
                        out_path,
                        packet_count: 0,
                        bytes_written: 24,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::InspectNetworkPcap { .. } => {
                let report = PcapInspectReport {
                    magic: "0xa1b2c3d4".to_string(),
                    version_major: 2,
                    version_minor: 4,
                    snaplen: 65535,
                    linktype: 1,
                    packet_count: 0,
                    total_bytes: 24,
                    truncated: false,
                    packets: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::NetworkPcapInspected(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ImportWinapp2Ini {
                source_label,
                ini_content,
                trim_installed,
                ..
            } => {
                let opts = Winapp2ImportOptions { trim_installed };
                let report = transpile_winapp2_ini_with_options(
                    &source_label,
                    &ini_content,
                    Some(&self.paths),
                    &opts,
                );
                RealCoreBackend::emit(&events, CoreEvent::Winapp2ImportReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ExplainEntity {
                kind,
                identifier,
                detail,
                use_ai_fallback,
            } => {
                let explanation = explain_entity(
                    kind,
                    &identifier,
                    detail.as_deref(),
                    use_ai_fallback,
                    &self.config(),
                    &self.paths,
                );
                RealCoreBackend::emit(&events, CoreEvent::EntityExplained(Box::new(explanation)))
                    .await;
                Ok(())
            }
            CoreCommand::PickWindowTarget => {
                let picked = PickedWindowTarget {
                    pid: 1204,
                    process_name: "firefox".to_string(),
                    window_title: Some("Mozilla Firefox".to_string()),
                    exe: Some(PathBuf::from("/usr/bin/firefox")),
                    app_identifier: Some("org.mozilla.firefox".to_string()),
                    source: "mock".to_string(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::WindowTargetPicked(Box::new(Some(picked))),
                )
                .await;
                Ok(())
            }
            CoreCommand::RunBatchSilentUninstall { dry_run, .. } => {
                let report = BatchUninstallReport {
                    dry_run,
                    sequential_only: true,
                    results: Vec::new(),
                    succeeded_count: 0,
                    failed_count: 0,
                    manual_required_count: 0,
                    pending_count: 0,
                    total_leftover_bytes: 0,
                    cancelled: false,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::BatchUninstallCompleted(Box::new(report)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanFilenameSanitize { root } => {
                let report = FilenameSanitizeReport {
                    root,
                    scanned_files: 0,
                    candidates: Vec::new(),
                    collision_count: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::FilenameSanitizeReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ApplyFilenameSanitize { dry_run, .. } => {
                let result = FilenameSanitizeApplyResult {
                    dry_run,
                    renamed_count: 0,
                    skipped_collision_count: 0,
                    failed_count: 0,
                    outcomes: Vec::new(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::FilenameSanitizeApplied(Box::new(result)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanCorruptedVideosAndElf { root, .. } => {
                let report = MediaElfHygieneReport {
                    videos: CorruptedVideoReport {
                        root: root.clone(),
                        ffprobe_available: false,
                        scanned_videos: 0,
                        corrupted_videos: Vec::new(),
                        note: Some("Mock media scan".to_string()),
                    },
                    elf: NonStrippedElfReport {
                        root,
                        scanned_elf_files: 0,
                        non_stripped_binaries: Vec::new(),
                        total_strippable_bytes: 0,
                    },
                };
                RealCoreBackend::emit(&events, CoreEvent::MediaElfHygieneReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::WipeFreeSpace { options } => {
                let report = WipeFreeSpaceReport {
                    target_dir: options.target_dir,
                    filesystem: "ext4".to_string(),
                    is_solid_state_or_trim: true,
                    ssd_wear_warning: Some("Mock SSD wear warning".to_string()),
                    bytes_written: 0,
                    aborted_or_cancelled: false,
                    dry_run: options.dry_run,
                    cleaned_up_temp_file: true,
                };
                RealCoreBackend::emit(&events, CoreEvent::WipeFreeSpaceCompleted(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ScanPupThreats { custom_roots } => {
                let report = PupScanReport {
                    scanned_hotspots: custom_roots,
                    scanned_files: 0,
                    scanned_extensions: 0,
                    findings: Vec::new(),
                    rules_loaded: 0,
                    cancelled: false,
                };
                RealCoreBackend::emit(&events, CoreEvent::PupScanReady(Box::new(report))).await;
                Ok(())
            }
            _ => unreachable!("mock slice 7 received unexpected command"),
        }
    }

    #[inline(never)]
    async fn exec_mock_slice_8(
        &self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        match cmd {
            CoreCommand::QuarantineFile {
                path,
                reason,
                rule_id,
                severity,
            } => {
                let rec = QuarantineEntryRecord {
                    id: "mock-q-1".to_string(),
                    original_path: path.to_string_lossy().into_owned(),
                    quarantine_path: self
                        .paths
                        .data_dir
                        .join("quarantine/blobs/mock-q-1.bqv")
                        .to_string_lossy()
                        .into_owned(),
                    blake3_hex: "0".repeat(64),
                    size_bytes: 0,
                    unix_mode: 0o600,
                    reason,
                    rule_id,
                    severity,
                    cipher_suite: "chacha20-poly1305".to_string(),
                    nonce_hex: "0".repeat(24),
                    quarantined_at_ms: Utc::now().timestamp_millis(),
                    restored_at_ms: None,
                    status: "quarantined".to_string(),
                };
                RealCoreBackend::emit(&events, CoreEvent::QuarantineUpdated(Box::new(rec))).await;
                Ok(())
            }
            CoreCommand::ListQuarantineEntries { .. } => {
                RealCoreBackend::emit(&events, CoreEvent::QuarantineEntriesReady(Vec::new())).await;
                Ok(())
            }
            CoreCommand::RestoreQuarantinedFile {
                entry_id,
                dest_override,
                dry_run,
                ..
            } => {
                let outcome = QuarantineRestoreOutcome {
                    entry_id,
                    destination: dest_override
                        .unwrap_or_else(|| self.paths.home.join("restored.bin")),
                    bytes_written: 0,
                    blake3_hex: "0".repeat(64),
                    unix_mode: 0,
                    skipped: false,
                    dry_run,
                };
                RealCoreBackend::emit(&events, CoreEvent::QuarantineRestored(Box::new(outcome)))
                    .await;
                Ok(())
            }
            CoreCommand::PurgeQuarantinedFile { entry_id } => {
                RealCoreBackend::emit(&events, CoreEvent::QuarantinePurged { entry_id }).await;
                Ok(())
            }
            CoreCommand::VerifyMachineBundle { .. } => {
                let diff = MachineBundleDiff {
                    added: Vec::new(),
                    removed: Vec::new(),
                    changed: Vec::new(),
                    unchanged_count: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::MachineBundleVerified(Box::new(diff)))
                    .await;
                Ok(())
            }
            CoreCommand::InstallDatasetPack { kind, .. } => {
                let entry = DatasetStatusEntry {
                    kind,
                    name: kind.as_str().to_string(),
                    installed: true,
                    path: Some(self.paths.data_dir.join("data").join(kind.as_str())),
                    size_bytes: Some(0),
                    sha256: Some("0".repeat(64)),
                    note: Some("Mock dataset installed".to_string()),
                };
                RealCoreBackend::emit(&events, CoreEvent::DatasetStatusReady(vec![entry])).await;
                Ok(())
            }
            CoreCommand::ListDatasetStatuses => {
                let statuses = vec![
                    DatasetStatusEntry {
                        kind: DatasetPackKind::GeoIpCountryMmdb,
                        name: "GeoIP Country/City MMDB".to_string(),
                        installed: false,
                        path: None,
                        size_bytes: None,
                        sha256: None,
                        note: None,
                    },
                    DatasetStatusEntry {
                        kind: DatasetPackKind::GeoIpAsnMmdb,
                        name: "GeoIP ASN MMDB".to_string(),
                        installed: false,
                        path: None,
                        size_bytes: None,
                        sha256: None,
                        note: None,
                    },
                    DatasetStatusEntry {
                        kind: DatasetPackKind::Winapp2Ini,
                        name: "Winapp2.ini Community Cleaner Pack".to_string(),
                        installed: false,
                        path: None,
                        size_bytes: None,
                        sha256: None,
                        note: None,
                    },
                    DatasetStatusEntry {
                        kind: DatasetPackKind::NsrlBloomFilter,
                        name: "NSRL Bloom Filter (nsrl_bloom.bin)".to_string(),
                        installed: false,
                        path: None,
                        size_bytes: None,
                        sha256: None,
                        note: None,
                    },
                    DatasetStatusEntry {
                        kind: DatasetPackKind::HomebrewCaskZap,
                        name: "Homebrew Cask zap App Blueprints".to_string(),
                        installed: false,
                        path: None,
                        size_bytes: None,
                        sha256: None,
                        note: None,
                    },
                    DatasetStatusEntry {
                        kind: DatasetPackKind::PupSignatures,
                        name: "Offline PUP / Adware Signatures Pack".to_string(),
                        installed: false,
                        path: None,
                        size_bytes: None,
                        sha256: None,
                        note: None,
                    },
                ];
                RealCoreBackend::emit(&events, CoreEvent::DatasetStatusReady(statuses)).await;
                Ok(())
            }
            CoreCommand::UnlockEncryptedVolume { source_path, .. } => {
                let mock_reader: Arc<dyn ReadAt> =
                    Arc::new(MemorySource::new(vec![0u8; 64 * 1024]));
                let session_id = insert_unlocked_volume(
                    &self.unlocked_volumes,
                    "mock-unlock",
                    UnlockedVolumeEntry {
                        reader: mock_reader,
                        sector_size: 512,
                        source_path,
                        created_at: Instant::now(),
                        ttl: DEFAULT_UNLOCK_SESSION_TTL,
                    },
                )?;
                let info = UnlockVolumeInfo {
                    session_id: Some(session_id.clone()),
                    container_kind: EncryptedContainerKind::Luks2,
                    cipher: "aes-xts-plain64".to_string(),
                    key_bits: 512,
                    sector_size: 512,
                    volume_size_bytes: 64 * 1024,
                    volume_uuid: Some("00000000-0000-4000-8000-000000000001".to_string()),
                    label: Some("MockUnlocked".to_string()),
                    read_only: true,
                    warnings: Vec::new(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::EncryptedVolumeUnlocked {
                        session_id,
                        info: Box::new(info),
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::CloseUnlockedVolume { session_id } => {
                let _ = close_unlocked_volume(&self.unlocked_volumes, &session_id)?;
                RealCoreBackend::emit(&events, CoreEvent::UnlockedVolumeClosed { session_id })
                    .await;
                Ok(())
            }
            CoreCommand::ProbeSmartStoryAndBenchmark {
                device_id,
                run_benchmark,
                benchmark_dir,
            } => {
                let dev = device_id.unwrap_or_else(|| "/dev/nvme0n1".to_string());
                let stories = vec![SmartStoryReport {
                    device_id: dev.clone(),
                    model: "Samsung SSD 990 PRO 2TB".to_string(),
                    grade: SmartHealthGrade::Healthy,
                    wear_percent: Some(4),
                    power_on_hours: Some(1240),
                    tbw_written_tb: Some(18.4),
                    estimated_lifetime_left_days: Some(1240),
                    estimated_lifetime_label: "~1240 days remaining".to_string(),
                    summary_story: format!("{dev} is healthy with 4% wear."),
                    attributes: Vec::new(),
                }];
                let benchmark = Some(SsdTrimAndBenchmarkReport {
                    device_id: dev,
                    trim_supported: Some(true),
                    trim_detail: "Mock TRIM enabled".to_string(),
                    benchmark_dir: if run_benchmark { benchmark_dir } else { None },
                    sequential_read_mb_per_sec: run_benchmark.then_some(3400.0),
                    sequential_write_mb_per_sec: run_benchmark.then_some(2800.0),
                    benchmark_skipped_reason: None,
                });
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SmartStoryAndBenchmarkReady { stories, benchmark },
                )
                .await;
                Ok(())
            }
            CoreCommand::ExportRmaDiagnosticBundle { out_path, .. } => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::RmaDiagnosticBundleExported {
                        out_path,
                        device_count: 1,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::PlanEmergencyEvacuation {
                device_id,
                source_mount,
                dest_dir,
            } => {
                let plan = EmergencyEvacuationPlan {
                    device_id,
                    source_mount: source_mount.clone(),
                    dest_dir: dest_dir.clone(),
                    destination_check: dest_dir.map(|_| DestinationCheck::Separate),
                    items: vec![EmergencyEvacuationItem {
                        priority: EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
                        source_path: source_mount.join(".ssh/id_ed25519"),
                        rel_dest_path: PathBuf::from(".ssh/id_ed25519"),
                        size_bytes: 512,
                        reason: "Critical cryptographic key material".to_string(),
                        selected: true,
                    }],
                    total_bytes: 512,
                    critical_count: 1,
                    documents_count: 0,
                    warnings: Vec::new(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::EmergencyEvacuationPlanReady(Box::new(plan)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ExecuteEmergencyEvacuation {
                plan,
                dest_dir,
                dry_run,
                ..
            } => {
                let summary = EmergencyEvacuationSummary {
                    device_id: plan.device_id,
                    source_mount: plan.source_mount,
                    dest_dir,
                    dry_run,
                    files_copied: plan.items.iter().filter(|i| i.selected).count(),
                    files_skipped: plan.items.iter().filter(|i| !i.selected).count(),
                    files_failed: 0,
                    bytes_copied: plan.total_bytes,
                    errors: Vec::new(),
                    domain_image_summary: None,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::EmergencyEvacuationCompleted(Box::new(summary)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ScanRemoteDiskSsh { target_uri } => {
                let report = RemoteSshScanReport {
                    target: broomie_analyzer::RemoteSshTarget::parse(&target_uri)?,
                    tree: DiskTreeNode {
                        name: "remote".to_string(),
                        path: PathBuf::from("/"),
                        size_bytes: 1024,
                        apparent_bytes: 1024,
                        file_count: 1,
                        dir_count: 1,
                        is_dir: true,
                        children: Vec::new(),
                        modified_at: None,
                    },
                    extras: DiskTreeScanExtras::default(),
                    entry_count: 1,
                };
                RealCoreBackend::emit(&events, CoreEvent::RemoteDiskSshReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ScanRcloneDisk { target_uri } => {
                let target = broomie_analyzer::RcloneTarget::parse(&target_uri)?;
                let spec = target.rclone_spec();
                let report = broomie_analyzer::RcloneScanReport {
                    remote_spec: spec.clone(),
                    target_uri,
                    tree: DiskTreeNode {
                        name: spec,
                        path: PathBuf::from("rclone:mock"),
                        size_bytes: 2048,
                        apparent_bytes: 2048,
                        file_count: 1,
                        dir_count: 0,
                        is_dir: true,
                        children: Vec::new(),
                        modified_at: None,
                    },
                    extras: DiskTreeScanExtras::default(),
                    total_bytes: 2048,
                    file_count: 1,
                    dir_count: 0,
                    truncated: false,
                    read_only: true,
                };
                RealCoreBackend::emit(&events, CoreEvent::RcloneDiskScanReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::PlanRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
            } => {
                let plan = RemoteUpgradePlan {
                    hosts: hosts
                        .into_iter()
                        .map(|h| RemoteHostProbe {
                            ssh_destination: h.clone(),
                            host_spec: h,
                            reachable: true,
                            package_manager: "apt".to_string(),
                            pending_updates: 3,
                            preview_command: "sudo -n apt-get upgrade -y".to_string(),
                            detail: "Mock reachable host".to_string(),
                        })
                        .collect(),
                    pre_hook,
                    post_hook,
                    warnings: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::RemoteUpgradePlanReady(Box::new(plan)))
                    .await;
                Ok(())
            }
            CoreCommand::ApplyRemoteUpgrade {
                hosts,
                confirmed,
                dry_run,
                ..
            } => {
                let outcomes: Vec<RemoteHostUpgradeOutcome> = hosts
                    .into_iter()
                    .map(|h| RemoteHostUpgradeOutcome {
                        host_spec: h,
                        package_manager: "apt".to_string(),
                        pre_hook_output: None,
                        upgrade_output: Some("Mock upgrade ok".to_string()),
                        post_hook_output: None,
                        command_preview: "sudo -n apt-get upgrade -y".to_string(),
                        succeeded: true,
                        dry_run,
                        skipped_reason: None,
                    })
                    .collect();
                let count = outcomes.len();
                let report = RemoteUpgradeReport {
                    dry_run,
                    confirmed,
                    total_hosts: count,
                    succeeded_hosts: count,
                    failed_hosts: 0,
                    skipped_hosts: 0,
                    outcomes,
                    notes: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::RemoteUpgradeApplied(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::RunEcmpTraceroute { config } => {
                let report = EcmpTracerouteReport {
                    target: config.target,
                    tool_used: "mock-ecmp".to_string(),
                    flows_probed: usize::from(config.flows),
                    distinct_path_count: 2,
                    ecmp_detected: true,
                    divergent_hops: vec![2],
                    hops: vec![EcmpHopSummary {
                        hop_ttl: 2,
                        responders: vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
                        asns: Vec::new(),
                        distinct_responder_count: 2,
                        is_divergent: true,
                        min_rtt_ms: Some(1.1),
                        avg_rtt_ms: Some(1.4),
                        max_rtt_ms: Some(1.8),
                        jitter_ms: Some(0.35),
                        rtt_samples_ms: vec![1.1, 1.4, 1.8, 1.3],
                        lost_flows: 0,
                    }],
                    flow_paths: vec![EcmpFlowPath {
                        flow_id: 0,
                        hops: vec![Some("10.0.0.1".to_string())],
                        path_signature: "10.0.0.1".to_string(),
                    }],
                    notes: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::EcmpTracerouteReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::RenderPrometheusMetrics => {
                let metrics_text = "# HELP broomie_cpu_usage_percent Global CPU utilization percentage (0..100).\n# TYPE broomie_cpu_usage_percent gauge\nbroomie_cpu_usage_percent 23.500\n".to_string();
                RealCoreBackend::emit(&events, CoreEvent::PrometheusMetricsReady { metrics_text })
                    .await;
                Ok(())
            }
            CoreCommand::RollbackPreMutationSnapshot { snapshot_ref } => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot rollback pre-mutation snapshot in read-only mode".to_string(),
                    ));
                }
                let result = PreMutationRollbackResult {
                    snapshot_ref,
                    dry_run: false,
                    succeeded: true,
                    restored_paths: Vec::new(),
                    detail: "mock pre-mutation snapshot rollback succeeded".to_string(),
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::PreMutationSnapshotRolledBack(Box::new(result)),
                )
                .await;
                Ok(())
            }
            CoreCommand::TestLlmProfile { profile_id } => {
                let cfg = crate::engine::m3::resolve_runtime_llm_config(&self.config());
                let resolved_id = if profile_id.trim().is_empty() {
                    cfg.active_profile()
                        .map(|p| p.id.clone())
                        .unwrap_or_else(|| "mock-openai".to_string())
                } else {
                    profile_id.clone()
                };
                let (protocol, model) = if let Some(prof) = cfg.profile(&resolved_id) {
                    (prof.protocol, prof.model.clone())
                } else if !profile_id.trim().is_empty() && !cfg.profiles.is_empty() {
                    return Err(BroomieError::NotFound(format!(
                        "LLM profile '{resolved_id}' not found"
                    )));
                } else {
                    (LlmProtocol::OpenAiChat, "gpt-4o-mini".to_string())
                };
                let probe = LlmProbeResult {
                    profile_id: resolved_id,
                    ok: true,
                    protocol,
                    model,
                    latency_ms: 42,
                    structured_supported: true,
                    detail: "Mock LLM profile probe succeeded".to_string(),
                };
                RealCoreBackend::emit(&events, CoreEvent::LlmProfileTested(Box::new(probe))).await;
                Ok(())
            }
            CoreCommand::ListLlmModels { profile_id } => {
                let cfg = crate::engine::m3::resolve_runtime_llm_config(&self.config());
                let resolved_id = if profile_id.trim().is_empty() {
                    cfg.active_profile()
                        .map(|p| p.id.clone())
                        .unwrap_or_else(|| "mock-openai".to_string())
                } else {
                    profile_id
                };
                let (provider, default_model) = if let Some(prof) = cfg.profile(&resolved_id) {
                    (prof.protocol.as_str().to_string(), prof.model.clone())
                } else {
                    ("openai_chat".to_string(), "gpt-4o-mini".to_string())
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::LlmModelsListed {
                        profile_id: resolved_id,
                        models: vec![LlmModelDescriptor {
                            id: default_model.clone(),
                            display_name: Some(default_model),
                            provider,
                        }],
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::VerifyAuditChain => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::AuditChainVerified(AuditChainVerificationReport {
                        valid: true,
                        verified_entries: 12,
                        legacy_unhashed_entries: 0,
                        first_broken_id: None,
                        reason: None,
                    }),
                )
                .await;
                Ok(())
            }
            CoreCommand::AuditBackups => {
                let report = BackupHealthReport {
                    audited_at: Utc::now(),
                    providers: Vec::new(),
                    freshest_backup_age_hours: Some(2.5),
                    stale_providers: Vec::new(),
                    stale_locks: Vec::new(),
                    oversized_caches: Vec::new(),
                    readiness_score: 96,
                    pre_clean_warning: None,
                    coverage_audit: Some(mock_backup_coverage_report(&self.paths.home)),
                };
                RealCoreBackend::emit(&events, CoreEvent::BackupsAudited(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::RunBackupDrill(req) => {
                if self.read_only && !req.dry_run {
                    return Err(BroomieError::ReadOnly(
                        "cannot run live backup drill in read-only mode".to_string(),
                    ));
                }
                let report = crate::backup_drill::BackupDrillReport {
                    drill_id: "drill-mock-1".to_string(),
                    tool: req.tool,
                    repo_label: req.repo_or_volume,
                    snapshot_id: req.snapshot_id.or_else(|| Some("latest".to_string())),
                    started_at: Utc::now(),
                    duration_ms: 42,
                    rto_ms: 38,
                    status: if req.dry_run {
                        "dry_run".to_string()
                    } else {
                        "passed".to_string()
                    },
                    decryption_ready: true,
                    decryption_detail: "0 bytes written to source repository; key verified"
                        .to_string(),
                    samples_selected: crate::backup_drill::BackupDrillSampleSelection {
                        large_file: Some("backups/archive.tar.zst".to_string()),
                        dotfile: Some(".zshrc".to_string()),
                        deep_nested_file: Some("src/core/engine/mod.rs".to_string()),
                    },
                    files_verified: 3,
                    blake3_matched: 3,
                    sandbox_cleaned: true,
                    dry_run: req.dry_run,
                    gaps: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::BackupDrillCompleted(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ListBackupDrillRuns { tool_kind, limit } => {
                let mut rows = vec![broomie_storage::BackupDrillRunRecord {
                    drill_id: "drill-mock-1".to_string(),
                    tool_kind: "restic".to_string(),
                    repo_label: "/mnt/backups/restic".to_string(),
                    started_at_ms: Utc::now().timestamp_millis() - 3_600_000,
                    duration_ms: 42,
                    status: "passed".to_string(),
                    files_verified: 3,
                    blake3_matched: 3,
                    decryption_ready: true,
                    rto_ms: 38,
                    gaps_json: "[]".to_string(),
                }];
                if let Some(ref tk) = tool_kind {
                    rows.retain(|r| r.tool_kind == *tk);
                }
                rows.truncate(limit);
                RealCoreBackend::emit(&events, CoreEvent::BackupDrillRunsListed(rows)).await;
                Ok(())
            }
            CoreCommand::AuditBackupCoverage => {
                let report = mock_backup_coverage_report(&self.paths.home);
                RealCoreBackend::emit(&events, CoreEvent::BackupCoverageAudited(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::QuerySmartHistory { device_id, limit } => {
                let now_ms = Utc::now().timestamp_millis();
                let target_dev = device_id.unwrap_or_else(|| "/dev/nvme0n1".to_string());
                let mut samples = vec![
                    broomie_storage::SmartHistorySampleRecord {
                        id: Some(1),
                        device_id: target_dev.clone(),
                        model: "Samsung SSD 990 PRO 2TB".to_string(),
                        serial: "S6Z2NJ0T123456".to_string(),
                        sampled_at_ms: now_ms - 30 * 86_400_000,
                        temp_c: Some(39),
                        wear_pct: Some(4),
                        tbw_bytes: Some(28_000_000_000_000),
                        reallocated_sectors: Some(0),
                        pending_sectors: Some(0),
                        health_grade: "Healthy".to_string(),
                        metrics_json: "{}".to_string(),
                    },
                    broomie_storage::SmartHistorySampleRecord {
                        id: Some(2),
                        device_id: target_dev.clone(),
                        model: "Samsung SSD 990 PRO 2TB".to_string(),
                        serial: "S6Z2NJ0T123456".to_string(),
                        sampled_at_ms: now_ms,
                        temp_c: Some(42),
                        wear_pct: Some(6),
                        tbw_bytes: Some(32_000_000_000_000),
                        reallocated_sectors: Some(0),
                        pending_sectors: Some(0),
                        health_grade: "Healthy".to_string(),
                        metrics_json: "{}".to_string(),
                    },
                ];
                samples.truncate(limit.max(1));
                let velocities = broomie_monitor::compute_smart_degradation_velocity(&samples)
                    .into_iter()
                    .collect();
                let extended = vec![broomie_monitor::SmartExtendedDiagnostics {
                    device_id: target_dev,
                    serial: "S6Z2NJ0T123456".to_string(),
                    nvme_version: Some("2.0".to_string()),
                    smartctl_version: Some("7.5".to_string()),
                    error_log: broomie_monitor::SmartErrorLogSummary {
                        total_errors: 0,
                        recent_entries: Vec::new(),
                    },
                    self_test_log: vec![broomie_monitor::SmartSelfTestRecord {
                        test_type: "Short offline".to_string(),
                        status: "Completed without error".to_string(),
                        passed: Some(true),
                        lifetime_hours: Some(1_240),
                        failing_lba: None,
                    }],
                    usb_bridge: None,
                    report: None,
                }];
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SmartHistoryReady {
                        samples,
                        velocities,
                        extended,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::RunSmartSurfaceScan {
                source_path,
                options: _,
            } => {
                let report = broomie_recovery::SurfaceScanReport {
                    source_label: source_path.display().to_string(),
                    source_bytes: 64 * 1024 * 1024,
                    scanned_bytes: 64 * 1024 * 1024,
                    healthy_bins: 15,
                    moderate_bins: 1,
                    slow_weak_bins: 0,
                    critical_bins: 0,
                    max_latency_ms: 68.4,
                    avg_latency_ms: 14.2,
                    p95_latency_ms: 42.0,
                    thermal_pauses: 0,
                    peak_temp_c: Some(43.0),
                    cancelled: false,
                    read_only_attested: true,
                    bins: vec![
                        broomie_recovery::SurfaceScanBin {
                            bin_index: 0,
                            offset: 0,
                            length: 4 * 1024 * 1024,
                            avg_latency_ms: 11.2,
                            max_latency_ms: 18.0,
                            error_count: 0,
                            bucket: broomie_recovery::SurfaceLatencyBucket::Healthy,
                        },
                        broomie_recovery::SurfaceScanBin {
                            bin_index: 1,
                            offset: 4 * 1024 * 1024,
                            length: 4 * 1024 * 1024,
                            avg_latency_ms: 58.0,
                            max_latency_ms: 68.4,
                            error_count: 0,
                            bucket: broomie_recovery::SurfaceLatencyBucket::Moderate,
                        },
                    ],
                };
                RealCoreBackend::emit(&events, CoreEvent::SmartSurfaceScanReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::AssessAiModelsVramFit => {
                let report = AiModelsVramReport {
                    budget: HostMemoryBudget::from_telemetry(
                        Some(24 * 1024 * 1024 * 1024),
                        Some(64 * 1024 * 1024 * 1024),
                        false,
                    ),
                    assessments: Vec::new(),
                    redundant_groups: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::AiModelsVramAssessed(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::AssessAiModelsVramFitWithOptions {
                options,
                model_path: _,
            } => {
                let report = AiModelsVramReport {
                    budget: HostMemoryBudget::from_telemetry(
                        Some(24 * 1024 * 1024 * 1024),
                        Some(64 * 1024 * 1024 * 1024),
                        false,
                    )
                    .with_options(options),
                    assessments: Vec::new(),
                    redundant_groups: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::AiModelsVramAssessed(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::InspectLiveLocalLlms => {
                let snap = broomie_monitor::LiveLocalLlmSnapshot {
                    captured_at: Utc::now(),
                    models: vec![broomie_monitor::ResidentLlmModel {
                        runtime: broomie_monitor::LocalLlmRuntimeKind::Ollama,
                        model_name: "llama3.1:8b-instruct-q4_K_M".to_string(),
                        model_id: Some("421824199950".to_string()),
                        resident_vram_bytes: Some(5_200_000_000),
                        resident_ram_bytes: Some(0),
                        total_size_bytes: 5_200_000_000,
                        gpu_layer_percent: Some(100),
                        cpu_layer_percent: Some(0),
                        layer_split_label: Some("100% GPU".to_string()),
                        keep_alive_ttl: Some("4 minutes from now".to_string()),
                        keep_alive_remaining_secs: Some(240),
                        idle_duration_secs: Some(60),
                        context_length: Some(8192),
                        pid: None,
                        unload_supported: true,
                    }],
                    total_resident_vram_bytes: 5_200_000_000,
                    total_resident_ram_bytes: 0,
                    idle_models_count: 1,
                    runtimes_probed: vec!["ollama".to_string()],
                    notes: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::LiveLocalLlmsReady(Box::new(snap))).await;
                Ok(())
            }
            CoreCommand::UnloadLocalLlmModel {
                runtime,
                model_name,
                dry_run,
            } => {
                if !dry_run && self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot unload resident LLM models in read-only mode".to_string(),
                    ));
                }
                let sanitized = broomie_monitor::validate_unload_model_name(&model_name)
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                let outcome = broomie_monitor::LlmUnloadOutcome {
                    runtime,
                    model_name: sanitized.clone(),
                    dry_run,
                    unloaded: !dry_run,
                    command_preview: format!(
                        "{} {} {sanitized}",
                        runtime.as_str(),
                        if runtime == broomie_monitor::LocalLlmRuntimeKind::LmStudio {
                            "unload"
                        } else {
                            "stop"
                        }
                    ),
                    detail: if dry_run {
                        "Dry-run mock unload validated".to_string()
                    } else {
                        "Mock model unloaded".to_string()
                    },
                };
                RealCoreBackend::emit(&events, CoreEvent::LocalLlmModelUnloaded(Box::new(outcome)))
                    .await;
                Ok(())
            }
            CoreCommand::DedupeAiModelWeights { clusters, dry_run } => {
                if !dry_run && self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot deduplicate AI model weights in read-only mode".to_string(),
                    ));
                }
                let report = AiModelReflinkDedupeReport {
                    dry_run,
                    clusters_inspected: clusters.as_ref().map_or(1, Vec::len),
                    ..Default::default()
                };
                RealCoreBackend::emit(&events, CoreEvent::AiModelWeightsDeduped(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::EvaluateAgentQuotas => {
                let report = AgentQuotaReport {
                    evaluated_at: Utc::now(),
                    ..Default::default()
                };
                RealCoreBackend::emit(&events, CoreEvent::AgentQuotasEvaluated(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ListAgentIngestSessions { .. } => {
                let report = crate::agent_ingest::AgentIngestReport {
                    sessions: vec![crate::agent_ingest::AgentIngestSessionSummary {
                        session_id: "ingest-claude-mock-1".to_string(),
                        harness_id: "claude".to_string(),
                        source: "otlp_http".to_string(),
                        repo: Some("broomie".to_string()),
                        branch: Some("main".to_string()),
                        cwd: Some("/workspace/broomie".to_string()),
                        model: Some("claude-sonnet-4-5".to_string()),
                        pid: Some(41002),
                        flight_session_id: Some("flight-claude-41002-1700000000".to_string()),
                        started_at_ms: 1_730_000_000_000,
                        ended_at_ms: None,
                        updated_at_ms: 1_730_000_060_000,
                        status: "active".to_string(),
                        total_tokens: 184_500,
                        tokens_in: 170_000,
                        tokens_out: 14_500,
                        estimated_usd: 0.728,
                        span_count: 18,
                        error_span_count: 3,
                        latest_context_tokens: 176_000,
                        context_window_tokens: 200_000,
                        context_saturation_pct: 88.0,
                        compaction_count: 1,
                        context_saturation_level:
                            crate::agent_ingest::ContextSaturationLevel::Critical,
                    }],
                    repo_attribution: vec![crate::agent_ingest::RepoBranchAttribution {
                        repo: "broomie".to_string(),
                        branch: "main".to_string(),
                        session_count: 1,
                        total_tokens: 184_500,
                        estimated_usd: 0.728,
                        harnesses: vec!["claude".to_string()],
                    }],
                    stuck_loop_alerts: vec![crate::agent_ingest::StuckLoopAlert {
                        alert_id: "stuck-loop:ingest-claude-mock-1:cargo test:3".to_string(),
                        session_id: "ingest-claude-mock-1".to_string(),
                        harness_id: "claude".to_string(),
                        repo: Some("broomie".to_string()),
                        branch: Some("main".to_string()),
                        tool_name: "cargo test".to_string(),
                        repeated_failures: 3,
                        tokens_burned: 14_200,
                        usd_burned: 0.085,
                        duration_ms: 42_000,
                        detected_at_ms: 1_730_000_060_000,
                        detail: "claude repeated `cargo test` failure 3x (14200 tokens, $0.0850, 42000ms) · Flight Recorder: flight-claude-41002-1700000000".to_string(),
                        pid: Some(41002),
                        flight_session_id: Some("flight-claude-41002-1700000000".to_string()),
                        recommended_actions: vec![
                            crate::agent_ingest::StuckLoopSafeAction::PauseProcess { pid: 41002 },
                            crate::agent_ingest::StuckLoopSafeAction::RewindFlightRecorder {
                                flight_session_id: "flight-claude-41002-1700000000".to_string(),
                            },
                        ],
                    }],
                    total_tokens: 184_500,
                    total_estimated_usd: 0.728,
                    active_sessions: 1,
                    compacted_sessions: 1,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::AgentIngestSessionsReady(Box::new(report)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ForecastDiskExhaustion { mount, .. } => {
                let target_mount = mount.unwrap_or_else(|| "/".to_string());
                let vol = broomie_monitor::VolumeForecast {
                    mount_point: target_mount.clone(),
                    used_bytes: 250 * 1024 * 1024 * 1024,
                    total_bytes: 500 * 1024 * 1024 * 1024,
                    free_bytes: 250 * 1024 * 1024 * 1024,
                    daily_growth_bytes: 2.0 * 1024.0 * 1024.0 * 1024.0,
                    theil_sen_daily_bytes: 2.0 * 1024.0 * 1024.0 * 1024.0,
                    ewma_daily_bytes: 2.0 * 1024.0 * 1024.0 * 1024.0,
                    days_remaining: Some(125.0),
                    confidence: broomie_monitor::ForecastConfidence::High,
                    sample_count: 14,
                    span_days: 14.0,
                    top_culprits: Vec::new(),
                    buy_days_reclaim_estimate: Some(broomie_monitor::BuyDaysReclaimEstimate {
                        candidate_reclaim_bytes: 20 * 1024 * 1024 * 1024,
                        extra_days_gained: Some(10.0),
                        projected_days_remaining: Some(135.0),
                    }),
                };
                let report = broomie_monitor::DiskForecastReport {
                    generated_at: Utc::now(),
                    volumes: vec![vol],
                    soonest_exhaustion_mount: Some(target_mount),
                    min_days_remaining: Some(125.0),
                };
                RealCoreBackend::emit(&events, CoreEvent::DiskForecastReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::InspectStoragePools => {
                let report = broomie_monitor::PoolHealthReport {
                    generated_at: Utc::now(),
                    pools: Vec::new(),
                    zfs_arc: None,
                    retention_advisories: Vec::new(),
                    notes: vec!["Mock storage pool inspection".to_string()],
                };
                RealCoreBackend::emit(&events, CoreEvent::StoragePoolsInspected(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::InspectNixGcRoots => {
                let report = broomie_cleaners::NixGcRootPinReport {
                    gcroots_dir: PathBuf::from("/nix/var/nix/gcroots/auto"),
                    pins: Vec::new(),
                    total_pinned_store_bytes: 0,
                    dangling_pins: 0,
                };
                RealCoreBackend::emit(&events, CoreEvent::NixGcRootsInspected(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::RunFleetStatus { .. } => {
                let report = broomie_analyzer::FleetStatusReport {
                    generated_at: Utc::now(),
                    total_hosts: 1,
                    reachable_hosts: 1,
                    structured_json_hosts: 1,
                    agentless_fallback_hosts: 0,
                    unreachable_hosts: 0,
                    nodes: vec![broomie_analyzer::FleetNodeStatus {
                        host_id: "nas-box".to_string(),
                        ssh_target: "ops@nas-box.local".to_string(),
                        tags: vec!["storage".to_string(), "zfs".to_string()],
                        reachable: true,
                        transport_mode: broomie_analyzer::FleetTransportMode::StructuredJson,
                        health_score: Some(92),
                        smart_zfs: Some(broomie_analyzer::FleetSmartZfsSummary {
                            smart_healthy_disks: 2,
                            smart_failing_disks: 0,
                            zfs_pools_online: 1,
                            zfs_pools_degraded: 0,
                            btrfs_pools_online: 1,
                            btrfs_pools_degraded: 0,
                            disks: vec![
                                broomie_analyzer::FleetRemoteDiskSummary {
                                    device_id: "/dev/nvme0n1".to_string(),
                                    model: "Samsung 990 PRO 2TB".to_string(),
                                    temp_c: Some(41),
                                    wear_pct: Some(5),
                                    grade: "Healthy".to_string(),
                                },
                                broomie_analyzer::FleetRemoteDiskSummary {
                                    device_id: "/dev/sda".to_string(),
                                    model: "WD Red Pro 8TB".to_string(),
                                    temp_c: Some(36),
                                    wear_pct: None,
                                    grade: "Healthy".to_string(),
                                },
                            ],
                            pools: vec![
                                broomie_analyzer::FleetStoragePoolSummary {
                                    name: "tank".to_string(),
                                    kind: "zfs".to_string(),
                                    state: "ONLINE".to_string(),
                                    capacity_pct: Some(58),
                                    scrub_age_days: Some(6),
                                },
                                broomie_analyzer::FleetStoragePoolSummary {
                                    name: "media-btrfs".to_string(),
                                    kind: "btrfs".to_string(),
                                    state: "OK".to_string(),
                                    capacity_pct: Some(44),
                                    scrub_age_days: Some(11),
                                },
                            ],
                            summary_text: Some("2 disks Healthy · tank ONLINE (58%)".to_string()),
                        }),
                        backup_freshness: Some(broomie_analyzer::FleetBackupFreshnessSummary {
                            last_backup_age_hours: Some(3.0),
                            is_stale: false,
                            provider: Some("restic".to_string()),
                            last_drill: Some(broomie_analyzer::FleetBackupDrillSummary {
                                last_status: "passed".to_string(),
                                rto_ms: Some(48),
                                blake3_matched: 3,
                                decryption_ready: true,
                            }),
                        }),
                        disk_etas: vec![broomie_analyzer::FleetDiskEtaSummary {
                            mount_point: "/mnt/tank".to_string(),
                            used_bytes: 580 * 1024 * 1024 * 1024,
                            total_bytes: 1000 * 1024 * 1024 * 1024,
                            days_remaining: Some(42.0),
                        }],
                        top_containers: vec![
                            broomie_analyzer::FleetContainerStat {
                                name: "postgres-16".to_string(),
                                cpu_percent: 4.2,
                                mem_bytes: 1536 * 1024 * 1024,
                            },
                            broomie_analyzer::FleetContainerStat {
                                name: "ollama-serve".to_string(),
                                cpu_percent: 12.8,
                                mem_bytes: 6144 * 1024 * 1024,
                            },
                        ],
                        gpus: vec![broomie_analyzer::FleetGpuStat {
                            name: "NVIDIA RTX 4070".to_string(),
                            utilization_percent: Some(38.0),
                            vram_used_bytes: Some(5 * 1024 * 1024 * 1024),
                            vram_total_bytes: Some(12 * 1024 * 1024 * 1024),
                            temp_celsius: Some(54.0),
                        }],
                        proposals: Vec::new(),
                        remote_scan: None,
                        error: None,
                        duration_ms: 85,
                    }],
                    proposals: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::FleetStatusReady(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::RunFleetProposals { .. } => {
                let report = broomie_analyzer::FleetProposalsReport {
                    generated_at: Utc::now(),
                    total_hosts: 0,
                    reachable_hosts: 0,
                    proposals: Vec::new(),
                    node_errors: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::FleetProposalsReady(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::ImportFleetTargets { inventory_path, .. } => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot import fleet targets in read-only mode".to_string(),
                    ));
                }
                let report = crate::events::FleetImportReport {
                    inventory_path: inventory_path
                        .unwrap_or_else(|| self.paths.config_dir.join("fleet.toml")),
                    imported_count: 0,
                    total_hosts: 0,
                    hosts: Vec::new(),
                };
                RealCoreBackend::emit(&events, CoreEvent::FleetTargetsImported(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::SyncCommunityRulePack {
                source, dry_run, ..
            } => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot sync community rule pack in read-only mode".to_string(),
                    ));
                }
                let report = crate::events::CommunityRulePackSyncReport {
                    manifest: broomie_cleaners::CommunityRulePackManifest {
                        id: format!("mock.{source}"),
                        name: "Mock Community Pack".to_string(),
                        version: "1.0.0".to_string(),
                        author: "mock".to_string(),
                        license: "GPL-3.0-only".to_string(),
                        rules_count: 0,
                        sha256: String::new(),
                    },
                    installed_path: None,
                    rules_installed: 0,
                    warnings: Vec::new(),
                    dry_run,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::CommunityRulePackSynced(Box::new(report)),
                )
                .await;
                Ok(())
            }
            CoreCommand::ValidatePolicyCode { path, repo_root } => {
                let report = crate::policy_code::validate_policy_file(&path, repo_root.as_deref());
                RealCoreBackend::emit(&events, CoreEvent::PolicyCodeValidated(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::DiffPolicyCode { path, repo_root } => {
                let report = crate::policy_code::diff_policy_against_active(
                    &path,
                    repo_root.as_deref(),
                    &self.config(),
                )?;
                RealCoreBackend::emit(&events, CoreEvent::PolicyCodeDiffed(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::RunCiClean(req) => {
                if !req.dry_run && self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot run live ci-clean in read-only mode".to_string(),
                    ));
                }
                let report = crate::ci_clean::run_ci_clean_with(
                    &req,
                    &[],
                    || 32 * 1024 * 1024 * 1024,
                    |item, _dry| Ok(item.size_bytes),
                )?;
                RealCoreBackend::emit(&events, CoreEvent::CiCleanCompleted(Box::new(report))).await;
                Ok(())
            }
            CoreCommand::InspectPolicyEnvelopes => {
                let now = Utc::now();
                let revoked = self
                    .revoked_envelope_ids
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let pk = self.envelope_keypair.public_key();
                let summaries: Vec<crate::policy_envelope::PolicyEnvelopeSummary> = self
                    .policy_envelopes
                    .read()
                    .map(|g| {
                        g.iter()
                            .map(|env| {
                                crate::policy_envelope::verify_policy_envelope(
                                    env,
                                    Some(&pk),
                                    &revoked,
                                    now,
                                    None,
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let active_autonomous_enabled = summaries
                    .iter()
                    .any(|s| s.status == crate::policy_envelope::PolicyEnvelopeStatus::Active);
                let report = crate::policy_envelope::PolicyEnvelopeListReport {
                    generated_at_utc: now,
                    default_mode: "propose_and_notify".to_string(),
                    active_autonomous_enabled,
                    trusted_pubkey_hex: Some(pk.to_hex()),
                    reclaimed_today_bytes: 0,
                    envelopes: summaries,
                };
                RealCoreBackend::emit(&events, CoreEvent::PolicyEnvelopesListed(Box::new(report)))
                    .await;
                Ok(())
            }
            CoreCommand::SignPolicyEnvelope(draft) => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot sign policy envelope in read-only mode".to_string(),
                    ));
                }
                let envelope_id = crate::policy_envelope::validate_envelope_id(&draft.envelope_id)?;
                if draft.allowed_categories.is_empty() {
                    return Err(BroomieError::Other(
                        "policy envelope must specify at least one allowed category".to_string(),
                    ));
                }
                let mut canonical_categories = Vec::with_capacity(draft.allowed_categories.len());
                for cat in &draft.allowed_categories {
                    let norm = crate::policy_envelope::normalize_allowed_category(cat)?;
                    if !canonical_categories.iter().any(|existing| existing == norm) {
                        canonical_categories.push(norm.to_string());
                    }
                }
                if draft.max_bytes_per_day == 0 {
                    return Err(BroomieError::Other(
                        "policy envelope max_bytes_per_day must be greater than 0".to_string(),
                    ));
                }
                let now = Utc::now();
                let expires_at_utc = draft.expires_at_utc.unwrap_or_else(|| {
                    let days = draft
                        .expires_days
                        .unwrap_or(crate::policy_envelope::DEFAULT_ENVELOPE_EXPIRES_DAYS)
                        .clamp(1, crate::policy_envelope::MAX_ENVELOPE_EXPIRES_DAYS);
                    now + ChronoDuration::days(i64::from(days))
                });
                let signed = crate::policy_envelope::sign_policy_envelope_with_keypair(
                    &self.envelope_keypair,
                    crate::policy_envelope::PolicyEnvelopePayload {
                        version: crate::policy_envelope::POLICY_ENVELOPE_VERSION,
                        envelope_id: envelope_id.clone(),
                        enabled: draft.enabled,
                        risk_ceiling: RiskLevel::Safe,
                        allowed_categories: canonical_categories,
                        max_bytes_per_day: draft.max_bytes_per_day,
                        require_snapshot: draft.require_snapshot,
                        reversible_only: true,
                        created_at_utc: now,
                        expires_at_utc,
                        description: draft.description,
                    },
                )?;
                if let Ok(mut guard) = self.policy_envelopes.write() {
                    guard.retain(|e| e.payload.envelope_id != envelope_id);
                    guard.push(signed.clone());
                }
                RealCoreBackend::emit(&events, CoreEvent::PolicyEnvelopeSigned(Box::new(signed)))
                    .await;
                Ok(())
            }
            CoreCommand::EvaluatePolicyEnvelopeDryRun { envelope_id } => {
                let valid_id = crate::policy_envelope::validate_envelope_id(&envelope_id)?;
                let envelope = self
                    .policy_envelopes
                    .read()
                    .ok()
                    .and_then(|g| {
                        g.iter()
                            .find(|e| e.payload.envelope_id == valid_id)
                            .cloned()
                    })
                    .ok_or_else(|| {
                        BroomieError::NotFound(format!("policy envelope '{valid_id}' not found"))
                    })?;
                let now = Utc::now();
                let revoked = self
                    .revoked_envelope_ids
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let summary = crate::policy_envelope::verify_policy_envelope(
                    &envelope,
                    Some(&self.envelope_keypair.public_key()),
                    &revoked,
                    now,
                    None,
                );
                let mut evals = Vec::with_capacity(self.items.len());
                let mut eligible_count = 0usize;
                let mut running_bytes = 0u64;
                for item in &self.items {
                    let cat_key =
                        crate::policy_envelope::cleaner_category_key(item.category).to_string();
                    let reason =
                        if summary.status != crate::policy_envelope::PolicyEnvelopeStatus::Active {
                            Some(format!("envelope status is {:?}", summary.status))
                        } else if item.risk != RiskLevel::Safe {
                            Some(format!(
                                "Invariant 2: risk {:?} exceeds Safe ceiling",
                                item.risk
                            ))
                        } else if !envelope
                            .payload
                            .allowed_categories
                            .iter()
                            .any(|c| c == &cat_key)
                        {
                            Some(format!(
                                "Invariant 2: category '{cat_key}' not in allowed_categories"
                            ))
                        } else if item.requires_elevation.is_some() {
                            Some("target requires elevation".to_string())
                        } else if running_bytes.saturating_add(item.size_bytes)
                            > envelope.payload.max_bytes_per_day
                        {
                            Some("Invariant 4: daily budget cap exceeded".to_string())
                        } else {
                            running_bytes = running_bytes.saturating_add(item.size_bytes);
                            None
                        };
                    let eligible = reason.is_none();
                    if eligible {
                        eligible_count += 1;
                    }
                    evals.push(crate::policy_envelope::EnvelopeItemEvaluation {
                        item_id: item.id.clone(),
                        cleaner_id: item.cleaner_id.clone(),
                        category: cat_key,
                        path: item.path.clone(),
                        size_bytes: item.size_bytes,
                        risk: item.risk,
                        eligible,
                        applied: false,
                        rejection_reason: reason,
                        snapshot_ref_id: None,
                    });
                }
                let report = crate::policy_envelope::PolicyEnvelopeEvalReport {
                    evaluated_at_utc: now,
                    envelope_id: valid_id,
                    dry_run: true,
                    envelope_status: summary.status,
                    all_invariants_passed: summary.status
                        == crate::policy_envelope::PolicyEnvelopeStatus::Active,
                    invariant_failures: summary.validation_errors,
                    daily_budget_bytes: envelope.payload.max_bytes_per_day,
                    reclaimed_today_before_bytes: 0,
                    reclaimed_this_run_bytes: 0,
                    remaining_budget_bytes: envelope.payload.max_bytes_per_day,
                    candidate_count: evals.len(),
                    eligible_count,
                    applied_count: 0,
                    rejected_count: evals.len().saturating_sub(eligible_count),
                    snapshot_ref_json: None,
                    audit_session_id: None,
                    notification_sent: false,
                    items: evals,
                };
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::PolicyEnvelopeDryRunReady(Box::new(report)),
                )
                .await;
                Ok(())
            }
            CoreCommand::RevokePolicyEnvelope { envelope_id } => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot revoke policy envelope in read-only mode".to_string(),
                    ));
                }
                let valid_id = crate::policy_envelope::validate_envelope_id(&envelope_id)?;
                if let Ok(mut guard) = self.revoked_envelope_ids.write()
                    && !guard.iter().any(|existing| existing == &valid_id)
                {
                    guard.push(valid_id.clone());
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::PolicyEnvelopeRevoked {
                        envelope_id: valid_id,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::InspectProcessDetail { pid } => {
                if pid == 0 {
                    return Err(BroomieError::NotFound(
                        "process PID 0 does not exist".to_string(),
                    ));
                }
                let live = self.process_backend.inspect_process_light(pid)?;
                let mut detail = if let Some(info) = live {
                    broomie_monitor::inspect_process_detail(pid, self.process_backend.as_ref())?
                        .unwrap_or(broomie_monitor::ProcessDetailSnapshot {
                            pid,
                            ppid: info.ppid,
                            name: info.name,
                            cmdline: info.cmd,
                            exe_path: info.exe,
                            cwd: info.cwd,
                            user: None,
                            uptime_secs: info.run_time_secs,
                            cpu_percent: info.cpu_percent,
                            mem_bytes: info.memory_bytes,
                            thread_count: Some(4),
                            open_fd_count: Some(24),
                            disk_read_bytes_per_sec: 0.0,
                            disk_write_bytes_per_sec: 0.0,
                            listening_ports: Vec::new(),
                            remote_endpoints: Vec::new(),
                            enriched_remotes: Vec::new(),
                            is_protected_system_pid: pid <= 1,
                        })
                } else if let Some(entry) = self
                    .fixture_resources()
                    .top_processes
                    .into_iter()
                    .find(|p| p.pid == pid)
                {
                    broomie_monitor::ProcessDetailSnapshot {
                        pid: entry.pid,
                        ppid: entry.ppid,
                        name: entry.name.clone(),
                        cmdline: vec![entry.name],
                        exe_path: Some(PathBuf::from("/usr/bin/mock-proc")),
                        cwd: Some(self.paths.home.clone()),
                        user: None,
                        uptime_secs: 640,
                        cpu_percent: entry.cpu_percent,
                        mem_bytes: entry.mem_bytes,
                        thread_count: Some(8),
                        open_fd_count: Some(42),
                        disk_read_bytes_per_sec: entry.disk_read_bytes_per_sec,
                        disk_write_bytes_per_sec: entry.disk_write_bytes_per_sec,
                        listening_ports: Vec::new(),
                        remote_endpoints: vec!["127.0.0.1:443".to_string()],
                        enriched_remotes: Vec::new(),
                        is_protected_system_pid: pid <= 1,
                    }
                } else {
                    return Err(BroomieError::NotFound(format!(
                        "process PID {pid} not found in mock backend"
                    )));
                };
                if detail.enriched_remotes.is_empty() && !detail.remote_endpoints.is_empty() {
                    let catalog = ServicePortCatalog::embedded().ok();
                    detail.enriched_remotes = detail
                        .remote_endpoints
                        .iter()
                        .map(|ep| {
                            let (h, p) = parse_remote_endpoint_host_port(ep);
                            enrich_remote_endpoint(&h, p, "tcp", catalog.as_ref(), None, None)
                        })
                        .collect();
                }
                RealCoreBackend::emit(&events, CoreEvent::ProcessDetailReady(Box::new(detail)))
                    .await;
                Ok(())
            }
            CoreCommand::QuitProcess { pid, force } => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot quit process in read-only mode".to_string(),
                    ));
                }
                let procs = self.process_backend.list_processes_light()?;
                let (succeeded, proc_name, message) = if let Some(reason) =
                    crate::process_quit::is_protected_system_pid(pid, &procs)
                {
                    let name = procs
                        .iter()
                        .find(|p| p.pid == pid)
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| format!("pid:{pid}"));
                    (false, name, format!("Refused to quit PID {pid}: {reason}"))
                } else if procs.iter().any(|p| p.pid == pid) {
                    crate::process_quit::quit_single_process(
                        self.process_backend.as_ref(),
                        self.process_backend.as_ref(),
                        pid,
                        force,
                        Duration::from_millis(20),
                    )
                    .await?
                } else if let Some(entry) = self
                    .fixture_resources()
                    .top_processes
                    .into_iter()
                    .find(|p| p.pid == pid)
                {
                    (
                        true,
                        entry.name.clone(),
                        if force {
                            format!("Mock forced quit PID {pid} ({})", entry.name)
                        } else {
                            format!("Mock gracefully quit PID {pid} ({})", entry.name)
                        },
                    )
                } else {
                    (
                        false,
                        format!("pid:{pid}"),
                        format!("Mock process PID {pid} not found"),
                    )
                };

                if let Ok(mut logs) = self.audit_logs.write() {
                    logs.push(AuditRecord {
                        id: None,
                        session_id: "mock-monitor-quit".to_string(),
                        timestamp: Utc::now(),
                        cleaner_id: "monitor.quit_process".to_string(),
                        path: format!("pid:{pid} ({proc_name})"),
                        size_bytes: 0,
                        deletion_mode: if force {
                            "ForceKill".to_string()
                        } else {
                            "GracefulTerm".to_string()
                        },
                        risk_level: "Caution".to_string(),
                        outcome: if succeeded {
                            "Succeeded".to_string()
                        } else {
                            "Blocked".to_string()
                        },
                        error_msg: (!succeeded).then(|| message.clone()),
                    });
                }
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::ProcessQuitResult {
                        pid,
                        force,
                        succeeded,
                        message,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::ExportMonitorSnapshot { path, format } => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot export monitor snapshot in read-only mode".to_string(),
                    ));
                }
                let guard = crate::safety::SafetyGuard::new(&self.paths, self.profile.privilege);
                let validated_path = guard.validate_recovery_target(&path)?;
                let resources = self.fixture_resources();
                let health = broomie_monitor::compute_health_score(&resources, 0);
                let bundle = broomie_monitor::MonitorSnapshotExport {
                    exported_at: Utc::now(),
                    health,
                    resources,
                    deep_sensors: None,
                    smart_reports: Vec::new(),
                };
                let formatted = broomie_monitor::format_monitor_snapshot(&bundle, format)?;
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::MonitorSnapshotExported {
                        path: validated_path,
                        format,
                        bytes_written: formatted.len() as u64,
                    },
                )
                .await;
                Ok(())
            }
            CoreCommand::PushOtlpMetricsNow => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot push OTLP metrics in read-only mode".to_string(),
                    ));
                }
                let cfg = self.config.read().map(|c| c.clone()).unwrap_or_default();
                let endpoint = if cfg.otlp.endpoint.trim().is_empty() {
                    String::new()
                } else {
                    broomie_monitor::redact_url_for_display(&cfg.otlp.endpoint)
                };
                let succeeded = cfg.otlp.enabled && !endpoint.is_empty();
                let report = crate::events::OtlpPushReport {
                    succeeded,
                    status_code: succeeded.then_some(200),
                    metrics_sent: if succeeded { 12 } else { 0 },
                    endpoint,
                    message: if succeeded {
                        "HTTP 200 · 12 metrics pushed (mock)".to_string()
                    } else if cfg.otlp.endpoint.trim().is_empty() {
                        "OTLP endpoint is not configured".to_string()
                    } else {
                        "OTLP exporter is disabled (opt-in required in config.toml)".to_string()
                    },
                    pushed_at: Utc::now(),
                };
                RealCoreBackend::emit(&events, CoreEvent::OtlpPushCompleted(report)).await;
                Ok(())
            }
            CoreCommand::TestAlertSinksNow => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot send test notifications to alert sinks in read-only mode"
                            .to_string(),
                    ));
                }
                let cfg = self.config.read().map(|c| c.clone()).unwrap_or_default();
                let tested_at = Utc::now();
                let results = cfg
                    .alert_sinks
                    .iter()
                    .enumerate()
                    .map(|(sink_index, sink)| crate::events::AlertSinkTestStatus {
                        sink_index,
                        sink_kind: sink.kind_name().to_string(),
                        redacted_target: sink.redacted_target(),
                        succeeded: true,
                        status_code: Some(200),
                        message: "HTTP 200 (mock)".to_string(),
                    })
                    .collect();
                RealCoreBackend::emit(&events, CoreEvent::AlertSinksTested { results, tested_at })
                    .await;
                Ok(())
            }
            CoreCommand::SampleSleepBlockers => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::SleepBlockersReady(vec![SleepBlockerEntry {
                        pid: Some(4200),
                        process_name: "backup-daemon".to_string(),
                        assertion_type: "PreventUserIdleSystemSleep".to_string(),
                        reason: "Incremental snapshot backup in progress".to_string(),
                        duration_secs: Some(1_240),
                    }]),
                )
                .await;
                Ok(())
            }
            CoreCommand::SampleSocketInspection => {
                let snap = SocketInspectionSnapshot {
                    connections: vec![
                        SocketConnectionRow {
                            pid: 1200,
                            process_name: "node".to_string(),
                            protocol: "tcp".to_string(),
                            state: "LISTEN".to_string(),
                            local_addr: "127.0.0.1".to_string(),
                            local_port: 3000,
                            remote_addr: None,
                            remote_port: None,
                            service: Some("dev-http".to_string()),
                            country_code: None,
                            asn_org: None,
                        },
                        SocketConnectionRow {
                            pid: 2450,
                            process_name: "curl".to_string(),
                            protocol: "tcp".to_string(),
                            state: "ESTABLISHED".to_string(),
                            local_addr: "192.168.1.42".to_string(),
                            local_port: 54321,
                            remote_addr: Some("1.1.1.1".to_string()),
                            remote_port: Some(443),
                            service: Some("HTTPS".to_string()),
                            country_code: Some("AU".to_string()),
                            asn_org: Some("Cloudflare".to_string()),
                        },
                    ],
                    listening_ports: vec![ListeningPortEntry {
                        port: 3000,
                        protocol: "tcp".to_string(),
                        bind_addr: "127.0.0.1".to_string(),
                        pid: 1200,
                        process_name: "node".to_string(),
                        service: Some("dev-http".to_string()),
                        is_loopback: true,
                    }],
                };
                RealCoreBackend::emit(&events, CoreEvent::SocketInspectionReady(Box::new(snap)))
                    .await;
                Ok(())
            }
            CoreCommand::SampleBootProfileDeltas => {
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::BootProfileDeltasReady(vec![BootServiceDelta {
                        name: "NetworkManager-wait-online.service".to_string(),
                        current_ms: 1_840,
                        previous_ms: 1_420,
                        delta_ms: 420,
                    }]),
                )
                .await;
                Ok(())
            }
            CoreCommand::ExportBootProfileCsv { path } => {
                if self.read_only {
                    return Err(BroomieError::ReadOnly(
                        "cannot export boot profile CSV in read-only mode".to_string(),
                    ));
                }
                let guard = crate::safety::SafetyGuard::new(&self.paths, self.profile.privilege);
                let validated_path = guard.validate_recovery_target(&path)?;
                let report = BootProfileReport {
                    platform: "linux".to_string(),
                    total_boot_ms: 8_420,
                    firmware_ms: Some(2_100),
                    loader_ms: Some(620),
                    kernel_ms: Some(1_450),
                    userspace_ms: Some(4_250),
                    phases: Vec::new(),
                    slowest_services: vec![BootPhaseSpan {
                        name: "NetworkManager-wait-online.service".to_string(),
                        kind: BootPhaseKind::Service,
                        start_ms: 4_500,
                        duration_ms: 1_840,
                        is_critical_path: true,
                        detail: None,
                    }],
                    critical_chain: Vec::new(),
                    notes: Vec::new(),
                };
                let deltas = vec![BootServiceDelta {
                    name: "NetworkManager-wait-online.service".to_string(),
                    current_ms: 1_840,
                    previous_ms: 1_420,
                    delta_ms: 420,
                }];
                let csv = broomie_monitor::format_boot_profile_csv(&report, &deltas);
                RealCoreBackend::emit(
                    &events,
                    CoreEvent::BootProfileCsvExported {
                        path: validated_path,
                        bytes_written: csv.len() as u64,
                    },
                )
                .await;
                Ok(())
            }
            _ => unreachable!("mock slice 8 received unexpected command"),
        }
    }
}

fn mock_backup_coverage_report(home: &Path) -> broomie_monitor::BackupCoverageAuditReport {
    broomie_monitor::BackupCoverageAuditReport {
        audited_at: Utc::now(),
        three_two_one: broomie_monitor::ThreeTwoOneSummary {
            total_copies: 2,
            distinct_media_types: 2,
            offsite_copies: 1,
            has_three_copies: false,
            has_two_media_types: true,
            has_one_offsite: true,
            compliant: false,
        },
        discovered_crown_jewels: 3,
        unprotected_count: 1,
        exclude_rules_checked: 2,
        gaps: vec![broomie_monitor::BackupCoverageGap {
            kind: broomie_monitor::CrownJewelAssetKind::SshKeys,
            asset_path: home.join(".ssh"),
            severity: broomie_monitor::BackupGapSeverity::Critical,
            excluded_by: vec!["restic".to_string()],
            reason: "Critical SSH identity directory is matched by a backup exclude pattern"
                .to_string(),
            remediation: "Remove `.ssh` from exclude patterns or add encrypted offsite key backup"
                .to_string(),
        }],
    }
}

fn mock_network_usage_ledger() -> broomie_monitor::NetworkUsageLedger {
    let now = Utc::now();
    let mut ledger = broomie_monitor::NetworkUsageLedger::new(now - chrono::Duration::days(2));
    ledger.record_sample(
        0,
        0,
        Some(3_600),
        now - chrono::Duration::days(2),
        broomie_monitor::NetworkUsageResetSchedule::Never,
    );
    ledger.record_sample(
        1_250_000_000,
        340_000_000,
        Some(4_200),
        now - chrono::Duration::days(1),
        broomie_monitor::NetworkUsageResetSchedule::Never,
    );
    ledger.record_sample(
        2_400_000_000,
        680_000_000,
        Some(7_200),
        now,
        broomie_monitor::NetworkUsageResetSchedule::Never,
    );
    ledger
}

fn mock_network_context() -> crate::events::NetworkContextSnapshot {
    let now = Utc::now();
    crate::events::NetworkContextSnapshot {
        wifi: vec![WifiConnectionObservation {
            interface: Some("wlan0".to_string()),
            ssid: "BroomieLab-5G".to_string(),
            bssid: Some("00:11:22:33:44:55".to_string()),
            security: Some("WPA3-SAE".to_string()),
            signal_dbm: Some(-52),
            channel: Some(149),
            is_connected: true,
            ..Default::default()
        }],
        lan_neighbors: vec![LanNeighborEntry {
            ip: "192.168.1.1".to_string(),
            mac: "aa:bb:cc:dd:ee:01".to_string(),
            interface: Some("wlan0".to_string()),
            state: Some("REACHABLE".to_string()),
        }],
        interfaces: vec![NetworkInterfaceSummary {
            name: "wlan0".to_string(),
            ipv4: Some("192.168.1.42/24".to_string()),
            ipv6: Some("fe80::1".to_string()),
            gateway: Some("192.168.1.1".to_string()),
            dns_servers: vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()],
            link_speed_mbps: Some(866),
            is_up: true,
            is_wifi: true,
            mac_address: Some("aa:bb:cc:dd:ee:42".to_string()),
            is_virtual: false,
            rx_bytes: 2_400_000_000,
            tx_bytes: 680_000_000,
        }],
        dns_posture: Some(broomie_monitor::audit_dns_posture_from_config(
            Some("nameserver 1.1.1.1\nnameserver 9.9.9.9\n"),
            Some(
                "Global\n  Protocols: +DNSOverTLS\n  Current DNS Server: 1.1.1.1#cloudflare-dns.com\n",
            ),
            None,
            None,
            &[],
        )),
        tailscale_exposures: vec![broomie_monitor::TailscaleServeExposure {
            local_port: 3000,
            exposure: broomie_monitor::ListeningPortExposure::TailscaleServe,
            public_url: Some("https://devbox.tail.ts.net/".to_string()),
        }],
        public_ip: Some("203.0.113.42".to_string()),
        public_ip_updated_at: Some(now),
        latency: Some(broomie_monitor::NetworkLatencySnapshot {
            target: "1.1.1.1:443".to_string(),
            rtt_ms: Some(18.4),
            reachable: true,
            sampled_at: now,
        }),
        sampled_at: now,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_only_mock_refuses_clear_diagnostic_logs_without_mutating() {
        let ro_mock = MockCoreBackend::new().with_read_only(true);
        let initial_count = ro_mock.diagnostics.snapshot().len();
        assert!(initial_count > 0);

        let (tx, _rx) = mpsc::channel(4);
        let err = ro_mock
            .execute(
                CoreCommand::ClearDiagnosticLogs {
                    cleared_after: None,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("read-only MockCoreBackend must refuse ClearDiagnosticLogs");
        assert!(err.to_string().contains("read-only"));
        assert_eq!(ro_mock.diagnostics.snapshot().len(), initial_count);
    }

    #[tokio::test]
    async fn mock_executes_phase3_network_context_otlp_and_alert_sinks() {
        let mock = MockCoreBackend::new().with_read_only(false);
        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        let mut cfg = mock.config();
        cfg.otlp.enabled = true;
        cfg.otlp.endpoint = "https://otel.example.com:4318/v1/metrics?token=secret".to_string();
        cfg.alert_sinks = vec![broomie_monitor::AlertSinkConfig::Gotify {
            server_url: "https://gotify.lan".to_string(),
            app_token: "super-secret".to_string(),
            priority: None,
        }];
        mock.execute(
            CoreCommand::SaveConfig(Box::new(cfg)),
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("SaveConfig");
        let _ = rx.recv().await;

        mock.execute(
            CoreCommand::SampleNetworkContext,
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("SampleNetworkContext");
        let ev = rx.recv().await.expect("network context");
        assert!(matches!(
            ev,
            CoreEvent::NetworkContextReady(ref ctx)
                if !ctx.wifi.is_empty() && !ctx.lan_neighbors.is_empty()
        ));

        mock.execute(CoreCommand::PushOtlpMetricsNow, tx.clone(), cancel.clone())
            .await
            .expect("PushOtlpMetricsNow");
        let ev2 = rx.recv().await.expect("otlp push");
        assert!(matches!(
            ev2,
            CoreEvent::OtlpPushCompleted(ref r)
                if r.succeeded && r.metrics_sent > 0 && !r.endpoint.contains("secret")
        ));

        mock.execute(CoreCommand::TestAlertSinksNow, tx.clone(), cancel.clone())
            .await
            .expect("TestAlertSinksNow");
        let ev3 = rx.recv().await.expect("alert sinks tested");
        assert!(matches!(
            ev3,
            CoreEvent::AlertSinksTested { ref results, .. }
                if results.len() == 1
                    && results[0].succeeded
                    && !results[0].redacted_target.contains("super-secret")
        ));

        mock.execute(CoreCommand::SampleSleepBlockers, tx.clone(), cancel.clone())
            .await
            .expect("SampleSleepBlockers");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::SleepBlockersReady(ref b)) if !b.is_empty()
        ));

        mock.execute(
            CoreCommand::SampleSocketInspection,
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("SampleSocketInspection");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::SocketInspectionReady(ref s))
                if !s.connections.is_empty() && !s.listening_ports.is_empty()
        ));

        mock.execute(
            CoreCommand::SampleBootProfileDeltas,
            tx.clone(),
            cancel.clone(),
        )
        .await
        .expect("SampleBootProfileDeltas");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::BootProfileDeltasReady(ref d)) if !d.is_empty()
        ));

        let safe_csv = std::env::temp_dir().join("broomie-mock-boot-test.csv");
        mock.execute(
            CoreCommand::ExportBootProfileCsv {
                path: safe_csv.clone(),
            },
            tx,
            cancel,
        )
        .await
        .expect("ExportBootProfileCsv");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::BootProfileCsvExported { path, bytes_written })
                if path == safe_csv && bytes_written > 20
        ));
    }

    #[tokio::test]
    async fn mock_network_usage_persists_reset_and_export_does_not_write_fs() {
        let mock = MockCoreBackend::new();
        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        mock.execute(CoreCommand::GetNetworkUsage, tx.clone(), cancel.clone())
            .await
            .expect("initial get");
        let initial = match rx.recv().await.expect("initial ev") {
            CoreEvent::NetworkUsageUpdated(s) => s,
            other => panic!("unexpected: {other:?}"),
        };
        assert!(initial.cumulative_rx_bytes > 0);

        mock.execute(CoreCommand::ResetNetworkUsage, tx.clone(), cancel.clone())
            .await
            .expect("reset");
        let reset = match rx.recv().await.expect("reset ev") {
            CoreEvent::NetworkUsageUpdated(s) => s,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(reset.cumulative_rx_bytes, 0);

        mock.execute(CoreCommand::GetNetworkUsage, tx.clone(), cancel.clone())
            .await
            .expect("post-reset get");
        let after = match rx.recv().await.expect("after ev") {
            CoreEvent::NetworkUsageUpdated(s) => s,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(after.cumulative_rx_bytes, 0);
        assert_eq!(after.cumulative_tx_bytes, 0);

        let dir = tempfile::tempdir().expect("tempdir");
        let fake_out = dir.path().join("must_not_exist.csv");
        mock.execute(
            CoreCommand::ExportNetworkUsageReport {
                path: fake_out.clone(),
                format: broomie_monitor::NetworkUsageExportFormat::Csv,
            },
            tx,
            cancel,
        )
        .await
        .expect("mock export");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::NetworkUsageExported { .. })
        ));
        assert!(
            !fake_out.exists(),
            "MockCoreBackend must not write arbitrary filesystem paths"
        );
    }
}
