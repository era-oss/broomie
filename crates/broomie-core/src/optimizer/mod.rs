use std::path::Path;
use std::time::{Duration, Instant};

use broomie_platform::{ElevationPlan, PlatformProfile, PrivilegeLevel, StandardPaths};
use serde::{Deserialize, Serialize};

mod dns_network;
mod linux;
mod macos;
mod windows;

pub use broomie_cleaners::dev::vm_compact::{
    VmGuestInstance, discover_colima_instances, discover_lima_instances, is_valid_vm_instance_name,
};
pub(crate) use dns_network::verify_sqlite_vacuum_safe_at_apply;
pub use dns_network::{
    evaluate_hardware_health_recommendation, is_vpn_active_from_routes,
    parse_systemd_resolved_active, should_vacuum_sqlite,
};
pub(crate) use linux::btrfs_mount_supports_discard;
pub use linux::{
    BTRFS_RESIZE_SLACK_THRESHOLD_BYTES, BlockDiscardInfo, BtrfsMountInfo, BtrfsUsageMetrics,
    DiscardableMountInfo, LuksDiscardFinding, PaccacheDryRunSummary,
    build_apt_cache_recommendation, build_dnf_cache_recommendation,
    build_flatpak_unused_recommendation, build_fstrim_now_recommendation,
    build_paccache_recommendations, detect_vm_hypervisor_from_strings,
    evaluate_btrfs_health_balance, evaluate_btrfs_metadata_balance, evaluate_btrfs_resize_max,
    evaluate_btrfs_snapshot_advisory, evaluate_btrfs_snapshot_advisory_with_audit,
    has_journald_size_cap, measure_apt_archive_cache, parse_btrfs_mounts_missing_discard,
    parse_btrfs_usage_bytes, parse_btrfs_usage_metadata, parse_desktop_exec_binary,
    parse_discardable_mounts, parse_failed_systemd_units, parse_flatpak_unused_runtimes,
    parse_fstrim_timer_needs_enable, parse_fstrim_verbose_summary, parse_luks_missing_discard,
    parse_paccache_dry_run_output, probe_paccache_dry_run_preview, should_recommend_btrfs_balance,
};
pub use macos::{
    MacosVmFstrimTarget, OversizedMacosDb, build_colima_fstrim_recommendations,
    build_lima_fstrim_recommendations, build_macos_font_cache_reset_recommendation,
    build_macos_launchservices_rebuild_recommendation, build_macos_quicklook_reset_recommendation,
    build_macos_spotlight_reindex_advisory, find_oversized_macos_system_dbs,
    parse_colima_list_json, parse_defaults_bool, parse_lima_list_json, parse_plist_launch_program,
    parse_plutil_lint_failures, parse_spotlight_orphan_bundle_ids,
};
pub use windows::{
    OsWslVhdxCompactRunner, VssShadowStorageInfo, WslVhdxCompactRunner,
    build_crash_dumps_prune_recommendation, build_defender_scan_cache_recommendation,
    build_delivery_optimization_cache_recommendation, build_hibernation_disable_recommendation,
    build_shader_cache_reset_recommendation, build_storage_sense_advisory_recommendation,
    build_update_download_cache_recommendation, build_vm_disk_compaction_recommendation,
    build_vss_shadowstorage_recommendation, build_wer_queue_cleanup_recommendation,
    build_winsxs_cleanup_recommendation, build_wsl_vhdx_recommendation,
    execute_wsl_vhdx_compaction_with_runner, measure_windows_crash_dumps,
    measure_windows_explorer_caches, parse_vss_shadowstorage_output, parse_windows_trim_disabled,
    parse_wslconfig_sparse_vhd, render_diskpart_compact_script, select_wsl_vhdx_compaction_targets,
    upsert_wslconfig_sparse_vhd,
};

use dns_network::{
    HardwareHealthRule, LinuxDnsFlushRule, MacosDnsFlushRule, MacosSqliteVacuumRule,
    WindowsDnsFlushRule,
};
use linux::{
    BtrfsDiscardRule, BtrfsHealthRule, BtrfsMetadataBalanceRule, BtrfsResizeMaxRule,
    BtrfsSnapshotsAdvisoryRule, FstrimNowRule, FstrimTimerRule, JournaldCapRule,
    LinuxBrokenDesktopEntriesRule, LinuxFailedSystemdUnitsRule, LuksDiscardRule, PacmanCacheRule,
    VmDiscardAdvisoryRule,
};
use macos::{
    MacosColimaFstrimRule, MacosCorruptPlistsRule, MacosDsStoreNetworkRule,
    MacosFontCacheResetRule, MacosLaunchAgentsAuditRule, MacosLaunchServicesRebuildRule,
    MacosLimaFstrimRule, MacosQuickLookCacheRule, MacosQuickLookResetRule,
    MacosSpotlightOrphanRulesRule, MacosSpotlightReindexAdvisoryRule, MacosSystemDbsPruneRule,
};
use windows::{
    WindowsCrashDumpsPruneRule, WindowsDefenderScanCacheRule, WindowsDeliveryOptimizationCacheRule,
    WindowsDirectXShaderCacheRule, WindowsErrorReportingQueueRule, WindowsExplorerIconCacheRule,
    WindowsHibernationDisableRule, WindowsStorageSenseAdvisoryRule, WindowsTrimDisabledRule,
    WindowsUpdateDownloadCacheRule, WindowsVssShadowStorageCapRule, WindowsWinSxSCleanupRule,
    WslVhdxCompactRule,
};

pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_OUTPUT_BYTES: usize = 512 * 1024;
pub(super) const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
pub(super) const SIXTY_FOUR_GIB: u64 = 64 * 1024 * 1024 * 1024;
pub(super) const TWO_GIB: u64 = 2 * 1024 * 1024 * 1024;

/// Functional domain of a system optimization recommendation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OptimizationCategory {
    Storage,
    Filesystem,
    Virtualization,
    System,
    Memory,
    Container,
    Developer,
}

/// Urgency / impact severity of an optimization finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OptimizationSeverity {
    Info,
    Warning,
    Critical,
}

/// Risk classification for applying an optimization action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OptimizationRisk {
    Safe,
    Moderate,
    Caution,
}

/// Result status produced when applying an [`OptimizationRecommendation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OptimizationOutcome {
    Applied,
    DryRun,
    Unchanged,
    Skipped,
    Unavailable,
    Attention,
    Failed,
}

/// Mandatory 4-part structured user explanation accompanying every optimization finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationSummary {
    /// What was detected / root cause.
    pub root_cause: String,
    /// Concrete measurements and facts observed on the host.
    pub evidence: Vec<String>,
    /// Why it matters / impact if left unaddressed.
    pub why_it_matters: String,
    /// Concrete result expected after applying the optimization.
    pub expected_outcome: String,
    /// Optional safety or rollback guidance.
    pub rollback_note: Option<String>,
}

/// Execution or advisory action attached to an [`OptimizationRecommendation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OptimizationAction {
    /// Concrete OS command executable ONLY after explicit user consent.
    Command {
        program: String,
        args: Vec<String>,
        requires_elevation: Option<ElevationPlan>,
    },
    /// External hypervisor, bootloader, or manual configuration guidance; NEVER auto-executed.
    Advisory {
        manual_steps: Vec<String>,
        docs_hint: Option<String>,
    },
}

/// Single optimization finding emitted by an [`OptimizationRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationRecommendation {
    pub id: String,
    pub title: String,
    pub category: OptimizationCategory,
    pub severity: OptimizationSeverity,
    pub risk: OptimizationRisk,
    pub summary: OptimizationSummary,
    pub action: OptimizationAction,
    pub reversible: bool,
}

/// Aggregated result of running [`OptimizationRegistry::scan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationReport {
    pub recommendations: Vec<OptimizationRecommendation>,
    pub scanned_rules: usize,
    pub duration_ms: u64,
}

/// Outcome returned when applying a single [`OptimizationRecommendation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationApplyResult {
    pub id: String,
    pub title: String,
    pub outcome: OptimizationOutcome,
    pub detail: String,
    pub dry_run: bool,
}

/// Shared read-only inspection context passed to every [`OptimizationRule`].
pub struct OptimizeContext<'a> {
    pub profile: &'a PlatformProfile,
    pub paths: &'a StandardPaths,
}

/// Extensible plugin trait for OS-aware system optimization checks.
pub trait OptimizationRule: Send + Sync {
    /// Unique stable identifier (e.g. `"opt.storage.fstrim_timer"`).
    fn id(&self) -> &'static str;

    /// Returns `true` when this rule applies to `profile`.
    fn is_supported(&self, profile: &PlatformProfile) -> bool;

    /// Inspects the host in read-only mode and returns any actionable recommendations.
    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation>;
}

/// Registry of built-in and custom [`OptimizationRule`] plugins.
#[derive(Default)]
pub struct OptimizationRegistry {
    rules: Vec<Box<dyn OptimizationRule>>,
}

impl OptimizationRegistry {
    /// Creates an empty [`OptimizationRegistry`].
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Creates an [`OptimizationRegistry`] populated with all built-in cross-platform rules.
    pub fn with_builtins() -> Self {
        let mut reg = Self::new();
        // Hardware health (cross-platform)
        reg.register(Box::new(HardwareHealthRule));
        // Linux storage, filesystem, VM, journald, DNS, systemd & desktop rules
        reg.register(Box::new(FstrimTimerRule));
        reg.register(Box::new(FstrimNowRule));
        reg.register(Box::new(BtrfsDiscardRule));
        reg.register(Box::new(LuksDiscardRule));
        reg.register(Box::new(VmDiscardAdvisoryRule));
        reg.register(Box::new(BtrfsHealthRule));
        reg.register(Box::new(BtrfsMetadataBalanceRule));
        reg.register(Box::new(BtrfsResizeMaxRule));
        reg.register(Box::new(BtrfsSnapshotsAdvisoryRule));
        reg.register(Box::new(PacmanCacheRule));
        reg.register(Box::new(JournaldCapRule));
        reg.register(Box::new(LinuxDnsFlushRule));
        reg.register(Box::new(LinuxFailedSystemdUnitsRule));
        reg.register(Box::new(LinuxBrokenDesktopEntriesRule));
        // macOS safe rules
        reg.register(Box::new(MacosDsStoreNetworkRule));
        reg.register(Box::new(MacosQuickLookCacheRule));
        reg.register(Box::new(MacosLaunchAgentsAuditRule));
        reg.register(Box::new(MacosDnsFlushRule));
        reg.register(Box::new(MacosCorruptPlistsRule));
        reg.register(Box::new(MacosSqliteVacuumRule));
        reg.register(Box::new(MacosSpotlightOrphanRulesRule));
        reg.register(Box::new(MacosSystemDbsPruneRule));
        reg.register(Box::new(MacosLaunchServicesRebuildRule));
        reg.register(Box::new(MacosQuickLookResetRule));
        reg.register(Box::new(MacosFontCacheResetRule));
        reg.register(Box::new(MacosSpotlightReindexAdvisoryRule));
        reg.register(Box::new(MacosColimaFstrimRule));
        reg.register(Box::new(MacosLimaFstrimRule));
        // Windows / macOS VM disk compaction & Windows safe rules
        reg.register(Box::new(WindowsTrimDisabledRule));
        reg.register(Box::new(WindowsDnsFlushRule));
        reg.register(Box::new(WindowsExplorerIconCacheRule));
        reg.register(Box::new(WindowsWinSxSCleanupRule));
        reg.register(Box::new(WindowsVssShadowStorageCapRule));
        reg.register(Box::new(WindowsHibernationDisableRule));
        reg.register(Box::new(WindowsDeliveryOptimizationCacheRule));
        reg.register(Box::new(WindowsCrashDumpsPruneRule));
        reg.register(Box::new(WindowsErrorReportingQueueRule));
        reg.register(Box::new(WindowsDirectXShaderCacheRule));
        reg.register(Box::new(WindowsUpdateDownloadCacheRule));
        reg.register(Box::new(WindowsStorageSenseAdvisoryRule));
        reg.register(Box::new(WindowsDefenderScanCacheRule));
        reg.register(Box::new(WslVhdxCompactRule));
        reg
    }

    /// Registers a custom [`OptimizationRule`].
    pub fn register(&mut self, rule: Box<dyn OptimizationRule>) {
        self.rules.push(rule);
    }

    /// Returns all registered rules regardless of host support.
    pub fn rules(&self) -> &[Box<dyn OptimizationRule>] {
        &self.rules
    }

    /// Scans all supported rules against `ctx` and returns an [`OptimizationReport`].
    pub fn scan(&self, ctx: &OptimizeContext<'_>) -> OptimizationReport {
        let started = Instant::now();
        let supported_rules: Vec<&dyn OptimizationRule> = self
            .rules
            .iter()
            .filter(|rule| rule.is_supported(ctx.profile))
            .map(Box::as_ref)
            .collect();
        let scanned_rules = supported_rules.len();

        let mut recommendations = if supported_rules.len() <= 1 {
            supported_rules
                .into_iter()
                .flat_map(|rule| rule.inspect(ctx))
                .collect()
        } else {
            std::thread::scope(|scope| {
                let handles: Vec<_> = supported_rules
                    .into_iter()
                    .map(|rule| scope.spawn(move || rule.inspect(ctx)))
                    .collect();
                let mut all = Vec::new();
                for handle in handles {
                    match handle.join() {
                        Ok(recs) => all.extend(recs),
                        Err(_) => {
                            tracing::warn!("optimization rule inspection thread panicked");
                        }
                    }
                }
                all
            })
        };

        recommendations.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));

        OptimizationReport {
            recommendations,
            scanned_rules,
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }
}

pub(super) fn elevation_if_user(
    profile: &PlatformProfile,
    program: &str,
    args: &[&str],
    description: &str,
) -> Option<ElevationPlan> {
    if profile.privilege == PrivilegeLevel::User {
        ElevationPlan::for_command(profile, program, args, description)
    } else {
        None
    }
}

pub(crate) fn has_in_path(bin_name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            return true;
        }
        #[cfg(windows)]
        for ext in [".exe", ".cmd", ".bat"] {
            if dir.join(format!("{bin_name}{ext}")).is_file() {
                return true;
            }
        }
    }
    false
}

pub(crate) fn probe_command_output(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<(bool, String, String)> {
    let out = broomie_platform::run_command_bounded(
        program,
        args,
        &[("LC_ALL", "C")],
        timeout,
        MAX_PROBE_OUTPUT_BYTES,
    )
    .ok()?;
    Some((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

pub(super) fn dir_size_bounded(root: &Path, max_depth: usize) -> u64 {
    if !root.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if depth < max_depth {
                    stack.push((path, depth + 1));
                }
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub(super) fn format_mib(bytes: u64) -> String {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    format!("{mib:.1} MiB")
}

pub(super) fn format_gib(bytes: u64) -> String {
    let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    format!("{gib:.1} GiB")
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use broomie_cleaners::dev::vm_compact::{VmDiskImage, VmDiskKind};
    use broomie_monitor::{BatteryHealth, DiskSmartHealth, HardwareHealthSnapshot};
    use broomie_platform::{MockProcessBackend, ProcessInfo, ProcessStatus};
    use tempfile::TempDir;

    use super::*;
    use crate::safety::SafetyGuard;
    use linux::{BlockDiscardInfo, backing_device_supports_discard, evaluate_vm_discard_advisory};

    #[test]
    fn hardware_health_rule_fires_on_smart_wear_temp_failure_or_battery_degradation() {
        let healthy = HardwareHealthSnapshot {
            battery: Some(BatteryHealth {
                present: true,
                percent: Some(90.0),
                charging: false,
                cycle_count: Some(120),
                max_capacity_percent: Some(94.0),
                detail: "90%".to_string(),
                ..Default::default()
            }),
            smart_disks: vec![DiskSmartHealth {
                device: "/dev/nvme0".to_string(),
                model: Some("Samsung 990 PRO".to_string()),
                wear_percent_used: Some(5),
                temperature_celsius: Some(42.0),
                power_on_hours: Some(500),
                data_units_written_tb: Some(12.0),
                healthy: Some(true),
                detail: "healthy".to_string(),
            }],
            bluetooth_batteries: Vec::new(),
        };
        assert!(evaluate_hardware_health_recommendation(&healthy).is_none());

        let worn_and_hot = HardwareHealthSnapshot {
            battery: Some(BatteryHealth {
                present: true,
                percent: Some(50.0),
                charging: true,
                cycle_count: Some(850),
                max_capacity_percent: Some(74.5),
                detail: "degraded".to_string(),
                ..Default::default()
            }),
            smart_disks: vec![DiskSmartHealth {
                device: "/dev/nvme0".to_string(),
                model: Some("WD Black".to_string()),
                wear_percent_used: Some(85),
                temperature_celsius: Some(74.0),
                power_on_hours: Some(9000),
                data_units_written_tb: Some(400.0),
                healthy: Some(false),
                detail: "failing".to_string(),
            }],
            bluetooth_batteries: Vec::new(),
        };
        let rec = evaluate_hardware_health_recommendation(&worn_and_hot)
            .expect("should recommend hardware inspection");
        assert_eq!(rec.id, "opt.hardware.health");
        assert_eq!(rec.severity, OptimizationSeverity::Critical);
        assert!(matches!(rec.action, OptimizationAction::Advisory { .. }));
        let ev = rec.summary.evidence.join("\n");
        assert!(ev.contains("FAILED"));
        assert!(ev.contains("85%"));
        assert!(ev.contains("74.0"));
        assert!(ev.contains("74.5%"));
        assert!(ev.contains("850 cycles"));
    }

    #[test]
    fn btrfs_snapshots_advisory_rule_fires_advisory_only_when_root_btrfs_and_snapshots_exist() {
        assert!(evaluate_btrfs_snapshot_advisory(false, true, Some(10)).is_none());
        assert!(evaluate_btrfs_snapshot_advisory(true, false, None).is_none());

        let rec = evaluate_btrfs_snapshot_advisory(true, true, Some(14))
            .expect("should emit btrfs snapshots advisory");
        assert_eq!(rec.id, "opt.storage.btrfs_snapshots");
        assert_eq!(rec.severity, OptimizationSeverity::Warning);
        match &rec.action {
            OptimizationAction::Advisory { manual_steps, .. } => {
                let joined = manual_steps.join("\n");
                assert!(joined.contains("sudo snapper -c root list"));
                assert!(joined.contains("sudo btrfs subvolume list /"));
                assert!(joined.contains("sudo btrfs filesystem usage -h /"));
            }
            other => panic!("expected Advisory action, got {other:?}"),
        }
    }

    #[test]
    fn vm_discard_advisory_fires_when_all_non_optical_disks_have_zero_discard_and_ignores_sr() {
        let optical_only = vec![BlockDiscardInfo {
            name: "sr0".to_string(),
            discard_max_bytes: 0,
        }];
        assert!(evaluate_vm_discard_advisory("QEMU/KVM", &optical_only).is_none());

        let all_zero = vec![
            BlockDiscardInfo {
                name: "sda".to_string(),
                discard_max_bytes: 0,
            },
            BlockDiscardInfo {
                name: "sr0".to_string(),
                discard_max_bytes: 0,
            },
        ];
        let rec = evaluate_vm_discard_advisory("Proxmox / QEMU-KVM", &all_zero)
            .expect("must warn even when ALL disks have discard_max_bytes == 0");
        assert_eq!(rec.severity, OptimizationSeverity::Critical);
        assert!(rec.summary.root_cause.contains("discard_max_bytes = 0"));
        assert!(!rec.summary.evidence.join("\n").contains("sr0"));
    }

    #[test]
    fn btrfs_discard_backing_device_check_blocks_non_discard_devices() {
        let block_devs = vec![
            BlockDiscardInfo {
                name: "sda".to_string(),
                discard_max_bytes: 0,
            },
            BlockDiscardInfo {
                name: "nvme0n1".to_string(),
                discard_max_bytes: 4_194_304,
            },
        ];
        assert!(!backing_device_supports_discard("/dev/sda1", &block_devs));
        assert!(backing_device_supports_discard(
            "/dev/nvme0n1p2",
            &block_devs
        ));
        assert!(backing_device_supports_discard("/dev/sda1", &[]));
    }

    #[test]
    fn vm_disk_compaction_compares_physical_vs_apparent_and_handles_docker_raw() {
        let sparse_but_small = VmDiskImage {
            id: "dev.vm_compact:1".to_string(),
            kind: VmDiskKind::Wsl2Vhdx,
            label: "WSL2 Virtual Disk (Ubuntu)".to_string(),
            path: PathBuf::from(r"C:\wsl\ext4.vhdx"),
            apparent_bytes: 64 * 1024 * 1024 * 1024,
            physical_bytes: 2 * 1024 * 1024 * 1024,
            sparse_vhd_enabled: Some(true),
        };
        assert!(build_vm_disk_compaction_recommendation(&[sparse_but_small]).is_none());

        let docker_raw = VmDiskImage {
            id: "dev.vm_compact:2".to_string(),
            kind: VmDiskKind::DockerDesktopRaw,
            label: "Docker Desktop macOS Disk (Docker.raw)".to_string(),
            path: PathBuf::from(
                "/Users/alice/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw",
            ),
            apparent_bytes: 64 * 1024 * 1024 * 1024,
            physical_bytes: 28 * 1024 * 1024 * 1024,
            sparse_vhd_enabled: None,
        };
        let rec = build_vm_disk_compaction_recommendation(&[docker_raw])
            .expect("physical >= 10 GiB Docker.raw should trigger recommendation");
        let ev = rec.summary.evidence.join("\n");
        assert!(ev.contains("physical: 28.0 GiB"));
        assert!(ev.contains("apparent: 64.0 GiB"));
        assert!(ev.contains("Docker.raw"));
    }

    #[test]
    fn sqlite_vacuum_apply_recheck_blocks_running_app_and_active_wal() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let db_path = home.join("Library/Safari/History.db");
        std::fs::create_dir_all(db_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&db_path, b"SQLite format 3\0").expect("write db");

        let paths = StandardPaths::for_home(home);
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        // 1. Running Safari blocks apply
        let safari_running = MockProcessBackend::new(
            vec![ProcessInfo {
                pid: 555,
                ppid: Some(1),
                pgid: Some(555),
                name: "Safari".to_string(),
                cmd: vec!["Safari".to_string()],
                exe: None,
                cwd: None,
                status: ProcessStatus::Running,
                cpu_percent: 1.0,
                memory_bytes: 1024,
                written_bytes: 0,
                start_time_secs: 1,
                run_time_secs: 10,
                listening_ports: Vec::new(),
            }],
            9999,
        );
        let err_proc = verify_sqlite_vacuum_safe_at_apply(&db_path, &safari_running, &guard)
            .expect_err("running Safari must block VACUUM at apply time");
        assert!(err_proc.contains("Safari"));

        // 2. Active recent -wal blocks apply even when app is idle
        let idle = MockProcessBackend::default();
        let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
        std::fs::write(&wal_path, vec![1u8; 64]).expect("write active wal");
        let err_wal = verify_sqlite_vacuum_safe_at_apply(&db_path, &idle, &guard)
            .expect_err("active WAL must block VACUUM at apply time");
        assert!(err_wal.contains("WAL"));

        // 3. Removing active WAL allows apply
        std::fs::remove_file(&wal_path).expect("remove wal");
        verify_sqlite_vacuum_safe_at_apply(&db_path, &idle, &guard)
            .expect("idle app with no active WAL passes apply-time check");
    }
}
