use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    DdrescueOptions, DdrescuePhase, DdrescueProgress, DestinationCheck, DriveEntry,
    EmergencyEvacuationItem, EmergencyEvacuationPlan, EmergencyEvacuationPriority,
    EmergencyEvacuationSummary, EncryptedContainerKind, EncryptionStatus, NsrlFilterReport,
    PartitionScheme, UnlockVolumeInfo,
};
use broomie_core::{CoreBackend, CoreEvent, DatasetPackKind, Language, MockCoreBackend};
use broomie_gui::state::{
    GuiHub, GuiSection, GuiState, GuiToastLevel, MonitorSubView, RecoverySubTab, SettingsTab,
    build_emergency_evacuation_confirm_modal, build_snapper_rollback_confirm_modal,
};
use broomie_gui::{GuiAdapter, GuiConfirmAction};

fn sample_evacuation_plan(dest_dir: PathBuf) -> EmergencyEvacuationPlan {
    EmergencyEvacuationPlan {
        device_id: "/dev/nvme0n1".to_string(),
        source_mount: PathBuf::from("/mnt/failing"),
        dest_dir: Some(dest_dir),
        destination_check: Some(DestinationCheck::Separate),
        items: vec![EmergencyEvacuationItem {
            priority: EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
            source_path: PathBuf::from("/mnt/failing/.ssh/id_ed25519"),
            rel_dest_path: PathBuf::from(".ssh/id_ed25519"),
            size_bytes: 1024,
            reason: "Critical cryptographic key".to_string(),
            selected: true,
        }],
        total_bytes: 1024,
        critical_count: 1,
        documents_count: 0,
        warnings: Vec::new(),
    }
}

#[test]
fn v14_ia_invariants_preserved() {
    assert_eq!(GuiSection::ALL.len(), 12);
    assert_eq!(GuiHub::ALL.len(), 6);
    assert!(GuiHub::ALL.contains(&GuiHub::Clean));
    assert!(GuiHub::ALL.contains(&GuiHub::Recovery));
    assert_ne!(GuiHub::Clean, GuiHub::Recovery);
    assert_eq!(RecoverySubTab::ALL.len(), 6);
    assert_eq!(SettingsTab::ALL.len(), 8);
    assert_eq!(MonitorSubView::ALL.len(), 4);
}

#[test]
fn v14_ddrescue_options_stage_a_and_thermal_pause() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    assert_eq!(
        state.recovery.ddrescue_options(),
        DdrescueOptions::default()
    );

    state.recovery.ddrescue_domain_mapfile_enabled = true;
    state.recovery.ddrescue_domain_mapfile_path = Some(PathBuf::from("/tmp/domain.map"));
    state.recovery.ddrescue_use_allocated_domain_from_fs = true;
    state.recovery.ddrescue_fill_mode_marker = "BAD_BLK".to_string();
    state.recovery.ddrescue_thermal_pause_celsius = Some(55);
    state.recovery.ddrescue_thermal_resume_celsius = Some(46);

    let opts = state.recovery.ddrescue_options();
    assert_eq!(
        opts.domain_mapfile_path,
        Some(PathBuf::from("/tmp/domain.map"))
    );
    assert!(opts.use_allocated_domain_from_fs);
    assert_eq!(opts.fill_mode_marker.as_deref(), Some("BAD_BLK"));
    assert_eq!(opts.thermal_pause_celsius, Some(55));
    assert_eq!(opts.thermal_resume_celsius, Some(46));

    state.apply_event(CoreEvent::DdrescueProgress(DdrescueProgress {
        phase: DdrescuePhase::Copy,
        pass: 1,
        bytes_rescued: 2048,
        bytes_non_tried: 1024,
        bytes_non_trimmed: 0,
        bytes_non_scraped: 0,
        bytes_bad: 512,
        total_bytes: 3584,
        current_offset: 2048,
        temperature_c: Some(58),
        thermal_paused: true,
    }));
    assert!(
        state
            .recovery
            .ddrescue_progress
            .as_ref()
            .is_some_and(|p| p.thermal_paused)
    );
    assert!(state.status_message.contains("58"));
}

#[test]
fn v14_smart_failure_transition_alert_auto_surfaces_evacuation_and_confirm_gates() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    assert!(!state.recovery.evacuation_wizard_open);
    state.apply_event(CoreEvent::SmartFailureTransitionAlert {
        device_id: "/dev/nvme0n1".to_string(),
        previous_grade: SmartHealthGrade::Warning,
        new_grade: SmartHealthGrade::Failing,
        reasons: vec!["Reallocated sectors increased".to_string()],
    });

    assert!(state.recovery.evacuation_wizard_open);
    assert!(state.recovery.smart_transition_alert.is_some());
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Error && t.message.contains("/dev/nvme0n1"))
    );

    let plan = sample_evacuation_plan(PathBuf::from("/mnt/backup"));
    state.apply_event(CoreEvent::EmergencyEvacuationPlanReady(Box::new(
        plan.clone(),
    )));
    assert!(state.recovery.evacuation_plan.is_some());

    let modal = build_emergency_evacuation_confirm_modal(
        Language::En,
        plan,
        PathBuf::from("/mnt/backup"),
        false,
        false,
        false,
    );
    assert!(modal.is_danger);
    assert!(modal.requires_checkbox);
    assert!(matches!(
        modal.action,
        GuiConfirmAction::ExecuteEmergencyEvacuation { dry_run: false, .. }
    ));

    state.apply_event(CoreEvent::EmergencyEvacuationCompleted(Box::new(
        EmergencyEvacuationSummary {
            device_id: "/dev/nvme0n1".to_string(),
            source_mount: PathBuf::from("/mnt/failing"),
            dest_dir: PathBuf::from("/mnt/backup"),
            dry_run: false,
            files_copied: 1,
            files_skipped: 0,
            files_failed: 0,
            bytes_copied: 1024,
            errors: Vec::new(),
            domain_image_summary: None,
        },
    )));
    assert_eq!(
        state
            .recovery
            .evacuation_summary
            .as_ref()
            .map(|s| s.files_copied),
        Some(1)
    );
}

#[test]
fn v14_in_ram_unlock_session_lifecycle_and_secret_clearing() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.recovery.unlock_passphrase_draft = "super-secret-passphrase".to_string();

    state.apply_event(CoreEvent::EncryptedVolumeUnlocked {
        session_id: "unlock-ram-1".to_string(),
        info: Box::new(UnlockVolumeInfo {
            session_id: Some("unlock-ram-1".to_string()),
            container_kind: EncryptedContainerKind::Luks2,
            cipher: "aes-xts-plain64".to_string(),
            key_bits: 512,
            sector_size: 512,
            volume_size_bytes: 1024 * 1024 * 1024,
            volume_uuid: Some("1111-2222".to_string()),
            label: Some("vault".to_string()),
            read_only: true,
            warnings: Vec::new(),
        }),
    });

    assert_eq!(
        state.recovery.active_unlocked_session_id.as_deref(),
        Some("unlock-ram-1")
    );
    assert!(state.recovery.unlocked_volume_info.is_some());
    assert!(state.recovery.unlock_passphrase_draft.is_empty());

    state.apply_event(CoreEvent::UnlockedVolumeClosed {
        session_id: "unlock-ram-1".to_string(),
    });
    assert!(state.recovery.active_unlocked_session_id.is_none());
    assert!(state.recovery.unlocked_volume_info.is_none());
}

#[test]
fn v14_gate2_deep_scan_unlock_guard_and_nsrl_event() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.recovery.drives = vec![DriveEntry {
        id: "luks0".to_string(),
        name: "Vault".to_string(),
        device_path: PathBuf::from("/dev/loop99"),
        mount_points: Vec::new(),
        total_bytes: 1024 * 1024 * 1024,
        sector_size: 512,
        filesystem: Some("crypto_LUKS".to_string()),
        removable: false,
        is_ssd: Some(true),
        is_system_volume: false,
        encryption: EncryptionStatus::Luks { version: 2 },
        scheme: PartitionScheme::Gpt,
    }];
    state.recovery.selected_source_path = Some(PathBuf::from("/dev/loop99"));

    assert!(state.recovery.is_source_locked_encrypted());
    assert!(state.recovery.blocks_deep_scan_until_unlocked());

    state.apply_event(CoreEvent::EncryptedVolumeUnlocked {
        session_id: "unlock-ram-1".to_string(),
        info: Box::new(UnlockVolumeInfo {
            session_id: Some("unlock-ram-1".to_string()),
            container_kind: EncryptedContainerKind::Luks2,
            cipher: "aes-xts-plain64".to_string(),
            key_bits: 512,
            sector_size: 512,
            volume_size_bytes: 1024 * 1024 * 1024,
            volume_uuid: None,
            label: None,
            read_only: true,
            warnings: Vec::new(),
        }),
    });
    assert!(state.recovery.is_source_locked_encrypted());
    assert!(!state.recovery.blocks_deep_scan_until_unlocked());

    state.apply_event(CoreEvent::NsrlKnownGoodFiltered(Box::new(
        NsrlFilterReport {
            total_candidates: 150,
            skipped_known_good: 64,
            retained_candidates: 86,
            bytes_hashed: 20_000_000,
            skipped_oversize: 0,
        },
    )));
    assert_eq!(
        state
            .recovery
            .nsrl_filter_report
            .as_ref()
            .map(|r| r.skipped_known_good),
        Some(64)
    );
    assert!(state.status_message.contains("64"));
}

#[test]
fn v14_snapper_rollback_confirm_modal_gate() {
    let modal = build_snapper_rollback_confirm_modal(Language::En, "root".to_string(), 42, false);
    assert!(modal.is_danger);
    assert!(modal.requires_checkbox);
    assert!(!modal.danger_acknowledged);
    assert!(matches!(
        modal.action,
        GuiConfirmAction::RollbackSnapperSnapshot {
            ref config_name,
            snapshot_id: 42,
            dry_run: false,
        } if config_name == "root"
    ));
}

#[tokio::test]
async fn v14_mock_backend_adapter_dispatches_stage_abc_and_homelab_events() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .dispatch_command(
            &mut state,
            broomie_core::CoreCommand::ReloadExternalCarvingRules { user_path: None },
        )
        .await
        .expect("reload carving rules");

    adapter
        .dispatch_command(
            &mut state,
            broomie_core::CoreCommand::RenderPrometheusMetrics,
        )
        .await
        .expect("prometheus metrics");
    assert!(state.prometheus_metrics_text.is_some());

    adapter
        .dispatch_command(&mut state, broomie_core::CoreCommand::ListDatasetStatuses)
        .await
        .expect("dataset statuses");
    assert!(
        state
            .dataset_statuses
            .iter()
            .any(|d| d.kind == DatasetPackKind::NsrlBloomFilter)
    );
}

#[test]
fn v14_no_inline_language_branches_in_v14_views() {
    let files = [
        include_str!("../src/views/recovery/snapshots.rs"),
        include_str!("../src/views/recovery/drive_imaging.rs"),
        include_str!("../src/views/recovery/deep_scan.rs"),
        include_str!("../src/views/disk/mod.rs"),
        include_str!("../src/views/disk/space_lens.rs"),
        include_str!("../src/views/disk/large_old.rs"),
        include_str!("../src/views/disk/duplicates.rs"),
        include_str!("../src/views/disk/basket.rs"),
        include_str!("../src/views/disk/insights.rs"),
        include_str!("../src/state/modals.rs"),
        include_str!("../src/app/tray_overlay.rs"),
    ];
    for src in files {
        assert!(
            !src.contains("Language::En =>") && !src.contains("Language::Vi =>"),
            "v14 source must use broomie-i18n tr/tr_fmt, never inline Language::En/Vi branches"
        );
    }
}

#[cfg(feature = "rune-ui")]
mod rune_ui_tests {
    use super::*;
    use broomie_core::analyzer::{
        DiskTreeNode, DiskTreeScanExtras, RemoteSshScanReport, RemoteSshTarget,
    };
    use broomie_core::monitor::{
        BluetoothBatteryDevice, EcmpFlowPath, EcmpHopSummary, EcmpTracerouteReport,
        EnergyImpactTier, HardwareHealthSnapshot, ProcessEnergyImpact, ResourceSnapshot,
        SmartAttributeStory, SmartStoryReport, SsdTrimAndBenchmarkReport, TopProcessEntry,
    };
    use broomie_core::recovery::{
        AcrStitchReport, FileCorruptionReport, FillModeReport, KeywordSearchHit,
        KeywordSearchReport, MacbEventKind, MacbTimelineCluster, MacbTimelineEntry,
        MacbTimelineReport, MdatStrategy, Mp4RepairReport, NsrlFilterReport, SnapperChangeKind,
        SnapperDiffEntry, SnapperDiffReport, SnapperRollbackResult, VirtualRaidInspection,
        VirtualRaidLayout, VirtualRaidLevel,
    };
    use broomie_gui::app::tray_overlay::{TrayPopoverState, view_tray_popover};
    use broomie_gui::{GuiHost, new_headless_runtime, view_gui};
    use chrono::Utc;
    use rune::{Env, Runtime};

    fn rich_v14_state(lang: Language) -> GuiState {
        let backend = MockCoreBackend::new();
        let mut state = GuiState::new(backend.profile(), backend.config());
        state.config.lang = lang;
        state.settings_draft.lang = lang;
        state.ui_mode = broomie_gui::GuiUiMode::Power;
        state.recovery.selected_source_path = Some(PathBuf::from("/dev/nvme0n1"));
        state.recovery.active_session_id = Some("sess-v14".to_string());
        state.recovery.image_dest_path = Some(PathBuf::from("/mnt/backup/disk.img"));
        state.recovery.external_carving_rule_count = 14;
        state.recovery.nsrl_filter_report = Some(Box::new(NsrlFilterReport {
            total_candidates: 200,
            skipped_known_good: 85,
            retained_candidates: 115,
            bytes_hashed: 50_000_000,
            skipped_oversize: 0,
        }));
        state.recovery.ddrescue_progress = Some(DdrescueProgress {
            phase: DdrescuePhase::Copy,
            pass: 1,
            bytes_rescued: 1024,
            bytes_non_tried: 512,
            bytes_non_trimmed: 0,
            bytes_non_scraped: 0,
            bytes_bad: 64,
            total_bytes: 1600,
            current_offset: 1024,
            temperature_c: Some(57),
            thermal_paused: true,
        });
        state.recovery.last_domain_mapfile_report = Some(Box::new((
            PathBuf::from("/mnt/backup/domain.map"),
            12,
            512_000,
            1_000_000,
        )));
        state.recovery.last_fill_mode_report = Some(Box::new(FillModeReport {
            image_path: PathBuf::from("/mnt/backup/disk.img"),
            bad_ranges_filled: 3,
            bytes_filled: 1536,
            marker: b"BAD_SECTOR".to_vec(),
        }));
        state.recovery.bad_sector_impact_reports = vec![FileCorruptionReport {
            candidate_id: 1,
            label: "important.docx".to_string(),
            virtual_path: Some("/Docs/important.docx".to_string()),
            total_bytes: 4096,
            corrupted_bytes: 512,
            corrupted_percent: 12.5,
            affected_ranges: Vec::new(),
        }];
        state.recovery.smart_transition_alert = Some(Box::new((
            "/dev/nvme0n1".to_string(),
            SmartHealthGrade::Warning,
            SmartHealthGrade::Failing,
            vec!["Critical wear".to_string()],
        )));
        state.recovery.evacuation_wizard_open = true;
        state.recovery.evacuation_dest_dir = Some(PathBuf::from("/mnt/backup"));
        state.recovery.evacuation_plan = Some(Box::new(sample_evacuation_plan(PathBuf::from(
            "/mnt/backup",
        ))));
        state.recovery.last_mp4_repair = Some(Mp4RepairReport {
            broken_path: PathBuf::from("/tmp/broken.mp4"),
            reference_path: PathBuf::from("/tmp/ref.mp4"),
            output_path: PathBuf::from("/tmp/broken.repaired.mp4"),
            reference_tracks: 2,
            mdat_offset: 32,
            mdat_size: 4096,
            reconstructed_video_samples: 120,
            reconstructed_audio_samples: 240,
            estimated_duration_secs: 4.0,
            bytes_written: 8192,
            dry_run: true,
            notes: vec!["ok".to_string()],
            drift_compensated_ms: 14,
            strategy_used: MdatStrategy::InterleavedAvScan,
        });
        state.recovery.acr_stitch_report = Some(Box::new(AcrStitchReport {
            source_path: PathBuf::from("/dev/nvme0n1"),
            output_dir: PathBuf::from("/mnt/backup/acr"),
            output_files: vec![PathBuf::from("/mnt/backup/acr/GOPR0001.mp4")],
            video_frames_stitched: 600,
            audio_frames_stitched: 900,
            telemetry_packets_found: 12,
            gop_clusters_linked: 5,
            lrv_proxies_skipped: 2,
            bytes_written: 1_048_576,
            dry_run: false,
            notes: Vec::new(),
        }));
        state.recovery.macb_timeline = Some(Box::new(MacbTimelineReport {
            total_events: 1,
            cluster_window_secs: 60,
            entries: vec![MacbTimelineEntry {
                timestamp: Utc::now(),
                event_flags: "m.c.".to_string(),
                kinds: vec![MacbEventKind::Modified],
                size_bytes: 1024,
                virtual_path: "/Docs/secret.txt".to_string(),
                candidate_id: Some(1),
                kind_label: "txt".to_string(),
                offset: 4096,
            }],
            clusters: vec![MacbTimelineCluster {
                window_start: Utc::now(),
                window_end: Utc::now(),
                event_count: 1,
                summary: "1 modification".to_string(),
                entries: Vec::new(),
            }],
        }));
        state.recovery.macb_csv = Some("Date,Size\n".to_string());
        state.recovery.keyword_query = "SECRET".to_string();
        state.recovery.keyword_search_report = Some(Box::new(KeywordSearchReport {
            bytes_searched: 65_536,
            hits: vec![KeywordSearchHit {
                offset: 0x1200,
                pattern_index: 0,
                pattern: "SECRET".to_string(),
                matched_text: "SECRET_KEY".to_string(),
                context_preview: "..SECRET_KEY..".to_string(),
                is_unallocated: true,
            }],
            truncated: false,
            cancelled: false,
        }));
        state.recovery.raid_member_paths = vec![
            Some(PathBuf::from("/tmp/raid0.img")),
            None,
            Some(PathBuf::from("/tmp/raid2.img")),
        ];
        state.recovery.raid_inspection = Some(Box::new(VirtualRaidInspection {
            level: VirtualRaidLevel::Raid5,
            layout: VirtualRaidLayout::LeftSymmetric,
            chunk_size_bytes: 65_536,
            total_members: 3,
            present_members: 2,
            missing_member_slots: vec![1],
            degraded: true,
            reconstructable: true,
            logical_size_bytes: 2 * 1024 * 1024,
            mdadm_uuid: Some("abcd-1234".to_string()),
            mdadm_name: None,
            is_synology_shr: false,
            shr_bands_count: 0,
            warnings: Vec::new(),
        }));
        state.recovery.snapper_diff_report = Some(Box::new(SnapperDiffReport {
            config_name: "root".to_string(),
            pre_id: 1,
            post_id: 2,
            entries: vec![SnapperDiffEntry {
                status_code: "+.....".to_string(),
                kind: SnapperChangeKind::Created,
                rel_path: PathBuf::from("etc/new.conf"),
            }],
            created_count: 1,
            deleted_count: 0,
            modified_count: 0,
        }));
        state.recovery.snapper_rollback_result = Some(Box::new(SnapperRollbackResult {
            config_name: "root".to_string(),
            snapshot_id: 2,
            dry_run: true,
            command_preview: "snapper -c root rollback 2".to_string(),
            succeeded: true,
            detail: "dry-run ok".to_string(),
        }));

        state.smart_stories = vec![SmartStoryReport {
            device_id: "/dev/nvme0n1".to_string(),
            model: "Samsung 990 Pro".to_string(),
            grade: SmartHealthGrade::Healthy,
            wear_percent: Some(12),
            power_on_hours: Some(1200),
            tbw_written_tb: Some(14.5),
            estimated_lifetime_left_days: Some(3650),
            estimated_lifetime_label: "3650 days".to_string(),
            summary_story: "Drive is healthy.".to_string(),
            attributes: vec![SmartAttributeStory {
                id: "5".to_string(),
                name: "Wear".to_string(),
                raw_value: "12%".to_string(),
                severity: SmartHealthGrade::Healthy,
                plain_english_meaning: "12% rated endurance consumed".to_string(),
                recommended_action: "No action needed".to_string(),
            }],
        }];
        state.ssd_benchmark_report = Some(Box::new(SsdTrimAndBenchmarkReport {
            device_id: "/dev/nvme0n1".to_string(),
            trim_supported: Some(true),
            trim_detail: "discard enabled".to_string(),
            benchmark_dir: Some(PathBuf::from("/tmp")),
            sequential_read_mb_per_sec: Some(3450.2),
            sequential_write_mb_per_sec: Some(2810.5),
            benchmark_skipped_reason: None,
        }));
        state.last_rma_bundle = Some(Box::new((PathBuf::from("/tmp/rma.zip"), 1)));
        state.remote_ssh_uri = "ssh://ops@nas:/tank".to_string();
        state.remote_ssh_report = Some(Box::new(RemoteSshScanReport {
            target: RemoteSshTarget {
                user: Some("ops".to_string()),
                host: "nas".to_string(),
                port: Some(22),
                remote_path: "/tank".to_string(),
                is_ipv6: false,
            },
            tree: DiskTreeNode {
                name: "tank".to_string(),
                path: PathBuf::from("/tank"),
                size_bytes: 1_073_741_824,
                apparent_bytes: 1_073_741_824,
                is_dir: true,
                file_count: 100,
                dir_count: 1,
                modified_at: None,
                children: Vec::new(),
            },
            extras: DiskTreeScanExtras::default(),
            entry_count: 100,
        }));

        state.hardware_health = Some(HardwareHealthSnapshot {
            battery: None,
            smart_disks: Vec::new(),
            bluetooth_batteries: vec![BluetoothBatteryDevice {
                name: "MX Master 3S".to_string(),
                address: Some("AA:BB:CC:DD:EE:FF".to_string()),
                kind: "mouse".to_string(),
                battery_percent: Some(82),
                charging: Some(false),
                source: "upower".to_string(),
            }],
        });
        state.resources = Some(ResourceSnapshot {
            captured_at: Utc::now(),
            cpu_total_percent: 25.0,
            cpu_per_core: vec![25.0],
            load_avg: [1.0, 0.8, 0.5],
            mem_used_bytes: 8 * 1024 * 1024 * 1024,
            mem_available_bytes: 8 * 1024 * 1024 * 1024,
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            swap_used_bytes: 0,
            swap_total_bytes: 0,
            disks: Vec::new(),
            net_rx_bytes_per_sec: 1024.0,
            net_tx_bytes_per_sec: 512.0,
            net_total_rx_bytes: 1024,
            net_total_tx_bytes: 512,
            top_processes: vec![TopProcessEntry {
                pid: 4242,
                name: "rust-analyzer".to_string(),
                cpu_percent: 21.0,
                mem_bytes: 1_024_000_000,
                disk_write_bytes_per_sec: 0.0,
                energy_impact_score: Some(44.2),
            }],
            cpu_temp_celsius: Some(55.0),
            gpu_temp_celsius: None,
            gpu_usage_percent: None,
            process_energy: vec![ProcessEnergyImpact {
                pid: 4242,
                name: "rust-analyzer".to_string(),
                power_score: 44.2,
                cpu_percent: 21.0,
                wakeups_per_sec: 180.0,
                disk_io_bytes_per_sec: 4096.0,
                gpu_busy_percent: None,
                impact_tier: EnergyImpactTier::High,
            }],
        });
        state.ecmp_report = Some(Box::new(EcmpTracerouteReport {
            target: "1.1.1.1".to_string(),
            tool_used: "paris-traceroute".to_string(),
            flows_probed: 4,
            distinct_path_count: 2,
            ecmp_detected: true,
            divergent_hops: vec![3],
            hops: vec![EcmpHopSummary {
                hop_ttl: 3,
                responders: vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()],
                asns: Vec::new(),
                distinct_responder_count: 2,
                is_divergent: true,
                lost_flows: 0,
                min_rtt_ms: Some(2.1),
                avg_rtt_ms: Some(3.0),
                max_rtt_ms: Some(4.2),
            }],
            flow_paths: vec![EcmpFlowPath {
                flow_id: 0,
                hops: vec![Some("10.0.0.1".to_string())],
                path_signature: "10.0.0.1".to_string(),
            }],
            notes: Vec::new(),
        }));
        state.prometheus_metrics_text =
            Some("# TYPE broomie_cpu_percent gauge\nbroomie_cpu_percent 25.0\n".to_string());
        state.dataset_statuses = vec![broomie_core::DatasetStatusEntry {
            kind: DatasetPackKind::NsrlBloomFilter,
            name: "NSRL Bloom Filter".to_string(),
            installed: false,
            path: None,
            size_bytes: None,
            sha256: None,
            note: None,
        }];
        state
    }

    #[test]
    fn v14_recovery_stage_abc_render_en_vi_and_rollback_confirm_modal() {
        for lang in [Language::En, Language::Vi] {
            let mut st = rich_v14_state(lang);
            st.section = GuiSection::Recovery;
            st.recovery.sub_tab = RecoverySubTab::Imaging;
            let mut rt = new_headless_runtime(st, (1320.0, 1800.0));
            rt.frame(0.0);
            assert!(rt.find("recovery-evac-wizard-card").is_some());
            assert!(rt.find("recovery-evac-smart-alert-banner").is_some());
            assert!(rt.find("recovery-ddrescue-thermal-paused-banner").is_some());
            assert!(rt.find("recovery-ddrescue-domain-toggle").is_some());
            assert!(rt.find("recovery-ddrescue-fill-apply-btn").is_some());
            assert!(rt.find("recovery-ddrescue-impact-btn").is_some());

            rt.update(|s, _tx| s.recovery.sub_tab = RecoverySubTab::DeepScan);
            rt.frame(0.0);
            assert!(rt.find("recovery-unlock-card").is_some());
            assert!(rt.find("recovery-unlock-zero-disk-badge").is_some());
            assert!(rt.find("recovery-mp4-strategy-select").is_some());
            assert!(rt.find("recovery-acr-card").is_some());
            assert!(rt.find("recovery-macb-card").is_some());
            assert!(rt.find("recovery-keyword-card").is_some());
            assert!(rt.find("recovery-nsrl-skip-toggle").is_some());
            assert!(rt.find("recovery-carver-rules-reload-btn").is_some());
            assert!(rt.find("recovery-raid-card").is_some());

            rt.update(|s, _tx| s.recovery.sub_tab = RecoverySubTab::Snapshots);
            rt.frame(0.0);
            assert!(rt.find("recovery-snapper-card").is_some());
            assert!(rt.find("recovery-snapper-diff-report").is_some());

            let (rx, ry) = rt
                .find("recovery-snapper-rollback-btn")
                .expect("rollback btn pos");
            rt.pointer_down(rx, ry);
            rt.pointer_up(rx, ry);
            rt.frame(0.0);
            assert!(matches!(
                rt.state.confirm_modal.as_ref().map(|m| &m.action),
                Some(GuiConfirmAction::RollbackSnapperSnapshot {
                    snapshot_id: 2,
                    dry_run: false,
                    ..
                })
            ));
            let (ax, ay) = rt.find("confirm-danger-ack").expect("danger ack pos");
            rt.pointer_down(ax, ay);
            rt.pointer_up(ax, ay);
            rt.frame(0.0);
            let (ex, ey) = rt.find("confirm-execute-btn").expect("confirm execute pos");
            rt.pointer_down(ex, ey);
            rt.pointer_up(ex, ey);
            rt.frame(0.0);
            assert!(rt.state.confirm_modal.is_none());
        }
    }

    #[test]
    fn v14_disk_settings_datasets_monitor_and_tray_popover_en_vi_under_80ms() {
        for lang in [Language::En, Language::Vi] {
            let mut st = rich_v14_state(lang);
            st.section = GuiSection::Disk;
            st.disk_subview = broomie_gui::state::DiskSubView::Insights;
            let mut rt = new_headless_runtime(st, (1320.0, 1800.0));
            rt.frame(0.0);
            assert!(rt.find("disk-smart-story-card").is_some());
            assert!(rt.find("disk-rma-fmt-zip").is_some());
            assert!(rt.find("disk-rma-fmt-pdf").is_some());
            assert!(rt.find("disk-rma-fmt-md").is_some());
            assert!(rt.find("disk-rma-fmt-json").is_some());
            assert!(rt.find("disk-remote-ssh-card").is_some());
            assert!(rt.find("disk-remote-upgrade-card").is_some());
            assert!(rt.find("disk-remote-upgrade-plan-btn").is_some());
            assert!(rt.find("disk-remote-upgrade-apply-btn").is_some());

            rt.update(|s, _tx| {
                s.section = GuiSection::Settings;
                s.settings_tab = SettingsTab::Datasets;
            });
            rt.frame(0.0);
            assert!(rt.find("settings-datasets-kind-select").is_some());
            assert!(rt.find("dataset-embedded-6").is_some());

            rt.update(|s, _tx| {
                s.section = GuiSection::Monitor;
                s.monitor_subview = MonitorSubView::Hardware;
            });
            rt.frame(0.0);
            assert!(rt.find("monitor-bluetooth-batteries").is_some());
            assert!(rt.find("monitor-bt-battery-0").is_some());

            rt.update(|s, _tx| s.monitor_subview = MonitorSubView::NetworkBoot);
            rt.frame(0.0);
            assert!(rt.find("monitor-ecmp-card").is_some());
            assert!(rt.find("monitor-ecmp-summary").is_some());
            assert!(rt.find("monitor-prometheus-card").is_some());
            assert!(rt.find("monitor-prometheus-preview-box").is_some());
        }

        // Verify Tray Popover renders Bluetooth battery summary & top Process Energy Impact < 80ms
        // Mirror prewarmed overlay: prime with visible = false, then measure cold toggle-open + warm.
        for lang in [Language::En, Language::Vi] {
            let st_pop = rich_v14_state(lang);
            let mut pop_state = TrayPopoverState::from_gui(&st_pop);
            pop_state.visible = false;
            let mut pop_rt = Runtime::new(
                pop_state,
                view_tray_popover,
                (420.0, 560.0),
                Env::new(true, 1.0),
            );
            pop_rt.frame(0.0);

            let t0 = std::time::Instant::now();
            pop_rt.update(|s: &mut TrayPopoverState, _tx| {
                s.visible = true;
            });
            pop_rt.frame(0.0);
            #[cfg(debug_assertions)]
            let budget_ms = 500.0;
            #[cfg(not(debug_assertions))]
            let budget_ms = 80.0;

            let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
            assert!(
                cold_ms < budget_ms,
                "[{lang:?}] tray popover cold open took {cold_ms:.2}ms (budget < {budget_ms:.1}ms)"
            );
            let t1 = std::time::Instant::now();
            pop_rt.frame(0.016);
            let warm_ms = t1.elapsed().as_secs_f64() * 1000.0;
            assert!(
                warm_ms < budget_ms,
                "[{lang:?}] tray popover warm frame took {warm_ms:.2}ms (budget < {budget_ms:.1}ms)"
            );
            assert!(pop_rt.find("tray-popover-bluetooth-summary").is_some());
            assert!(pop_rt.find("tray-popover-energy-top").is_some());
        }

        // Ensure view_gui compiles with GuiHost bounds cleanly
        let _ = view_gui as fn(&GuiState, &mut rune::Cx<GuiState>) -> rune::El;
        fn _assert_host<H: GuiHost>() {}
        _assert_host::<GuiState>();
    }

    #[test]
    fn v14_gate2_confirm_modals_readonly_unlock_scan_and_bin_filter() {
        assert!(broomie_gui::app::DATASET_PACK_EXTENSIONS.contains(&"bin"));
        assert!(broomie_gui::app::DATASET_PACK_EXTENSIONS.contains(&"mmdb"));
        assert!(broomie_gui::app::DATASET_PACK_EXTENSIONS.contains(&"ini"));
        assert!(broomie_gui::app::DATASET_PACK_EXTENSIONS.contains(&"toml"));

        let backend = MockCoreBackend::new();
        let mut st = GuiState::new(backend.profile(), backend.config());
        st.recovery.drives = vec![DriveEntry {
            id: "luks0".to_string(),
            name: "Vault".to_string(),
            device_path: PathBuf::from("/dev/loop99"),
            mount_points: Vec::new(),
            total_bytes: 1024 * 1024 * 1024,
            sector_size: 512,
            filesystem: Some("crypto_LUKS".to_string()),
            removable: false,
            is_ssd: Some(true),
            is_system_volume: false,
            encryption: EncryptionStatus::Luks { version: 2 },
            scheme: PartitionScheme::Gpt,
        }];
        st.recovery.selected_source_path = Some(PathBuf::from("/dev/loop99"));
        st.recovery.active_unlocked_session_id = Some("unlock-ram-1".to_string());
        st.recovery.mp4_broken_path = Some(PathBuf::from("/tmp/broken.mp4"));
        st.recovery.mp4_reference_path = Some(PathBuf::from("/tmp/ref.mp4"));
        st.remote_upgrade_hosts = "user@host1,user@host2".to_string();

        let mut rt = new_headless_runtime(st, (1320.0, 1800.0));
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, broomie_gui::GuiAction::StartRecoveryScan);
        });
        assert!(rt.state.recovery.scanning);

        // Read-only backend blocks ApplyRemoteUpgrade, RunMp4RepairStreaming, StitchCameraVideoAcr
        rt.update(|s, tx| {
            s.backend_read_only = true;
            s.toasts.clear();
            GuiHost::dispatch_action(
                s,
                tx,
                broomie_gui::GuiAction::ApplyRemoteUpgrade { dry_run: false },
            );
            assert!(s.confirm_modal.is_none());
            GuiHost::dispatch_action(
                s,
                tx,
                broomie_gui::GuiAction::RunMp4RepairStreaming { dry_run: false },
            );
            assert!(s.confirm_modal.is_none());
            GuiHost::dispatch_action(
                s,
                tx,
                broomie_gui::GuiAction::StitchCameraVideoAcr { dry_run: false },
            );
            assert!(s.confirm_modal.is_none());
            assert_eq!(s.toasts.len(), 1);
            assert_eq!(s.toasts[0].level, GuiToastLevel::Warn);
            assert_eq!(s.toasts[0].repeat_count, 3);
            s.backend_read_only = false;
        });

        // Writable backend opens GuiConfirmModal for all 3 live mutating actions
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                broomie_gui::GuiAction::ApplyRemoteUpgrade { dry_run: false },
            );
        });
        assert!(matches!(
            rt.state.confirm_modal.as_ref().map(|m| &m.action),
            Some(GuiConfirmAction::ApplyRemoteUpgrade { dry_run: false, .. })
        ));
        rt.update(|s, tx| {
            s.confirm_modal = None;
            GuiHost::dispatch_action(
                s,
                tx,
                broomie_gui::GuiAction::RunMp4RepairStreaming { dry_run: false },
            );
        });
        assert!(matches!(
            rt.state.confirm_modal.as_ref().map(|m| &m.action),
            Some(GuiConfirmAction::RepairMp4Streaming { dry_run: false, .. })
        ));
        rt.update(|s, tx| {
            s.confirm_modal = None;
            GuiHost::dispatch_action(
                s,
                tx,
                broomie_gui::GuiAction::StitchCameraVideoAcr { dry_run: false },
            );
        });
        assert!(matches!(
            rt.state.confirm_modal.as_ref().map(|m| &m.action),
            Some(GuiConfirmAction::StitchCameraVideoAcr { options, .. }) if !options.dry_run
        ));
    }

    #[test]
    fn gui_standard_power_mode_toggle_bounce_palette_and_layout_audit() {
        use broomie_gui::preview::audit_runtime_layout;
        use broomie_gui::state::{
            CommandPaletteAction, CommandPaletteDeepLink, GuiAction, GuiUiMode, SpaceLensViewMode,
        };

        let mut st = rich_v14_state(Language::En);
        st.ui_mode = GuiUiMode::Standard;
        st.section = GuiSection::Cleaner;
        let mut rt = new_headless_runtime(st, (1280.0, 820.0));
        rt.frame(0.0);
        rt.settle_all();
        assert!(rt.find("header-power-mode-badge").is_none());
        assert!(rt.find("wipe-free-card").is_none());
        let audit_std = audit_runtime_layout(&rt, (1280.0, 820.0));
        assert_eq!(audit_std.toolbar_count, 1);
        assert_eq!(audit_std.empty_toolbars, 0);
        assert!(audit_std.overflow_elements.is_empty());

        // Toggle Standard -> Power cleanly unlocks Power badge & Power Workbench sub-controls
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleUiMode);
        });
        rt.frame(0.0);
        rt.settle_all();
        assert_eq!(rt.state.ui_mode, GuiUiMode::Power);
        assert!(rt.find("header-power-mode-badge").is_some());
        let audit_pwr = audit_runtime_layout(&rt, (1280.0, 820.0));
        assert_eq!(audit_pwr.toolbar_count, 1);
        assert!(audit_pwr.overflow_elements.is_empty());

        // Bouncing Power -> Standard resets Power-only active subtabs & Shred deletion mode
        rt.update(|s, tx| {
            s.deletion_mode = broomie_core::DeletionMode::Shred;
            s.section = GuiSection::Recovery;
            s.recovery.sub_tab = RecoverySubTab::DeepScan;
            s.disk_view_mode = SpaceLensViewMode::FlatFiles;
            s.settings_tab = SettingsTab::SystemHelper;
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleUiMode);
        });
        assert_eq!(rt.state.ui_mode, GuiUiMode::Standard);
        assert_eq!(rt.state.deletion_mode, broomie_core::DeletionMode::Trash);
        assert_eq!(rt.state.recovery.sub_tab, RecoverySubTab::TrashUndo);
        assert_eq!(rt.state.disk_view_mode, SpaceLensViewMode::Treemap);
        assert_eq!(rt.state.settings_tab, SettingsTab::Appearance);

        // Command Palette deep link to a Power feature auto-promotes Standard -> Power
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::ExecutePaletteAction(CommandPaletteAction::NavigateSubView(
                    CommandPaletteDeepLink::Secrets,
                )),
            );
        });
        assert_eq!(rt.state.ui_mode, GuiUiMode::Power);
        assert_eq!(rt.state.section, GuiSection::Cleaner);
    }

    #[test]
    fn gui_large_old_single_model_ux_cloud_filtering_sorting_and_layout() {
        use broomie_core::analyzer::LargeFileEntry;
        use broomie_gui::preview::audit_runtime_layout;
        use broomie_gui::state::{
            DiskSubView, GuiAction, GuiUiMode, LargeFileCategory, LargeFileSortBy,
        };

        let backend = MockCoreBackend::new();
        let mut st = GuiState::new(backend.profile(), backend.config());
        st.ui_mode = GuiUiMode::Standard;
        st.section = GuiSection::Disk;
        st.disk_subview = broomie_gui::state::DiskSubView::LargeOld;

        let now = Utc::now();
        let entries = vec![
            LargeFileEntry {
                path: PathBuf::from("/Users/alice/Downloads/ubuntu-24.04.iso"),
                size_bytes: 2_500_000_000,
                allocated_bytes: 2_500_000_000,
                is_cloud_placeholder: false,
                cloud_provider: None,
                age_days: 400,
                modified_at: now - chrono::Duration::days(400),
            },
            LargeFileEntry {
                path: PathBuf::from("/Users/alice/Movies/demo.mkv"),
                size_bytes: 900_000_000,
                allocated_bytes: 900_000_000,
                is_cloud_placeholder: false,
                cloud_provider: None,
                age_days: 60,
                modified_at: now - chrono::Duration::days(60),
            },
            LargeFileEntry {
                path: PathBuf::from("/Users/alice/OneDrive/cloud-backup.zip"),
                size_bytes: 3_200_000_000,
                allocated_bytes: 0,
                is_cloud_placeholder: true,
                cloud_provider: Some("OneDrive".to_string()),
                age_days: 500,
                modified_at: now - chrono::Duration::days(500),
            },
            LargeFileEntry {
                path: PathBuf::from("/System/Library/CoreServices/protected.bin"),
                size_bytes: 400_000_000,
                allocated_bytes: 400_000_000,
                is_cloud_placeholder: false,
                cloud_provider: None,
                age_days: 700,
                modified_at: now - chrono::Duration::days(700),
            },
        ];
        st.apply_event(CoreEvent::LargeOldReady(entries));
        st.collector_basket
            .add(PathBuf::from("/tmp/other"), 1024, false);

        assert!(!st.large_include_cloud_placeholders);
        assert_eq!(st.large_files_hidden_cloud_count(), 1);
        assert_eq!(st.filtered_large_files_with_bucket_len(), 3);

        let mut rt = new_headless_runtime(st, (1280.0, 820.0));
        rt.frame(0.0);
        rt.settle_all();

        // Zero Collector Basket controls in LargeOld
        assert!(rt.find("disk-large-stage-0").is_none());
        assert!(rt.find("disk-collector-basket-card").is_none());
        assert!(rt.find("disk-large-action-dock").is_some());
        assert!(rt.find("disk-clean-large-btn").is_some());
        assert!(
            !rt.elements()
                .iter()
                .any(|e| e.text.as_deref() == Some("Stage in Basket"))
        );

        let audit = audit_runtime_layout(&rt, (1280.0, 820.0));
        assert_eq!(audit.toolbar_count, 1);
        assert!(
            audit.overflow_elements.is_empty(),
            "{:?}",
            audit.overflow_elements
        );

        // Select >1 yr skips cloud placeholder & protected /System/ file -> only ubuntu ISO (2.5 GB)
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::SelectOldLargeFiles { min_age_days: 365 });
        });
        let stats = rt.state.large_selection_stats();
        assert_eq!(stats.selected_count, 1);
        assert_eq!(stats.selected_local_bytes, 2_500_000_000);
        assert_eq!(stats.cloud_selected_count, 0);

        // Show cloud placeholders, check local_bytes == 0, Quick Look disabled toast guard
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleLargeIncludeCloudPlaceholders);
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::PreviewLargeFile(PathBuf::from(
                    "/Users/alice/OneDrive/cloud-backup.zip",
                )),
            );
        });
        assert_eq!(rt.state.filtered_large_files_with_bucket_len(), 4);
        assert!(!rt.state.toasts.is_empty());

        // Category + Search + Sort filter cleanly
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetLargeCategoryFilter(Some(LargeFileCategory::Videos)),
            );
        });
        assert_eq!(rt.state.filtered_large_files_with_bucket_len(), 1);
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::SetLargeCategoryFilter(None));
            GuiHost::dispatch_action(s, tx, GuiAction::SetLargeSortBy(LargeFileSortBy::Name));
            s.widgets.inspector_pane.set_open(true);
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SelectLargeInspectPath(Some(PathBuf::from(
                    "/Users/alice/Movies/demo.mkv",
                ))),
            );
        });
        rt.frame(0.0);
        assert!(rt.find("inspector-large-file-details").is_some());
        let _ = DiskSubView::LargeOld;
    }

    #[test]
    fn gui_auto_update_persistent_banner_macos_signing_and_stale_tcc_ui() {
        use broomie_core::{UpdateApplyResult, UpdateMethod, UpdateSigningOutcome};
        use broomie_gui::preview::audit_runtime_layout;
        use broomie_gui::state::{
            MACOS_SETTINGS_FULL_DISK_ACCESS, MacosSignatureProbeInfo, MacosSigningKindSummary,
            PermissionEntry, PermissionId, PermissionRequirement, PermissionStatus,
        };

        let backend = MockCoreBackend::new();
        let mut st = GuiState::new(backend.profile(), backend.config());
        st.profile.os = broomie_core::platform::OsKind::MacOs {
            version: "15.2".to_string(),
        };
        st.update_banner_dismissed = true;
        st.last_update_apply = Some(UpdateApplyResult {
            previous_version: "1.0.0".to_string(),
            new_version: "1.0.1".to_string(),
            binary_path: PathBuf::from("/Applications/Broomie.app"),
            sha256_verified: String::new(),
            backup_path: None,
            method: UpdateMethod::MacAppBundle,
            restart_required: true,
            relaunch_path: Some(PathBuf::from("/Applications/Broomie.app")),
            macos_signing_outcome: Some(UpdateSigningOutcome::StabilizedFromAdHoc),
            tcc_regrant_hint: Some("Re-grant Full Disk Access once after restart.".to_string()),
            ..Default::default()
        });
        st.section = GuiSection::Cleaner;

        let mut rt = new_headless_runtime(st, (1280.0, 900.0));
        rt.frame(0.0);
        rt.settle_all();
        assert!(rt.find("update-ready-banner").is_some());
        assert!(rt.find("update-ready-restart-btn").is_some());

        // Verify bottom progress bar replaces redundant update-applying-strip outside Settings -> UpdatesAbout
        rt.update(|s, _tx| {
            s.last_update_apply = None;
            s.update_applying = true;
        });
        rt.frame(0.0);
        assert!(rt.find("bottom-progress-bar").is_some());
        assert!(rt.find("update-applying-strip").is_none());

        // Verify Permissions tab renders signing card & stale TCC hint on ad-hoc macOS FDA failure
        rt.update(|s, _tx| {
            s.update_applying = false;
            s.section = GuiSection::Settings;
            s.settings_tab = SettingsTab::Permissions;
            s.permissions_snapshot.entries = vec![PermissionEntry {
                id: PermissionId::FullDiskAccess,
                requirement: PermissionRequirement::Required,
                status: PermissionStatus::ActionRequired,
                detail: "Denied".to_string(),
                settings_url: Some(MACOS_SETTINGS_FULL_DISK_ACCESS.to_string()),
                can_grant: true,
            }];
            s.permissions_snapshot.macos_signature = Some(MacosSignatureProbeInfo {
                kind: MacosSigningKindSummary::AdHoc {
                    cdhash: Some("deadbeef".to_string()),
                },
                identifier: Some("dev.broomie.app".to_string()),
                designated_requirement: None,
                preserves_tcc_across_updates: false,
            });
            s.permissions_snapshot.stale_tcc_likely = true;
        });
        rt.frame(0.0);
        rt.settle_all();
        assert!(rt.find("settings-permissions-stale-tcc-hint").is_some());
        assert!(rt.find("settings-permissions-signing-card").is_some());
        assert!(
            rt.find("settings-permissions-stabilize-signing-btn")
                .is_some()
        );
        let audit = audit_runtime_layout(&rt, (1280.0, 900.0));
        assert!(
            audit.overflow_elements.is_empty(),
            "{:?}",
            audit.overflow_elements
        );
    }

    #[test]
    fn gui_error_logs_burst_collapse_and_enriched_detail_modal() {
        use broomie_core::{
            DiagnosticCategory, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin,
        };
        use broomie_gui::preview::audit_runtime_layout;

        let backend = MockCoreBackend::new();
        let mut st = GuiState::new(backend.profile(), backend.config());
        st.section = GuiSection::Logs;
        let now = Utc::now();
        for n in 0..2 {
            st.push_diagnostic(
                DiagnosticEntry {
                    id: 0,
                    timestamp: now + chrono::Duration::seconds(n),
                    level: DiagnosticLevel::Error,
                    source: "broomie_gui::core".to_string(),
                    message: "IPC socket timeout".to_string(),
                    detail: Some(
                        "path=/Users/alice/secret\nAuthorization: Bearer topsecret".to_string(),
                    ),
                    origin: DiagnosticOrigin::Live,
                    category: DiagnosticCategory::Ipc,
                    error_code: Some("IPC_TIMEOUT".to_string()),
                    os_errno: Some(60),
                    callsite: Some("crates/broomie-gui/src/app/tasks.rs:42".to_string()),
                    thread_name: Some("tokio-runtime".to_string()),
                    session_id: Some("gui-test-1".to_string()),
                    app_version: Some("1.0.0".to_string()),
                    occurrence_count: 1,
                    ..Default::default()
                },
                false,
            );
        }
        assert_eq!(st.diagnostic_logs.len(), 1);
        assert_eq!(st.diagnostic_logs[0].occurrence_count, 2);
        assert!(st.diagnostic_logs[0].first_seen_at.is_some());
        st.log_detail_modal_open = true;

        let mut rt = new_headless_runtime(st, (1280.0, 900.0));
        rt.frame(0.0);
        rt.settle_all();
        assert!(rt.find("log-copy-all-btn").is_some());
        assert!(rt.find("log-save-report-btn").is_some());
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.text.as_deref() == Some("×2"))
        );
        assert!(
            rt.elements()
                .iter()
                .any(|e| e.text.as_deref() == Some("IPC_TIMEOUT"))
        );
        let audit = audit_runtime_layout(&rt, (1280.0, 900.0));
        assert!(
            audit.overflow_elements.is_empty(),
            "{:?}",
            audit.overflow_elements
        );
    }
}
