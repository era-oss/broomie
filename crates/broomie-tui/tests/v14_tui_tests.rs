#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::analyzer::{
    DiskTreeNode, DiskTreeScanExtras, RemoteSshScanReport, RemoteSshTarget,
};
use broomie_core::monitor::{
    BluetoothBatteryDevice, EcmpHopSummary, EcmpTracerouteReport, EnergyImpactTier,
    HardwareHealthSnapshot, ProcessEnergyImpact, ResourceSnapshot, SmartAttributeStory,
    SmartHealthGrade, SmartStoryReport, SsdTrimAndBenchmarkReport, TopProcessEntry,
};
use broomie_core::recovery::{
    AcrStitchReport, DdrescuePhase, DdrescueProgress, DriveEntry, EmergencyEvacuationItem,
    EmergencyEvacuationPlan, EmergencyEvacuationPriority, EncryptedContainerKind,
    FileCorruptionReport, FillModeReport, KeywordSearchHit, KeywordSearchReport,
    MacbTimelineReport, MdatStrategy, Mp4RepairReport, NsrlFilterReport, SnapperDiffReport,
    UnlockVolumeInfo, VirtualRaidInspection, VirtualRaidLayout, VirtualRaidLevel,
};
use broomie_core::remote_upgrade::{RemoteHostProbe, RemoteUpgradePlan};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent, Language, MockCoreBackend};
use broomie_tui::{
    Action, AppState, ConfirmAction, DiskSubView, FocusPane, MonitorSubView, PromptAction,
    PromptModal, RecoverySubView, TabId, TuiEffect, map_key_event, render_app,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn shift_key(ch: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(ch), KeyModifiers::SHIFT)
}

fn buffer_text(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn draw_to_string(state: &mut AppState, w: u16, h: u16) -> String {
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    let frame_buf = terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw must succeed")
        .buffer
        .clone();
    buffer_text(&frame_buf)
}

fn type_into_prompt(state: &mut AppState, text: &str) {
    for ch in text.chars() {
        let act = map_key_event(key(KeyCode::Char(ch)), state);
        state.apply_action(act);
    }
}

fn new_mock_state() -> AppState {
    let mock = MockCoreBackend::new();
    AppState::new(mock.profile(), mock.config(), mock.paths(), None)
}

#[test]
fn v14_unlock_encrypted_volume_uses_masked_prompt_and_wires_session_id_and_close() {
    let mut state = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_subview = RecoverySubView::DeepScan;
    state.recovery_scan_source_path = Some(PathBuf::from("/dev/nvme0n1p3"));

    let act = map_key_event(key(KeyCode::Char('z')), &state);
    assert_eq!(act, Action::RecoveryPromptUnlockVolume);
    let eff = state.apply_action(act);
    assert!(eff.is_empty());

    let prompt = state
        .prompt_modal
        .as_ref()
        .expect("unlock prompt must open");
    assert!(prompt.masked, "passphrase PromptModal must be masked");
    assert!(matches!(
        prompt.action,
        PromptAction::RecoveryUnlockPassphrase { .. }
    ));

    let secret = "super-secret-luks-passphrase-99";
    type_into_prompt(&mut state, secret);
    let submit_eff = state.apply_action(Action::Confirm);
    let unlock_cmd = submit_eff.into_iter().find_map(|e| match e {
        TuiEffect::DispatchCore(cmd @ CoreCommand::UnlockEncryptedVolume { .. }) => Some(cmd),
        _ => None,
    });
    let unlock_cmd = unlock_cmd.expect("Confirm must dispatch UnlockEncryptedVolume");
    let dbg = format!("{unlock_cmd:?}");
    assert!(
        !dbg.contains(secret),
        "CoreCommand Debug output must redact SecretRecoveryKey"
    );
    assert!(dbg.contains("[REDACTED]"));

    state.apply_event(CoreEvent::EncryptedVolumeUnlocked {
        session_id: "unlock-ram-7".to_string(),
        info: Box::new(UnlockVolumeInfo {
            session_id: Some("unlock-ram-7".to_string()),
            container_kind: EncryptedContainerKind::Luks2,
            cipher: "aes-xts-plain64".to_string(),
            key_bits: 512,
            sector_size: 512,
            volume_size_bytes: 1024 * 1024 * 1024,
            volume_uuid: Some("1111-2222".to_string()),
            label: Some("Vault".to_string()),
            read_only: true,
            warnings: Vec::new(),
        }),
    });
    assert_eq!(
        state.unlocked_volume_session_id.as_deref(),
        Some("unlock-ram-7")
    );

    // Recovery scan wires unlocked_session_id
    state.recovery_drives = vec![DriveEntry {
        id: "nvme0n1p3".to_string(),
        name: "NVMe".to_string(),
        device_path: PathBuf::from("/dev/nvme0n1p3"),
        mount_points: Vec::new(),
        total_bytes: 1024 * 1024 * 1024,
        sector_size: 512,
        filesystem: Some("crypto_LUKS".to_string()),
        removable: false,
        is_ssd: Some(true),
        is_system_volume: false,
        encryption: broomie_core::recovery::EncryptionStatus::Luks { version: 2 },
        scheme: broomie_core::recovery::PartitionScheme::Gpt,
    }];
    let scan_eff = state.apply_action(Action::TriggerScan);
    assert!(scan_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::StartRecoveryScan {
            unlocked_session_id: Some(sid),
            ..
        }) if sid == "unlock-ram-7"
    )));

    // Close unlocked volume clears session and dispatches CloseUnlockedVolume
    let close_act = map_key_event(shift_key('Z'), &state);
    assert_eq!(close_act, Action::RecoveryCloseUnlockedVolume);
    let close_eff = state.apply_action(close_act);
    assert!(state.unlocked_volume_session_id.is_none());
    assert!(close_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::CloseUnlockedVolume { session_id })
            if session_id == "unlock-ram-7"
    )));
}

#[test]
fn v14_snapper_rollback_evacuation_and_remote_upgrade_require_confirm_modal() {
    let mut state = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_subview = RecoverySubView::Snapshots;

    // 1. Snapper rollback must gate behind ConfirmModal
    let pre_eff = state.apply_action(Action::RecoveryRollbackSnapper);
    assert!(pre_eff.is_empty(), "must not execute before ConfirmModal");
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RollbackSnapperSnapshot { .. })
    ));
    let cancel_eff = state.apply_action(Action::Cancel);
    assert!(cancel_eff.is_empty());
    assert!(state.confirm_modal.is_none());

    state.apply_action(Action::RecoveryRollbackSnapper);
    let confirm_eff = state.apply_action(Action::Confirm);
    assert!(confirm_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RollbackSnapperSnapshot { .. })
    )));

    // 2. Emergency Evacuation execution must gate behind ConfirmModal
    state.apply_event(CoreEvent::EmergencyEvacuationPlanReady(Box::new(
        EmergencyEvacuationPlan {
            device_id: "/dev/sdb".to_string(),
            source_mount: PathBuf::from("/mnt/failing"),
            dest_dir: Some(PathBuf::from("/mnt/safe/evac")),
            destination_check: None,
            items: vec![EmergencyEvacuationItem {
                priority: EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
                source_path: PathBuf::from("/mnt/failing/.ssh"),
                rel_dest_path: PathBuf::from(".ssh"),
                size_bytes: 4096,
                reason: "SSH keys".to_string(),
                selected: true,
            }],
            total_bytes: 4096,
            critical_count: 1,
            documents_count: 0,
            warnings: Vec::new(),
        },
    )));
    let evac_pre = state.apply_action(Action::RecoveryExecuteEvacuation);
    assert!(
        evac_pre.is_empty(),
        "evacuation must gate behind ConfirmModal"
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ExecuteEmergencyEvacuation { .. })
    ));
    let evac_confirm = state.apply_action(Action::Confirm);
    assert!(evac_confirm.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ExecuteEmergencyEvacuation { .. })
    )));

    // 3. Remote cascading upgrade apply must gate behind ConfirmModal
    state.apply_event(CoreEvent::RemoteUpgradePlanReady(Box::new(
        RemoteUpgradePlan {
            hosts: vec![RemoteHostProbe {
                host_spec: "admin@10.0.0.10".to_string(),
                ssh_destination: "admin@10.0.0.10".to_string(),
                reachable: true,
                package_manager: "apt".to_string(),
                pending_updates: 4,
                preview_command: "apt-get upgrade -y".to_string(),
                detail: "4 packages pending".to_string(),
            }],
            pre_hook: None,
            post_hook: None,
            warnings: Vec::new(),
        },
    )));
    let upg_pre = state.apply_action(Action::ApplyRemoteUpgrade { dry_run: false });
    assert!(upg_pre.is_empty());
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplyRemoteUpgrade { .. })
    ));
    let upg_confirm = state.apply_action(Action::Confirm);
    assert!(upg_confirm.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ApplyRemoteUpgrade {
            confirmed: true,
            ..
        })
    )));
}

#[test]
fn v14_smart_failure_transition_alert_auto_surfaces_evacuation_banner_en_vi() {
    let mut state = new_mock_state();
    state.apply_event(CoreEvent::SmartFailureTransitionAlert {
        device_id: "/dev/nvme0n1".to_string(),
        previous_grade: SmartHealthGrade::Warning,
        new_grade: SmartHealthGrade::Failing,
        reasons: vec!["NVMe media_errors detected (3)".to_string()],
    });

    assert_eq!(state.smart_transition_alerts.len(), 1);
    let banner = state
        .status_banner
        .as_ref()
        .map(|b| b.message.clone())
        .unwrap_or_default();
    assert!(
        banner.contains("/dev/nvme0n1"),
        "SmartFailureTransitionAlert must surface device id in status banner: {banner}"
    );

    state.config.ui_mode = broomie_core::UiMode::Power;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.apply_action(Action::SelectTab(TabId::Monitor));
        state.monitor_subview = MonitorSubView::Overview;
        let mon_txt = draw_to_string(&mut state, 140, 40);
        assert!(mon_txt.contains("/dev/nvme0n1"));

        state.apply_action(Action::SelectTab(TabId::Recovery));
        state.recovery_subview = RecoverySubView::DeepScan;
        let rec_txt = draw_to_string(&mut state, 140, 40);
        assert!(rec_txt.contains("/dev/nvme0n1"));
    }
}

#[test]
fn v14_recovery_stage_abc_events_and_render_en_vi() {
    let mut state = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_subview = RecoverySubView::SessionsImaging;
    state.recovery_scan_source_path = Some(PathBuf::from("/tmp/disk.img"));

    // Toggle domain mapfile -> dispatches GenerateDdrescueDomainMapfile
    let dom_eff = state.apply_action(Action::RecoveryToggleDdrescueDomainMap);
    assert!(dom_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::GenerateDdrescueDomainMapfile { .. })
    )));
    state.apply_event(CoreEvent::DdrescueDomainMapfileReady {
        output_mapfile_path: PathBuf::from("/tmp/domain.mapfile"),
        range_count: 14,
        domain_bytes: 500_000_000,
        total_bytes: 2_000_000_000,
    });
    assert!(state.ddrescue_use_domain_map);

    // Thermal Pause progress + Fill mode + Bad sector impact
    state.apply_event(CoreEvent::DdrescueProgress(DdrescueProgress {
        phase: DdrescuePhase::Copy,
        pass: 1,
        bytes_rescued: 100_000,
        bytes_non_tried: 900_000,
        bytes_non_trimmed: 0,
        bytes_non_scraped: 0,
        bytes_bad: 0,
        total_bytes: 1_000_000,
        current_offset: 100_000,
        thermal_paused: true,
        temperature_c: Some(59),
    }));
    state.apply_event(CoreEvent::DdrescueFillModeCompleted(Box::new(
        FillModeReport {
            image_path: PathBuf::from("/tmp/rescue.img"),
            bad_ranges_filled: 3,
            bytes_filled: 12288,
            marker: b"BAD".to_vec(),
        },
    )));
    state.apply_event(CoreEvent::DdrescueBadSectorImpactReady(vec![
        FileCorruptionReport {
            candidate_id: 42,
            label: "report.pdf".to_string(),
            virtual_path: Some("/docs/report.pdf".to_string()),
            total_bytes: 100_000,
            corrupted_bytes: 4096,
            corrupted_percent: 4.1,
            affected_ranges: Vec::new(),
        },
    ]));

    // Untrunc strategy cycling + drift report
    assert_eq!(state.mp4_mdat_strategy, MdatStrategy::InterleavedAvScan);
    state.apply_action(Action::RecoveryCycleMp4Strategy);
    assert_eq!(
        state.mp4_mdat_strategy,
        MdatStrategy::MdatHeaderlessRecovery
    );
    state.apply_event(CoreEvent::Mp4RepairCompleted(Box::new(Mp4RepairReport {
        broken_path: PathBuf::from("/tmp/broken.mp4"),
        reference_path: PathBuf::from("/tmp/ref.mp4"),
        output_path: PathBuf::from("/tmp/out.mp4"),
        reference_tracks: 2,
        mdat_offset: 32,
        mdat_size: 4096,
        reconstructed_video_samples: 180,
        reconstructed_audio_samples: 360,
        estimated_duration_secs: 6.0,
        bytes_written: 1_048_576,
        dry_run: true,
        notes: Vec::new(),
        drift_compensated_ms: 17,
        strategy_used: MdatStrategy::InterleavedAvScan,
    })));

    // MACB timeline, Keyword Search, NSRL toggle, External rules, Snapper diff, ACR, Virtual RAID
    state.apply_action(Action::RecoveryToggleNsrlFilter);
    assert!(state.nsrl_skip_known_good);
    state.apply_event(CoreEvent::ExternalCarvingRulesReloaded { count: 7 });
    state.apply_event(CoreEvent::RecoveryMacbTimelineReady {
        report: Box::new(MacbTimelineReport {
            total_events: 12,
            cluster_window_secs: 60,
            entries: Vec::new(),
            clusters: Vec::new(),
        }),
        mactime_csv: String::new(),
    });
    state.apply_event(CoreEvent::UnallocatedKeywordSearchReady(Box::new(
        KeywordSearchReport {
            bytes_searched: 64 * 1024 * 1024,
            hits: vec![KeywordSearchHit {
                offset: 4096,
                pattern_index: 0,
                pattern: "BEGIN RSA".to_string(),
                matched_text: "BEGIN RSA".to_string(),
                context_preview: "-----BEGIN RSA PRIVATE KEY-----".to_string(),
                is_unallocated: true,
            }],
            truncated: false,
            cancelled: false,
        },
    )));
    state.apply_event(CoreEvent::SnapperDiffReady(Box::new(SnapperDiffReport {
        config_name: "root".to_string(),
        pre_id: 1,
        post_id: 2,
        entries: Vec::new(),
        created_count: 5,
        deleted_count: 2,
        modified_count: 9,
    })));
    state.apply_event(CoreEvent::AcrVideoStitchCompleted(Box::new(
        AcrStitchReport {
            source_path: PathBuf::from("/tmp/card.img"),
            output_dir: PathBuf::from("/tmp/acr"),
            output_files: vec![PathBuf::from("/tmp/acr/clip_001.mp4")],
            video_frames_stitched: 240,
            audio_frames_stitched: 480,
            telemetry_packets_found: 15,
            gop_clusters_linked: 4,
            lrv_proxies_skipped: 1,
            bytes_written: 8_388_608,
            dry_run: true,
            notes: Vec::new(),
        },
    )));
    state.apply_event(CoreEvent::VirtualRaidReady {
        session_id: "raid-1".to_string(),
        inspection: Box::new(VirtualRaidInspection {
            level: VirtualRaidLevel::Raid5,
            layout: VirtualRaidLayout::LeftSymmetric,
            chunk_size_bytes: 65536,
            total_members: 3,
            present_members: 2,
            missing_member_slots: vec![1],
            degraded: true,
            reconstructable: true,
            logical_size_bytes: 2_000_000_000,
            mdadm_uuid: None,
            mdadm_name: None,
            is_synology_shr: false,
            shr_bands_count: 0,
            warnings: Vec::new(),
        }),
    });

    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for sv in [
            RecoverySubView::DeepScan,
            RecoverySubView::SessionsImaging,
            RecoverySubView::Snapshots,
            RecoverySubView::Partitions,
        ] {
            state.recovery_subview = sv;
            let rendered = draw_to_string(&mut state, 140, 40);
            assert!(!rendered.trim().is_empty());
            if sv == RecoverySubView::SessionsImaging {
                assert!(rendered.contains("59"));
            }
            if sv == RecoverySubView::DeepScan {
                let tall = draw_to_string(&mut state, 140, 64);
                assert!(tall.contains("report.pdf"));
            }
            if sv == RecoverySubView::Partitions {
                assert!(rendered.contains("RAID 5"));
            }
        }
    }
}

#[test]
fn v14_homelab_monitor_and_disk_remote_ssh_render_en_vi() {
    let mut state = new_mock_state();

    // Hardware health with Bluetooth battery + ResourceSnapshot with Energy Impact
    state.apply_event(CoreEvent::HardwareHealthReady(HardwareHealthSnapshot {
        battery: None,
        smart_disks: Vec::new(),
        bluetooth_batteries: vec![BluetoothBatteryDevice {
            name: "Keychron K2 Pro".to_string(),
            address: Some("AA:BB:CC:DD:EE:FF".to_string()),
            kind: "keyboard".to_string(),
            battery_percent: Some(74),
            charging: Some(false),
            source: "upower".to_string(),
            ..Default::default()
        }],
    }));
    state.apply_event(CoreEvent::ResourceTick(Box::new(ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 31.0,
        cpu_per_core: vec![31.0],
        load_avg: [1.0, 0.9, 0.7],
        mem_total_bytes: 16 * 1024 * 1024 * 1024,
        mem_used_bytes: 6 * 1024 * 1024 * 1024,
        mem_available_bytes: 10 * 1024 * 1024 * 1024,
        swap_total_bytes: 0,
        swap_used_bytes: 0,
        cpu_temp_celsius: Some(50.0),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        net_rx_bytes_per_sec: 5000.0,
        net_tx_bytes_per_sec: 1200.0,
        net_total_rx_bytes: 100_000,
        net_total_tx_bytes: 25_000,
        disks: Vec::new(),
        top_processes: vec![TopProcessEntry {
            pid: 4242,
            name: "rustc-worker".to_string(),
            cpu_percent: 45.0,
            mem_bytes: 512 * 1024 * 1024,
            disk_write_bytes_per_sec: 4096.0,
            energy_impact_score: Some(52.3),
            ..Default::default()
        }],
        process_energy: vec![ProcessEnergyImpact {
            pid: 4242,
            name: "rustc-worker".to_string(),
            power_score: 52.3,
            cpu_percent: 45.0,
            wakeups_per_sec: 840.0,
            disk_io_bytes_per_sec: 4096.0,
            gpu_busy_percent: None,
            impact_tier: EnergyImpactTier::High,
        }],
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    })));
    state.apply_event(CoreEvent::SmartStoryAndBenchmarkReady {
        stories: vec![SmartStoryReport {
            device_id: "/dev/nvme0n1".to_string(),
            model: "WD Black SN850X".to_string(),
            grade: SmartHealthGrade::Healthy,
            wear_percent: Some(4),
            power_on_hours: Some(1200),
            tbw_written_tb: Some(14.2),
            estimated_lifetime_left_days: Some(1200),
            estimated_lifetime_label: "~1200 days remaining".to_string(),
            summary_story: "Healthy NVMe drive".to_string(),
            attributes: Vec::<SmartAttributeStory>::new(),
        }],
        benchmark: Some(SsdTrimAndBenchmarkReport {
            device_id: "/dev/nvme0n1".to_string(),
            trim_supported: Some(true),
            trim_detail: "TRIM enabled".to_string(),
            benchmark_dir: None,
            sequential_read_mb_per_sec: None,
            sequential_write_mb_per_sec: None,
            benchmark_skipped_reason: None,
        }),
    });
    state.apply_event(CoreEvent::RmaDiagnosticBundleExported {
        out_path: PathBuf::from("/tmp/rma_bundle.zip"),
        device_count: 1,
    });
    state.apply_event(CoreEvent::EcmpTracerouteReady(Box::new(
        EcmpTracerouteReport {
            target: "1.1.1.1".to_string(),
            tool_used: "paris-traceroute".to_string(),
            flows_probed: 4,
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
                avg_rtt_ms: Some(1.5),
                max_rtt_ms: Some(2.0),
                jitter_ms: Some(0.45),
                rtt_samples_ms: vec![1.1, 1.5, 2.0],
                lost_flows: 0,
            }],
            flow_paths: Vec::new(),
            notes: Vec::new(),
        },
    )));
    state.apply_event(CoreEvent::PrometheusMetricsReady {
        metrics_text: "# TYPE broomie_cpu_percent gauge\nbroomie_cpu_percent 31.0\n".to_string(),
    });
    state.apply_event(CoreEvent::RemoteDiskSshReady(Box::new(
        RemoteSshScanReport {
            target: RemoteSshTarget {
                user: Some("admin".to_string()),
                host: "nas.local".to_string(),
                is_ipv6: false,
                port: None,
                remote_path: "/volume1/media".to_string(),
            },
            tree: DiskTreeNode {
                name: "media".to_string(),
                path: PathBuf::from("/volume1/media"),
                size_bytes: 1_073_741_824,
                apparent_bytes: 1_073_741_824,
                file_count: 42,
                dir_count: 3,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
            extras: DiskTreeScanExtras::default(),
            entry_count: 42,
        },
    )));

    // Remote SSH prompt flow
    state.apply_action(Action::SelectTab(TabId::Disk));
    state.disk_subview = DiskSubView::Tree;
    let ssh_eff = state.apply_action(Action::PromptRemoteDiskSsh);
    assert!(ssh_eff.is_empty());
    type_into_prompt(&mut state, "ssh://admin@nas.local:/volume1/media");
    let ssh_dispatch = state.apply_action(Action::Confirm);
    assert!(ssh_dispatch.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanRemoteDiskSsh { target_uri })
            if target_uri == "ssh://admin@nas.local:/volume1/media"
    )));

    state.config.ui_mode = broomie_core::UiMode::Power;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.apply_action(Action::SelectTab(TabId::Monitor));
        state.monitor_subview = MonitorSubView::Hardware;
        let sensors_txt = draw_to_string(&mut state, 140, 40);
        assert!(sensors_txt.contains("Keychron K2 Pro"));
        assert!(sensors_txt.contains("52.3"));
        assert!(sensors_txt.contains("WD Black SN850X"));

        state.monitor_subview = MonitorSubView::Network;
        let net_txt = draw_to_string(&mut state, 140, 40);
        assert!(net_txt.contains("1.1.1.1"));

        state.apply_action(Action::SelectTab(TabId::Disk));
        state.disk_subview = DiskSubView::Tree;
        state.focus_pane = FocusPane::Inspector;
        let disk_txt = draw_to_string(&mut state, 140, 40);
        assert!(disk_txt.contains("nas.local"));
    }
}

#[test]
fn v14_masked_prompt_modal_zeroizes_on_cancel_submit_and_drop() {
    let mut state = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_scan_source_path = Some(PathBuf::from("/dev/sda1"));

    // 1. Direct PromptModal zeroize_masked_input + Drop clears masked buffer
    let mut pm = PromptModal::new(
        "Unlock",
        "Passphrase",
        "top-secret-key",
        true,
        PromptAction::RecoveryUnlockPassphrase {
            source_path: PathBuf::from("/dev/sda1"),
            partition_offset: 0,
            partition_length: None,
        },
    );
    assert_eq!(pm.value(), "top-secret-key");
    assert!(
        pm.input.value().is_empty(),
        "masked prompt must never copy secret into tui_input"
    );
    pm.zeroize_masked_input();
    assert_eq!(pm.value(), "");
    drop(pm);

    // 2. Cancel closes & zeroizes masked prompt without dispatching
    state.apply_action(Action::RecoveryPromptUnlockVolume);
    type_into_prompt(&mut state, "cancel-secret");
    assert_eq!(
        state.prompt_modal.as_ref().unwrap().value(),
        "cancel-secret"
    );
    assert!(
        state
            .prompt_modal
            .as_ref()
            .unwrap()
            .input
            .value()
            .is_empty()
    );
    let cancel_eff = state.apply_action(Action::Cancel);
    assert!(cancel_eff.is_empty());
    assert!(state.prompt_modal.is_none());

    // 3. Submit closes masked prompt & dispatches redacted UnlockEncryptedVolume
    state.apply_action(Action::RecoveryPromptUnlockVolume);
    type_into_prompt(&mut state, "submit-secret");
    let sub_eff = state.apply_action(Action::Confirm);
    assert!(state.prompt_modal.is_none());
    assert!(sub_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::UnlockEncryptedVolume { .. })
    )));
}

#[test]
fn v14_fill_mode_and_live_mp4_and_acr_stitch_gate_behind_confirm_modal() {
    let mut state = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_subview = RecoverySubView::SessionsImaging;
    state.recovery_dry_run = false;
    state.mp4_repair_dry_run = false;

    // 1. ddrescue --fill-mode requires ConfirmModal when recovery_dry_run == false
    state.apply_action(Action::RecoveryPromptDdrescueFillMode);
    assert!(state.prompt_modal.is_some());
    let pre_fill = state.apply_action(Action::Confirm);
    assert!(
        pre_fill.is_empty(),
        "live --fill-mode must open ConfirmModal before dispatching"
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplyDdrescueFillMode { dry_run: false, .. })
    ));
    let cancel_fill = state.apply_action(Action::Cancel);
    assert!(cancel_fill.is_empty());

    state.apply_action(Action::RecoveryPromptDdrescueFillMode);
    state.apply_action(Action::Confirm);
    let fill_dispatch = state.apply_action(Action::Confirm);
    assert!(fill_dispatch.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ApplyDdrescueFillMode { dry_run: false, .. })
    )));

    // 2. Live streaming MP4 repair requires ConfirmModal
    let mp4_pre = state.apply_action(Action::RecoveryRepairMp4Streaming);
    assert!(
        mp4_pre.is_empty(),
        "live RepairMp4Streaming must gate behind ConfirmModal"
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RepairMp4Streaming { dry_run: false, .. })
    ));
    let mp4_dispatch = state.apply_action(Action::Confirm);
    assert!(mp4_dispatch.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RepairMp4Streaming { dry_run: false, .. })
    )));

    // 3. Live ACR stitch requires ConfirmModal
    state.apply_action(Action::RecoveryPromptAcrStitch);
    assert!(state.prompt_modal.is_some());
    let acr_pre = state.apply_action(Action::Confirm);
    assert!(
        acr_pre.is_empty(),
        "live StitchCameraVideoAcr must gate behind ConfirmModal"
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::StitchCameraVideoAcr { .. })
    ));
    let acr_dispatch = state.apply_action(Action::Confirm);
    assert!(acr_dispatch.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::StitchCameraVideoAcr { .. })
    )));
}

#[test]
fn v14_nsrl_toggle_wires_start_recovery_scan_and_applies_filtered_event() {
    let mut state = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_subview = RecoverySubView::DeepScan;
    state.recovery_drives = vec![DriveEntry {
        id: "sda1".to_string(),
        name: "Data".to_string(),
        device_path: PathBuf::from("/dev/sda1"),
        mount_points: Vec::new(),
        total_bytes: 1024 * 1024 * 1024,
        sector_size: 512,
        filesystem: Some("ext4".to_string()),
        removable: false,
        is_ssd: Some(false),
        is_system_volume: false,
        encryption: broomie_core::recovery::EncryptionStatus::Unencrypted,
        scheme: broomie_core::recovery::PartitionScheme::Gpt,
    }];

    state.apply_action(Action::RecoveryToggleNsrlFilter);
    assert!(state.nsrl_skip_known_good);

    let scan_eff = state.apply_action(Action::TriggerScan);
    assert!(scan_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::StartRecoveryScan {
            nsrl_skip_known_good: Some(true),
            ..
        })
    )));

    state.apply_event(CoreEvent::NsrlKnownGoodFiltered(Box::new(
        NsrlFilterReport {
            total_candidates: 25,
            skipped_known_good: 11,
            retained_candidates: 14,
            bytes_hashed: 8192,
            skipped_oversize: 0,
        },
    )));
    assert_eq!(
        state
            .nsrl_filter_report
            .as_ref()
            .map(|r| r.skipped_known_good),
        Some(11)
    );

    let rendered = draw_to_string(&mut state, 140, 64);
    assert!(rendered.contains("11"));
}

#[test]
fn tui01_masked_passphrase_preserves_whitespace_and_redacts_debug() {
    let mut state = new_mock_state();
    state.apply_action(Action::SelectTab(TabId::Recovery));
    state.recovery_scan_source_path = Some(PathBuf::from("/dev/sda2"));
    state.apply_action(Action::RecoveryPromptUnlockVolume);

    let secret_with_spaces = "  lead-and-trail  ";
    type_into_prompt(&mut state, secret_with_spaces);
    let dbg = format!("{:?}", state.prompt_modal.as_ref().expect("prompt"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("lead-and-trail"));

    let eff = state.apply_action(Action::Confirm);
    let dispatched_secret = eff.into_iter().find_map(|e| match e {
        TuiEffect::DispatchCore(CoreCommand::UnlockEncryptedVolume {
            credential: broomie_core::recovery::UnlockCredential::Passphrase(ref k),
            ..
        }) => Some(k.expose().to_string()),
        _ => None,
    });
    assert_eq!(dispatched_secret.as_deref(), Some(secret_with_spaces));
}

#[test]
fn tui02_tui05_tui06_mouse_routing_dry_run_sync_and_windowing() {
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};
    use broomie_core::recovery::{
        MediaCategory, Recoverability, RecoveryCandidate, RecoveryTier, ValidationLevel,
    };

    let mut state = new_mock_state();

    // TUI-04: Dashboard advertises [8] for Coding Agents
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let dash_txt = draw_to_string(&mut state, 120, 40);
    assert!(
        dash_txt.contains("[8]"),
        "Dashboard must show [8] for Agents"
    );

    // TUI-05: [N] toggles mp4_repair_dry_run in lockstep with recovery_dry_run
    state.apply_action(Action::SelectTab(TabId::Recovery));
    assert!(!state.recovery_dry_run && !state.mp4_repair_dry_run);
    state.apply_action(Action::RecoveryToggleDryRun);
    assert!(state.recovery_dry_run && state.mp4_repair_dry_run);
    let mp4_eff = state.apply_action(Action::RecoveryRepairMp4Streaming);
    assert!(mp4_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RepairMp4Streaming { dry_run: true, .. })
    )));

    // TUI-02: Recovery DeepScan 1-row header offset + TUI-06 >4 drive selector windowing
    state.recovery_subview = RecoverySubView::DeepScan;
    state.recovery_drives = (0..7)
        .map(|i| DriveEntry {
            id: format!("sd{i}"),
            name: format!("Drive {i}"),
            device_path: PathBuf::from(format!("/dev/sd{i}")),
            mount_points: Vec::new(),
            total_bytes: 1024 * 1024,
            sector_size: 512,
            filesystem: Some("ext4".to_string()),
            removable: true,
            is_ssd: Some(false),
            is_system_volume: false,
            encryption: broomie_core::recovery::EncryptionStatus::Unencrypted,
            scheme: broomie_core::recovery::PartitionScheme::Gpt,
        })
        .collect();
    state.recovery_drive_selected = 6;
    state.recovery_candidates = (0..5)
        .map(|i| RecoveryCandidate {
            id: i + 1,
            tier: RecoveryTier::RawCarving,
            kind: "PNG".to_string(),
            category: MediaCategory::Image,
            extension: "png".to_string(),
            original_name: Some(format!("cand_{i}.png")),
            virtual_path: None,
            offset: (i + 1) * 4096,
            extents: Vec::new(),
            size_bytes: 1024,
            validation: ValidationLevel::Unverified,
            recoverability: Recoverability::High,
            timestamps: Default::default(),
            resident_data: None,
        })
        .collect();
    let rec_txt = draw_to_string(&mut state, 120, 40);
    assert!(
        rec_txt.contains("Drive 6"),
        "Recovery drive selector must window >4 drives cleanly"
    );
    let click_row1 = Action::MouseClick(state.list_body_area.x + 1, state.list_body_area.y + 1);
    state.apply_action(click_row1);
    assert_eq!(
        state.recovery_candidate_selected, 1,
        "DeepScan MouseClick must account for 1-row table header"
    );

    // TUI-02: Agents catalog overlay MouseClick updates agents_catalog_selected
    state.apply_action(Action::SelectTab(TabId::Agents));
    state.apply_action(Action::ToggleAgentsCatalog);
    let _ = draw_to_string(&mut state, 120, 40);
    state.apply_action(Action::MouseClick(
        state.list_body_area.x + 1,
        state.list_body_area.y + 2,
    ));
    assert_eq!(state.agents_catalog_selected, 2);
    state.apply_action(Action::Cancel);

    // TUI-06: UninstallReview scrolls to focused leftover item
    state.apply_action(Action::SelectTab(TabId::Apps));
    let app = InstalledApp {
        name: "ScrollApp".to_string(),
        identifier: "com.test.scroll".to_string(),
        version: Some("1.0".to_string()),
        source: AppSource::Pacman,
        install_path: None,
        estimated_size_bytes: None,
        installed_at: None,
        icon_path: None,
    };
    let remnants: Vec<AppRemnant> = (0..30)
        .map(|i| AppRemnant {
            app_name: "ScrollApp".to_string(),
            path: PathBuf::from(format!("/tmp/remnant-{i:02}")),
            kind: RemnantKind::Cache,
            size_bytes: 1024,
        })
        .collect();
    state.open_uninstall_review(app, &remnants);
    if let Some(rev) = &mut state.uninstall_review {
        rev.selected_idx = 27;
    }
    let modal_txt = draw_to_string(&mut state, 90, 24);
    assert!(
        state
            .uninstall_review
            .as_ref()
            .is_some_and(|r| r.scroll_offset > 0),
        "UninstallReview scroll_offset must advance"
    );
    assert!(
        modal_txt.contains("remnant-27"),
        "UninstallReview must display scrolled item remnant-27"
    );
}

#[test]
fn phase3_monitor_surfaces_otlp_alert_sinks_wifi_energy_and_sys_spec() {
    use broomie_core::events::{AlertSinkTestStatus, NetworkContextSnapshot, OtlpPushReport};
    use broomie_core::monitor::{
        EnrichedRemoteEndpoint, LanNeighborEntry, ProcessDetailSnapshot, SystemHardwareSpec,
        WifiConnectionObservation,
    };

    let mut state = new_mock_state();
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.backend_read_only = false;
    state.config.otlp.enabled = true;
    state.config.otlp.endpoint = "https://otel.example.com:4318/v1/metrics?tok=secret".to_string();
    state.config.alert_sinks = vec![broomie_core::monitor::AlertSinkConfig::Slack {
        webhook_url: "https://hooks.slack.com/services/T1/B1/SECRET".to_string(),
    }];

    state.apply_action(Action::SelectTab(TabId::Monitor));
    state.apply_event(CoreEvent::ResourceTick(Box::new(ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 32.0,
        cpu_per_core: vec![32.0],
        load_avg: [1.0, 0.8, 0.6],
        mem_total_bytes: 32 * 1024 * 1024 * 1024,
        mem_used_bytes: 16 * 1024 * 1024 * 1024,
        mem_available_bytes: 16 * 1024 * 1024 * 1024,
        swap_total_bytes: 0,
        swap_used_bytes: 0,
        net_rx_bytes_per_sec: 1024.0,
        net_tx_bytes_per_sec: 512.0,
        net_total_rx_bytes: 0,
        net_total_tx_bytes: 0,
        disks: Vec::new(),
        top_processes: vec![TopProcessEntry {
            pid: 5150,
            name: "cloud-sync".to_string(),
            cpu_percent: 14.5,
            mem_bytes: 256 * 1024 * 1024,
            disk_write_bytes_per_sec: 8192.0,
            energy_impact_score: Some(29.0),
            ..Default::default()
        }],
        process_energy: vec![ProcessEnergyImpact {
            pid: 5150,
            name: "cloud-sync".to_string(),
            power_score: 29.0,
            cpu_percent: 14.5,
            wakeups_per_sec: 410.0,
            disk_io_bytes_per_sec: 8192.0,
            gpu_busy_percent: None,
            impact_tier: EnergyImpactTier::High,
        }],
        cpu_temp_celsius: Some(64.0),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: Some(SystemHardwareSpec {
            cpu_brand: "Apple M3 Pro".to_string(),
            logical_cores: 12,
            p_cores: 6,
            e_cores: 6,
            total_memory_bytes: 32 * 1024 * 1024 * 1024,
            os_version: Some("macOS 15.2".to_string()),
            kernel_version: Some("24.2.0".to_string()),
            uptime_secs: 90_000,
        }),
    })));

    // Overview shows CPU brand + uptime strip
    let ov_txt = draw_to_string(&mut state, 140, 38);
    assert!(ov_txt.contains("Apple M3 Pro"));

    // Entering Network queues SampleNetworkContext; render shows Wi-Fi SSID & LAN count
    let net_eff = state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Network));
    assert!(net_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SampleNetworkContext)
    )));
    state.apply_event(CoreEvent::NetworkContextReady(Box::new(
        NetworkContextSnapshot {
            wifi: vec![WifiConnectionObservation {
                interface: Some("wlan0".to_string()),
                ssid: "HomeMesh-6E".to_string(),
                bssid: None,
                security: Some("WPA3".to_string()),
                signal_dbm: Some(-48),
                channel: Some(6),
                is_connected: true,
                ..Default::default()
            }],
            lan_neighbors: vec![LanNeighborEntry {
                ip: "192.168.1.1".to_string(),
                mac: "aa:bb:cc:dd:ee:01".to_string(),
                interface: Some("wlan0".to_string()),
                state: Some("REACHABLE".to_string()),
            }],
            interfaces: vec![broomie_core::monitor::NetworkInterfaceSummary {
                name: "wlan0".to_string(),
                ipv4: Some("192.168.1.42/24".to_string()),
                ipv6: None,
                gateway: Some("192.168.1.1".to_string()),
                dns_servers: vec!["1.1.1.1".to_string()],
                link_speed_mbps: Some(866),
                mac_address: None,
                is_virtual: false,
                rx_bytes: 0,
                tx_bytes: 0,
                is_up: true,
                is_wifi: true,
            }],
            dns_posture: None,
            tailscale_exposures: Vec::new(),
            public_ip: None,
            public_ip_updated_at: None,
            latency: None,
            sampled_at: Utc::now(),
        },
    )));
    let net_txt = draw_to_string(&mut state, 130, 36);
    assert!(net_txt.contains("HomeMesh-6E"));

    // Hardware [B] dispatches run_benchmark=true
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Hardware));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('B'), KeyModifiers::SHIFT),
            &state
        ),
        Action::ProbeSsdReadBenchmark
    );
    let hw_txt = draw_to_string(&mut state, 130, 36);
    assert!(hw_txt.contains("cloud-sync"));
    assert!(hw_txt.contains("410"));

    // Automation [O] and [W] dispatch OTLP push & alert sink test, never leaking tokens
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Automation));
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('O'), KeyModifiers::SHIFT),
            &state
        ),
        Action::PushOtlpMetricsNow
    );
    assert_eq!(
        map_key_event(
            KeyEvent::new(KeyCode::Char('W'), KeyModifiers::SHIFT),
            &state
        ),
        Action::TestAlertSinksNow
    );
    state.apply_event(CoreEvent::OtlpPushCompleted(OtlpPushReport {
        succeeded: true,
        status_code: Some(200),
        metrics_sent: 18,
        endpoint: "https://otel.example.com:4318/v1/metrics".to_string(),
        message: "HTTP 200 · 18 metrics pushed".to_string(),
        pushed_at: Utc::now(),
    }));
    state.apply_event(CoreEvent::AlertSinksTested {
        results: vec![AlertSinkTestStatus {
            sink_index: 0,
            sink_kind: "slack".to_string(),
            redacted_target: "https://hooks.slack.com/…".to_string(),
            succeeded: true,
            status_code: Some(200),
            message: "HTTP 200 OK".to_string(),
        }],
        tested_at: Utc::now(),
    });
    let auto_txt = draw_to_string(&mut state, 130, 36);
    assert!(auto_txt.contains("HTTP 200"));
    assert!(!auto_txt.contains("SECRET"));
    assert!(!auto_txt.contains("tok=secret"));

    // Process detail inspector renders enriched remotes & wakeups
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Processes));
    state.process_inspector_open = true;
    state.selected_process_pid = Some(5150);
    state.apply_event(CoreEvent::ProcessDetailReady(Box::new(
        ProcessDetailSnapshot {
            pid: 5150,
            ppid: Some(1),
            name: "cloud-sync".to_string(),
            cmdline: vec!["cloud-sync".to_string()],
            exe_path: None,
            cwd: None,
            user: None,
            uptime_secs: 600,
            cpu_percent: 14.5,
            mem_bytes: 256 * 1024 * 1024,
            thread_count: Some(8),
            open_fd_count: Some(32),
            disk_read_bytes_per_sec: 0.0,
            disk_write_bytes_per_sec: 8192.0,
            listening_ports: Vec::new(),
            remote_endpoints: vec!["1.1.1.1:443".to_string()],
            enriched_remotes: vec![EnrichedRemoteEndpoint {
                endpoint: "1.1.1.1:443".to_string(),
                remote_host: "1.1.1.1".to_string(),
                remote_port: Some(443),
                service_name: Some("HTTPS".to_string()),
                service_category: Some("Web".to_string()),
                country_code: Some("US".to_string()),
                country_name: Some("United States".to_string()),
                asn: Some(13335),
                asn_org: Some("Cloudflare".to_string()),
            }],
            is_protected_system_pid: false,
        },
    )));
    let proc_txt = draw_to_string(&mut state, 140, 36);
    assert!(proc_txt.contains("HTTPS") && proc_txt.contains("AS13335"));
}

#[test]
fn v14_phase4_monitor_ports_blockers_pinning_timeline_and_boot_diff_parity() {
    use broomie_core::events::AutomationEvent;
    use broomie_core::monitor::{
        AlertSeverity, BatteryHealth, BootPhaseKind, BootPhaseSpan, BootProfileReport,
        BootServiceDelta, HardwareHealthSnapshot, ListeningPortEntry, MemoryComposition,
        ResourceSnapshot, SleepBlockerEntry, SocketConnectionRow, SocketInspectionSnapshot,
        TopProcessEntry,
    };

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.backend_read_only = false;
    state.apply_action(Action::SelectTab(TabId::Monitor));

    state.apply_event(CoreEvent::ResourceTick(Box::new(ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 24.0,
        cpu_per_core: vec![24.0],
        load_avg: [1.2, 0.9, 0.7],
        mem_total_bytes: 16_000_000_000,
        mem_used_bytes: 5_500_000_000,
        mem_available_bytes: 10_500_000_000,
        swap_total_bytes: 2_000_000_000,
        swap_used_bytes: 512_000_000,
        net_rx_bytes_per_sec: 1024.0,
        net_tx_bytes_per_sec: 512.0,
        net_total_rx_bytes: 0,
        net_total_tx_bytes: 0,
        disks: Vec::new(),
        top_processes: vec![TopProcessEntry {
            pid: 4203,
            name: "vite".to_string(),
            cpu_percent: 12.0,
            mem_bytes: 256 * 1024 * 1024,
            ..Default::default()
        }],
        process_energy: Vec::new(),
        cpu_temp_celsius: Some(58.0),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        memory_composition: Some(MemoryComposition {
            active_bytes: 4_000_000_000,
            wired_bytes: 1_000_000_000,
            compressed_bytes: 500_000_000,
            cached_reclaimable_bytes: 2_000_000_000,
            free_bytes: 8_500_000_000,
            swap_used_bytes: 512_000_000,
            swap_total_bytes: 2_000_000_000,
            page_ins_per_sec: Some(95.0),
            page_outs_per_sec: Some(12.0),
            swap_ins_per_sec: Some(3.0),
            swap_outs_per_sec: Some(0.0),
        }),
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    })));

    // Hardware battery power/ETA + Sleep Blockers
    state.hardware_health = Some(HardwareHealthSnapshot {
        battery: Some(BatteryHealth {
            present: true,
            percent: Some(84.0),
            charging: false,
            cycle_count: Some(120),
            max_capacity_percent: Some(92.0),
            detail: "Discharging".to_string(),
            power_watts: Some(-11.2),
            time_remaining_mins: Some(255),
            adapter_watts: None,
            temp_celsius: Some(32.5),
            ..Default::default()
        }),
        smart_disks: Vec::new(),
        bluetooth_batteries: Vec::new(),
    });

    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Hardware));
    state.apply_event(CoreEvent::SleepBlockersReady(vec![SleepBlockerEntry {
        pid: Some(4201),
        process_name: "backupd".to_string(),
        assertion_type: "PreventUserIdleSystemSleep".to_string(),
        reason: "Nightly backup".to_string(),
        duration_secs: Some(600),
    }]));
    let hw_txt = draw_to_string(&mut state, 140, 38);
    assert!(hw_txt.contains("backupd") && hw_txt.contains("-11.2W"));

    // Processes pin & pinned filter
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Processes));
    state.apply_action(map_key_event(
        KeyEvent::new(KeyCode::Char('*'), KeyModifiers::NONE),
        &state,
    ));
    assert!(!state.pinned_pids.is_empty());
    let proc_txt = draw_to_string(&mut state, 140, 36);
    assert!(proc_txt.contains('★'));

    // Network [L] Listening Ports + [s] socket filter + [y] copy URL + [x] confirmed stop
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Network));
    state.apply_event(CoreEvent::SocketInspectionReady(Box::new(
        SocketInspectionSnapshot {
            connections: vec![SocketConnectionRow {
                pid: 4203,
                process_name: "vite".to_string(),
                protocol: "tcp".to_string(),
                state: "LISTEN".to_string(),
                local_addr: "127.0.0.1".to_string(),
                local_port: 5173,
                remote_addr: None,
                remote_port: None,
                service: Some("vite-hmr".to_string()),
                country_code: None,
                asn_org: None,
            }],
            listening_ports: vec![ListeningPortEntry {
                port: 5173,
                protocol: "tcp".to_string(),
                bind_addr: "127.0.0.1".to_string(),
                pid: 4203,
                process_name: "vite".to_string(),
                service: Some("vite-hmr".to_string()),
                is_loopback: true,
            }],
        },
    )));
    let l_act = map_key_event(
        KeyEvent::new(KeyCode::Char('L'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(l_act, Action::ToggleMonitorNetworkPortsView);
    state.apply_action(l_act);
    assert!(state.monitor_network_ports_view);

    let y_act = map_key_event(
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(y_act, Action::CopySelectedListeningPortUrl);
    let y_eff = state.apply_action(y_act);
    assert!(
        y_eff
            .iter()
            .any(|e| matches!(e, TuiEffect::CopyClipboard(u) if u == "http://localhost:5173"))
    );

    let s_act = map_key_event(
        KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(s_act, Action::CycleMonitorSocketStateFilter);
    state.apply_action(s_act);
    assert_eq!(state.monitor_socket_state_filter, 1);

    let x_act = map_key_event(
        KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
        &state,
    );
    assert_eq!(x_act, Action::RequestQuitMonitorProcess { force: false });
    state.apply_action(x_act);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::QuitMonitorProcess { pid: 4203, .. })
    ));
    state.apply_action(Action::Cancel);

    let ports_txt = draw_to_string(&mut state, 140, 36);
    assert!(ports_txt.contains("5173") && ports_txt.contains("vite"));

    // Automation timeline + boot baseline diff + [X] CSV export
    state.apply_action(Action::SelectMonitorSubView(MonitorSubView::Automation));
    state.apply_event(CoreEvent::BootProfileReady(Box::new(BootProfileReport {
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
    })));
    state.apply_event(CoreEvent::BootProfileDeltasReady(vec![BootServiceDelta {
        name: "NetworkManager-wait-online.service".to_string(),
        current_ms: 1_840,
        previous_ms: 1_420,
        delta_ms: 420,
    }]));
    state.apply_event(CoreEvent::AutomationEventRecorded(AutomationEvent {
        timestamp: Utc::now(),
        kind: "trigger".to_string(),
        title: "High CPU Alert".to_string(),
        detail: "CPU 95%".to_string(),
        severity: AlertSeverity::Warning,
    }));
    let auto_txt = draw_to_string(&mut state, 140, 40);
    assert!(auto_txt.contains("+420ms"));

    let x_csv = map_key_event(
        KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT),
        &state,
    );
    assert_eq!(x_csv, Action::ExportBootProfileCsv);
    let csv_eff = state.apply_action(x_csv);
    assert!(csv_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ExportBootProfileCsv { .. })
    )));
}
