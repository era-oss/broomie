#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::daemon::server::{is_background_job_allowed, is_mutating_command};
use broomie_core::platform::{
    ElevationTool, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
};
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    MockCoreBackend, RealCoreBackend, ScanProfile, build_cleanup_plan, parse_virustotal_file_json,
    verify_cleanup_plan,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn linux_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "v040-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(32);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect("backend command should succeed");
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir parent");
    }
    std::fs::write(path, data).expect("write test file");
}

fn sample_clean_item(id: &str, path: PathBuf, size_bytes: u64, selected: bool) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "test.cleaner".to_string(),
        label: format!("Sample {id}"),
        path,
        allowed_root: None,
        size_bytes,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: selected,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

/// Minimal valid JPEG containing an APP1 EXIF segment (`Exif\0\0...`) followed by SOS + EOI.
fn sample_jpeg_with_exif() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xFF, 0xD8]); // SOI
    // APP1 EXIF payload
    let exif_payload = b"Exif\0\0MM\0*\0\0\0\x08\0\0\0\0\0\0";
    let app1_len = (exif_payload.len() + 2) as u16;
    out.extend_from_slice(&[0xFF, 0xE1]);
    out.extend_from_slice(&app1_len.to_be_bytes());
    out.extend_from_slice(exif_payload);
    // COM segment
    let com_payload = b"Camera comment";
    let com_len = (com_payload.len() + 2) as u16;
    out.extend_from_slice(&[0xFF, 0xFE]);
    out.extend_from_slice(&com_len.to_be_bytes());
    out.extend_from_slice(com_payload);
    // SOS + minimal scan data + EOI
    out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    out.extend_from_slice(&[0x12, 0x34, 0xFF, 0xD9]);
    out
}

#[test]
fn f22a_cleanup_plan_sha256_is_deterministic_and_rejects_tampering() {
    let a = sample_clean_item("item:a", PathBuf::from("/tmp/cache/a"), 1024, true);
    let b = sample_clean_item("item:b", PathBuf::from("/tmp/cache/b"), 2048, false);

    let plan_forward = build_cleanup_plan(
        ScanProfile::Quick,
        DeletionMode::Trash,
        vec![a.clone(), b.clone()],
    )
    .expect("build forward plan");
    let plan_reversed = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, vec![b, a])
        .expect("build reversed plan");

    assert_eq!(plan_forward.total_bytes, 3072);
    assert_eq!(plan_forward.selected_bytes, 1024);
    assert_eq!(plan_forward.plan_sha256.len(), 64);
    assert_eq!(plan_forward.plan_sha256, plan_reversed.plan_sha256);
    assert_eq!(plan_forward.items[0].id, "item:a");
    assert_eq!(plan_reversed.items[0].id, "item:a");

    verify_cleanup_plan(&plan_forward, None).expect("self-verification passes");
    verify_cleanup_plan(
        &plan_forward,
        Some(&plan_forward.plan_sha256.to_ascii_uppercase()),
    )
    .expect("case-insensitive expected sha passes");

    // Wrong expected SHA-256 fails closed
    let err = verify_cleanup_plan(&plan_forward, Some(&"0".repeat(64)))
        .expect_err("wrong expected sha must fail");
    assert!(err.to_string().contains("mismatch"));

    // Malformed expected SHA-256 fails closed
    assert!(verify_cleanup_plan(&plan_forward, Some("not-hex")).is_err());
    assert!(verify_cleanup_plan(&plan_forward, Some("")).is_err());

    // Tampering item path fails closed
    let mut tampered_path = plan_forward.clone();
    tampered_path.items[0].path = PathBuf::from("/tmp/cache/evil");
    assert!(verify_cleanup_plan(&tampered_path, None).is_err());

    // Tampering item size fails closed
    let mut tampered_size = plan_forward.clone();
    tampered_size.items[0].size_bytes = 9999;
    assert!(verify_cleanup_plan(&tampered_size, None).is_err());

    // Tampering deletion mode fails closed
    let mut tampered_mode = plan_forward.clone();
    tampered_mode.deletion_mode = DeletionMode::Permanent;
    assert!(verify_cleanup_plan(&tampered_mode, None).is_err());

    // Tampering version fails closed
    let mut tampered_ver = plan_forward.clone();
    tampered_ver.version = 99;
    assert!(verify_cleanup_plan(&tampered_ver, None).is_err());

    // Tampering stored plan_sha256 fails closed
    let mut tampered_hash = plan_forward;
    tampered_hash.plan_sha256 = "f".repeat(64);
    assert!(verify_cleanup_plan(&tampered_hash, None).is_err());
}

#[tokio::test]
async fn f22a_generate_cleanup_plan_command_works_read_only_real_and_mock() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let thumb_file = home.join(".cache/thumbnails/normal/test.png");
    write_file(&thumb_file, &vec![5u8; 4096]);

    let paths = StandardPaths::for_home(home);
    let ro_backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), None)
            .expect("real backend")
            .with_read_only(true);

    let events = dispatch(
        &ro_backend,
        CoreCommand::GenerateCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: DeletionMode::Trash,
            filter: None,
        },
    )
    .await;
    match events.as_slice() {
        [CoreEvent::CleanupPlanReady(plan)] => {
            verify_cleanup_plan(plan, None).expect("generated plan must verify cleanly");
            assert!(
                thumb_file.exists(),
                "GenerateCleanupPlan must not mutate disk"
            );
        }
        other => panic!("unexpected events: {other:?}"),
    }

    let mock = MockCoreBackend::new();
    let mock_events = dispatch(
        &mock,
        CoreCommand::GenerateCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: DeletionMode::DryRun,
            filter: None,
        },
    )
    .await;
    match mock_events.as_slice() {
        [CoreEvent::CleanupPlanReady(plan)] => {
            assert!(!plan.items.is_empty());
            verify_cleanup_plan(plan, Some(&plan.plan_sha256)).expect("mock cleanup plan verifies");
        }
        other => panic!("unexpected mock events: {other:?}"),
    }
}

#[tokio::test]
async fn f05_f06_f07_f08_dev_and_ai_scans_real_and_mock() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    // F05: synthetic Ollama orphan blob
    let orphan_blob = home.join(".ollama/models/blobs/sha256-deadbeef1234");
    write_file(&orphan_blob, &vec![1u8; 2048]);

    // F06: synthetic Claude Code project transcript
    let claude_transcript = home.join(".claude/projects/sample-proj/session.jsonl");
    write_file(&claude_transcript, b"{\"type\":\"user\"}\n");

    // F07: synthetic Git repo with orphaned worktree admin entry
    let repo_root = home.join("Projects/demo-repo");
    std::fs::create_dir_all(repo_root.join(".git/objects")).expect("mkdir .git/objects");
    write_file(&repo_root.join(".git/HEAD"), b"ref: refs/heads/main\n");
    write_file(
        &repo_root.join(".git/worktrees/ghost-wt/gitdir"),
        format!("{}/.git\n", home.join("Projects/missing-wt").display()).as_bytes(),
    );
    write_file(
        &repo_root.join(".git/worktrees/ghost-wt/HEAD"),
        b"ref: refs/heads/feat/ghost\n",
    );

    // F08: synthetic Gradle cache + Cargo registry store
    write_file(
        &home.join(".gradle/caches/modules-2/sample.jar"),
        &vec![2u8; 1024],
    );
    write_file(
        &home.join(".cargo/registry/cache/sample.crate"),
        &vec![3u8; 1024],
    );

    let paths = StandardPaths::for_home(home.clone());
    let ro_backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), None)
            .expect("real backend")
            .with_read_only(true);

    // F05
    let ai_evs = dispatch(&ro_backend, CoreCommand::ScanAiModels).await;
    match ai_evs.as_slice() {
        [CoreEvent::AiModelsReady(inv)] => {
            assert_eq!(inv.orphan_blobs.len(), 1);
            assert!(inv.orphan_bytes >= 2048);
        }
        other => panic!("unexpected F05 events: {other:?}"),
    }

    // F06
    let agent_evs = dispatch(&ro_backend, CoreCommand::ScanAgentStorage).await;
    assert!(matches!(
        agent_evs.as_slice(),
        [CoreEvent::AgentStorageReady(_)]
    ));

    // F07 with empty roots (defaults to [home])
    let git_evs = dispatch(
        &ro_backend,
        CoreCommand::ScanGitHygiene { roots: Vec::new() },
    )
    .await;
    match git_evs.as_slice() {
        [CoreEvent::GitHygieneReady(report)] => {
            assert_eq!(report.repos.len(), 1);
            assert_eq!(report.worktrees.len(), 1);
            assert!(report.worktrees[0].is_orphaned);
        }
        other => panic!("unexpected F07 events: {other:?}"),
    }

    // F08
    let dev_evs = dispatch(&ro_backend, CoreCommand::ScanDevInfra).await;
    match dev_evs.as_slice() {
        [CoreEvent::DevInfraReady(inv)] => {
            assert!(inv.android_gradle.total_bytes >= 1024);
            assert!(inv.toolchains.total_apparent_bytes >= 1024);
        }
        other => panic!("unexpected F08 events: {other:?}"),
    }

    // Mock coverage for F05..F08
    let mock = MockCoreBackend::new();
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanAiModels).await.as_slice(),
        [CoreEvent::AiModelsReady(inv)] if !inv.models.is_empty() && !inv.orphan_blobs.is_empty()
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanAgentStorage).await.as_slice(),
        [CoreEvent::AgentStorageReady(rep)] if !rep.entries.is_empty()
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanGitHygiene { roots: vec![] }).await.as_slice(),
        [CoreEvent::GitHygieneReady(rep)] if !rep.repos.is_empty() && !rep.worktrees.is_empty()
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanDevInfra).await.as_slice(),
        [CoreEvent::DevInfraReady(inv)] if !inv.toolchains.entries.is_empty()
    ));
}

#[tokio::test]
async fn f13_persistence_audit_and_virustotal_opt_in_guard_and_parser() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let helper_bin = home.join(".local/bin/sample-agent");
    write_file(&helper_bin, b"#!/bin/sh\necho hi\n");
    write_file(
        &home.join(".config/systemd/user/sample-agent.service"),
        format!("[Service]\nExecStart={}\n", helper_bin.display()).as_bytes(),
    );

    // Config Debug must NEVER leak virustotal_api_key
    let secret_cfg = BroomieConfig {
        virustotal_api_key: Some("vt-super-secret-api-key-999".to_string()),
        ..BroomieConfig::default()
    };
    let dbg_str = format!("{secret_cfg:?}");
    assert!(!dbg_str.contains("vt-super-secret-api-key-999"));
    assert!(dbg_str.contains("[REDACTED]"));

    // Default config keeps virustotal_api_key = None
    assert!(BroomieConfig::default().virustotal_api_key.is_none());

    let paths = StandardPaths::for_home(home);
    let ro_backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), None)
            .expect("real backend")
            .with_read_only(true);

    // AuditPersistence runs 100% locally
    let persist_evs = dispatch(
        &ro_backend,
        CoreCommand::AuditPersistence {
            hide_verified_os: false,
        },
    )
    .await;
    assert!(matches!(
        persist_evs.as_slice(),
        [CoreEvent::PersistenceAuditReady(_)]
    ));

    // Strict opt-in refusal when virustotal_api_key is None
    let (tx, _rx) = mpsc::channel(8);
    let err = ro_backend
        .execute(
            CoreCommand::LookupVirusTotalHash {
                sha256: "a".repeat(64),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("must refuse VirusTotal lookup without API key");
    assert!(err.to_string().contains("opt-in"));

    // Invalid SHA-256 refusal even when API key is configured
    let paths_with_key = StandardPaths::for_home(tmp.path().join("home2"));
    let keyed_backend =
        RealCoreBackend::with_context(linux_profile(), paths_with_key, secret_cfg.clone(), None)
            .expect("keyed backend");
    let (tx2, _rx2) = mpsc::channel(8);
    let sha_err = keyed_backend
        .execute(
            CoreCommand::LookupVirusTotalHash {
                sha256: "not-a-valid-sha256".to_string(),
            },
            tx2,
            CancellationToken::new(),
        )
        .await
        .expect_err("must reject invalid SHA-256 digest");
    assert!(sha_err.to_string().contains("64 hexadecimal"));

    // Pure VirusTotal JSON parser tests
    let sample_json = r#"{
        "data": {
            "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "type": "file",
            "attributes": {
                "meaningful_name": "suspicious.exe",
                "last_analysis_stats": {
                    "malicious": 3,
                    "suspicious": 1,
                    "harmless": 10,
                    "undetected": 56
                }
            }
        }
    }"#;
    let verdict =
        parse_virustotal_file_json(&"A".repeat(64), sample_json).expect("parse valid VT JSON");
    assert_eq!(verdict.sha256, "a".repeat(64));
    assert_eq!(verdict.malicious, 3);
    assert_eq!(verdict.suspicious, 1);
    assert_eq!(verdict.harmless, 10);
    assert_eq!(verdict.undetected, 56);
    assert_eq!(
        verdict.permalink,
        format!("https://www.virustotal.com/gui/file/{}", "a".repeat(64))
    );
    assert!(verdict.detail.contains("suspicious.exe"));

    assert!(parse_virustotal_file_json(&"a".repeat(64), "{}").is_err());

    // MockCoreBackend opt-in refusal and success
    let mock = MockCoreBackend::new();
    let (mtx, _mrx) = mpsc::channel(8);
    assert!(
        mock.execute(
            CoreCommand::LookupVirusTotalHash {
                sha256: "b".repeat(64),
            },
            mtx,
            CancellationToken::new(),
        )
        .await
        .is_err()
    );
    dispatch(&mock, CoreCommand::SaveConfig(Box::new(secret_cfg))).await;
    let vt_evs = dispatch(
        &mock,
        CoreCommand::LookupVirusTotalHash {
            sha256: "b".repeat(64),
        },
    )
    .await;
    assert!(matches!(
        vt_evs.as_slice(),
        [CoreEvent::VirusTotalHashReady(v)] if v.sha256 == "b".repeat(64)
    ));
}

#[tokio::test]
async fn f15_metadata_scrub_safety_audit_and_traces() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let photo = home.join("Pictures/vacation.jpg");
    let raw_jpg = sample_jpeg_with_exif();
    write_file(&photo, &raw_jpg);

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let paths = StandardPaths::for_home(home.clone());
    let backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("backend");

    // 1. InspectFileMetadata
    let inspect_evs = dispatch(
        &backend,
        CoreCommand::InspectFileMetadata {
            path: photo.clone(),
        },
    )
    .await;
    match inspect_evs.as_slice() {
        [CoreEvent::FileMetadataReady(report)] => {
            assert!(report.supported_for_scrub);
            assert!(report.removable_bytes > 0);
        }
        other => panic!("unexpected inspect events: {other:?}"),
    }

    // 2. Dry-run scrub leaves bytes untouched and writes no audit log
    let dry_evs = dispatch(
        &backend,
        CoreCommand::ScrubFileMetadata {
            paths: vec![photo.clone()],
            dry_run: true,
        },
    )
    .await;
    match dry_evs.as_slice() {
        [CoreEvent::MetadataScrubCompleted(results)] => {
            assert_eq!(results.len(), 1);
            assert!(results[0].dry_run);
            assert!(!results[0].scrubbed);
            assert!(results[0].chunks_removed >= 2);
        }
        other => panic!("unexpected dry scrub events: {other:?}"),
    }
    assert_eq!(std::fs::read(&photo).expect("read"), raw_jpg);

    // 3. Live scrub strips EXIF/COM and records audit log
    let live_evs = dispatch(
        &backend,
        CoreCommand::ScrubFileMetadata {
            paths: vec![photo.clone()],
            dry_run: false,
        },
    )
    .await;
    match live_evs.as_slice() {
        [CoreEvent::MetadataScrubCompleted(results)] => {
            assert_eq!(results.len(), 1);
            assert!(!results[0].dry_run);
            assert!(results[0].scrubbed);
            assert!(results[0].bytes_after < results[0].bytes_before);
        }
        other => panic!("unexpected live scrub events: {other:?}"),
    }
    let audit_logs = backend
        .storage()
        .expect("storage")
        .list_audit_logs(10)
        .expect("audit logs");
    assert!(
        audit_logs
            .iter()
            .any(|r| r.cleaner_id == "privacy.metadata_scrub" && r.outcome == "Scrubbed")
    );

    // 4. Reject protected path (.ssh) and symlinks
    let protected = home.join(".ssh/id_ed25519");
    write_file(&protected, &raw_jpg);
    let (tx, _rx) = mpsc::channel(8);
    let prot_err = backend
        .execute(
            CoreCommand::ScrubFileMetadata {
                paths: vec![protected],
                dry_run: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("protected path must be rejected");
    assert!(matches!(prot_err, BroomieError::SafetyViolation(_)));

    #[cfg(unix)]
    {
        let link = home.join("Pictures/link.jpg");
        std::os::unix::fs::symlink(&photo, &link).expect("symlink");
        let (stx, _srx) = mpsc::channel(8);
        let sym_err = backend
            .execute(
                CoreCommand::ScrubFileMetadata {
                    paths: vec![link],
                    dry_run: true,
                },
                stx,
                CancellationToken::new(),
            )
            .await
            .expect_err("symlink must be rejected");
        assert!(matches!(sym_err, BroomieError::SafetyViolation(_)));
    }

    // 5. ScanOsTraces
    write_file(
        &home.join(".local/share/recently-used.xbel"),
        b"<?xml version=\"1.0\"?><xbel/>",
    );
    let trace_evs = dispatch(&backend, CoreCommand::ScanOsTraces).await;
    match trace_evs.as_slice() {
        [CoreEvent::OsTracesReady(entries)] => {
            assert!(!entries.is_empty());
        }
        other => panic!("unexpected trace events: {other:?}"),
    }
}

#[tokio::test]
async fn f15_secret_hygiene_redaction_ssh_perm_fix_privacy_audit_and_nist_probe() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");

    let raw_gh = concat!("ghp", "_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456");
    let raw_openai = concat!("sk-proj", "-secretValue1234567890abcdef");
    write_file(
        &home.join(".zsh_history"),
        format!("export GH_TOKEN={raw_gh}\nexport OPENAI_API_KEY={raw_openai}\n").as_bytes(),
    );

    let ssh_key = home.join(".ssh/id_ed25519");
    write_file(&ssh_key, b"-----BEGIN OPENSSH PRIVATE KEY-----\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ssh_key, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
    }

    // Flatpak override for privacy permissions audit
    write_file(
        &home.join(".local/share/flatpak/overrides/com.example.App"),
        b"[Context]\nfilesystems=host;\ndevices=all;\n",
    );

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let paths = StandardPaths::for_home(home.clone());
    let backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("backend");

    // 1. AuditSecretHygiene strictly redacts all raw secrets
    let sec_evs = dispatch(&backend, CoreCommand::AuditSecretHygiene { max_files: 64 }).await;
    match sec_evs.as_slice() {
        [CoreEvent::SecretHygieneReady(report)] => {
            let serialized = serde_json::to_string(report).expect("serialize");
            assert!(!serialized.contains(raw_gh), "raw GitHub token leaked!");
            assert!(!serialized.contains(raw_openai), "raw OpenAI token leaked!");
            assert!(report.high_count >= 2);
        }
        other => panic!("unexpected secret hygiene events: {other:?}"),
    }

    // 2. FixSshKeyPermissions rejects paths outside ~/.ssh and symlinks
    let outside_file = home.join("outside.key");
    write_file(&outside_file, b"key");
    let (tx_out, _rx_out) = mpsc::channel(8);
    let out_err = backend
        .execute(
            CoreCommand::FixSshKeyPermissions {
                path: outside_file,
                dry_run: false,
            },
            tx_out,
            CancellationToken::new(),
        )
        .await
        .expect_err("must reject file outside ~/.ssh");
    assert!(matches!(out_err, BroomieError::SafetyViolation(_)));

    #[cfg(unix)]
    {
        let ssh_link = home.join(".ssh/id_link");
        std::os::unix::fs::symlink(&ssh_key, &ssh_link).expect("symlink");
        let (tx_sym, _rx_sym) = mpsc::channel(8);
        let sym_err = backend
            .execute(
                CoreCommand::FixSshKeyPermissions {
                    path: ssh_link,
                    dry_run: false,
                },
                tx_sym,
                CancellationToken::new(),
            )
            .await
            .expect_err("must reject symlink inside ~/.ssh");
        assert!(matches!(sym_err, BroomieError::SafetyViolation(_)));

        // Fix live permissions to 0o600 and verify audit + rollback rows
        let fix_evs = dispatch(
            &backend,
            CoreCommand::FixSshKeyPermissions {
                path: ssh_key.clone(),
                dry_run: false,
            },
        )
        .await;
        match fix_evs.as_slice() {
            [
                CoreEvent::SshKeyPermissionsFixed {
                    previous_mode,
                    new_mode,
                    dry_run,
                    ..
                },
            ] => {
                assert_eq!(*previous_mode, Some(0o644));
                assert_eq!(*new_mode, Some(0o600));
                assert!(!dry_run);
            }
            other => panic!("unexpected ssh fix events: {other:?}"),
        }

        use std::os::unix::fs::PermissionsExt;
        let actual_mode = std::fs::metadata(&ssh_key)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(actual_mode, 0o600);

        let storage = backend.storage().expect("storage");
        let audits = storage.list_audit_logs(10).expect("audits");
        assert!(
            audits
                .iter()
                .any(|a| a.cleaner_id == "privacy.ssh_permissions" && a.outcome == "Fixed")
        );
        let rollbacks = storage
            .list_privacy_rollbacks(Some("privacy.ssh_permissions"), 10)
            .expect("rollbacks");
        assert_eq!(rollbacks.len(), 1);
        assert_eq!(rollbacks[0].previous_value, "0644");
        assert_eq!(rollbacks[0].applied_value, "0600");
    }

    // 3. AuditPrivacyPermissions
    let priv_evs = dispatch(&backend, CoreCommand::AuditPrivacyPermissions).await;
    match priv_evs.as_slice() {
        [CoreEvent::PrivacyPermissionsReady(report)] => {
            #[cfg(target_os = "linux")]
            assert!(report.entries.iter().any(|e| e.app_id == "com.example.App"));
            #[cfg(target_os = "macos")]
            assert!(
                !report.entries.is_empty() || report.source_notes.iter().any(|n| n.contains("TCC")),
                "expected macOS TCC report or diagnostic note, got: {report:?}"
            );
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let _ = report;
        }
        other => panic!("unexpected privacy permission events: {other:?}"),
    }

    // 4. ProbeVolumeSanitization
    let vol_evs = dispatch(
        &backend,
        CoreCommand::ProbeVolumeSanitization { path: home.clone() },
    )
    .await;
    match vol_evs.as_slice() {
        [CoreEvent::VolumeSanitizationReady(profile)] => {
            assert!(profile.nist_guidance.contains("NIST SP 800-88"));
        }
        other => panic!("unexpected volume sanitization events: {other:?}"),
    }

    // Mock coverage for F15
    let mock = MockCoreBackend::new();
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::InspectFileMetadata {
                path: PathBuf::from("/home/mock-user/photo.jpg"),
            },
        )
        .await
        .as_slice(),
        [CoreEvent::FileMetadataReady(_)]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::ScrubFileMetadata {
                paths: vec![PathBuf::from("/home/mock-user/photo.jpg")],
                dry_run: true,
            },
        )
        .await
        .as_slice(),
        [CoreEvent::MetadataScrubCompleted(_)]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanOsTraces).await.as_slice(),
        [CoreEvent::OsTracesReady(_)]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::AuditSecretHygiene { max_files: 32 })
            .await
            .as_slice(),
        [CoreEvent::SecretHygieneReady(_)]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::FixSshKeyPermissions {
                path: PathBuf::from("/home/mock-user/.ssh/id_ed25519"),
                dry_run: true,
            },
        )
        .await
        .as_slice(),
        [CoreEvent::SshKeyPermissionsFixed { .. }]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::AuditPrivacyPermissions)
            .await
            .as_slice(),
        [CoreEvent::PrivacyPermissionsReady(_)]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::ProbeVolumeSanitization {
                path: PathBuf::from("/home/mock-user"),
            },
        )
        .await
        .as_slice(),
        [CoreEvent::VolumeSanitizationReady(_)]
    ));
}

#[test]
fn daemon_background_job_classification_for_v040_commands() {
    let read_only_cmds = [
        CoreCommand::GenerateCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: DeletionMode::DryRun,
            filter: None,
        },
        CoreCommand::ScanAiModels,
        CoreCommand::ScanAgentStorage,
        CoreCommand::ScanGitHygiene { roots: Vec::new() },
        CoreCommand::ScanDevInfra,
        CoreCommand::AuditPersistence {
            hide_verified_os: true,
        },
        CoreCommand::LookupVirusTotalHash {
            sha256: "a".repeat(64),
        },
        CoreCommand::InspectFileMetadata {
            path: PathBuf::from("/tmp/test.jpg"),
        },
        CoreCommand::ScanOsTraces,
        CoreCommand::AuditSecretHygiene { max_files: 64 },
        CoreCommand::AuditPrivacyPermissions,
        CoreCommand::ProbeVolumeSanitization {
            path: PathBuf::from("/tmp"),
        },
    ];
    for cmd in &read_only_cmds {
        assert!(
            is_background_job_allowed(cmd),
            "expected read-only command {cmd:?} to be allowed as background job"
        );
        assert!(
            !is_mutating_command(cmd),
            "expected read-only command {cmd:?} to be non-mutating"
        );
    }

    let mutating_cmds = [
        CoreCommand::ScrubFileMetadata {
            paths: vec![PathBuf::from("/tmp/test.jpg")],
            dry_run: false,
        },
        CoreCommand::FixSshKeyPermissions {
            path: PathBuf::from("/home/user/.ssh/id_ed25519"),
            dry_run: false,
        },
        CoreCommand::OptimizeGitRepos {
            targets: Vec::new(),
            dry_run: false,
        },
    ];
    for cmd in &mutating_cmds {
        assert!(
            !is_background_job_allowed(cmd),
            "expected mutating command {cmd:?} to be rejected as background job"
        );
        assert!(
            is_mutating_command(cmd),
            "expected mutating command {cmd:?} to be marked mutating"
        );
    }
}

#[tokio::test]
async fn real_core_optimize_git_repos_honors_dry_run_locks_and_gc() {
    use std::process::Command;

    let dir = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(dir.path().to_path_buf());
    let repo_dir = dir.path().join("sample-repo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir repo");

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .output()
            .expect("git invocation");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["config", "user.email", "test@example.com"]);
    std::fs::write(repo_dir.join("README.md"), "hello\n").expect("write readme");
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-m", "initial"]);

    // Dry-run emits outcome with commands_run without mutating commit-graph.
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let proc_backend = std::sync::Arc::new(broomie_core::platform::MockProcessBackend::default());
    let backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("real backend")
            .with_process_backends(
                std::sync::Arc::clone(&proc_backend)
                    as std::sync::Arc<dyn broomie_core::platform::ProcessInspector>,
                proc_backend,
            );
    let dry_evs = dispatch(
        &backend,
        CoreCommand::OptimizeGitRepos {
            targets: vec![broomie_cleaners::GitRepoOptimizeRequest {
                repo_root: repo_dir.clone(),
                preset: broomie_cleaners::GitRepoOptimizePreset::StandardSafe,
            }],
            dry_run: true,
        },
    )
    .await;
    match dry_evs.as_slice() {
        [CoreEvent::GitReposOptimized(summary)] => {
            assert!(summary.dry_run, "dry-run summary: {summary:?}");
            assert_eq!(summary.succeeded, 1, "dry-run summary: {summary:?}");
            assert!(
                !summary.outcomes[0].commands_run.is_empty(),
                "dry-run summary: {summary:?}"
            );
        }
        other => panic!("expected GitReposOptimized summary, got {other:?}"),
    }
    assert!(!repo_dir.join(".git/objects/info/commit-graph").exists());

    // Live run with index.lock present safely skips optimization.
    let lock_path = repo_dir.join(".git/index.lock");
    std::fs::write(&lock_path, "locked").expect("write lock");
    let skipped_evs = dispatch(
        &backend,
        CoreCommand::OptimizeGitRepos {
            targets: vec![broomie_cleaners::GitRepoOptimizeRequest {
                repo_root: repo_dir.clone(),
                preset: broomie_cleaners::GitRepoOptimizePreset::StandardSafe,
            }],
            dry_run: false,
        },
    )
    .await;
    match skipped_evs.as_slice() {
        [CoreEvent::GitReposOptimized(summary)] => {
            assert_eq!(summary.skipped, 1, "locked summary: {summary:?}");
            assert!(
                summary.outcomes[0].skipped_reason.is_some(),
                "locked summary: {summary:?}"
            );
        }
        other => panic!("expected skipped GitReposOptimized summary, got {other:?}"),
    }
    std::fs::remove_file(&lock_path).expect("remove lock");

    // Live optimization runs cleanly and generates commit-graph.
    let live_evs = dispatch(
        &backend,
        CoreCommand::OptimizeGitRepos {
            targets: vec![broomie_cleaners::GitRepoOptimizeRequest {
                repo_root: repo_dir.clone(),
                preset: broomie_cleaners::GitRepoOptimizePreset::StandardSafe,
            }],
            dry_run: false,
        },
    )
    .await;
    match live_evs.as_slice() {
        [CoreEvent::GitReposOptimized(summary)] => {
            assert!(!summary.dry_run, "live summary: {summary:?}");
            assert_eq!(summary.succeeded, 1, "live summary: {summary:?}");
            assert_eq!(summary.failed, 0, "live summary: {summary:?}");
        }
        other => panic!("expected live GitReposOptimized summary, got {other:?}"),
    }
}
