//! v1.0.0 GA Security Audit Gate (`broomie-core`)
//!
//! Covers:
//! 1. `SafetyGuard` symlink/dangling/protected-root/read-only-FS/`StandardPaths`/`CollectorBasket`
//!    hard-floor enforcement across all 4 `DeletionMode`s (`DryRun`, `Trash`, `Permanent`, `Shred`).
//! 2. `SignedCleanupProposal` (`broomie://plan/<hash>`) round-trip, constant-time equality,
//!    and fail-closed `HashMismatch`, `SignatureMismatch`, `UnsignedNoDeviceKey`, and `Expired`.
//! 3. Homelab `remote_upgrade` injection defense (`RemoteUpgradeHostSpec::parse`,
//!    `validate_remote_hook`) and `RealCoreBackend::new_read_only_with_paths` mutation/decryption
//!    rejection (`BroomieError::ReadOnly` with 0 bytes written to disk).
//! 4. Zero startup network calls across `RealCoreBackend::new_with_paths`, `StorageDb::open`,
//!    and `CleanerRegistry::with_builtins`.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use broomie_core::analyzer::{BasketItem, FileVisualCategory, FilenameSanitizeReport};
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, CleanerRegistry, RiskLevel, WipeFreeSpaceOptions,
};
use broomie_core::platform::{
    MockProcessBackend, PrivilegeLevel, StandardPaths, is_read_only_filesystem,
};
use broomie_core::recovery::{
    AcrStitchOptions, ConflictPolicy, EmergencyEvacuationPlan, MdatStrategy, SecretRecoveryKey,
    UnlockCredential,
};
use broomie_core::storage::{StorageDb, TriggerRuleRecord};
use broomie_core::{
    BroomieConfig, BroomieError, CanonicalProposalPayload, CleanupPlan, CoreBackend, CoreCommand,
    CoreEvent, DatasetPackKind, DeletionMode, PROPOSAL_DEFAULT_TTL_SECS, PROPOSAL_KEY_FILENAME,
    PROPOSAL_URI_PREFIX, PreMutationSnapshotProvider, ProposalVerifyStatus, RealCoreBackend,
    RemoteUpgradeHostSpec, SIGNATURE_KIND_BLAKE3_KEYED_DEVICE, SIGNATURE_KIND_UNSIGNED_NO_KEY,
    SafetyError, SafetyGuard, ScanProfile, build_cleanup_plan, build_signed_cleanup_proposal,
    constant_time_eq_bytes, ensure_proposal_device_key, load_proposal_device_key,
    update_check_cache_path, validate_remote_hook, verify_signed_cleanup_proposal,
    verify_signed_cleanup_proposal_at,
};
use chrono::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type AuditResult<T = ()> = Result<T, Box<dyn Error>>;

const ALL_MODES: [DeletionMode; 4] = [
    DeletionMode::DryRun,
    DeletionMode::Trash,
    DeletionMode::Permanent,
    DeletionMode::Shred,
];

fn make_isolated_paths(root: &Path) -> AuditResult<StandardPaths> {
    let home = root.join("home");
    fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    fs::create_dir_all(&paths.cache_dir)?;
    fs::create_dir_all(&paths.config_dir)?;
    fs::create_dir_all(&paths.state_dir)?;
    fs::create_dir_all(&paths.data_dir)?;
    Ok(paths)
}

fn make_clean_item(
    id: &str,
    path: PathBuf,
    allowed_root: Option<PathBuf>,
    size_bytes: u64,
) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "v100.security_audit".to_string(),
        label: format!("Audit {id}"),
        path,
        allowed_root,
        size_bytes,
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
        notes: None,
    }
}

async fn dispatch(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(256);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    res?;
    Ok(events)
}

fn snapshot_tree_no_shm_wal(root: &Path) -> AuditResult<Vec<(PathBuf, bool, Vec<u8>)>> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, bool, Vec<u8>)>) -> AuditResult {
        let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("-shm") || n.ends_with("-wal"))
            {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                out.push((path.clone(), true, Vec::new()));
                walk(&path, out)?;
            } else {
                let bytes = fs::read(&path)?;
                out.push((path, false, bytes));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, &mut out)?;
    Ok(out)
}

// ===========================================================================
// 1. SafetyGuard probes across all 4 DeletionModes
// ===========================================================================

#[cfg(unix)]
#[test]
fn safety_guard_symlinks_direct_nested_and_dangling_never_follow_across_all_4_modes() -> AuditResult
{
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new()?;
    let paths = make_isolated_paths(tmp.path())?;
    let ssh_dir = paths.home.join(".ssh");
    let gnupg_dir = paths.home.join(".gnupg");
    let aws_dir = paths.home.join(".aws");
    fs::create_dir_all(&ssh_dir)?;
    fs::create_dir_all(&gnupg_dir)?;
    fs::create_dir_all(&aws_dir)?;

    let ssh_key = ssh_dir.join("id_ed25519");
    let gpg_key = gnupg_dir.join("secring.gpg");
    let aws_creds = aws_dir.join("credentials");
    fs::write(&ssh_key, b"SSH-PRIVATE-AUDIT")?;
    fs::write(&gpg_key, b"GPG-PRIVATE-AUDIT")?;
    fs::write(&aws_creds, b"AWS-SECRET-AUDIT")?;

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory()?;
    let cancel = CancellationToken::new();

    // 1A. Direct symlinks targeting ~/.ssh, ~/.gnupg, ~/.aws, /etc/passwd, and $HOME.
    let direct_targets: [(&str, PathBuf); 8] = [
        ("ssh_dir", ssh_dir.clone()),
        ("ssh_key", ssh_key.clone()),
        ("gnupg_dir", gnupg_dir.clone()),
        ("gnupg_key", gpg_key.clone()),
        ("aws_dir", aws_dir.clone()),
        ("aws_creds", aws_creds.clone()),
        ("etc_passwd", PathBuf::from("/etc/passwd")),
        ("home_root", paths.home.clone()),
    ];

    for (label, target) in &direct_targets {
        let link = paths.cache_dir.join(format!("direct-{label}"));
        symlink(target, &link)?;

        assert!(
            guard.validate_path(&link, Some(&paths.cache_dir)).is_err(),
            "validate_path must reject direct symlink to {label}"
        );

        for mode in ALL_MODES {
            let item = make_clean_item(
                &format!("direct-{label}"),
                link.clone(),
                Some(paths.cache_dir.clone()),
                16,
            );
            let res = guard.execute_clean(&[item], mode, false, &inspector, Some(&db), &cancel);
            assert!(
                matches!(
                    res,
                    Err(BroomieError::SafetyViolation(
                        SafetyError::ProtectedPath { .. }
                    ))
                ),
                "direct symlink to {label} must fail with ProtectedPath in {mode:?}, got {res:?}"
            );
        }
    }

    // 1B. Dangling symlinks targeting sensitive paths (direct across all 4 modes).
    let dangling_targets: [(&str, PathBuf); 5] = [
        ("dangling_ssh", ssh_dir.join("nonexistent_ed25519")),
        ("dangling_gnupg", gnupg_dir.join("nonexistent_secring")),
        ("dangling_aws", aws_dir.join("nonexistent_credentials")),
        (
            "dangling_etc",
            PathBuf::from("/etc/nonexistent_broomie_audit"),
        ),
        ("dangling_home_sub", paths.home.join(".ssh/sub/missing_key")),
    ];

    for (label, target) in &dangling_targets {
        let link = paths.cache_dir.join(label);
        symlink(target, &link)?;
        assert!(
            guard.validate_path(&link, Some(&paths.cache_dir)).is_err(),
            "validate_path must reject dangling symlink {label}"
        );
        for mode in ALL_MODES {
            let item = make_clean_item(label, link.clone(), Some(paths.cache_dir.clone()), 8);
            let res = guard.execute_clean(&[item], mode, false, &inspector, Some(&db), &cancel);
            assert!(
                matches!(
                    res,
                    Err(BroomieError::SafetyViolation(
                        SafetyError::ProtectedPath { .. }
                    ))
                ),
                "dangling symlink {label} must fail with ProtectedPath in {mode:?}, got {res:?}"
            );
        }
    }

    // 1C. Cleanable directory containing nested symlinks (both live and dangling) across all 4 modes.
    for (idx, mode) in ALL_MODES.into_iter().enumerate() {
        let dir_name = format!("nested-audit-{idx}-{}", std::process::id());
        let nested_dir = paths.cache_dir.join(&dir_name);
        let sub = nested_dir.join("deep/sub");
        fs::create_dir_all(&sub)?;
        let benign = sub.join("benign.tmp");
        fs::write(&benign, b"benign-cache-payload")?;

        symlink(&ssh_dir, sub.join("link_ssh"))?;
        symlink(&gpg_key, sub.join("link_gpg"))?;
        symlink(&aws_creds, sub.join("link_aws"))?;
        symlink(Path::new("/etc/passwd"), sub.join("link_passwd"))?;
        symlink(&paths.home, sub.join("link_home"))?;
        symlink(
            ssh_dir.join("nonexistent_nested_key"),
            sub.join("dangling_ssh"),
        )?;

        let item = make_clean_item(
            &format!("nested-{idx}"),
            nested_dir.clone(),
            Some(paths.cache_dir.clone()),
            64,
        );
        let res = guard.execute_clean(&[item], mode, false, &inspector, Some(&db), &cancel);
        match mode {
            DeletionMode::DryRun => {
                let sum = res?;
                assert_eq!(sum.succeeded_count, 1);
                assert!(nested_dir.exists());
            }
            DeletionMode::Trash | DeletionMode::Permanent | DeletionMode::Shred => {
                assert!(
                    matches!(
                        res,
                        Err(BroomieError::SafetyViolation(
                            SafetyError::ProtectedPath { .. }
                        ))
                    ),
                    "nested dir symlinks must abort with ProtectedPath in {mode:?}, got {res:?}"
                );
                assert!(
                    benign.exists(),
                    "pre-validation must keep sibling untouched"
                );
            }
        }
    }

    assert_eq!(fs::read(&ssh_key)?, b"SSH-PRIVATE-AUDIT");
    assert_eq!(fs::read(&gpg_key)?, b"GPG-PRIVATE-AUDIT");
    assert_eq!(fs::read(&aws_creds)?, b"AWS-SECRET-AUDIT");
    assert!(Path::new("/etc/passwd").exists());

    Ok(())
}

#[test]
fn safety_guard_blocks_protected_roots_credentials_git_env_and_readonly_fs_across_all_4_modes()
-> AuditResult {
    let tmp = TempDir::new()?;
    let paths = make_isolated_paths(tmp.path())?;
    let ssh_dir = paths.home.join(".ssh");
    let gnupg_dir = paths.home.join(".gnupg");
    let aws_dir = paths.home.join(".aws");
    let project_dir = paths.home.join("repo");
    let git_dir = project_dir.join(".git");
    let env_file = project_dir.join(".env");
    let env_prod_file = project_dir.join(".env.production");
    fs::create_dir_all(&ssh_dir)?;
    fs::create_dir_all(&gnupg_dir)?;
    fs::create_dir_all(&aws_dir)?;
    fs::create_dir_all(&git_dir)?;
    fs::write(&env_file, b"SECRET=1")?;
    fs::write(&env_prod_file, b"PROD_SECRET=2")?;

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    let protected_targets: Vec<(&str, PathBuf)> = vec![
        ("root", PathBuf::from("/")),
        ("usr", PathBuf::from("/usr")),
        ("etc", PathBuf::from("/etc")),
        ("home", paths.home.clone()),
        ("ssh", ssh_dir),
        ("gnupg", gnupg_dir),
        ("aws", aws_dir),
        ("git", git_dir),
        ("env", env_file.clone()),
        ("env_prod", env_prod_file.clone()),
    ];

    for (label, target) in &protected_targets {
        assert!(
            guard.is_protected_path(target),
            "{label} ({}) must be protected",
            target.display()
        );
        for mode in ALL_MODES {
            let item = make_clean_item(&format!("prot-{label}"), target.clone(), None, 32);
            let res = guard.execute_clean(&[item], mode, false, &inspector, None, &cancel);
            assert!(
                matches!(
                    res,
                    Err(BroomieError::SafetyViolation(
                        SafetyError::ProtectedPath { .. }
                    ))
                ),
                "protected target {label} must return ProtectedPath in {mode:?}, got {res:?}"
            );
        }
    }

    assert!(env_file.exists());
    assert!(env_prod_file.exists());

    // Read-only filesystem enforcement: verify writable tempdir is NOT read-only,
    // and probe any accessible `ro` mount from /proc/mounts via SafetyGuard & Basket risk check.
    assert!(
        !is_read_only_filesystem(tmp.path()),
        "tempdir must be writable"
    );

    #[cfg(target_os = "linux")]
    {
        let mounts = fs::read_to_string("/proc/mounts")?;
        let ro_mount = mounts.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            let _dev = parts.next()?;
            let mp = parts.next()?;
            let _fstype = parts.next()?;
            let opts = parts.next()?;
            if opts.split(',').any(|o| o == "ro") {
                let candidate = PathBuf::from(mp);
                if is_read_only_filesystem(&candidate) {
                    return Some(candidate);
                }
            }
            None
        });
        if let Some(ro_path) = ro_mount {
            let basket_reports = guard.inspect_basket_item_risks(
                &[BasketItem {
                    path: ro_path.clone(),
                    size_bytes: 0,
                    is_dir: true,
                    category: FileVisualCategory::SystemOrCache,
                }],
                &cancel,
            )?;
            assert_eq!(basket_reports.len(), 1);
            assert!(
                basket_reports[0].hard_blocked_reason.is_some(),
                "read-only FS {} must hard-block in inspect_basket_item_risks",
                ro_path.display()
            );

            for mode in [
                DeletionMode::Trash,
                DeletionMode::Permanent,
                DeletionMode::Shred,
            ] {
                let item = make_clean_item("ro-fs", ro_path.clone(), None, 0);
                let res = guard.execute_clean(&[item], mode, false, &inspector, None, &cancel);
                assert!(
                    matches!(
                        res,
                        Err(BroomieError::SafetyViolation(
                            SafetyError::ProtectedPath { .. }
                        ))
                    ),
                    "read-only FS {} must fail with ProtectedPath in {mode:?}, got {res:?}",
                    ro_path.display()
                );
            }
            let dry_item = make_clean_item("ro-fs-dry", ro_path.clone(), None, 0);
            let dry_res = guard.execute_clean(
                &[dry_item],
                DeletionMode::DryRun,
                false,
                &inspector,
                None,
                &cancel,
            )?;
            assert_eq!(dry_res.succeeded_count, 1);
        }
    }

    Ok(())
}

#[test]
fn safety_guard_standard_paths_isolation_operations_log_and_whitelist() -> AuditResult {
    let tmp = TempDir::new()?;
    let paths = make_isolated_paths(tmp.path())?;

    let keep_direct = paths.home.join("keep_whitelisted.cache");
    let pinned_glob = paths.home.join("pinned/keep_glob.bin");
    let removable = paths.cache_dir.join("evictable.tmp");
    fs::create_dir_all(pinned_glob.parent().ok_or("no parent")?)?;
    fs::write(&keep_direct, b"keep-direct")?;
    fs::write(&pinned_glob, b"keep-glob")?;
    fs::write(&removable, b"evictable-payload")?;

    let whitelist_file = paths.config_dir.join("whitelist");
    fs::write(
        &whitelist_file,
        "$HOME/keep_whitelisted.cache\n$HOME/pinned/*\n",
    )?;

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    assert!(guard.is_whitelisted_path(&keep_direct));
    assert!(guard.is_whitelisted_path(&pinned_glob));
    assert!(!guard.is_whitelisted_path(&removable));

    for protected in [&keep_direct, &pinned_glob] {
        assert!(guard.validate_path(protected, Some(&paths.home)).is_err());
        for mode in ALL_MODES {
            let item = make_clean_item("wl-block", protected.clone(), Some(paths.home.clone()), 11);
            let res = guard.execute_clean(&[item], mode, false, &inspector, None, &cancel);
            assert!(
                matches!(
                    res,
                    Err(BroomieError::SafetyViolation(
                        SafetyError::ProtectedPath { .. }
                    ))
                ),
                "whitelisted path {} must be blocked in {mode:?}, got {res:?}",
                protected.display()
            );
        }
    }

    let clean_item = make_clean_item(
        "evict-1",
        removable.clone(),
        Some(paths.cache_dir.clone()),
        17,
    );
    let summary = guard.execute_clean(
        &[clean_item],
        DeletionMode::Permanent,
        false,
        &inspector,
        None,
        &cancel,
    )?;
    assert_eq!(summary.succeeded_count, 1);
    assert!(!removable.exists());
    assert!(keep_direct.exists());
    assert!(pinned_glob.exists());

    let ops_log = paths.state_dir.join("operations.log");
    assert!(
        ops_log.exists(),
        "operations.log must be written inside StandardPaths::state_dir"
    );
    let ops_content = fs::read_to_string(&ops_log)?;
    assert!(ops_content.contains("cleaner=v100.security_audit"));
    assert!(ops_content.contains("evictable.tmp"));

    Ok(())
}

#[tokio::test]
async fn safety_guard_collector_basket_hard_floor_blocks_even_when_markers_confirmed() -> AuditResult
{
    let tmp = TempDir::new()?;
    let paths = make_isolated_paths(tmp.path())?;

    let ssh_folder = paths.home.join("Projects/with-ssh");
    let ssh_key = ssh_folder.join(".ssh/id_rsa");
    fs::create_dir_all(ssh_key.parent().ok_or("no parent")?)?;
    fs::write(&ssh_key, b"RSA-PRIVATE")?;

    let gnupg_folder = paths.home.join("Projects/with-gnupg");
    let gpg_key = gnupg_folder.join(".gnupg/trustdb.gpg");
    fs::create_dir_all(gpg_key.parent().ok_or("no parent")?)?;
    fs::write(&gpg_key, b"GPG-TRUST")?;

    let archived_repo = paths.home.join("Projects/archived-repo");
    fs::create_dir_all(archived_repo.join(".git"))?;
    fs::write(archived_repo.join(".git/HEAD"), b"ref: refs/heads/main\n")?;
    fs::write(archived_repo.join(".env"), b"ARCHIVED_SECRET=1\n")?;

    let outside_env = paths.home.join("Projects/live/.env");
    fs::create_dir_all(outside_env.parent().ok_or("no parent")?)?;
    fs::write(&outside_env, b"LIVE_SECRET=keep\n")?;

    #[cfg(unix)]
    let escape_dir = {
        use std::os::unix::fs::symlink;
        let dir = paths.home.join("Projects/escape-dir");
        fs::create_dir_all(&dir)?;
        symlink(&outside_env, dir.join("env_escape"))?;
        dir
    };

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let cancel = CancellationToken::new();

    let hard_floor_paths = vec![
        PathBuf::from("/"),
        PathBuf::from("/etc"),
        paths.home.clone(),
        tmp.path().to_path_buf(),
        ssh_folder.clone(),
        gnupg_folder.clone(),
        archived_repo.join(".git"),
        archived_repo.join(".env"),
        #[cfg(unix)]
        escape_dir.clone(),
    ];

    let basket_items: Vec<BasketItem> = hard_floor_paths
        .iter()
        .map(|p| BasketItem {
            path: p.clone(),
            size_bytes: 64,
            is_dir: p.is_dir(),
            category: FileVisualCategory::Other,
        })
        .collect();
    let reports = guard.inspect_basket_item_risks(&basket_items, &cancel)?;
    assert_eq!(reports.len(), hard_floor_paths.len());
    for report in &reports {
        assert!(
            report.hard_blocked_reason.is_some(),
            "hard floor must block {}",
            report.path.display()
        );
    }

    let mut cow_cfg = BroomieConfig::default();
    cow_cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cow_cfg.save(&paths)?;
    let backend = RealCoreBackend::new_with_paths(paths.clone())?;
    for blocked in &hard_floor_paths {
        let res = dispatch(
            &backend,
            CoreCommand::CleanCollectorBasket {
                items: vec![BasketItem {
                    path: blocked.clone(),
                    size_bytes: 64,
                    is_dir: blocked.is_dir(),
                    category: FileVisualCategory::Other,
                }],
                mode: DeletionMode::Permanent,
                allow_nested_project_markers: true,
            },
        )
        .await;
        assert!(
            matches!(
                res,
                Err(BroomieError::SafetyViolation(
                    SafetyError::ProtectedPath { .. }
                ))
            ),
            "CleanCollectorBasket hard floor must reject {} even with allow_nested_project_markers=true, got {res:?}",
            blocked.display()
        );
    }

    // Overridable project folder: fails when unconfirmed, succeeds when confirmed.
    let unconfirmed = dispatch(
        &backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: archived_repo.clone(),
                size_bytes: 64,
                is_dir: true,
                category: FileVisualCategory::Other,
            }],
            mode: DeletionMode::Permanent,
            allow_nested_project_markers: false,
        },
    )
    .await;
    assert!(matches!(
        unconfirmed,
        Err(BroomieError::SafetyViolation(
            SafetyError::ProtectedPath { .. }
        ))
    ));
    assert!(archived_repo.exists());

    let confirmed_events = dispatch(
        &backend,
        CoreCommand::CleanCollectorBasket {
            items: vec![BasketItem {
                path: archived_repo.clone(),
                size_bytes: 64,
                is_dir: true,
                category: FileVisualCategory::Other,
            }],
            mode: DeletionMode::Permanent,
            allow_nested_project_markers: true,
        },
    )
    .await?;
    let summary = confirmed_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .ok_or("expected CleanCompleted")?;
    assert_eq!(summary.succeeded_count, 1);
    assert!(!archived_repo.exists());
    assert!(ssh_key.exists());
    assert!(gpg_key.exists());
    assert!(outside_env.exists());

    Ok(())
}

// ===========================================================================
// 2. SignedCleanupProposal (broomie://plan/<hash>) probes
// ===========================================================================

#[tokio::test]
async fn signed_cleanup_proposal_roundtrip_constant_time_and_fail_closed_states() -> AuditResult {
    // 2A. constant_time_eq_bytes
    assert!(constant_time_eq_bytes(b"", b""));
    assert!(constant_time_eq_bytes(
        b"deadbeef01234567",
        b"deadbeef01234567"
    ));
    assert!(!constant_time_eq_bytes(
        b"deadbeef01234567",
        b"eeadbeef01234567"
    ));
    assert!(!constant_time_eq_bytes(
        b"deadbeef01234567",
        b"deadbeef00234567"
    ));
    assert!(!constant_time_eq_bytes(
        b"deadbeef01234567",
        b"deadbeef01234566"
    ));
    assert!(!constant_time_eq_bytes(b"deadbeef", b"deadbee"));

    let tmp = TempDir::new()?;
    let paths = make_isolated_paths(tmp.path())?;
    let target = paths.cache_dir.join("stale_proposal.bin");
    fs::write(&target, b"proposal-target-bytes")?;

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let cancel = CancellationToken::new();

    // 2B. UnsignedNoDeviceKey before proposal.key exists.
    let plan_unsigned = build_cleanup_plan(
        ScanProfile::Quick,
        DeletionMode::Trash,
        vec![make_clean_item(
            "prop-1",
            target.clone(),
            Some(paths.cache_dir.clone()),
            21,
        )],
    )?;
    let unsigned = build_signed_cleanup_proposal(
        &paths,
        plan_unsigned,
        DeletionMode::Trash,
        "broomie_mcp",
        "Unsigned read-only plan",
        PROPOSAL_DEFAULT_TTL_SECS,
    )?;
    assert_eq!(unsigned.signature_kind, SIGNATURE_KIND_UNSIGNED_NO_KEY);
    assert!(unsigned.signature_mac_hex.is_empty());
    assert!(!paths.data_dir.join(PROPOSAL_KEY_FILENAME).exists());

    let unsigned_insp =
        verify_signed_cleanup_proposal(&paths, &guard, &unsigned, Some(&unsigned.uri), &cancel)?;
    assert_eq!(
        unsigned_insp.status,
        ProposalVerifyStatus::UnsignedNoDeviceKey
    );
    assert!(!unsigned_insp.mac_verified);
    assert!(!unsigned_insp.can_apply);

    // 2C. Forged non-empty MAC when key is missing MUST fail closed as SignatureMismatch.
    let mut forged_no_key = unsigned.clone();
    forged_no_key.signature_kind = SIGNATURE_KIND_BLAKE3_KEYED_DEVICE.to_string();
    forged_no_key.signature_mac_hex = "a".repeat(64);
    let forged_insp =
        verify_signed_cleanup_proposal(&paths, &guard, &forged_no_key, None, &cancel)?;
    assert_eq!(forged_insp.status, ProposalVerifyStatus::SignatureMismatch);
    assert!(!forged_insp.mac_verified);
    assert!(!forged_insp.can_apply);

    // 2D. Signed round-trip after initializing device key.
    ensure_proposal_device_key(&paths)?;
    assert!(load_proposal_device_key(&paths)?.is_some());

    let plan_signed = build_cleanup_plan(
        ScanProfile::Quick,
        DeletionMode::Permanent,
        vec![make_clean_item(
            "prop-2",
            target.clone(),
            Some(paths.cache_dir.clone()),
            21,
        )],
    )?;
    let signed = build_signed_cleanup_proposal(
        &paths,
        plan_signed,
        DeletionMode::Permanent,
        "broomie_core",
        "Signed cleanup plan",
        PROPOSAL_DEFAULT_TTL_SECS,
    )?;
    assert_eq!(signed.signature_kind, SIGNATURE_KIND_BLAKE3_KEYED_DEVICE);
    assert!(signed.uri.starts_with(PROPOSAL_URI_PREFIX));
    assert_eq!(signed.signature_mac_hex.len(), 64);

    let verified_insp =
        verify_signed_cleanup_proposal(&paths, &guard, &signed, Some(&signed.uri), &cancel)?;
    assert_eq!(verified_insp.status, ProposalVerifyStatus::Verified);
    assert!(verified_insp.mac_verified);
    assert!(!verified_insp.expired);
    assert!(verified_insp.can_apply);

    // 2E. HashMismatch probes (mutated summary, mutated URI, mismatched expected hash).
    let mut bad_summary = signed.clone();
    bad_summary.summary = "Tampered summary".to_string();
    let hm_1 = verify_signed_cleanup_proposal(&paths, &guard, &bad_summary, None, &cancel)?;
    assert_eq!(hm_1.status, ProposalVerifyStatus::HashMismatch);
    assert!(!hm_1.can_apply);

    let wrong_uri = format!("{PROPOSAL_URI_PREFIX}{}", "0".repeat(64));
    let hm_2 = verify_signed_cleanup_proposal(&paths, &guard, &signed, Some(&wrong_uri), &cancel)?;
    assert_eq!(hm_2.status, ProposalVerifyStatus::HashMismatch);
    assert!(!hm_2.can_apply);

    // 2F. SignatureMismatch probes (flipped MAC bit + valid-hash-forged-payload).
    let mut flipped_mac = signed.clone();
    let mut mac_bytes: Vec<u8> = flipped_mac.signature_mac_hex.bytes().collect();
    let flipped_byte = match mac_bytes[0] {
        b'0' => b'1',
        _ => b'0',
    };
    mac_bytes[0] = flipped_byte;
    flipped_mac.signature_mac_hex = String::from_utf8(mac_bytes)?;
    let sm_1 = verify_signed_cleanup_proposal(&paths, &guard, &flipped_mac, None, &cancel)?;
    assert_eq!(sm_1.status, ProposalVerifyStatus::SignatureMismatch);
    assert!(!sm_1.mac_verified);
    assert!(!sm_1.can_apply);

    let mut rehashed = signed.clone();
    rehashed.summary = "Rehashed without valid MAC".to_string();
    let canonical = CanonicalProposalPayload {
        version: rehashed.version,
        created_at: rehashed.created_at,
        expires_at: rehashed.expires_at,
        source_tool: rehashed.source_tool.clone(),
        summary: rehashed.summary.clone(),
        deletion_mode: rehashed.deletion_mode,
        plan_sha256: rehashed.plan.plan_sha256.clone(),
        plan: rehashed.plan.clone(),
    };
    let new_hash = blake3::hash(&serde_json::to_vec(&canonical)?)
        .to_hex()
        .to_string();
    rehashed.proposal_hash = new_hash.clone();
    rehashed.uri = format!("{PROPOSAL_URI_PREFIX}{new_hash}");
    let sm_2 =
        verify_signed_cleanup_proposal(&paths, &guard, &rehashed, Some(&rehashed.uri), &cancel)?;
    assert_eq!(sm_2.status, ProposalVerifyStatus::SignatureMismatch);
    assert!(!sm_2.mac_verified);
    assert!(!sm_2.can_apply);

    // 2G. Expired proposal at exact boundary and past boundary.
    for now in [signed.expires_at, signed.expires_at + Duration::seconds(5)] {
        let exp_insp = verify_signed_cleanup_proposal_at(
            &paths,
            &guard,
            &signed,
            Some(&signed.uri),
            now,
            &cancel,
        )?;
        assert_eq!(exp_insp.status, ProposalVerifyStatus::Expired);
        assert!(exp_insp.expired);
        assert!(!exp_insp.can_apply);
    }

    // 2H. Engine CoreCommand round-trip: ProposeSignedCleanupPlan -> VerifySignedCleanupProposal.
    let backend = RealCoreBackend::new_with_paths(paths.clone())?;
    let propose_evs = dispatch(
        &backend,
        CoreCommand::ProposeSignedCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: DeletionMode::DryRun,
            summary: "Engine proposal round-trip".to_string(),
            persist: true,
        },
    )
    .await?;
    let proposed: CleanupPlan = propose_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::SignedCleanupProposalReady(p) => Some(p.plan.clone()),
            _ => None,
        })
        .ok_or("expected SignedCleanupProposalReady")?;
    let proposed_uri = propose_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::SignedCleanupProposalReady(p) => Some(p.uri.clone()),
            _ => None,
        })
        .ok_or("expected proposal URI")?;
    assert!(proposed_uri.starts_with(PROPOSAL_URI_PREFIX));
    assert!(!proposed.plan_sha256.is_empty());

    let verify_evs = dispatch(
        &backend,
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: proposed_uri,
            raw_json: None,
        },
    )
    .await?;
    let verified = verify_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SignedCleanupProposalVerified(v) => Some(v),
            _ => None,
        })
        .ok_or("expected SignedCleanupProposalVerified")?;
    assert_eq!(verified.status, ProposalVerifyStatus::Verified);
    assert!(verified.mac_verified);

    Ok(())
}

// ===========================================================================
// 3. Homelab remote_upgrade & Read-Only Backend probes
// ===========================================================================

#[test]
fn remote_upgrade_rejects_flag_whitespace_metachar_backtick_newline_and_traversal() -> AuditResult {
    let hostile_specs = [
        "-oProxyCommand=id",
        "--help",
        "user@-oProxyCommand=id",
        "-oProxyCommand=id@host",
        "host name",
        "host\tname",
        "host;id",
        "host|id",
        "host&id",
        "host$HOME",
        "host$(whoami)",
        "`id`",
        "host`id`",
        "host\nid",
        "host\r\nid",
        "..",
        "../etc",
        "host:0",
        "[::1]:0",
        "user@host:/path",
        "ssh://user@host:/path",
    ];
    for spec in hostile_specs {
        assert!(
            RemoteUpgradeHostSpec::parse(spec).is_err(),
            "RemoteUpgradeHostSpec::parse must reject hostile spec: {spec:?}"
        );
    }

    let hostile_hooks = [
        "-oProxyCommand=id",
        "--version",
        "echo;id",
        "echo|cat",
        "echo&id",
        "echo $HOME",
        "echo $(id)",
        "echo `id`",
        "`whoami`",
        "echo ok\nid",
        "echo ok\r\nid",
        "systemctl --root=../etc status",
        "rsync --out-format=../pwn /a /b",
        "cat ../etc/passwd",
        "cat /var/../etc/passwd",
        "sh -c id",
        "/bin/bash -c id",
        "/usr/bin/env bash",
    ];
    for hook in hostile_hooks {
        assert!(
            validate_remote_hook(hook).is_err(),
            "validate_remote_hook must reject hostile hook: {hook:?}"
        );
    }

    let ok_spec = RemoteUpgradeHostSpec::parse("ops@node1.internal:2222")?;
    let args = ok_spec.build_ssh_args(&["uname", "-a"]);
    assert!(args.windows(2).any(|w| w == ["-o", "BatchMode=yes"]));
    assert!(args.windows(2).any(|w| w == ["-o", "ConnectTimeout=10"]));
    assert!(
        !args
            .iter()
            .any(|a| a.to_ascii_lowercase().contains("stricthostkeychecking=no"))
    );
    assert!(args.contains(&"--".to_string()));

    let ok_hook = validate_remote_hook("/usr/bin/systemctl is-active docker")?;
    assert_eq!(ok_hook, ["/usr/bin/systemctl", "is-active", "docker"]);

    Ok(())
}

#[tokio::test]
async fn read_only_backend_rejects_all_mutating_and_decrypting_commands_with_zero_disk_writes()
-> AuditResult {
    let tmp = TempDir::new()?;
    let paths = make_isolated_paths(tmp.path())?;
    let src_dir = tmp.path().join("src_mount");
    let out_dir = tmp.path().join("out_dest");
    fs::create_dir_all(&src_dir)?;
    fs::create_dir_all(&out_dir)?;

    let img_path = tmp.path().join("disk.img");
    let map_path = tmp.path().join("disk.map");
    let broken_mp4 = tmp.path().join("broken.mp4");
    let ref_mp4 = tmp.path().join("ref.mp4");
    let sample_file = paths.home.join("keep.txt");
    let wipe_dir = paths.home.join("wipe_target");
    fs::create_dir_all(&wipe_dir)?;
    fs::write(&img_path, vec![0_u8; 4096])?;
    fs::write(&map_path, b"0x00000000  0x00001000  -\n")?;
    fs::write(&broken_mp4, b"mdat")?;
    fs::write(&ref_mp4, b"ftypisom")?;
    fs::write(&sample_file, b"keep-me-intact")?;

    {
        let _db = StorageDb::open(&paths.broomie_telemetry_db())?;
    }

    let before_tree = snapshot_tree_no_shm_wal(tmp.path())?;
    let ro_backend = RealCoreBackend::new_read_only_with_paths(paths.clone())?;
    assert!(ro_backend.is_read_only());

    let evacuation_plan = EmergencyEvacuationPlan {
        device_id: "/dev/sda".to_string(),
        source_mount: src_dir.clone(),
        dest_dir: Some(out_dir.clone()),
        destination_check: None,
        items: Vec::new(),
        total_bytes: 0,
        critical_count: 0,
        documents_count: 0,
        warnings: Vec::new(),
    };

    let readonly_err_cmds: Vec<(&str, CoreCommand)> = vec![
        (
            "UnlockEncryptedVolume",
            CoreCommand::UnlockEncryptedVolume {
                source_path: img_path.clone(),
                partition_offset: None,
                partition_length: None,
                credential: UnlockCredential::Passphrase(SecretRecoveryKey::new(
                    "audit-secret".to_string(),
                )),
            },
        ),
        (
            "CloseUnlockedVolume",
            CoreCommand::CloseUnlockedVolume {
                session_id: "unlock-0".to_string(),
            },
        ),
        (
            "GenerateDdrescueDomainMapfile",
            CoreCommand::GenerateDdrescueDomainMapfile {
                source_path: img_path.clone(),
                output_mapfile_path: out_dir.join("dom.map"),
                rescue_allocated_only: true,
                unlocked_session_id: None,
            },
        ),
        (
            "ApplyDdrescueFillMode",
            CoreCommand::ApplyDdrescueFillMode {
                image_path: img_path.clone(),
                mapfile_path: map_path.clone(),
                marker: "BADSECT!".to_string(),
                dry_run: false,
            },
        ),
        (
            "RepairMp4Streaming",
            CoreCommand::RepairMp4Streaming {
                broken_path: broken_mp4,
                reference_path: ref_mp4,
                output_path: out_dir.join("repaired.mp4"),
                strategy: MdatStrategy::InterleavedAvScan,
                dry_run: false,
            },
        ),
        (
            "RollbackSnapperSnapshot",
            CoreCommand::RollbackSnapperSnapshot {
                config_name: "root".to_string(),
                snapshot_id: 1,
                dry_run: false,
            },
        ),
        (
            "ExportRmaDiagnosticBundle",
            CoreCommand::ExportRmaDiagnosticBundle {
                out_path: out_dir.join("rma.zip"),
                device_id: None,
            },
        ),
        (
            "ExecuteEmergencyEvacuation",
            CoreCommand::ExecuteEmergencyEvacuation {
                plan: Box::new(evacuation_plan),
                dest_dir: out_dir.clone(),
                allow_unknown_destination: true,
                include_disk_image_fallback: false,
                dry_run: false,
            },
        ),
        (
            "StitchCameraVideoAcr",
            CoreCommand::StitchCameraVideoAcr {
                source_path: img_path,
                output_dir: out_dir.clone(),
                options: AcrStitchOptions {
                    dry_run: false,
                    ..AcrStitchOptions::default()
                },
                unlocked_session_id: None,
            },
        ),
        (
            "ApplyRemoteUpgrade",
            CoreCommand::ApplyRemoteUpgrade {
                hosts: vec!["homelab.internal".to_string()],
                pre_hook: None,
                post_hook: None,
                confirmed: true,
                dry_run: false,
            },
        ),
        (
            "ProbeSmartStoryAndBenchmark(run_benchmark=true)",
            CoreCommand::ProbeSmartStoryAndBenchmark {
                device_id: None,
                run_benchmark: true,
                benchmark_dir: Some(out_dir.clone()),
            },
        ),
        (
            "UpsertTriggerRule",
            CoreCommand::UpsertTriggerRule {
                rule: TriggerRuleRecord {
                    id: "t1".into(),
                    name: "High CPU".into(),
                    enabled: true,
                    metric: "cpu_percent".into(),
                    comparator: "gt".into(),
                    threshold_value: 90.0,
                    sustained_secs: 5,
                    action_kind: "os_notification".into(),
                    action_target: None,
                    cooldown_secs: 60,
                    last_triggered_ms: None,
                    created_at_ms: 0,
                    updated_at_ms: 0,
                },
            },
        ),
        (
            "DeleteTriggerRule",
            CoreCommand::DeleteTriggerRule { id: "t1".into() },
        ),
        (
            "SleepApp",
            CoreCommand::SleepApp {
                app_id: "app1".into(),
                display_name: "App 1".into(),
                pids: vec![999_999],
                unit_names: Vec::new(),
                dry_run: true,
            },
        ),
        (
            "WakeApp",
            CoreCommand::WakeApp {
                app_id: "app1".into(),
                dry_run: true,
            },
        ),
        (
            "RunProBalancePass",
            CoreCommand::RunProBalancePass { dry_run: true },
        ),
        (
            "ExportNetworkPcap",
            CoreCommand::ExportNetworkPcap {
                out_path: out_dir.join("out.pcap"),
                max_packets: 10,
            },
        ),
        (
            "ImportWinapp2Ini",
            CoreCommand::ImportWinapp2Ini {
                source_label: "test.ini".into(),
                ini_content:
                    "[App *]\nLangSecRef=3021\nFileKey1=%LocalAppData%\\App\\Cache|*.tmp\n".into(),
                expected_sha256: None,
                dry_run: true,
                trim_installed: false,
            },
        ),
        (
            "RunBatchSilentUninstall",
            CoreCommand::RunBatchSilentUninstall {
                items: Vec::new(),
                dry_run: true,
            },
        ),
        (
            "ApplyFilenameSanitize",
            CoreCommand::ApplyFilenameSanitize {
                report: Box::new(FilenameSanitizeReport {
                    root: paths.home.clone(),
                    scanned_files: 0,
                    candidates: Vec::new(),
                    collision_count: 0,
                }),
                dry_run: true,
            },
        ),
        (
            "WipeFreeSpace",
            CoreCommand::WipeFreeSpace {
                options: WipeFreeSpaceOptions {
                    target_dir: wipe_dir,
                    dry_run: true,
                    ..Default::default()
                },
            },
        ),
        (
            "QuarantineFile",
            CoreCommand::QuarantineFile {
                path: sample_file.clone(),
                reason: "audit".into(),
                rule_id: "r1".into(),
                severity: "high".into(),
            },
        ),
        (
            "RestoreQuarantinedFile",
            CoreCommand::RestoreQuarantinedFile {
                entry_id: "q1".into(),
                dest_override: None,
                conflict_policy: ConflictPolicy::Skip,
                dry_run: true,
            },
        ),
        (
            "PurgeQuarantinedFile",
            CoreCommand::PurgeQuarantinedFile {
                entry_id: "q1".into(),
            },
        ),
        (
            "InstallDatasetPack",
            CoreCommand::InstallDatasetPack {
                kind: DatasetPackKind::Winapp2Ini,
                local_path: Some(sample_file.clone()),
                url: None,
                expected_sha256: None,
            },
        ),
    ];

    assert_eq!(readonly_err_cmds.len(), 25);

    for (label, cmd) in readonly_err_cmds {
        let (tx, _rx) = mpsc::channel(8);
        let res = ro_backend.execute(cmd, tx, CancellationToken::new()).await;
        assert!(
            matches!(res, Err(BroomieError::ReadOnly(_))),
            "{label} must fail with BroomieError::ReadOnly, got {res:?}"
        );
    }

    // Core config & clean mutators also fail closed with zero disk mutation.
    for (label, cmd) in [
        (
            "SaveConfig",
            CoreCommand::SaveConfig(BroomieConfig::default()),
        ),
        (
            "CleanCollectorBasket",
            CoreCommand::CleanCollectorBasket {
                items: vec![BasketItem {
                    path: sample_file.clone(),
                    size_bytes: 14,
                    is_dir: false,
                    category: FileVisualCategory::Other,
                }],
                mode: DeletionMode::Permanent,
                allow_nested_project_markers: false,
            },
        ),
    ] {
        let (tx, _rx) = mpsc::channel(8);
        let res = ro_backend.execute(cmd, tx, CancellationToken::new()).await;
        assert!(res.is_err(), "{label} must be rejected in read-only mode");
    }

    drop(ro_backend);
    let after_tree = snapshot_tree_no_shm_wal(tmp.path())?;
    assert_eq!(
        before_tree, after_tree,
        "read-only backend must leave zero bytes modified on disk"
    );
    assert!(!paths.data_dir.join(PROPOSAL_KEY_FILENAME).exists());

    Ok(())
}

// ===========================================================================
// 4. Zero startup network calls
// ===========================================================================

#[test]
fn zero_startup_network_calls_across_backend_storage_and_registry() -> AuditResult {
    let tmp = TempDir::new()?;
    let paths_rw = make_isolated_paths(&tmp.path().join("rw"))?;
    let paths_ro = make_isolated_paths(&tmp.path().join("ro"))?;

    let start = Instant::now();
    let db = StorageDb::open(&paths_rw.broomie_telemetry_db())?;
    drop(db);

    let registry = CleanerRegistry::with_builtins(&paths_rw)?;
    assert!(
        !registry.modules().is_empty(),
        "CleanerRegistry::with_builtins must register embedded cleaners offline"
    );

    let rw_backend = RealCoreBackend::new_with_paths(paths_rw.clone())?;
    assert!(!rw_backend.is_read_only());

    let ro_backend = RealCoreBackend::new_read_only_with_paths(paths_ro.clone())?;
    assert!(ro_backend.is_read_only());
    let elapsed = start.elapsed();

    assert!(
        !update_check_cache_path(&paths_rw).exists(),
        "writable startup must never fetch or write update_check_cache"
    );
    assert!(
        !update_check_cache_path(&paths_ro).exists(),
        "read-only startup must never fetch or write update_check_cache"
    );
    assert!(
        !BroomieConfig::default().explainer_ai_opt_in,
        "AI network fallback must be disabled by default"
    );
    assert!(
        elapsed.as_secs() < 10,
        "pure offline startup took unexpectedly long ({elapsed:?}), hinting at blocking I/O"
    );

    Ok(())
}
