#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broomie_core::analyzer::{DiskSizeBasis, OutOfCoreSnapshotReader, import_ncdu_binary};
use broomie_core::cleaners::dev::vm_compact::{VmDiskImage, VmDiskKind};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::daemon::is_idempotent_retryable_command;
use broomie_core::daemon::server::{is_background_job_allowed, is_mutating_command};
use broomie_core::optimizer::{
    WslVhdxCompactRunner, execute_wsl_vhdx_compaction_with_runner, parse_wslconfig_sparse_vhd,
    render_diskpart_compact_script, select_wsl_vhdx_compaction_targets,
    upsert_wslconfig_sparse_vhd,
};
use broomie_core::platform::{
    OsKind, PlatformProfile, PrivilegeLevel, StandardPaths, SysProcessBackend,
};
#[cfg(unix)]
use broomie_core::safety::MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES;
use broomie_core::safety::{
    SafetyGuard, build_custom_disk_hook_argv, execute_custom_disk_hook, parse_custom_disk_hook_argv,
};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, CustomDiskActionHook,
    DeletionMode, MediaSelectionLearningConfig, MockCoreBackend, RealCoreBackend, SafetyError,
};
use image::{ImageFormat, Rgba, RgbaImage};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(64);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect("command execution failed");
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    out
}

fn test_profile(os: OsKind) -> PlatformProfile {
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "v11-unit".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

#[test]
fn v11_config_hooks_and_media_learning_roundtrip_and_legacy_defaults() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    let legacy_toml = "idle_days = 10\n";
    let parsed_legacy: BroomieConfig = toml::from_str(legacy_toml).expect("parse legacy config");
    assert!(parsed_legacy.custom_disk_hooks.is_empty());
    assert!(
        parsed_legacy
            .media_selection_learning
            .override_counts
            .is_empty()
    );
    assert_eq!(
        parsed_legacy.media_selection_learning.preferred_strategy,
        None
    );
    assert!(
        parsed_legacy
            .media_selection_learning
            .path_priority
            .is_empty()
    );

    let mut cfg = BroomieConfig::default();
    cfg.custom_disk_hooks.push(CustomDiskActionHook {
        id: "open-term".to_string(),
        label: "Inspect SHA".to_string(),
        command_template: "sha256sum %p".to_string(),
        dry_run_supported: true,
    });
    cfg.media_selection_learning
        .override_counts
        .insert("SmallestSize".to_string(), 3);
    cfg.media_selection_learning.preferred_strategy = Some("SmallestSize".to_string());
    cfg.media_selection_learning.path_priority =
        vec!["archive".to_string(), "downloads".to_string()];

    cfg.save(&paths).expect("save config");
    let reloaded = BroomieConfig::load_or_default(&paths).expect("reload config");
    assert_eq!(reloaded.custom_disk_hooks, cfg.custom_disk_hooks);
    assert_eq!(
        reloaded.media_selection_learning,
        cfg.media_selection_learning
    );
}

#[test]
fn v11_daemon_command_classifications_are_strict() {
    let thumb_cmd = CoreCommand::LoadMediaThumbnail {
        path: PathBuf::from("/tmp/img.jpg"),
        max_dim: 160,
    };
    assert!(is_idempotent_retryable_command(&thumb_cmd));
    assert!(is_background_job_allowed(&thumb_cmd));
    assert!(!is_mutating_command(&thumb_cmd));

    let compsize_cmd = CoreCommand::InspectBtrfsCompsize {
        path: PathBuf::from("/tmp"),
    };
    assert!(is_idempotent_retryable_command(&compsize_cmd));
    assert!(is_background_job_allowed(&compsize_cmd));
    assert!(!is_mutating_command(&compsize_cmd));

    let hook_cmd = CoreCommand::RunCustomDiskHook {
        hook_id: "h1".to_string(),
        command_template: "echo %p".to_string(),
        target_path: PathBuf::from("/tmp/file"),
    };
    assert!(!is_idempotent_retryable_command(&hook_cmd));
    assert!(!is_background_job_allowed(&hook_cmd));
    assert!(is_mutating_command(&hook_cmd));

    let wsl_cmd = CoreCommand::CompactWslVhdx {
        prune_docker: true,
        distros: vec!["Ubuntu".to_string()],
    };
    assert!(!is_idempotent_retryable_command(&wsl_cmd));
    assert!(!is_background_job_allowed(&wsl_cmd));
    assert!(is_mutating_command(&wsl_cmd));

    let ncdu2_cmd = CoreCommand::ExportDiskSnapshotNcdu2 {
        root: PathBuf::from("/tmp"),
        out_path: PathBuf::from("/tmp/snap.ncdu2"),
    };
    assert!(!is_idempotent_retryable_command(&ncdu2_cmd));
    assert!(!is_background_job_allowed(&ncdu2_cmd));
    assert!(is_mutating_command(&ncdu2_cmd));
}

#[test]
fn v11_custom_disk_hook_argv_parsing_substitution_and_safety_rejections() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let safe_dir = home.join("work dir; $(evil)");
    std::fs::create_dir_all(&safe_dir).expect("mkdir safe_dir");
    let safe_file = safe_dir.join("test 'file' %f.txt");
    std::fs::write(&safe_file, b"hello").expect("write safe_file");

    // 1. Shell interpreters & malformed templates are always rejected.
    for bad_tmpl in [
        "",
        "   ",
        "sh -c 'echo %p'",
        "/bin/bash -lc 'ls %p'",
        "zsh %p",
        "cmd.exe /c dir %p",
        "powershell.exe -Command ls",
        "pwsh -c ls",
        "/usr/bin/env sh -c id",
        "env -i sh -c 'echo %p'",
        "/usr/bin/env FOO=bar bash -c id",
        "env -u PATH zsh -c id",
        "env --unset=PATH -C /tmp -- sh -c id",
        "env -i0v A=1 B=2 /bin/dash -c id",
        "env -S 'sh -c id'",
        "env --split-string='bash -c id'",
        "env -iS 'sh -c id'",
        "env /usr/bin/env -i bash -c id",
        "\"C:\\Windows\\System32\\cmd.exe\" /c dir %p",
        "C:/Windows/System32/cmd.exe /c dir %p",
        "echo \"unclosed",
        "echo 'unclosed",
        "%p --arg",
    ] {
        assert!(
            build_custom_disk_hook_argv(bad_tmpl, &safe_file).is_err(),
            "template `{bad_tmpl}` must be rejected"
        );
    }
    assert!(parse_custom_disk_hook_argv("echo\0hi").is_err());
    let (env_prog, env_args) =
        build_custom_disk_hook_argv("/usr/bin/env -i FOO=bar stat %p", &safe_file)
            .expect("safe command under env must succeed");
    assert_eq!(env_prog, "/usr/bin/env");
    assert_eq!(
        env_args.last().map(String::as_str),
        Some(safe_file.to_string_lossy().as_ref())
    );

    // 2. Tokenization + single-pass %p/%f/%d preserves spaces/metacharacters inside a single arg.
    let (prog, args) =
        build_custom_disk_hook_argv("stat --format=\"%n\" %p --name=%f --dir=%d", &safe_file)
            .expect("valid argv");
    assert_eq!(prog, "stat");
    assert_eq!(args[0], "--format=%n");
    assert_eq!(args[1], safe_file.to_string_lossy().as_ref());
    assert_eq!(args[2], "--name=test 'file' %f.txt");
    assert_eq!(args[3], format!("--dir={}", safe_dir.display()));

    // 3. SafetyGuard rejects protected roots and symlinks.
    let guard = SafetyGuard::new(&StandardPaths::for_home(home.clone()), PrivilegeLevel::User);
    let cancel = CancellationToken::new();

    for protected in [
        Path::new("/etc/passwd"),
        Path::new("/usr/bin"),
        home.as_path(),
        home.join(".ssh").as_path(),
    ] {
        let err =
            execute_custom_disk_hook(&guard, "ls %p", protected, Duration::from_secs(2), &cancel)
                .expect_err("protected path must be rejected");
        assert!(matches!(err, BroomieError::SafetyViolation(_)));
    }

    #[cfg(unix)]
    {
        let link_path = home.join("evil-link");
        std::os::unix::fs::symlink(&safe_file, &link_path).expect("symlink");
        let err =
            execute_custom_disk_hook(&guard, "ls %p", &link_path, Duration::from_secs(2), &cancel)
                .expect_err("symlink target must be rejected");
        assert!(matches!(
            err,
            BroomieError::SafetyViolation(SafetyError::SymlinkEscape { .. })
        ));
    }
}

#[cfg(unix)]
#[test]
fn v11_custom_disk_hook_caps_output_and_enforces_timeout() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let work = home.join("work");
    std::fs::create_dir_all(&work).expect("mkdir work");
    let target = work.join("payload.dat");
    std::fs::write(&target, b"ok").expect("write target");

    let guard = SafetyGuard::new(&StandardPaths::for_home(home), PrivilegeLevel::User);
    let cancel = CancellationToken::new();

    // Generate > 64 KiB output using `head -c 70000 /dev/zero | tr`? No shell! Use `yes` or `dd`?
    // Even simpler: python3 or awk or dd if available; `dd if=/dev/zero bs=1024 count=80` outputs 80 KiB to stdout without any shell.
    if broomie_platform::find_executable_in_enriched_path("dd").is_some() {
        let out = execute_custom_disk_hook(
            &guard,
            "dd if=/dev/zero bs=1024 count=80 status=none",
            &target,
            Duration::from_secs(5),
            &cancel,
        )
        .expect("dd hook");
        assert_eq!(out.exit_code, 0);
        assert!(out.truncated);
        assert_eq!(out.stdout.len(), MAX_CUSTOM_DISK_HOOK_OUTPUT_BYTES);
    }

    if broomie_platform::find_executable_in_enriched_path("sleep").is_some() {
        let err = execute_custom_disk_hook(
            &guard,
            "sleep 5",
            &target,
            Duration::from_millis(120),
            &cancel,
        )
        .expect_err("sleep must time out");
        assert!(matches!(err, BroomieError::CommandFailed { .. }));
    }
}

#[test]
fn v11_wsl_vhdx_compaction_helpers_and_pipeline() {
    // 1. .wslconfig upsert
    let created = upsert_wslconfig_sparse_vhd(None);
    assert!(parse_wslconfig_sparse_vhd(&created));
    assert!(created.contains("[wsl2]"));

    let existing_no_wsl2 = "[experimental]\nautoMemoryReclaim=gradual\n";
    let with_wsl2 = upsert_wslconfig_sparse_vhd(Some(existing_no_wsl2));
    assert!(with_wsl2.contains("autoMemoryReclaim=gradual"));
    assert!(parse_wslconfig_sparse_vhd(&with_wsl2));

    let existing_false =
        "# user comment\n[wsl2]\nmemory=8GB\nsparseVhd=false\n[experimental]\nfoo=1\n";
    let updated = upsert_wslconfig_sparse_vhd(Some(existing_false));
    assert!(updated.contains("# user comment"));
    assert!(updated.contains("memory=8GB"));
    assert!(updated.contains("foo=1"));
    assert!(!updated.contains("sparseVhd=false"));
    assert!(parse_wslconfig_sparse_vhd(&updated));

    // 2. diskpart script rendering & injection rejection
    let script = render_diskpart_compact_script(Path::new(r"C:\Users\dev\ext4.vhdx"))
        .expect("valid diskpart script");
    assert!(script.contains("select vdisk file=\"C:\\Users\\dev\\ext4.vhdx\""));
    assert!(script.contains("compact vdisk"));
    assert!(render_diskpart_compact_script(Path::new("bad\"path.vhdx")).is_err());
    assert!(render_diskpart_compact_script(Path::new("bad\npath.vhdx")).is_err());

    // 3. Target filtering
    let images = vec![
        VmDiskImage {
            id: "wsl-ubuntu".to_string(),
            kind: VmDiskKind::Wsl2Vhdx,
            label: "WSL2: Ubuntu".to_string(),
            path: PathBuf::from(r"C:\Users\dev\Ubuntu\ext4.vhdx"),
            physical_bytes: 20_000,
            apparent_bytes: 40_000,
            sparse_vhd_enabled: Some(false),
        },
        VmDiskImage {
            id: "docker-desktop".to_string(),
            kind: VmDiskKind::DockerDesktopVhdx,
            label: "Docker Desktop".to_string(),
            path: PathBuf::from(r"C:\Users\dev\Docker\docker_data.vhdx"),
            physical_bytes: 30_000,
            apparent_bytes: 50_000,
            sparse_vhd_enabled: Some(false),
        },
    ];
    assert_eq!(
        select_wsl_vhdx_compaction_targets(&images, &["ubuntu".to_string()], false).len(),
        1
    );
    assert_eq!(
        select_wsl_vhdx_compaction_targets(&images, &["ubuntu".to_string()], true).len(),
        2
    );

    // 4. Full pipeline with Optimize-VHD -> diskpart fallback
    struct MockRunner {
        calls: Mutex<Vec<(String, Vec<String>)>>,
        fail_optimize_vhd: bool,
        fail_wsl_shutdown: bool,
    }
    impl WslVhdxCompactRunner for MockRunner {
        fn run_step(
            &self,
            program: &str,
            args: &[&str],
            _env: &[(&str, &str)],
            _timeout: Duration,
        ) -> Result<(i32, String, String), BroomieError> {
            self.calls.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            if self.fail_wsl_shutdown && program == "wsl" {
                return Ok((1, String::new(), "wsl failed".to_string()));
            }
            if self.fail_optimize_vhd && program == "powershell.exe" {
                return Ok((1, String::new(), "Optimize-VHD not found".to_string()));
            }
            Ok((0, "ok".to_string(), String::new()))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let vhdx_file = home.join("ext4.vhdx");
    std::fs::write(&vhdx_file, vec![0u8; 4096]).expect("write mock vhdx");
    let paths = StandardPaths::for_home(home.clone());
    let mut win_profile = test_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
    win_profile.privilege = broomie_core::platform::PrivilegeLevel::Administrator;
    let imgs = vec![VmDiskImage {
        id: "wsl-ubuntu".to_string(),
        kind: VmDiskKind::Wsl2Vhdx,
        label: "WSL2: Ubuntu".to_string(),
        path: vhdx_file.clone(),
        physical_bytes: 4096,
        apparent_bytes: 8192,
        sparse_vhd_enabled: Some(false),
    }];

    let runner_fallback = MockRunner {
        calls: Mutex::new(Vec::new()),
        fail_optimize_vhd: true,
        fail_wsl_shutdown: false,
    };
    let report = execute_wsl_vhdx_compaction_with_runner(
        &paths,
        &win_profile,
        true,
        &[],
        Some(&imgs),
        &runner_fallback,
        &CancellationToken::new(),
    )
    .expect("compaction with diskpart fallback");
    assert!(report.pruned_docker);
    assert!(report.wsl_shutdown);
    assert_eq!(report.compacted_vhdx_paths, vec![vhdx_file.clone()]);
    assert!(report.sparse_vhd_enabled);
    assert!(parse_wslconfig_sparse_vhd(
        &std::fs::read_to_string(home.join(".wslconfig")).expect("read .wslconfig")
    ));
    let calls = runner_fallback.calls.lock().unwrap();
    assert_eq!(calls[0].0, "docker");
    assert_eq!(calls[1].0, "wsl");
    assert_eq!(calls[2].0, "powershell.exe");
    assert_eq!(calls[3].0, "diskpart.exe");

    // 5. wsl --shutdown failure aborts before touching VHDX
    let runner_shutdown_fail = MockRunner {
        calls: Mutex::new(Vec::new()),
        fail_optimize_vhd: false,
        fail_wsl_shutdown: true,
    };
    let err = execute_wsl_vhdx_compaction_with_runner(
        &paths,
        &win_profile,
        false,
        &[],
        Some(&imgs),
        &runner_shutdown_fail,
        &CancellationToken::new(),
    )
    .expect_err("wsl shutdown failure must abort");
    assert!(matches!(err, BroomieError::CommandFailed { .. }));
    assert_eq!(runner_shutdown_fail.calls.lock().unwrap().len(), 1);

    // Non-admin user must be refused before pruning Docker or running wsl --shutdown.
    let mut user_profile = win_profile.clone();
    user_profile.privilege = broomie_core::platform::PrivilegeLevel::User;
    let priv_err = execute_wsl_vhdx_compaction_with_runner(
        &paths,
        &user_profile,
        true,
        &[],
        Some(&imgs),
        &runner_shutdown_fail,
        &CancellationToken::new(),
    )
    .expect_err("non-admin Windows profile must require elevation before wsl --shutdown");
    assert!(matches!(
        priv_err,
        BroomieError::SafetyViolation(broomie_core::SafetyError::RequiresElevation { .. })
    ));
    assert_eq!(runner_shutdown_fail.calls.lock().unwrap().len(), 1);
}

#[test]
fn v11_native_recycle_bin_dry_run_and_non_windows_handling() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = SysProcessBackend::new();
    let cancel = CancellationToken::new();

    let item = CleanItem {
        id: "system.common:empty_trash".to_string(),
        cleaner_id: "system.common".to_string(),
        label: "Empty Recycle Bin".to_string(),
        path: PathBuf::from(r"C:\$Recycle.Bin"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 2,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::NativeRecycleBin,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let dry = guard
        .execute_clean(
            std::slice::from_ref(&item),
            DeletionMode::DryRun,
            false,
            &inspector,
            None,
            &cancel,
        )
        .expect("dry run succeeds");
    assert_eq!(dry.succeeded_count, 1);

    #[cfg(not(target_os = "windows"))]
    {
        let live = guard
            .execute_clean(
                &[item],
                DeletionMode::Permanent,
                false,
                &inspector,
                None,
                &cancel,
            )
            .expect("live returns clean summary failure");
        assert_eq!(live.failed_count, 1);
        assert!(
            live.outcomes[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("SHEmptyRecycleBinW"))
        );
    }
}

#[tokio::test]
async fn v11_real_and_mock_backend_space_lens_hooks_thumbs_ncdu2_and_btrfs() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let scan_dir = home.join("scan_root");
    std::fs::create_dir_all(&scan_dir).expect("mkdir scan_dir");
    std::fs::write(scan_dir.join("alpha.bin"), vec![1u8; 4096]).expect("write alpha");

    let img_path = scan_dir.join("sample.png");
    let img = RgbaImage::from_pixel(32, 24, Rgba([10, 200, 100, 255]));
    img.save_with_format(&img_path, ImageFormat::Png)
        .expect("save sample png");

    let paths = StandardPaths::for_home(home.clone());
    let mut cfg = BroomieConfig::default();
    cfg.custom_disk_hooks
        .push(broomie_core::CustomDiskActionHook {
            id: "list".to_string(),
            label: "List directory".to_string(),
            command_template: "ls -ld %p".to_string(),
            dry_run_supported: true,
        });
    let backend = RealCoreBackend::with_context(
        test_profile(OsKind::Linux(broomie_core::platform::LinuxDistro::Arch)),
        paths,
        cfg,
        None,
    )
    .expect("real backend");

    // 1. ScanDisk emits DiskTreeReady + DiskTreeExtrasReady with precompacted indices.
    let scan_evs = dispatch(
        &backend,
        CoreCommand::ScanDisk {
            root: scan_dir.clone(),
            max_depth: None,
        },
    )
    .await;
    assert_eq!(scan_evs.len(), 2);
    assert!(matches!(scan_evs[0], CoreEvent::DiskTreeReady(_)));
    let extras = match &scan_evs[1] {
        CoreEvent::DiskTreeExtrasReady(ex) => ex,
        other => panic!("expected DiskTreeExtrasReady, got {other:?}"),
    };
    assert!(!extras.precompacted_allocated_flat.is_empty());
    assert!(!extras.precompacted_extensions.is_empty());

    // 2. InspectVolumeSpaceBreakdown populates reconciliation.
    let bd_evs = dispatch(
        &backend,
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: scan_dir.clone(),
            scanned_bytes: 0,
            cloud_apparent_bytes: 0,
        },
    )
    .await;
    match bd_evs.as_slice() {
        [CoreEvent::VolumeSpaceBreakdownReady(bd)] => {
            assert!(bd.reconciliation.is_some());
        }
        other => panic!("unexpected breakdown events: {other:?}"),
    }

    // 3. LoadMediaThumbnail decodes real PNG thumbnail bytes.
    let thumb_evs = dispatch(
        &backend,
        CoreCommand::LoadMediaThumbnail {
            path: img_path.clone(),
            max_dim: 16,
        },
    )
    .await;
    match thumb_evs.as_slice() {
        [CoreEvent::MediaThumbnailReady { path, png_bytes }] => {
            assert_eq!(path, &img_path);
            assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
        other => panic!("unexpected thumbnail events: {other:?}"),
    }

    // 4. ExportDiskSnapshotNcdu2 writes seekable Zstd block snapshot readable out-of-core.
    let ncdu2_path = home.join("snapshot.ncdu2");
    let exp_evs = dispatch(
        &backend,
        CoreCommand::ExportDiskSnapshotNcdu2 {
            root: scan_dir.clone(),
            out_path: ncdu2_path.clone(),
        },
    )
    .await;
    assert!(matches!(
        exp_evs.as_slice(),
        [CoreEvent::DiskSnapshotExported { out_path, bytes_written }]
            if out_path == &ncdu2_path && *bytes_written > 0
    ));
    let mut reader =
        OutOfCoreSnapshotReader::open(std::fs::File::open(&ncdu2_path).expect("open ncdu2"))
            .expect("open OutOfCoreSnapshotReader");
    let summary = reader.root_summary();
    assert_eq!(summary.total_nodes, 3);
    let children = reader
        .read_dir_children(summary.root_dir_ref)
        .expect("read root children");
    assert_eq!(children.len(), 2);
    let imported = import_ncdu_binary(&mut std::fs::File::open(&ncdu2_path).expect("open ncdu2"))
        .expect("import_ncdu_binary");
    assert_eq!(imported.children.len(), 2);

    // 5. InspectBtrfsCompsize emits BtrfsCompsizeReady.
    let btrfs_evs = dispatch(
        &backend,
        CoreCommand::InspectBtrfsCompsize {
            path: scan_dir.clone(),
        },
    )
    .await;
    assert!(matches!(
        btrfs_evs.as_slice(),
        [CoreEvent::BtrfsCompsizeReady(_)]
    ));

    // 6. RunCustomDiskHook on RealCoreBackend (using `ls` or `true` if present) + read-only guard.
    if broomie_platform::find_executable_in_enriched_path("ls").is_some() {
        let hook_evs = dispatch(
            &backend,
            CoreCommand::RunCustomDiskHook {
                hook_id: "list".to_string(),
                command_template: "ls -ld %p".to_string(),
                target_path: scan_dir.clone(),
            },
        )
        .await;
        match hook_evs.as_slice() {
            [
                CoreEvent::CustomDiskHookCompleted {
                    hook_id,
                    exit_code,
                    stdout,
                    truncated,
                    ..
                },
            ] => {
                assert_eq!(hook_id, "list");
                assert_eq!(*exit_code, 0);
                assert!(!truncated);
                assert!(stdout.contains("scan_root"));
            }
            other => panic!("unexpected hook events: {other:?}"),
        }
    }

    // 7. Read-only RealCoreBackend rejects mutating v0.11.0 commands.
    let ro_backend = RealCoreBackend::with_context(
        test_profile(OsKind::Linux(broomie_core::platform::LinuxDistro::Arch)),
        StandardPaths::for_home(home.clone()),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);
    for cmd in [
        CoreCommand::RunCustomDiskHook {
            hook_id: "x".to_string(),
            command_template: "ls %p".to_string(),
            target_path: scan_dir.clone(),
        },
        CoreCommand::CompactWslVhdx {
            prune_docker: false,
            distros: Vec::new(),
        },
        CoreCommand::ExportDiskSnapshotNcdu2 {
            root: scan_dir.clone(),
            out_path: home.join("ro.ncdu2"),
        },
    ] {
        let (tx, _rx) = mpsc::channel(4);
        assert!(
            ro_backend
                .execute(cmd, tx, CancellationToken::new())
                .await
                .is_err()
        );
    }

    // 8. MockCoreBackend executes all new v0.11.0 commands cleanly.
    let mock = MockCoreBackend::new();
    let mock_hook = dispatch(
        &mock,
        CoreCommand::RunCustomDiskHook {
            hook_id: "m1".to_string(),
            command_template: "stat %p".to_string(),
            target_path: mock.paths().home.join("Downloads"),
        },
    )
    .await;
    assert!(matches!(
        mock_hook.as_slice(),
        [CoreEvent::CustomDiskHookCompleted { exit_code: 0, .. }]
    ));
    let mock_thumb = dispatch(
        &mock,
        CoreCommand::LoadMediaThumbnail {
            path: mock.paths().home.join("photo.png"),
            max_dim: 160,
        },
    )
    .await;
    assert!(matches!(
        mock_thumb.as_slice(),
        [CoreEvent::MediaThumbnailReady { png_bytes, .. }] if png_bytes.starts_with(b"\x89PNG")
    ));
    let mock_wsl = dispatch(
        &mock,
        CoreCommand::CompactWslVhdx {
            prune_docker: true,
            distros: Vec::new(),
        },
    )
    .await;
    assert!(matches!(
        mock_wsl.as_slice(),
        [CoreEvent::WslVhdxCompacted(r)] if r.pruned_docker && r.wsl_shutdown && r.sparse_vhd_enabled
    ));
    let mock_ncdu2 = dispatch(
        &mock,
        CoreCommand::ExportDiskSnapshotNcdu2 {
            root: mock.paths().home.clone(),
            out_path: mock.paths().home.join("mock.ncdu2"),
        },
    )
    .await;
    assert!(matches!(
        mock_ncdu2.as_slice(),
        [CoreEvent::DiskSnapshotExported { bytes_written, .. }] if *bytes_written > 0
    ));
    let mock_compsize = dispatch(
        &mock,
        CoreCommand::InspectBtrfsCompsize {
            path: mock.paths().home,
        },
    )
    .await;
    assert!(matches!(
        mock_compsize.as_slice(),
        [CoreEvent::BtrfsCompsizeReady(r)] if !r.codec_breakdown.is_empty()
    ));

    // Ensure DiskSizeBasis is also exercised cleanly in imports.
    let _ = DiskSizeBasis::Allocated;
    let _ = Arc::new(MediaSelectionLearningConfig::default());
}
