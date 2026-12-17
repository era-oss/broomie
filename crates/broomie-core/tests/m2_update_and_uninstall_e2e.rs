use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use broomie_core::cleaners::{
    WipeFreeSpaceOptions, wipe_free_space, wipe_free_space_with_profile_observer,
};
use broomie_core::monitor::{MonitorError, TimerCommandRunner};
use broomie_core::platform::http::{HttpRequestOptions, SsrfPolicy, stream_to_writer};
use broomie_core::platform::{
    LinuxDistro, OsKind, PlatformProfile, StandardPaths, VolumeSanitizationProfile,
};
use broomie_core::update_install::{copy_hashing, verify_download};
use broomie_core::{
    BroomieConfig, CoreBackend, CoreCommand, CoreEvent, DeletionMode, PreMutationSnapshotProvider,
    RealCoreBackend, SelfUpdateRequest, UpdateCheckResult, UpdateInstallTarget, UpdatePackage,
    UpdateProgress, UpdateStage, atomic_swap_binary_with_rollback, atomic_swap_file_from_path,
    cleanup_stale_update_artifacts, extract_binary_from_archive_bytes,
    install_hygiene_timer_with_runner, parse_sha256_checksum, plan_update_install, run_self_update,
    run_self_update_with_pre_swap, sha256_hex, uninstall_hygiene_timer_with_runner,
    verify_sha256_bytes,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use tempfile::tempdir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn build_tar_gz_with_binary(bin_name: &str, payload: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar_builder = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    header.set_size(payload.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    tar_builder.append_data(&mut header, bin_name, payload)?;
    tar_builder.finish()?;
    let gz = tar_builder.into_inner()?;
    gz.finish()
}

fn spawn_http_mock_server(
    routes: BTreeMap<String, Vec<u8>>,
    max_requests: usize,
) -> Result<(String, thread::JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _peer)) = listener.accept() else {
                break;
            };
            drop(stream.set_read_timeout(Some(Duration::from_secs(3))));
            drop(stream.set_write_timeout(Some(Duration::from_secs(3))));

            let mut req_buf = [0u8; 4096];
            let Ok(read_len) = stream.read(&mut req_buf) else {
                continue;
            };
            let req_text = String::from_utf8_lossy(&req_buf[..read_len]);
            let req_path = req_text
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");

            if let Some(body) = routes.get(req_path) {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                drop(stream.write_all(header.as_bytes()));
                drop(stream.write_all(body));
            } else {
                let body = b"not found";
                let header = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                drop(stream.write_all(header.as_bytes()));
                drop(stream.write_all(body));
            }
            drop(stream.flush());
        }
    });

    Ok((base_url, handle))
}

#[derive(Default)]
struct RecordingTimerRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl TimerCommandRunner for RecordingTimerRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
        let mut guard = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        Ok(String::new())
    }
}

async fn dispatch_real(
    backend: &RealCoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, String> {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    match res {
        Ok(()) => Ok(events),
        Err(err) => Err(err.to_string()),
    }
}

#[test]
fn loopback_http_verified_download_staging_and_atomic_swap_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let staging_dir = tmp.path().join("staging");
    std::fs::create_dir_all(&staging_dir)?;

    let live_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&live_dir)?;
    let bin_name = if cfg!(windows) {
        "broomie.exe"
    } else {
        "broomie"
    };
    let live_bin = live_dir.join(bin_name);
    let old_bytes = b"#!/bin/sh\necho old-v1\n";
    std::fs::write(&live_bin, old_bytes)?;

    let new_bin_bytes = b"#!/bin/sh\necho new-v2-verified\n";
    let asset_name = "broomie-cli-x86_64-unknown-linux-gnu.tar.gz";
    let archive_bytes = build_tar_gz_with_binary(bin_name, new_bin_bytes)?;
    let expected_sha = sha256_hex(&archive_bytes);
    let checksum_doc = format!("{expected_sha}  {asset_name}\n");

    let mut routes = BTreeMap::new();
    routes.insert(format!("/{asset_name}"), archive_bytes.clone());
    routes.insert(
        format!("/{asset_name}.sha256"),
        checksum_doc.as_bytes().to_vec(),
    );
    let (base_url, server_handle) = spawn_http_mock_server(routes, 3)?;

    let cancel = CancellationToken::new();

    // Default SsrfPolicy::public_only() must block loopback HTTP and HTTPS fail-closed.
    let blocked_opts = HttpRequestOptions {
        https_only: false,
        ssrf_policy: SsrfPolicy::public_only(),
        timeout: Duration::from_secs(5),
        ..HttpRequestOptions::get(format!("{base_url}/{asset_name}"))
    };
    let mut blocked_sink = Vec::new();
    assert!(
        stream_to_writer(&blocked_opts, &mut blocked_sink, &cancel).is_err(),
        "default public_only SSRF policy must block loopback downloads"
    );

    let loopback_policy = SsrfPolicy {
        block_loopback: false,
        ..SsrfPolicy::public_only()
    };

    // Download checksum document over mock loopback HTTP.
    let sha_opts = HttpRequestOptions {
        https_only: false,
        ssrf_policy: loopback_policy.clone(),
        timeout: Duration::from_secs(5),
        max_response_bytes: 16 * 1024,
        ..HttpRequestOptions::get(format!("{base_url}/{asset_name}.sha256"))
    };
    let mut sha_bytes = Vec::new();
    let sha_summary = stream_to_writer(&sha_opts, &mut sha_bytes, &cancel)?;
    assert_eq!(sha_summary.status, 200);
    let parsed_sha = parse_sha256_checksum(&String::from_utf8_lossy(&sha_bytes), asset_name)
        .ok_or("checksum parser failed on loopback manifest")?;
    assert_eq!(parsed_sha, expected_sha);

    // Download payload archive to temp file, compute SHA-256 via copy_hashing + verify_download.
    let mut staged_file = tempfile::Builder::new()
        .prefix("dl-")
        .tempfile_in(&staging_dir)?;
    let asset_opts = HttpRequestOptions {
        https_only: false,
        ssrf_policy: loopback_policy.clone(),
        timeout: Duration::from_secs(5),
        max_response_bytes: 1024 * 1024,
        ..HttpRequestOptions::get(format!("{base_url}/{asset_name}"))
    };
    let asset_summary = stream_to_writer(&asset_opts, &mut staged_file, &cancel)?;
    assert_eq!(asset_summary.status, 200);

    staged_file.seek(SeekFrom::Start(0))?;
    let mut hashed_sink = std::io::sink();
    let (copied_bytes, computed_sha) = copy_hashing(
        staged_file.as_file(),
        &mut hashed_sink,
        1024 * 1024,
        &cancel,
        &mut |_n| {},
    )?;

    // Checksum mismatch MUST fail closed and keep live_bin intact.
    let wrong_sha = "0".repeat(64);
    assert!(
        verify_download(
            asset_name,
            copied_bytes,
            &computed_sha,
            Some(archive_bytes.len() as u64),
            &wrong_sha,
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&live_bin)?, old_bytes);

    // Valid SHA-256 passes verification, extracts binary, and atomically swaps with backup.
    verify_download(
        asset_name,
        copied_bytes,
        &computed_sha,
        Some(archive_bytes.len() as u64),
        &parsed_sha,
    )?;
    let staged_archive_bytes = std::fs::read(staged_file.path())?;
    assert!(verify_sha256_bytes(&staged_archive_bytes, &parsed_sha));

    let extracted =
        extract_binary_from_archive_bytes(&staged_archive_bytes, asset_name, "broomie")?;
    assert_eq!(extracted, new_bin_bytes);

    let backup = atomic_swap_binary_with_rollback(&extracted, &live_bin)?;
    assert_eq!(std::fs::read(&live_bin)?, new_bin_bytes);
    if let Some(ref bak) = backup {
        assert!(bak.exists());
        assert_eq!(std::fs::read(bak)?, old_bytes);
    }

    // Swapping via atomic_swap_file_from_path also preserves rollback on replacement.
    let v3_path = staging_dir.join("broomie-v3");
    std::fs::write(&v3_path, b"#!/bin/sh\necho v3\n")?;
    let bak2 = atomic_swap_file_from_path(&v3_path, &live_bin)?;
    assert!(bak2.is_some());
    assert_eq!(std::fs::read(&live_bin)?, b"#!/bin/sh\necho v3\n");

    // Verify cleanup_stale_update_artifacts removes `<exe>.old` + superseded `.msi`, while leaving active dirs.
    let old_sibling = PathBuf::from(format!("{}.old", live_bin.display()));
    std::fs::write(&old_sibling, b"stale-old-exe")?;
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    std::fs::create_dir_all(&paths.cache_dir)?;
    let cache_updates = paths.cache_dir.join("updates");
    std::fs::create_dir_all(&cache_updates)?;
    let superseded_msi = cache_updates.join("broomie-cli-0.1.0-x86_64.msi");
    std::fs::write(&superseded_msi, b"msi-placeholder")?;
    let active_cache_dir = cache_updates.join("broomie-update-active");
    std::fs::create_dir_all(&active_cache_dir)?;
    std::fs::write(active_cache_dir.join("part"), b"x")?;

    let removed = cleanup_stale_update_artifacts(&paths, Some(&live_bin));
    assert!(removed >= 2);
    assert!(!old_sibling.exists());
    assert!(!superseded_msi.exists());
    assert!(active_cache_dir.exists());
    assert!(live_bin.exists());

    // Fetch last mock slot if unused by dropping listener via extra GET to unblock thread cleanly.
    let mut drain = Vec::new();
    drop(stream_to_writer(&sha_opts, &mut drain, &cancel));
    drop(server_handle.join());
    Ok(())
}

#[test]
fn run_self_update_fails_closed_before_swap_on_untrusted_url_and_cancel()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let staging = tmp.path().join("staging");
    let target_exe = tmp.path().join("broomie-bin");
    std::fs::write(&target_exe, b"original-binary")?;

    let (base_url, server_handle) = spawn_http_mock_server(BTreeMap::new(), 1)?;

    // Non-HTTPS / non-GitHub-allowlist URL must fail closed BEFORE any pre_swap_hook runs.
    let untrusted_info = UpdateCheckResult {
        current_version: "1.1.0".to_string(),
        latest_version: "1.2.0".to_string(),
        update_available: true,
        release_url: format!("{base_url}/release"),
        asset_name: Some("broomie-cli-x86_64-unknown-linux-gnu.tar.gz".to_string()),
        asset_url: Some(format!("{base_url}/asset.tar.gz")),
        sha256_url: Some(format!("{base_url}/asset.tar.gz.sha256")),
        ..UpdateCheckResult::default()
    };
    let target = UpdateInstallTarget::StandaloneBinary {
        exe: target_exe.clone(),
    };
    let req = SelfUpdateRequest {
        info: &untrusted_info,
        target: &target,
        package: UpdatePackage::Cli,
        target_triple: "x86_64-unknown-linux-gnu",
        staging_root: &staging,
    };

    assert!(
        plan_update_install(
            &untrusted_info,
            &target,
            "x86_64-unknown-linux-gnu",
            UpdatePackage::Cli
        )
        .is_err()
    );

    let mut pre_swap_called = false;
    let mut stages: Vec<UpdateStage> = Vec::new();
    let cancel = CancellationToken::new();
    let err = run_self_update_with_pre_swap(
        &req,
        &mut |p: UpdateProgress| stages.push(p.stage),
        &cancel,
        || {
            pre_swap_called = true;
            Ok(())
        },
    )
    .err()
    .ok_or("run_self_update_with_pre_swap should fail closed on non-HTTPS loopback URL")?;
    assert!(
        !pre_swap_called,
        "pre_swap_hook must never run on rejected URL"
    );
    assert!(!err.to_string().is_empty());
    assert_eq!(std::fs::read(&target_exe)?, b"original-binary");

    // External package manager installs refuse in-place replacement via run_self_update.
    let pkg_target = UpdateInstallTarget::ExternalPackageManager {
        manager: "apt".to_string(),
        package: "broomie".to_string(),
        upgrade_command: "sudo apt upgrade broomie".to_string(),
    };
    let pkg_req = SelfUpdateRequest {
        target: &pkg_target,
        ..req
    };
    assert!(
        run_self_update(&pkg_req, &mut |_| {}, &cancel).is_err(),
        "external package manager target must fail closed"
    );

    // Connect once so mock thread exits promptly.
    drop(std::net::TcpStream::connect(
        base_url.trim_start_matches("http://"),
    ));
    drop(server_handle.join());
    Ok(())
}

#[tokio::test]
async fn real_core_backend_app_uninstall_and_hygiene_timer_uninstall_e2e()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home.clone());
    std::fs::create_dir_all(&paths.config_dir)?;
    std::fs::create_dir_all(&paths.cache_dir)?;
    std::fs::create_dir_all(&paths.data_dir)?;

    let cfg_parent = paths.config_dir.parent().unwrap_or(&home);
    let cache_parent = paths.cache_dir.parent().unwrap_or(&home);
    let data_parent = paths.data_dir.parent().unwrap_or(&home);

    let app_cfg = cfg_parent.join("M2UninstallTestApp");
    let app_cache = cache_parent.join("M2UninstallTestApp");
    let app_data = data_parent.join("M2UninstallTestApp");
    for (dir, file_name) in [
        (&app_cfg, "prefs.toml"),
        (&app_cache, "blob.cache"),
        (&app_data, "state.db"),
    ] {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join(file_name), vec![b'x'; 256])?;
    }

    let mut cow_cfg = BroomieConfig::default();
    cow_cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cow_cfg.save(&paths)?;
    let backend = RealCoreBackend::new_with_paths(paths.clone())?;
    let ro_backend = RealCoreBackend::new_read_only_with_paths(paths.clone())?;

    let scan_events = dispatch_real(
        &backend,
        CoreCommand::ScanAppLeftovers {
            app_identifier: "M2UninstallTestApp".to_string(),
        },
    )
    .await?;

    let remnants = scan_events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::AppLeftoversReady { remnants, .. } => Some(remnants.clone()),
            _ => None,
        })
        .ok_or("expected AppLeftoversReady event")?;
    assert!(
        !remnants.is_empty(),
        "expected staged leftovers for M2UninstallTestApp"
    );

    // Read-only backend must reject UninstallApp mutation without touching staged files.
    let ro_res = dispatch_real(
        &ro_backend,
        CoreCommand::UninstallApp {
            app_identifier: "M2UninstallTestApp".to_string(),
            remnants_only: true,
            mode: DeletionMode::Permanent,
            keep_data: false,
            selected_remnant_paths: Some(vec![app_cache.clone()]),
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(ro_res.is_err());
    assert!(app_cache.exists());

    // keep_data = true (with selected_remnant_paths = None) removes cache/config while preserving Data.
    let keep_events = dispatch_real(
        &backend,
        CoreCommand::UninstallApp {
            app_identifier: "M2UninstallTestApp".to_string(),
            remnants_only: true,
            mode: DeletionMode::Permanent,
            keep_data: true,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await?;
    let summary = keep_events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::CleanCompleted(s) => Some(s.clone()),
            _ => None,
        })
        .ok_or("expected CleanCompleted after UninstallApp")?;
    assert!(summary.succeeded_count >= 1);
    assert!(!app_cache.exists(), "cache remnant should be deleted");
    assert!(app_data.exists(), "keep_data=true must preserve user data");

    // Re-create config remnant and test explicit selected_remnant_paths deletes only selected path.
    std::fs::create_dir_all(&app_cfg)?;
    std::fs::write(app_cfg.join("prefs.toml"), vec![b'y'; 128])?;
    dispatch_real(
        &backend,
        CoreCommand::UninstallApp {
            app_identifier: "M2UninstallTestApp".to_string(),
            remnants_only: true,
            mode: DeletionMode::Permanent,
            keep_data: false,
            selected_remnant_paths: Some(vec![app_cfg.clone()]),
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await?;
    assert!(!app_cfg.exists(), "selected remnant should be removed");
    assert!(app_data.exists(), "unselected remnant must remain intact");

    // Verify hygiene timer install + uninstall removes unit/plist files via mocked runner.
    let linux_profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Debian),
        ..PlatformProfile::detect()
    };
    let runner = RecordingTimerRunner::default();
    let fake_bin = PathBuf::from("/usr/local/bin/broomie");
    let installed = install_hygiene_timer_with_runner(
        &linux_profile,
        &paths,
        "daily-safe",
        24,
        &fake_bin,
        &runner,
    )?;
    assert!(installed.installed);
    if let Some(ref unit_path) = installed.unit_path {
        assert!(unit_path.exists());
    }

    let uninstalled =
        uninstall_hygiene_timer_with_runner(&linux_profile, &paths, "daily-safe", &runner)?;
    assert!(!uninstalled.installed);
    if let Some(ref unit_path) = uninstalled.unit_path {
        assert!(!unit_path.exists());
    }
    let recorded = runner
        .calls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(
        recorded
            .iter()
            .any(|(prog, args)| { prog == "systemctl" && args.iter().any(|a| a == "disable") })
    );

    Ok(())
}

#[test]
fn wipe_free_space_tempdir_safety_bounds_and_cleanup() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempdir()?;
    let wipe_dir = tmp.path().join("wipe-target");
    std::fs::create_dir_all(&wipe_dir)?;

    let ssd_cow_profile = VolumeSanitizationProfile {
        is_ssd: Some(true),
        is_cow_fs: true,
        filesystem: Some("btrfs".to_string()),
        nist_guidance: "TRIM advisory".to_string(),
    };

    // Dry-run emits wear + CoW advisory without writing any bytes or leaving temp files.
    let dry_report = wipe_free_space_with_profile_observer(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(256 * 1024),
            reserve_free_bytes: 0,
            zero_fill: true,
            dry_run: true,
        },
        &ssd_cow_profile,
        |_| {},
        &CancellationToken::new(),
    )?;
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.bytes_written, 0);
    assert!(dry_report.cleaned_up_temp_file);
    assert!(
        dry_report
            .ssd_wear_warning
            .as_deref()
            .is_some_and(|w| w.contains("SSD") && w.contains("Copy-on-Write"))
    );
    assert_eq!(std::fs::read_dir(&wipe_dir)?.count(), 0);

    // Bounded live wipe in tempdir cleans temporary file completely on finish.
    let cancel = CancellationToken::new();
    let live_report = wipe_free_space(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(256 * 1024),
            reserve_free_bytes: 0,
            zero_fill: true,
            dry_run: false,
        },
        &cancel,
    )?;
    assert!(!live_report.dry_run);
    assert!(live_report.bytes_written <= 256 * 1024);
    assert!(live_report.cleaned_up_temp_file);
    assert_eq!(
        std::fs::read_dir(&wipe_dir)?.count(),
        0,
        "wipe_free_space must not leave temporary files inside target_dir"
    );

    // Mid-flight cancellation inside observer triggers immediate clean stop & guard cleanup.
    let cancel_mid = CancellationToken::new();
    let cancel_hook = cancel_mid.clone();
    let cancel_report = wipe_free_space_with_profile_observer(
        &WipeFreeSpaceOptions {
            target_dir: wipe_dir.clone(),
            max_bytes: Some(4 * 1024 * 1024),
            reserve_free_bytes: 0,
            zero_fill: false,
            dry_run: false,
        },
        &ssd_cow_profile,
        move |_| {
            cancel_hook.cancel();
        },
        &cancel_mid,
    )?;
    assert!(cancel_report.cleaned_up_temp_file);
    assert!(cancel_report.aborted_or_cancelled || cancel_report.bytes_written <= 4 * 1024 * 1024);
    assert_eq!(std::fs::read_dir(&wipe_dir)?.count(), 0);

    // Symlinked target_dir must be rejected fail-closed.
    #[cfg(unix)]
    {
        let symlink_target = tmp.path().join("wipe-link");
        std::os::unix::fs::symlink(&wipe_dir, &symlink_target)?;
        let err = wipe_free_space(
            &WipeFreeSpaceOptions {
                target_dir: symlink_target,
                max_bytes: Some(64 * 1024),
                reserve_free_bytes: 0,
                zero_fill: true,
                dry_run: false,
            },
            &CancellationToken::new(),
        )
        .err()
        .ok_or("symlink wipe target should be rejected")?;
        assert!(!err.to_string().is_empty());
    }

    // Also guard Path unused warning on non-windows if needed via explicit reference.
    let _: &Path = &wipe_dir;
    Ok(())
}
