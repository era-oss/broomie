use std::process::Command;
use std::sync::Arc;

use broomie_core::platform::StandardPaths;
use broomie_core::{
    BroomieConfig, CoreBackend, DeletionMode, PreMutationSnapshotProvider, RealCoreBackend,
};
use broomie_gui::{GuiAdapter, GuiSection, GuiState};
use tempfile::tempdir;

fn gui_bin() -> &'static str {
    env!("CARGO_BIN_EXE_broomie-gui")
}

#[cfg(feature = "rune-ui")]
#[test]
fn gui_binary_headless_help_and_tree_scene_smoke() -> Result<(), Box<dyn std::error::Error>> {
    let help = Command::new(gui_bin()).arg("--help").output()?;
    assert!(
        help.status.success(),
        "broomie-gui --help should exit 0, got {:?}; stderr={}",
        help.status.code(),
        String::from_utf8_lossy(&help.stderr)
    );
    let help_text = format!(
        "{}{}",
        String::from_utf8_lossy(&help.stdout),
        String::from_utf8_lossy(&help.stderr)
    );
    assert!(
        help_text.contains("--scene") && help_text.contains("--tree"),
        "expected rune headless flags in --help output, got:\n{help_text}"
    );

    let tmp = tempdir()?;
    let tree_path = tmp.path().join("dashboard-dark-tree.json");
    let scene_out = Command::new(gui_bin())
        .args(["--scene", "dashboard-dark", "--tree"])
        .arg(&tree_path)
        .output()?;
    if scene_out.status.success() {
        let tree_raw = std::fs::read_to_string(&tree_path)?;
        assert!(
            !tree_raw.is_empty(),
            "headless --tree output should not be empty"
        );
        let tree_json: serde_json::Value = serde_json::from_str(&tree_raw)?;
        assert!(tree_json.is_object() || tree_json.is_array());
    } else {
        // Headless CI containers with Mesa lavapipe succeed above; GPU-less sandboxes must
        // report a clean missing-GPU diagnostic rather than crashing or hanging.
        let stderr = String::from_utf8_lossy(&scene_out.stderr);
        assert!(
            stderr.contains("no GPU adapter"),
            "unexpected failure in --scene dashboard-dark --tree ({:?}): {stderr}",
            scene_out.status.code()
        );
    }

    // Exercise the exact `dashboard-dark` preview scene via Rune's headless runtime (zero GPU needed).
    let preview_state = broomie_gui::preview::build_standalone_preview_state("dashboard-dark");
    let mut rt = broomie_gui::new_headless_runtime(preview_state, (1280.0, 820.0));
    rt.frame(0.0);
    assert!(!rt.elements().is_empty());

    // Unknown headless scene should fail cleanly rather than hanging or panicking.
    let bad_scene = Command::new(gui_bin())
        .args(["--scene", "nonexistent-m2-scene", "--tree"])
        .arg(tmp.path().join("bad-scene.json"))
        .output()?;
    assert!(
        !bad_scene.status.success(),
        "unknown headless --scene should return non-zero status"
    );

    Ok(())
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
async fn gui_only_binary_serves_daemon_without_a_window_or_cli()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Stdio;
    use std::time::Duration;

    use broomie_core::daemon::{
        BROOMIE_DAEMON_CHILD_ENV, BROOMIE_DAEMON_SOCKET_ENV, ClientKind, DaemonEndpoint,
        GUI_DAEMON_CHILD_ARG, connect_existing,
    };

    // A separate process exercises the real entrypoint. Scrub PATH so no CLI can be used.
    #[cfg(unix)]
    let tmp = tempfile::tempdir_in(std::fs::canonicalize("/tmp")?)?;
    #[cfg(windows)]
    let tmp = tempdir()?;
    let home = std::fs::canonicalize(tmp.path())?;
    #[cfg(unix)]
    let socket_path = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))?;
        home.join("daemon.sock")
    };
    #[cfg(windows)]
    let socket_path = std::path::PathBuf::from(format!(
        r"\\.\pipe\broomie-gui-test-{}-{}",
        std::process::id(),
        tmp.path()
            .file_name()
            .ok_or("missing fixture name")?
            .to_string_lossy()
    ));
    let endpoint = DaemonEndpoint {
        socket_path,
        lock_path: home.join("daemon.lock"),
    };
    let gui = std::path::Path::new(gui_bin());
    // Hard-link on the binary's own filesystem so we never copy a multi-hundred-MB
    // debug binary onto a tight `/tmp` tmpfs while keeping `home`/socket paths short.
    let exe_dir = match gui.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => tempfile::tempdir_in(parent)?,
        _ => tempdir()?,
    };
    let isolated_exe = exe_dir
        .path()
        .join(gui.file_name().ok_or("missing GUI executable name")?);
    std::fs::hard_link(gui, &isolated_exe)
        .or_else(|_| std::fs::copy(gui, &isolated_exe).map(|_| ()))?;

    let rejected = Command::new(&isolated_exe)
        .args([GUI_DAEMON_CHILD_ARG, "5"])
        .env_remove(BROOMIE_DAEMON_CHILD_ENV)
        .status()?;
    assert_eq!(
        rejected.code(),
        Some(2),
        "the child flag alone must not start a daemon"
    );

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }
    let mut child = ChildGuard(
        Command::new(&isolated_exe)
            .args([GUI_DAEMON_CHILD_ARG, "10"])
            .env("BROOMIE_HOME", &home)
            .env("PATH", &home)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("BROOMIE_NO_DAEMON")
            .env(BROOMIE_DAEMON_CHILD_ENV, "1")
            .env(BROOMIE_DAEMON_SOCKET_ENV, &endpoint.socket_path)
            .stdin(Stdio::null())
            .spawn()?,
    );
    let backend = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(status) = child.0.try_wait()? {
                return Err(format!("GUI daemon child exited before listening: {status}").into());
            }
            if let Some(backend) = connect_existing(&endpoint, ClientKind::Gui).await? {
                return Ok::<_, Box<dyn std::error::Error>>(backend);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await??;
    assert!(
        matches!(backend.runtime_info().mode, broomie_core::BackendMode::Daemon { pid, .. } if pid == child.0.id())
    );
    Ok(())
}

#[cfg(not(feature = "rune-ui"))]
#[test]
fn gui_binary_without_rune_ui_feature_reports_helpful_error()
-> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new(gui_bin()).output()?;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("rune-ui"));
    Ok(())
}

#[tokio::test]
async fn real_core_backend_gui_adapter_core_workflows_e2e() -> Result<(), Box<dyn std::error::Error>>
{
    let tmp = tempdir()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home.clone());
    std::fs::create_dir_all(&paths.config_dir)?;
    std::fs::create_dir_all(&paths.cache_dir)?;
    std::fs::create_dir_all(&paths.data_dir)?;

    // Stage an isolated large/duplicate file and app cache inside tempdir home for real disk/cleaner workflows.
    let sandbox_dir = home.join("m2-gui-sandbox");
    std::fs::create_dir_all(&sandbox_dir)?;
    let sample_file = sandbox_dir.join("stale.log");
    std::fs::write(&sample_file, vec![b'b'; 4096])?;

    let mut cow_cfg = BroomieConfig::default();
    cow_cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cow_cfg.save(&paths)?;
    let backend_rw = Arc::new(RealCoreBackend::new_with_paths(paths.clone())?);
    let adapter = GuiAdapter::new(backend_rw.clone());
    let mut state: GuiState = adapter.initial_state();
    assert!(!state.backend_read_only);
    assert_eq!(state.disk_root, paths.home);

    // Refresh core read-only sections against RealCoreBackend (zero mocks, isolated tempdir home).
    for section in [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::Disk,
        GuiSection::Optimize,
        GuiSection::AppsStartup,
        GuiSection::Logs,
    ] {
        adapter.refresh_section(&mut state, section).await?;
        assert_eq!(state.section, section);
    }

    assert!(
        state.disk_tree.is_some(),
        "Disk refresh must populate real disk tree"
    );
    assert!(
        state.resources.is_some(),
        "Monitor refresh must populate real ResourceSnapshot"
    );

    // Smart Care real scan populates plan/items cleanly on RealCoreBackend.
    adapter.run_smart_care_scan(&mut state).await?;

    // Dry-run vs permanent clean against a single explicit cleanable item on RealCoreBackend.
    let dry_item = broomie_core::cleaners::CleanItem {
        id: "m2-gui-test-log".to_string(),
        cleaner_id: "m2-gui-test".to_string(),
        label: "M2 GUI Test Log".to_string(),
        path: sample_file.clone(),
        allowed_root: Some(sandbox_dir.clone()),
        size_bytes: 4096,
        file_count: 1,
        category: broomie_core::cleaners::CleanerCategory::App,
        risk: broomie_core::cleaners::RiskLevel::Safe,
        method: broomie_core::cleaners::CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    adapter
        .clean_items(
            &mut state,
            vec![dry_item.clone()],
            DeletionMode::DryRun,
            false,
        )
        .await?;
    assert!(
        sample_file.exists(),
        "DryRun clean must preserve file on disk"
    );

    adapter
        .clean_items(
            &mut state,
            vec![dry_item.clone()],
            DeletionMode::Permanent,
            false,
        )
        .await?;
    assert!(
        !sample_file.exists(),
        "Permanent clean via RealCoreBackend must remove file"
    );

    // Read-only RealCoreBackend rejects mutating clean via GuiAdapter fail-closed.
    let sample_ro = sandbox_dir.join("ro-preserved.log");
    std::fs::write(&sample_ro, b"keep-me")?;
    let backend_ro = Arc::new(RealCoreBackend::new_read_only_with_paths(paths)?);
    let ro_adapter = GuiAdapter::new(backend_ro);
    let mut ro_state = ro_adapter.initial_state();
    assert!(ro_state.backend_read_only);
    let ro_item = broomie_core::cleaners::CleanItem {
        path: sample_ro.clone(),
        size_bytes: 7,
        ..dry_item
    };
    let ro_res = ro_adapter
        .clean_items(&mut ro_state, vec![ro_item], DeletionMode::Permanent, false)
        .await;
    assert!(ro_res.is_err());
    assert!(sample_ro.exists());

    // Suppress dead-code lint if CoreBackend trait import isn't directly called in a helper.
    let _info = backend_rw.runtime_info();
    Ok(())
}
