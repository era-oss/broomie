use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, Language};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::action::Action;
use crate::error::TuiError;

use crate::app::runtime::{
    TaskKind, TaskTracker, apply_tagged_core_msg, handle_shutdown_daemon_effect,
    prepare_force_update_backend,
};
use broomie_core::MockCoreBackend;

use super::*;

#[test]
fn pass1_basket_enter_removes_focused_item_and_system_app_locks_remnants_only() {
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Disk),
    );
    state.disk_subview = DiskSubView::Basket;
    let first = PathBuf::from("/tmp/basket-1");
    let second = PathBuf::from("/tmp/basket-2");
    state.collector_basket.add(first.clone(), 100, false);
    state.collector_basket.add(second.clone(), 200, false);
    state.disk_basket_selected = 0;

    // Enter removes focused item without opening Clean modal; `B` opens CleanCollectorBasket.
    state.apply_action(Action::EnterItem);
    assert!(state.confirm_modal.is_none());
    assert_eq!(state.collector_basket.len(), 1);
    assert_eq!(state.collector_basket.items()[0].path, second);

    state.apply_action(Action::BasketConfirmClean);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::CleanCollectorBasket { items }) if items.len() == 1
    ));
    state.confirm_modal = None;

    // System app forces uninstall_remnants_only = true and resists toggling off.
    state.uninstall_remnants_only = false;
    let safari = InstalledApp {
        name: "Safari".to_string(),
        identifier: "com.apple.Safari".to_string(),
        version: Some("18.0".to_string()),
        install_path: Some(PathBuf::from("/System/Applications/Safari.app")),
        estimated_size_bytes: Some(1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    let remnant = AppRemnant {
        app_name: "Safari".to_string(),
        path: PathBuf::from("/tmp/safari-cache"),
        size_bytes: 512,
        kind: RemnantKind::Cache,
    };
    state.open_uninstall_review(safari, &[remnant]);
    assert!(state.uninstall_remnants_only);
    assert!(
        state
            .uninstall_review
            .as_ref()
            .is_some_and(|r| r.is_system_app)
    );

    state.apply_action(Action::ToggleUninstallRemnantsOnly);
    assert!(
        state.uninstall_remnants_only,
        "system app must keep remnants_only locked true"
    );

    let fx = state.apply_action(Action::Confirm);
    assert!(fx.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::UninstallApp {
            remnants_only: true,
            ..
        })
    )));
}

#[test]
fn pass1_vi_prompts_and_mini_hud_hints_match_bindings() {
    use crate::components::mini_hud::footer_hints_for_state;

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Disk),
    );
    state.disk_subview = DiskSubView::Basket;
    let basket_hints = footer_hints_for_state(&state);
    assert!(
        basket_hints
            .iter()
            .any(|(k, v)| *k == "X" && *v == "key.clear")
    );
    assert!(!basket_hints.iter().any(|(k, _)| *k == "x"));

    state.disk_subview = DiskSubView::Insights;
    let insight_hints = footer_hints_for_state(&state);
    assert!(insight_hints.iter().any(|(k, _)| *k == "n/N"));
    assert!(insight_hints.iter().any(|(k, _)| *k == "D/g"));
    assert!(insight_hints.iter().any(|(k, _)| *k == "x"));
    assert!(insight_hints.iter().any(|(k, _)| *k == "E"));

    // Vietnamese Settings prompt and Recovery prompt localization
    state.language = Language::Vi;
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.active_tab = TabId::Settings;
    state.expand_and_select_setting(15);
    state.apply_action(Action::EnterItem);
    let modal = state.prompt_modal.take().expect("vault quota prompt");
    assert!(modal.title.contains("Dung lượng tối đa Vault"));

    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::SessionsImaging;
    state.recovery_scan_source_path = Some(PathBuf::from("/tmp/disk.img"));
    state.apply_action(Action::RecoveryPromptHexOffset);
    let hex_modal = state.prompt_modal.take().expect("hex offset prompt");
    assert!(hex_modal.title.contains("Kiểm tra Offset Sector Hex"));
}

#[test]
fn diagnostic_report_redacts_secrets_tokens_and_home_paths_for_single_and_multi() {
    use broomie_core::platform::{LinuxDistro, OsKind, PrivilegeLevel};
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};

    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Omarchy),
        arch: "x86_64".to_string(),
        hostname: "dev-host".to_string(),
        is_wsl: true,
        is_container: false,
        desktop_env: Some("Hyprland".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };

    let live_entry = DiagnosticEntry {
        id: 10,
        timestamp: Utc::now(),
        level: DiagnosticLevel::Error,
        source: "broomie_core::safety".to_string(),
        message: "Failed reading /Users/alice/Secret/file.txt and C:\\Users\\Alice\\token.txt"
            .to_string(),
        detail: Some(
            concat!(
                "path=/home/bob/.config/secret\n",
                "c:/users/Bob_01/AppData/Local/app\n",
                "password=hunter2\n",
                "token=tok_secret\n",
                "api_key=vt123\n",
                "ghp_1234567890abcdef\n",
                "sk-proj1234567890abcdef\n",
                "xoxb-1234567890\n",
                "Authorization: Bearer topsecret\n",
                "proxy=https://alice:toppass@proxy.internal:8080/api\n",
                "disk-0 status ok\n",
                "errno=EACCES\n",
                "repo=https://github.com/era-oss/broomie"
            )
            .to_string(),
        ),
        origin: DiagnosticOrigin::Live,
        ..DiagnosticEntry::default()
    };

    let single =
        super::diagnostics_report::format_selected_diagnostic_report(&live_entry, &profile);
    assert!(single.starts_with("## Broomie Diagnostic Report\n"));
    assert!(single.contains(&format!(
        "- **Broomie Version**: {}",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(single.contains("- **Session**: Current session"));
    assert!(single.contains("- **OS / Arch**: Linux (Omarchy) / x86_64 [WSL]"));
    assert!(single.contains("- **Privilege**: User"));
    assert!(single.contains(&live_entry.timestamp.to_rfc3339()));
    assert!(single.contains("- **Severity**: ERROR"));
    assert!(single.contains("- **Source**: `broomie_core::safety`"));
    assert!(single.contains("### Message"));
    assert!(single.contains("### Details"));
    assert!(!single.contains("alice"));
    assert!(!single.contains("Alice"));
    assert!(!single.contains("bob"));
    assert!(!single.contains("Bob_01"));
    assert!(!single.contains("hunter2"));
    assert!(!single.contains("tok_secret"));
    assert!(!single.contains("vt123"));
    assert!(!single.contains("ghp_1234567890abcdef"));
    assert!(!single.contains("sk-proj1234567890abcdef"));
    assert!(!single.contains("xoxb-1234567890"));
    assert!(!single.contains("topsecret"));
    assert!(!single.contains("toppass"));
    assert!(single.contains("/Users/<user>/Secret/file.txt"));
    assert!(single.contains("C:\\Users\\<user>\\token.txt"));
    assert!(single.contains("/home/<user>/.config/secret"));
    assert!(single.contains("c:/users/<user>/AppData/Local/app"));
    assert!(single.contains("[REDACTED SECRET LINE]"));
    assert!(single.contains("disk-0 status ok"));
    assert!(single.contains("errno=EACCES"));
    assert!(single.contains("https://github.com/era-oss/broomie"));

    let persisted_entry = DiagnosticEntry {
        id: 11,
        timestamp: Utc::now() - chrono::Duration::minutes(3),
        level: DiagnosticLevel::Warn,
        source: "broomie_cleaners::brew".to_string(),
        message: "brew cleanup warning on /home/charlie/cache".to_string(),
        detail: None,
        origin: DiagnosticOrigin::PersistedFile,
        ..DiagnosticEntry::default()
    };

    let persisted_single =
        super::diagnostics_report::format_selected_diagnostic_report(&persisted_entry, &profile);
    assert!(persisted_single.contains(&format!(
        "- **Broomie Version**: {} (current app; entry loaded from persisted broomie.log)",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(persisted_single.contains("- **Origin**: Persisted broomie.log (previous session)"));
    assert!(!persisted_single.contains("charlie"));
    assert!(persisted_single.contains("/home/<user>/cache"));
    assert!(!persisted_single.contains("### Details"));

    let entries = [&live_entry, &persisted_entry];
    let multi = super::diagnostics_report::format_filtered_diagnostic_report(
        &entries,
        &profile,
        LogFilter::All,
        LogSessionFilter::All,
        "token=searchsecret /Users/dana",
    );
    assert!(multi.starts_with("## Broomie Diagnostic Report (2 entries)\n"));
    assert!(multi.contains("- **Entries Origin**: 1 current session, 1 persisted broomie.log"));
    assert!(multi.contains("- **Entries**: 2"));
    assert!(multi.contains("### Entry 1 — [ERROR] `broomie_core::safety`"));
    assert!(multi.contains("### Entry 2 — [WARN] `broomie_cleaners::brew`"));
    assert!(multi.contains("- **Session**: Current session"));
    assert!(multi.contains("- **Origin**: Persisted broomie.log (previous session)"));
    assert!(!multi.contains("searchsecret"));
    assert!(!multi.contains("dana"));
    assert!(!multi.contains("alice"));
    assert!(!multi.contains("charlie"));
}

#[test]
fn clipboard_platform_candidates_and_fallback_chain_without_host_mutation() {
    use super::clipboard::{
        ClipboardEnv, ClipboardPlatform, ClipboardTool, clipboard_tool_candidates,
        copy_with_runners,
    };

    let headless_env = ClipboardEnv::default();
    assert!(clipboard_tool_candidates(ClipboardPlatform::Linux, &headless_env).is_empty());

    let wayland_env = ClipboardEnv {
        wayland_display: Some("wayland-0".to_string()),
        display: None,
        has_utf8_locale: true,
    };
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Linux, &wayland_env),
        vec![ClipboardTool::WlCopy]
    );

    let xwayland_env = ClipboardEnv {
        wayland_display: Some("wayland-0".to_string()),
        display: Some(":0".to_string()),
        has_utf8_locale: true,
    };
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Linux, &xwayland_env),
        vec![
            ClipboardTool::WlCopy,
            ClipboardTool::Xclip,
            ClipboardTool::Xsel
        ]
    );

    let x11_env = ClipboardEnv {
        wayland_display: None,
        display: Some(":0".to_string()),
        has_utf8_locale: true,
    };
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Linux, &x11_env),
        vec![ClipboardTool::Xclip, ClipboardTool::Xsel]
    );

    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::MacOs, &headless_env),
        vec![ClipboardTool::Pbcopy]
    );
    assert_eq!(
        clipboard_tool_candidates(ClipboardPlatform::Windows, &headless_env),
        vec![ClipboardTool::PowerShell, ClipboardTool::Clip]
    );

    use std::cell::{Cell, RefCell};

    // Headless Linux returns clear error without invoking tools or arboard.
    let called_any = Cell::new(false);
    let headless_res = copy_with_runners(
        ClipboardPlatform::Linux,
        &headless_env,
        "report",
        |_, _| {
            called_any.set(true);
            Ok(())
        },
        |_| {
            called_any.set(true);
            Ok(())
        },
    );
    assert!(headless_res.is_err());
    assert!(!called_any.get());

    // XWayland falls back wl-copy -> xclip -> succeeds without touching arboard.
    let trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let fallback_ok = copy_with_runners(
        ClipboardPlatform::Linux,
        &xwayland_env,
        "report",
        |tool, _| {
            trace.borrow_mut().push(tool.name());
            if tool == ClipboardTool::WlCopy {
                Err(TuiError::Clipboard("wl-copy missing".into()))
            } else {
                Ok(())
            }
        },
        |_| {
            trace.borrow_mut().push("arboard");
            Ok(())
        },
    );
    assert!(fallback_ok.is_ok());
    assert_eq!(*trace.borrow(), vec!["wl-copy", "xclip"]);

    // When all CLI tools fail on Linux, arboard fallback is tried.
    let trace_arboard: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let arboard_ok = copy_with_runners(
        ClipboardPlatform::Linux,
        &x11_env,
        "report",
        |tool, _| {
            trace_arboard.borrow_mut().push(tool.name());
            Err(TuiError::Clipboard("not installed".into()))
        },
        |_| {
            trace_arboard.borrow_mut().push("arboard");
            Ok(())
        },
    );
    assert!(arboard_ok.is_ok());
    assert_eq!(*trace_arboard.borrow(), vec!["xclip", "xsel", "arboard"]);

    // When all backends fail on macOS, informative error combines failures.
    let mac_trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let mac_err = copy_with_runners(
        ClipboardPlatform::MacOs,
        &headless_env,
        "report",
        |tool, _| {
            mac_trace.borrow_mut().push(tool.name());
            Err(TuiError::Clipboard("pbcopy failed".into()))
        },
        |_| {
            mac_trace.borrow_mut().push("arboard");
            Err(TuiError::Clipboard("pasteboard unavailable".into()))
        },
    );
    assert_eq!(*mac_trace.borrow(), vec!["pbcopy", "arboard"]);
    let Err(err) = mac_err else {
        panic!("expected macOS failure when both backends fail");
    };
    assert!(err.to_string().contains("pbcopy failed"));
    assert!(err.to_string().contains("pasteboard unavailable"));

    // Windows tries arboard first, then PowerShell, then clip.
    let win_trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let win_ok = copy_with_runners(
        ClipboardPlatform::Windows,
        &headless_env,
        "report",
        |tool, _| {
            win_trace.borrow_mut().push(tool.name());
            if tool == ClipboardTool::PowerShell {
                Err(TuiError::Clipboard("ps blocked".into()))
            } else {
                Ok(())
            }
        },
        |_| {
            win_trace.borrow_mut().push("arboard");
            Err(TuiError::Clipboard("win32 clipboard busy".into()))
        },
    );
    assert!(win_ok.is_ok());
    assert_eq!(*win_trace.borrow(), vec!["arboard", "powershell", "clip"]);
}

#[tokio::test]
async fn persistent_clipboard_worker_uses_injected_writer_and_updates_state() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};

    use super::clipboard::{ClipboardResult, ClipboardWriter, PersistentClipboard};

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.push_diagnostic(
        DiagnosticEntry {
            id: 42,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_tui::test".to_string(),
            message: "Something broke for /Users/alice".to_string(),
            detail: Some("Authorization: Bearer supersecret".to_string()),
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        false,
    );

    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_writer = captured.clone();
    let ok_writer: Arc<dyn ClipboardWriter> = Arc::new(move |text: &str| {
        captured_writer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(text.to_string());
        Ok(())
    });
    let (res_tx, mut res_rx) = mpsc::channel::<ClipboardResult>(4);
    let worker = match PersistentClipboard::spawn_with_writer(res_tx, ok_writer) {
        Ok(w) => w,
        Err(err) => panic!("spawn_with_writer ok: {err}"),
    };

    let effects = state.apply_action(Action::CopyBugReport);
    let Some(TuiEffect::CopyClipboard(payload)) = effects.into_iter().next() else {
        panic!("expected CopyClipboard effect");
    };
    worker.copy_async(payload);
    let Some(clip_res) = res_rx.recv().await else {
        panic!("expected ClipboardResult");
    };
    assert!(clip_res.result.is_ok());
    state.apply_clipboard_result(&clip_res.cmd, clip_res.result);

    {
        let stored = captured.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(stored.len(), 1);
        assert!(stored[0].contains("## Broomie Diagnostic Report"));
        assert!(!stored[0].contains("alice"));
        assert!(!stored[0].contains("supersecret"));
    }
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, StatusLevel::Success);
    assert_eq!(state.toasts[0].repeat_count, 1);

    drop(worker);

    // Failing clipboard replaces optimistic success toast with an informative error toast.
    state.dismiss_toasts();
    let fail_writer: Arc<dyn ClipboardWriter> =
        Arc::new(|_: &str| Err(TuiError::Clipboard("no X11/Wayland display".into())));
    let (fail_tx, mut fail_rx) = mpsc::channel::<ClipboardResult>(4);
    let fail_worker = match PersistentClipboard::spawn_with_writer(fail_tx, fail_writer) {
        Ok(w) => w,
        Err(err) => panic!("spawn_with_writer fail: {err}"),
    };
    let effects_all = state.apply_action(Action::CopyAllBugReports);
    let Some(TuiEffect::CopyClipboard(all_payload)) = effects_all.into_iter().next() else {
        panic!("expected CopyClipboard effect for CopyAllBugReports");
    };
    fail_worker.copy_async(all_payload);
    let Some(fail_res) = fail_rx.recv().await else {
        panic!("expected failing ClipboardResult");
    };
    state.apply_clipboard_result(&fail_res.cmd, fail_res.result);

    assert!(!state.toasts.iter().any(|t| t.level == StatusLevel::Success));
    assert!(state.toasts.iter().any(|t| {
        t.level == StatusLevel::Error && t.message.contains("no X11/Wayland display")
    }));
    let Some(banner) = state.status_banner.as_ref() else {
        panic!("expected error banner");
    };
    assert_eq!(banner.level, StatusLevel::Error);
    assert!(banner.message.contains("no X11/Wayland display"));
    drop(fail_worker);
}

#[cfg(unix)]
#[test]
fn clipboard_large_stdin_write_to_wedged_tool_times_out_and_reaps_child() {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    use super::clipboard::run_command_with_stdin_timeout;

    // Payload far larger than Linux/macOS default pipe buffer (64 KiB) so synchronous
    // `stdin.write_all` before timeout would hang indefinitely against `sleep`.
    let huge_payload = "x".repeat(1024 * 1024);

    let mut wedged = Command::new("sleep");
    wedged
        .arg("30")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let started = Instant::now();
    let err = run_command_with_stdin_timeout(
        wedged,
        "sleep-clipboard",
        &huge_payload,
        Duration::from_millis(150),
    )
    .expect_err("wedged clipboard tool must time out even on >1MiB stdin");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timeout took too long: {:?}",
        started.elapsed()
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout error, got: {err}"
    );

    // A normal consumer drains the full >1MiB payload and succeeds.
    let mut consumer = Command::new("sh");
    consumer
        .args(["-c", "cat >/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    run_command_with_stdin_timeout(
        consumer,
        "cat-clipboard",
        &huge_payload,
        Duration::from_secs(2),
    )
    .expect("large payload copied cleanly when tool reads stdin");
}

#[tokio::test]
async fn daemon_busy_tagged_core_error_redirects_without_clobbering_banner_or_double_toast() {
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Update),
    );
    let cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(cancel);
    let (tx, _rx) = mpsc::channel(8);
    tracker.spawn(
        Arc::new(MockCoreBackend::new()),
        CoreCommand::ApplyUpdate {
            repo: broomie_core::DEFAULT_UPDATE_REPO.to_string(),
            target_package: broomie_core::UpdatePackage::Cli,
            force: false,
        },
        tx,
    );

    let busy_err = BroomieError::DaemonBusy {
        active_jobs: 2,
        active_mutating_tasks: 1,
    }
    .to_string();
    let redrawn = apply_tagged_core_msg(
        super::runtime::TaggedCoreMsg::Event {
            kind: TaskKind::UpdateApply,
            generation: 1,
            event: Box::new(CoreEvent::Error(format!(
                "[update / ApplyUpdate] {busy_err}"
            ))),
        },
        &mut tracker,
        &mut state,
    );
    assert!(redrawn);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ForceApplyUpdate)
    ));
    let banner = state
        .status_banner
        .as_ref()
        .expect("warning banner must remain set");
    assert_eq!(banner.level, StatusLevel::Warning);
    assert_eq!(
        banner.message,
        crate::i18n::tr(state.language, "update.daemon_busy_redirect")
    );
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, StatusLevel::Warning);
    assert_eq!(state.toasts[0].message, banner.message);
    assert_eq!(state.unread_error_count, 0);
}

#[tokio::test]
async fn prepare_force_update_backend_stops_daemon_before_detaching_to_local() {
    use broomie_core::events::BackendMode;
    use broomie_core::storage::StorageDb;
    use broomie_core::{
        ClientKind, DaemonEndpoint, DaemonServer, DaemonServerConfig, RealCoreBackend,
        connect_existing,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let sock_dir = tmp.path().join("sock");
    broomie_core::ensure_secure_socket_dir(&sock_dir).expect("mkdir secure sock");
    #[cfg(unix)]
    let socket_path = sock_dir.join("daemon.sock");
    #[cfg(target_os = "windows")]
    let socket_path = {
        use std::sync::atomic::AtomicU64;
        static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\broomie-tui-test-{}-{seq}",
            std::process::id()
        ))
    };
    let ep = DaemonEndpoint {
        socket_path,
        lock_path: sock_dir.join("daemon.lock"),
    };

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let srv_backend = Arc::new(
        RealCoreBackend::with_context(
            PlatformProfile::detect(),
            paths.clone(),
            BroomieConfig::default(),
            Some(db),
        )
        .expect("srv backend"),
    );
    let srv = DaemonServer::bind_with_options(
        DaemonServerConfig {
            endpoint: ep.clone(),
            idle_timeout_secs: None,
            embed_sentinel: false,
            headless: false,
        },
        srv_backend,
        None,
        CancellationToken::new(),
    )
    .await
    .expect("bind daemon");
    let srv_handle = tokio::spawn(async move { srv.serve().await });

    let client = connect_existing(&ep, ClientKind::Tui)
        .await
        .expect("connect")
        .expect("daemon running");
    let mut backend: Arc<dyn CoreBackend> = Arc::new(client);
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Update),
    )
    .with_runtime_info(backend.runtime_info());
    assert!(matches!(
        state.runtime_info.mode,
        BackendMode::Daemon { .. }
    ));

    prepare_force_update_backend(&mut backend, &mut state).await;

    assert!(backend.daemon_control().is_none());
    assert_eq!(state.runtime_info.mode, BackendMode::Standalone);
    assert!(state.daemon_status_info.is_none());
    assert!(state.daemon_background_jobs.is_empty());
    assert!(
        connect_existing(&ep, ClientKind::Tui)
            .await
            .expect("probe endpoint")
            .is_none(),
        "daemon endpoint must refuse connections after shutdown"
    );
    #[cfg(unix)]
    assert!(
        !ep.socket_path.exists(),
        "daemon socket must be closed before local ApplyUpdate starts"
    );
    srv_handle
        .await
        .expect("daemon join")
        .expect("daemon clean exit");
}

#[test]
fn cleanup_sort_tie_breakers_cloud_provider_and_empty_browser_domains() {
    use broomie_core::analyzer::{OrphanedAppEntry, RemnantConfidence, RemnantKind};
    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, DomainStorageEntry, RiskLevel,
    };

    let item =
        |id: &str, label: &str, path: &str, size: u64, cat: CleanerCategory, risk: RiskLevel| {
            CleanItem {
                id: id.to_string(),
                cleaner_id: "test".to_string(),
                label: label.to_string(),
                path: PathBuf::from(path),
                allowed_root: None,
                size_bytes: size,
                file_count: 1,
                category: cat,
                risk,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }
        };

    // Equal size tie-breaks alphabetically by case-insensitive label
    let a = item(
        "1",
        "zebra",
        "/tmp/z",
        1024,
        CleanerCategory::System,
        RiskLevel::Safe,
    );
    let b = item(
        "2",
        "Alpha",
        "/tmp/a",
        1024,
        CleanerCategory::App,
        RiskLevel::Caution,
    );
    let mut refs = vec![&a, &b];
    super::state::sort_clean_items_by_cleanup(&mut refs, CleanupSortBy::Size, true);
    assert_eq!(
        refs.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
        vec!["2", "1"]
    );

    // Cloud provider classification covers all providers
    assert_eq!(
        classify_cloud_provider(&item(
            "c1",
            "iCloud Drive local copy: doc.pdf",
            "/Users/u/Library/Mobile Documents/com~apple~CloudDocs/doc.pdf",
            10,
            CleanerCategory::System,
            RiskLevel::Moderate
        )),
        "iCloud Drive"
    );
    assert_eq!(
        classify_cloud_provider(&item(
            "c2",
            "Content cache",
            "/Users/u/Library/Application Support/Google/DriveFS/cache",
            10,
            CleanerCategory::System,
            RiskLevel::Safe
        )),
        "Google Drive"
    );

    // Domain browser sort keeps entries with no browsers after detected browsers when ascending
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    state.browser_domains = vec![
        DomainStorageEntry {
            domain: "empty-browser.example".to_string(),
            browsers: Vec::new(),
            cookie_count: 1,
            history_count: 0,
            local_storage_bytes: 100,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 100,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "brave.example".to_string(),
            browsers: vec!["Brave".to_string()],
            cookie_count: 1,
            history_count: 0,
            local_storage_bytes: 50,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 50,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
    ];
    state.domain_sort_by = DomainSortBy::Browser;
    state.domain_sort_desc = false;
    let sorted_doms = state.filtered_browser_domains();
    assert_eq!(sorted_doms[0].domain, "brave.example");
    assert_eq!(sorted_doms[1].domain, "empty-browser.example");

    // OrphanSortBy::Kind respects active localization
    state.orphaned_app_data = vec![
        OrphanedAppEntry {
            id: "o_prefs".to_string(),
            app_guess: "AppA".to_string(),
            path: PathBuf::from("/tmp/a"),
            size_bytes: 100,
            kind: RemnantKind::Config,
            confidence: RemnantConfidence::High,
            reason: String::new(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "o_cache".to_string(),
            app_guess: "AppB".to_string(),
            path: PathBuf::from("/tmp/b"),
            size_bytes: 100,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::High,
            reason: String::new(),
            selected_by_default: true,
        },
    ];
    state.orphan_sort_by = OrphanSortBy::Kind;
    state.orphan_sort_desc = false;
    state.language = Language::En;
    assert_eq!(state.filtered_orphaned_app_data()[0].id, "o_cache"); // "Cache" < "Config"
    state.language = Language::Vi;
    assert_eq!(state.filtered_orphaned_app_data()[0].id, "o_cache"); // "Bộ nhớ đệm" < "Cấu hình"
}

#[test]
fn dev_cache_sweep_profile_schedule_cadence_and_palette_actions() {
    let backend = MockCoreBackend::new();
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    // Even if loaded config pre-dates dev-cache-sweep, all 4 built-in profiles appear.
    state
        .config
        .hygiene_profiles
        .retain(|p| p.name != "dev-cache-sweep");
    let profiles = state.hygiene_profiles_list();
    assert_eq!(profiles.len(), 4);
    assert_eq!(profiles[3].name, "dev-cache-sweep");

    state.apply_action(Action::SelectTab(TabId::Optimize));
    state.tools_subview = ToolsSubView::Optimize;

    // Cycle to dev-cache-sweep (index 3)
    for _ in 0..3 {
        let eff = state.apply_action(Action::CycleHygieneProfile);
        assert!(eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::HygieneTimerStatus { .. })
        )));
    }
    assert_eq!(state.hygiene_profile_selected, 3);

    // Category cursor + toggle must dispatch SetHygieneProfileCategories with canonical order.
    assert_eq!(state.hygiene_category_selected, 0);
    state.apply_action(Action::CycleHygieneCategory { dir: 1 });
    assert_eq!(state.hygiene_category_selected, 1);
    state.apply_action(Action::CycleHygieneCategory { dir: -1 });
    assert_eq!(state.hygiene_category_selected, 0);
    let cat_eff = state.apply_action(Action::ToggleHygieneCategory);
    assert!(cat_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetHygieneProfileCategories {
            profile_name,
            categories,
        }) if profile_name == "dev-cache-sweep"
            && categories.contains(&broomie_core::cleaners::CleanerCategory::System)
    )));

    // Minimum-one category guard keeps a category selected and shows the note.
    if let Some(prof) = state
        .config
        .hygiene_profiles
        .iter_mut()
        .find(|p| p.name == "dev-cache-sweep")
    {
        prof.categories = vec![broomie_core::cleaners::CleanerCategory::System];
    } else {
        let mut prof = broomie_core::default_dev_cache_sweep_profile();
        prof.categories = vec![broomie_core::cleaners::CleanerCategory::System];
        state.config.hygiene_profiles.push(prof);
    }
    state.hygiene_category_selected = 0;
    let guard_eff = state.apply_action(Action::ToggleHygieneCategory);
    assert!(
        !guard_eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(CoreCommand::SetHygieneProfileCategories { .. })
        )),
        "must not dispatch an empty category selection"
    );
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.message.contains("Keep at least one category"))
            || state
                .status_banner
                .as_ref()
                .is_some_and(|b| b.message.contains("Keep at least one category"))
    );
    if let Some(prof) = state
        .config
        .hygiene_profiles
        .iter_mut()
        .find(|p| p.name == "dev-cache-sweep")
    {
        prof.categories = vec![
            broomie_core::cleaners::CleanerCategory::DevGlobal,
            broomie_core::cleaners::CleanerCategory::DevProject,
            broomie_core::cleaners::CleanerCategory::AiAgent,
        ];
    }

    // Cycle cadence 72h -> 168h
    let cadence_eff = state.apply_action(Action::CycleHygieneCadence);
    assert!(cadence_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name,
            interval_hours: 168,
            ..
        }) if profile_name == "dev-cache-sweep"
    )));

    // Palette command selects dev-cache-sweep, switches to Schedules, and enables schedule
    state.apply_action(Action::SelectTab(TabId::Dashboard));
    let toggle_eff = state.apply_action(Action::ToggleDevCacheSweepSchedule);
    assert_eq!(state.active_tab, TabId::Schedules);
    assert_eq!(state.hygiene_profile_selected, 3);
    assert!(toggle_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name,
            enabled: true,
            ..
        }) if profile_name == "dev-cache-sweep"
    )));

    // Live RunDevCacheSweep opens permanent delete confirmation modal (EN + VI)
    state.language = Language::En;
    state.apply_action(Action::RunDevCacheSweep { dry_run: false });
    let modal_en = state.confirm_modal.as_ref().expect("confirm modal");
    assert!(modal_en.title.contains("Permanent Delete"));
    assert!(modal_en.message.contains("permanently deleted"));
    assert!(matches!(
        modal_en.action,
        ConfirmAction::RunHygieneProfile {
            ref profile_name,
            dry_run: false,
        } if profile_name == "dev-cache-sweep"
    ));

    state.confirm_modal = None;
    state.language = Language::Vi;
    state.apply_action(Action::RunDevCacheSweep { dry_run: false });
    let modal_vi = state.confirm_modal.as_ref().expect("confirm modal VI");
    assert!(modal_vi.title.contains("Xóa vĩnh viễn"));
    assert!(modal_vi.message.contains("xóa vĩnh viễn"));
}

#[tokio::test]
async fn hygiene_timer_status_events_reach_state_and_done_clears_busy_per_profile() {
    let backend = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(backend.profile(), backend.config(), backend.paths(), None);
    let root_cancel = CancellationToken::new();
    let mut tracker = TaskTracker::new(root_cancel.clone());

    // Spawning status queries for two profiles at once must not dedup the second one away.
    let (tx, mut rx) = mpsc::channel(64);
    state.start_busy(BusyOp::HygieneTimer, None);
    let first = tracker.spawn(
        backend.clone(),
        CoreCommand::HygieneTimerStatus {
            profile_name: "daily-safe".to_string(),
        },
        tx.clone(),
    );
    let second = tracker.spawn(
        backend.clone(),
        CoreCommand::SetHygieneSchedule {
            profile_name: "privacy-safe".to_string(),
            enabled: true,
            interval_hours: 168,
            stale_days: None,
            run_hour: None,
            run_weekday: None,
        },
        tx,
    );
    assert_eq!(first, SpawnOutcome::Spawned);
    assert_eq!(second, SpawnOutcome::Spawned);

    let mut saw_status = false;
    while let Some(msg) = rx.recv().await {
        apply_tagged_core_msg(msg, &mut tracker, &mut state);
        if state.hygiene_timer_statuses.contains_key("daily-safe") {
            saw_status = true;
        }
    }
    assert!(saw_status, "HygieneTimerUpdated must populate AppState");
    let status = state
        .hygiene_timer_statuses
        .get("daily-safe")
        .expect("daily-safe status stored");
    assert!(!status.installed, "mock timer starts uninstalled");
    let privacy = state
        .hygiene_timer_statuses
        .get("privacy-safe")
        .expect("privacy-safe status stored");
    assert!(privacy.installed, "SetHygieneSchedule(true) installs timer");
    assert_eq!(privacy.backend, "systemd-user");
    assert!(
        !state.busy_ops.contains(&BusyOp::HygieneTimer),
        "Done for the last hygiene timer task clears BusyOp::HygieneTimer"
    );
    root_cancel.cancel();
}

#[test]
fn clipboard_wl_copy_uses_plain_text_mime_and_probed_wayland_socket() {
    use super::clipboard::{ClipboardEnv, ClipboardTool, build_clipboard_tool_command};

    let env = ClipboardEnv {
        wayland_display: Some("wayland-1".to_string()),
        display: None,
        has_utf8_locale: true,
    };
    let cmd = build_clipboard_tool_command(ClipboardTool::WlCopy, &env);
    assert_eq!(cmd.get_program(), "wl-copy");
    let args: Vec<&str> = cmd
        .get_args()
        .map(|a| a.to_str().unwrap_or_default())
        .collect();
    assert_eq!(args, vec!["--type", "text/plain;charset=utf-8"]);
    let envs: Vec<(&str, Option<&str>)> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_str().unwrap_or_default(), v.and_then(|s| s.to_str())))
        .collect();
    assert!(envs.contains(&("WAYLAND_DISPLAY", Some("wayland-1"))));

    #[cfg(unix)]
    {
        use std::os::unix::net::UnixListener;

        use super::clipboard::probe_wayland_socket_in_dir;

        let tmp = tempfile::tempdir().expect("tempdir");
        assert_eq!(probe_wayland_socket_in_dir(tmp.path()), None);

        // Stale non-socket `.lock` file must be ignored.
        std::fs::write(tmp.path().join("wayland-1.lock"), b"").expect("write lock");
        assert_eq!(probe_wayland_socket_in_dir(tmp.path()), None);

        // Single live socket resolves cleanly.
        let sock1 = tmp.path().join("wayland-1");
        let _listener1 = UnixListener::bind(&sock1).expect("bind wayland-1");
        assert_eq!(
            probe_wayland_socket_in_dir(tmp.path()),
            Some("wayland-1".to_string())
        );

        // Ambiguous >1 live sockets must not guess.
        let sock2 = tmp.path().join("wayland-2");
        let _listener2 = UnixListener::bind(&sock2).expect("bind wayland-2");
        assert_eq!(probe_wayland_socket_in_dir(tmp.path()), None);
    }
}

#[test]
fn clipboard_osc52_sequence_and_fallback_chain() {
    use std::cell::RefCell;

    use super::clipboard::{
        ClipboardEnv, ClipboardPlatform, ClipboardTool, copy_with_runners_and_osc52,
        format_osc52_sequence,
    };

    let seq = format_osc52_sequence("hello\n").expect("valid osc52");
    assert_eq!(seq, "\x1b]52;c;aGVsbG8K\x07");

    let oversized = "a".repeat(80_000);
    assert!(format_osc52_sequence(&oversized).is_err());

    // Headless Linux (no display) falls back safely to OSC 52.
    let headless = ClipboardEnv::default();
    let osc_seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let headless_ok = copy_with_runners_and_osc52(
        ClipboardPlatform::Linux,
        &headless,
        "error log text",
        |_, _| panic!("native tool must not run without display"),
        |_| panic!("arboard must not run without display"),
        |payload| {
            osc_seen.borrow_mut().push(payload.to_string());
            Ok(())
        },
    );
    assert!(headless_ok.is_ok());
    assert_eq!(*osc_seen.borrow(), vec!["error log text".to_string()]);

    // When Wayland/X11 tools and arboard all fail, OSC 52 is attempted last.
    let wayland_env = ClipboardEnv {
        wayland_display: Some("wayland-0".to_string()),
        display: None,
        has_utf8_locale: true,
    };
    let trace: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let fallback_ok = copy_with_runners_and_osc52(
        ClipboardPlatform::Linux,
        &wayland_env,
        "report",
        |tool, _| {
            assert_eq!(tool, ClipboardTool::WlCopy);
            trace.borrow_mut().push("wl-copy");
            Err(TuiError::Clipboard("wl-copy failed".into()))
        },
        |_| {
            trace.borrow_mut().push("arboard");
            Err(TuiError::Clipboard("arboard failed".into()))
        },
        |_| {
            trace.borrow_mut().push("osc52");
            Ok(())
        },
    );
    assert!(fallback_ok.is_ok());
    assert_eq!(*trace.borrow(), vec!["wl-copy", "arboard", "osc52"]);
}

#[test]
fn diagnostic_report_saves_under_log_dir_prunes_to_30_and_falls_back_on_clipboard_failure() {
    use broomie_core::{DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};
    use chrono::TimeZone as _;

    use super::clipboard::ClipboardWriter;
    use super::diagnostics_report::{
        MAX_SAVED_DIAGNOSTIC_REPORTS, diagnostic_reports_dir, save_diagnostic_report_to_dir,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let reports_dir = diagnostic_reports_dir(&paths);
    assert_eq!(reports_dir, paths.state_dir.join("reports"));

    let backend = MockCoreBackend::new();
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        paths.clone(),
        Some(TabId::Dashboard),
    );
    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    state.push_diagnostic(
        DiagnosticEntry {
            id: 1,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_tui::test".to_string(),
            message: "Failure under /Users/alice/app".to_string(),
            detail: Some("token=secret_value_123".to_string()),
            origin: DiagnosticOrigin::Live,
            ..DiagnosticEntry::default()
        },
        false,
    );

    // 1. Dedicated `[e]` SaveDiagnosticReport saves redacted report and stores path.
    let save_eff = state.apply_action(Action::SaveDiagnosticReport);
    assert!(save_eff.is_empty());
    let saved_path = state
        .last_saved_diagnostic_report_path
        .clone()
        .expect("saved report path recorded");
    assert!(saved_path.starts_with(&reports_dir));
    assert!(saved_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&saved_path)
            .expect("saved report metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "diagnostic report must be created 0o600");
    }
    let saved_body = std::fs::read_to_string(&saved_path).expect("read saved report");
    assert!(saved_body.contains("## Broomie Diagnostic Report"));
    assert!(!saved_body.contains("alice"));
    assert!(!saved_body.contains("secret_value_123"));
    assert_eq!(state.toasts[0].level, StatusLevel::Success);
    assert!(
        state.toasts[0]
            .message
            .contains(&saved_path.display().to_string())
    );

    // 2. Failing clipboard on copy falls back cleanly with the saved report path in EN & VI.
    struct FailingClipboard;
    impl ClipboardWriter for FailingClipboard {
        fn write_text(&self, _text: &str) -> Result<(), TuiError> {
            Err(TuiError::Clipboard("no compositor socket".to_string()))
        }
    }

    state.language = Language::En;
    state.dismiss_toasts();
    assert!(
        state
            .copy_selected_diagnostic_report_with(&FailingClipboard)
            .is_err()
    );
    let en_fallback_path = state
        .last_saved_diagnostic_report_path
        .clone()
        .expect("fallback saved path EN");
    assert!(en_fallback_path.exists());
    assert!(state.toasts[0].message.contains("Clipboard unavailable"));
    assert!(
        state.toasts[0]
            .message
            .contains(&en_fallback_path.display().to_string())
    );

    state.language = Language::Vi;
    state.dismiss_toasts();
    assert!(
        state
            .copy_all_diagnostic_reports_with(&FailingClipboard)
            .is_err()
    );
    let vi_fallback_path = state
        .last_saved_diagnostic_report_path
        .clone()
        .expect("fallback saved path VI");
    assert!(vi_fallback_path.exists());
    assert!(
        state.toasts[0]
            .message
            .contains(&vi_fallback_path.display().to_string())
    );

    // 3. Pruning keeps at most 30 recent diagnostic-report-*.md files.
    let prune_dir = tmp.path().join("prune-reports");
    let base_ts = Utc.with_ymd_and_hms(2026, 12, 6, 1, 0, 0).unwrap();
    for i in 0..35 {
        let ts = base_ts + chrono::Duration::seconds(i);
        save_diagnostic_report_to_dir(&prune_dir, &format!("report #{i}"), ts)
            .expect("save report");
    }
    let remaining: Vec<_> = std::fs::read_dir(&prune_dir)
        .expect("read prune dir")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("diagnostic-report-") && n.ends_with(".md"))
        })
        .collect();
    assert_eq!(remaining.len(), MAX_SAVED_DIAGNOSTIC_REPORTS);
}

#[test]
fn clean_completed_trash_mode_does_not_promote_pending_elevation_password() {
    use broomie_core::platform::ElevationPassword;
    use broomie_core::{CleanSummary, CoreEvent, DeletionMode};

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Dashboard),
    );

    state.pending_elevation_password = Some(ElevationPassword::new("unverified".to_string()));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "trash-only".to_string(),
        mode: DeletionMode::Trash,
        outcomes: Vec::new(),
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        freed_bytes: 128,
    }));
    assert!(!state.has_cached_session_elevation_password());
    assert!(state.pending_elevation_password.is_none());

    state.pending_elevation_password = Some(ElevationPassword::new("verified".to_string()));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "perm-ok".to_string(),
        mode: DeletionMode::Permanent,
        outcomes: Vec::new(),
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        freed_bytes: 256,
    }));
    assert!(state.has_cached_session_elevation_password());
    assert!(state.pending_elevation_password.is_none());
}

#[test]
fn disk_tab_emits_depth_3_and_enter_item_lazily_scans_pruned_dirs() {
    use broomie_core::analyzer::DiskTreeNode;

    let mock = MockCoreBackend::new();
    let mut state = AppState::new(
        mock.profile(),
        mock.config(),
        mock.paths(),
        Some(TabId::Dashboard),
    );
    let home = state.paths.home.clone();

    // 1. Entering Disk tab emits ScanDisk with max_depth: Some(3).
    let enter_eff = state.apply_action(Action::SelectTab(TabId::Disk));
    assert!(enter_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanDisk {
            root,
            max_depth: Some(3),
        }) if *root == home
    )));

    // 2. Populate DiskTree with a pruned child (`children` empty, `file_count > 0 || dir_count > 0`)
    //    and an empty directory (`file_count == 0 && dir_count == 0`).
    let deep_dir = home.join("deep_pruned");
    let empty_dir = home.join("empty_dir");
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: home.clone(),
        size_bytes: 8_192,
        apparent_bytes: 8_192,
        file_count: 5,
        dir_count: 3,
        is_dir: true,
        modified_at: None,
        children: vec![
            DiskTreeNode {
                name: "deep_pruned".to_string(),
                path: deep_dir.clone(),
                size_bytes: 8_192,
                apparent_bytes: 8_192,
                file_count: 5,
                dir_count: 1,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
            DiskTreeNode {
                name: "empty_dir".to_string(),
                path: empty_dir,
                size_bytes: 0,
                apparent_bytes: 0,
                file_count: 0,
                dir_count: 0,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
        ],
    }));

    // 3. Pressing Enter on `deep_pruned` pushes breadcrumb and triggers lazy `ScanDisk` (max_depth: 3).
    state.disk_subview = DiskSubView::Tree;
    state.disk_selected = 0;
    let drill_eff = state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["deep_pruned".to_string()]);
    assert!(drill_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ScanDisk {
            root,
            max_depth: Some(3),
        }) if *root == deep_dir
    )));

    // 4. Delivering `DiskTreeReady` for `deep_dir` splices children in-place while preserving breadcrumb.
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "deep_pruned".to_string(),
        path: deep_dir.clone(),
        size_bytes: 8_192,
        apparent_bytes: 8_192,
        file_count: 5,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "grandchild".to_string(),
            path: deep_dir.join("grandchild"),
            size_bytes: 8_192,
            apparent_bytes: 8_192,
            file_count: 5,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    }));
    assert_eq!(state.disk_breadcrumb, vec!["deep_pruned".to_string()]);
    let cur = state.current_disk_node().expect("current drilled node");
    assert_eq!(cur.children.len(), 1);
    assert_eq!(cur.children[0].name, "grandchild");

    // 5. Going back and entering `empty_dir` must NOT trigger lazy ScanDisk.
    state.apply_action(Action::GoBack);
    assert!(state.disk_breadcrumb.is_empty());
    state.disk_selected = 1; // empty_dir (smaller than deep_pruned)
    let empty_eff = state.apply_action(Action::EnterItem);
    assert_eq!(state.disk_breadcrumb, vec!["empty_dir".to_string()]);
    assert!(empty_eff.is_empty());
}

#[tokio::test]
async fn shutdown_daemon_effect_updates_runtime_info_to_standalone_cleanly() {
    use std::sync::atomic::AtomicBool;

    use broomie_core::daemon::{DaemonEndpoint, DaemonStatusInfo};
    use broomie_core::events::{BackendMode, BackendRuntimeInfo, DaemonControl};

    struct ToggleShutdownControl(Arc<AtomicBool>);

    impl DaemonControl for ToggleShutdownControl {
        fn daemon_status<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<DaemonStatusInfo, BroomieError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("stopped".to_string())) })
        }
        fn list_background_jobs<'life0, 'async_trait>(
            &'life0 self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Vec<broomie_core::daemon::BackgroundJobInfo>, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(Vec::new()) })
        }
        fn submit_background_job<'life0, 'async_trait>(
            &'life0 self,
            _label: String,
            _cmd: CoreCommand,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<broomie_core::daemon::BackgroundJobInfo, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unsupported".to_string())) })
        }
        fn attach_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
            _events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<broomie_core::daemon::BackgroundJobInfo, BroomieError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Err(BroomieError::Other("unsupported".to_string())) })
        }
        fn cancel_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<bool, BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move { Ok(false) })
        }
        fn request_shutdown<'life0, 'async_trait>(
            &'life0 self,
            _graceful: bool,
            _force: bool,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(bool, String), BroomieError>>
                    + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.0.store(true, Ordering::SeqCst);
                Ok((true, "daemon shutting down".to_string()))
            })
        }
        fn daemon_endpoint(&self) -> Option<DaemonEndpoint> {
            None
        }
        fn daemon_pid(&self) -> Option<u32> {
            (!self.0.load(Ordering::SeqCst)).then_some(4242)
        }
    }

    struct ToggleDaemonBackend {
        inner: MockCoreBackend,
        stopped: Arc<AtomicBool>,
    }

    impl CoreBackend for ToggleDaemonBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.execute(cmd, events, cancel)
        }
        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }
        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }
        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
        fn runtime_info(&self) -> BackendRuntimeInfo {
            if self.stopped.load(Ordering::SeqCst) {
                BackendRuntimeInfo {
                    mode: BackendMode::Standalone,
                    build_id: "test-build".to_string(),
                }
            } else {
                BackendRuntimeInfo {
                    mode: BackendMode::Daemon {
                        pid: 4242,
                        uptime_secs: 5,
                        active_jobs: 1,
                        persistent: false,
                        socket_path: "/tmp/test.sock".to_string(),
                    },
                    build_id: "test-build".to_string(),
                }
            }
        }
        fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
            Some(Arc::new(ToggleShutdownControl(Arc::clone(&self.stopped))))
        }
    }

    let backend = ToggleDaemonBackend {
        inner: MockCoreBackend::new(),
        stopped: Arc::new(AtomicBool::new(false)),
    };
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );
    state.runtime_info = backend.runtime_info();
    assert!(matches!(
        state.runtime_info.mode,
        BackendMode::Daemon { .. }
    ));

    let redraw = handle_shutdown_daemon_effect(&mut state, &backend, true).await;
    assert!(redraw);
    assert_eq!(state.runtime_info.mode, BackendMode::Standalone);
    assert!(state.daemon_status_info.is_none());
    assert!(state.daemon_background_jobs.is_empty());

    // Subsequent commands still succeed cleanly without poisoning.
    let (tx, mut rx) = mpsc::channel(4);
    backend
        .execute(CoreCommand::DetectPlatform, tx, CancellationToken::new())
        .await
        .expect("subsequent command after shutdown must succeed");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::PlatformDetected(_))
    ));
}

#[tokio::test]
async fn tui_settings_auto_check_updates_and_skipped_version_controls() {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Settings),
    );
    assert_eq!(SETTINGS_COUNT, 48);
    assert!(state.config.auto_check_updates);
    assert_eq!(state.config.skipped_update_version, None);

    // Setting 35 toggles auto_check_updates and marks config_dirty.
    state.expand_and_select_setting(35);
    let eff = state.apply_action(Action::EnterItem);
    assert!(eff.is_empty());
    assert!(!state.config.auto_check_updates);
    assert!(state.config_dirty);

    // Setting 36 clears skipped_update_version when set.
    state.config_dirty = false;
    state.config.skipped_update_version = Some("0.9.5".to_string());
    state.expand_and_select_setting(36);
    let eff_clear = state.apply_action(Action::EnterItem);
    assert!(eff_clear.is_empty());
    assert_eq!(state.config.skipped_update_version, None);
    assert!(state.config_dirty);

    // Re-running clear when None leaves config_dirty untouched.
    state.config_dirty = false;
    let _ = state.apply_action(Action::EnterItem);
    assert!(!state.config_dirty);

    // Verify 4 collapsible groups partition all 38 setting IDs and toggle cleanly.
    let mut all_ids: Vec<usize> = SettingsGroup::ALL
        .iter()
        .flat_map(|g| g.setting_ids().iter().copied())
        .collect();
    all_ids.sort_unstable();
    all_ids.dedup();
    assert_eq!(all_ids, (0..SETTINGS_COUNT).collect::<Vec<_>>());
    state.settings_expanded_groups = [true, false, false, false];
    assert_eq!(
        state.visible_settings_rows().len(),
        4 + SettingsGroup::GeneralAppearance.setting_ids().len()
    );
    state.settings_selected = 0; // GroupHeader(GeneralAppearance)
    let _ = state.apply_action(Action::EnterItem);
    assert!(!state.settings_expanded_groups[0]);
    assert_eq!(state.visible_settings_rows().len(), 4);

    // Render Settings view across TestBackend to confirm both rows display cleanly.
    state.expand_and_select_setting(35);
    let mut terminal = Terminal::new(TestBackend::new(110, 48)).expect("test terminal");
    terminal
        .draw(|frame| crate::render_app(frame, &mut state))
        .expect("render settings with Wave 5 rows");
}

#[test]
fn v14_task_kind_covers_all_v14_commands_distinctly() {
    use broomie_core::monitor::EcmpProbeConfig;
    use broomie_core::recovery::{
        AcrStitchOptions, EmergencyEvacuationPlan, KeywordSearchRequest, MdatStrategy, ScanMode,
        SecretRecoveryKey, UnlockCredential, VirtualRaidConfig, VirtualRaidLayout,
        VirtualRaidLevel, VirtualRaidMemberSpec,
    };
    use std::collections::HashSet;

    let dummy_plan = EmergencyEvacuationPlan {
        device_id: "/dev/sda".to_string(),
        source_mount: PathBuf::from("/mnt/failing"),
        dest_dir: Some(PathBuf::from("/tmp/evac")),
        destination_check: None,
        items: Vec::new(),
        total_bytes: 0,
        critical_count: 0,
        documents_count: 0,
        warnings: Vec::new(),
    };
    let dummy_raid = VirtualRaidConfig {
        level: VirtualRaidLevel::Raid5,
        layout: VirtualRaidLayout::LeftSymmetric,
        chunk_size_bytes: 65536,
        sector_size: 512,
        members: vec![VirtualRaidMemberSpec {
            slot_index: 0,
            path: Some(PathBuf::from("/tmp/d0.img")),
            data_offset_bytes: 0,
            member_size_bytes: None,
        }],
        raid10_copies: 2,
        array_size_bytes: None,
    };

    let v14_cmds = [
        CoreCommand::UnlockEncryptedVolume {
            source_path: PathBuf::from("/tmp/luks.img"),
            partition_offset: Some(0),
            partition_length: None,
            credential: UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".to_string())),
        },
        CoreCommand::CloseUnlockedVolume {
            session_id: "unlock-1".to_string(),
        },
        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path: PathBuf::from("/tmp/fs.img"),
            output_mapfile_path: PathBuf::from("/tmp/dom.map"),
            rescue_allocated_only: true,
            unlocked_session_id: None,
        },
        CoreCommand::ApplyDdrescueFillMode {
            image_path: PathBuf::from("/tmp/out.img"),
            mapfile_path: PathBuf::from("/tmp/out.map"),
            marker: "BAD".to_string(),
            dry_run: true,
        },
        CoreCommand::AnalyzeDdrescueBadSectorImpact {
            mapfile_path: PathBuf::from("/tmp/out.map"),
            session_id: "sess-1".to_string(),
        },
        CoreCommand::RepairMp4Streaming {
            broken_path: PathBuf::from("/tmp/broken.mp4"),
            reference_path: PathBuf::from("/tmp/ref.mp4"),
            output_path: PathBuf::from("/tmp/repaired.mp4"),
            strategy: MdatStrategy::InterleavedAvScan,
            dry_run: true,
        },
        CoreCommand::BuildRecoveryMacbTimeline {
            session_id: "sess-1".to_string(),
            cluster_window_secs: 60,
        },
        CoreCommand::SearchUnallocatedKeywords {
            source_path: PathBuf::from("/tmp/fs.img"),
            request: KeywordSearchRequest {
                patterns: vec!["needle".to_string()],
                is_regex: false,
                case_insensitive: true,
                context_bytes: 16,
                max_hits: 10,
            },
            use_free_map: true,
            unlocked_session_id: None,
        },
        CoreCommand::DiffSnapperSnapshots {
            config_name: "root".to_string(),
            pre_id: 1,
            post_id: 2,
        },
        CoreCommand::RollbackSnapperSnapshot {
            config_name: "root".to_string(),
            snapshot_id: 1,
            dry_run: true,
        },
        CoreCommand::ReloadExternalCarvingRules { user_path: None },
        CoreCommand::ProbeSmartStoryAndBenchmark {
            device_id: None,
            run_benchmark: false,
            benchmark_dir: None,
        },
        CoreCommand::ExportRmaDiagnosticBundle {
            out_path: PathBuf::from("/tmp/rma.zip"),
            device_id: None,
        },
        CoreCommand::PlanEmergencyEvacuation {
            device_id: "/dev/sda".to_string(),
            source_mount: PathBuf::from("/mnt/failing"),
            dest_dir: Some(PathBuf::from("/tmp/evac")),
        },
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: Box::new(dummy_plan),
            dest_dir: PathBuf::from("/tmp/evac"),
            allow_unknown_destination: false,
            include_disk_image_fallback: false,
            dry_run: true,
        },
        CoreCommand::StitchCameraVideoAcr {
            source_path: PathBuf::from("/tmp/card.img"),
            output_dir: PathBuf::from("/tmp/acr"),
            options: AcrStitchOptions::default(),
            unlocked_session_id: None,
        },
        CoreCommand::ScanVirtualRaid {
            config: dummy_raid,
            mode: Some(ScanMode::UnusedOnly),
            categories: Vec::new(),
            unlocked_session_id: None,
            run_scan: true,
        },
        CoreCommand::ScanRemoteDiskSsh {
            target_uri: "ssh://admin@nas:/srv".to_string(),
        },
        CoreCommand::PlanRemoteUpgrade {
            hosts: vec!["admin@nas".to_string()],
            pre_hook: None,
            post_hook: None,
        },
        CoreCommand::ApplyRemoteUpgrade {
            hosts: vec!["admin@nas".to_string()],
            pre_hook: None,
            post_hook: None,
            confirmed: true,
            dry_run: true,
        },
        CoreCommand::RunEcmpTraceroute {
            config: EcmpProbeConfig {
                target: "1.1.1.1".to_string(),
                ..EcmpProbeConfig::default()
            },
        },
        CoreCommand::RenderPrometheusMetrics,
    ];

    let mut seen = HashSet::new();
    for cmd in &v14_cmds {
        let kind = super::runtime::TaskKind::from_command(cmd);
        assert!(
            seen.insert(kind),
            "duplicate TaskKind {kind:?} for v0.14.0 command"
        );
    }
    assert_eq!(seen.len(), 22);
}
