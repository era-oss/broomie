use std::path::PathBuf;
use std::process::ExitCode;

use broomie_helper::ebpf::probe_ebpf_support;
use broomie_helper::peer_auth::{
    resolve_helper_socket_endpoint, validate_helper_socket_override, validate_windows_sid_format,
};
use broomie_helper::server::{HelperServer, HelperServerConfig};
use broomie_helper::templates::{render_macos_launchd_plist, render_systemd_unit};
use tokio::sync::watch;

struct CliOptions {
    socket: Option<PathBuf>,
    allowed_uid: Option<u32>,
    allowed_sid: Option<String>,
    foreground: bool,
    print_systemd_unit: bool,
    print_launchd_plist: bool,
    probe_ebpf: bool,
    help: bool,
}

fn parse_args_from<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut opts = CliOptions {
        socket: None,
        allowed_uid: None,
        allowed_sid: None,
        foreground: false,
        print_systemd_unit: false,
        print_launchd_plist: false,
        probe_ebpf: false,
        help: false,
    };

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--socket requires a path argument".to_string())?;
                let validated = validate_helper_socket_override(&raw).map_err(|e| e.to_string())?;
                opts.socket = Some(validated);
            }
            "--allowed-uid" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--allowed-uid requires a numeric UID".to_string())?;
                let uid = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --allowed-uid '{raw}': {e}"))?;
                opts.allowed_uid = Some(uid);
            }
            "--allowed-sid" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--allowed-sid requires a Windows SID".to_string())?;
                validate_windows_sid_format(&raw)
                    .map_err(|e| format!("invalid --allowed-sid: {e}"))?;
                opts.allowed_sid = Some(raw);
            }
            "--foreground" => opts.foreground = true,
            "--print-systemd-unit" => opts.print_systemd_unit = true,
            "--print-launchd-plist" => opts.print_launchd_plist = true,
            "--probe-ebpf" => opts.probe_ebpf = true,
            "-h" | "--help" => opts.help = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(opts)
}

fn parse_args() -> Result<CliOptions, String> {
    parse_args_from(std::env::args().skip(1))
}

fn run_foreground_server(config: HelperServerConfig) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            tracing::error!(error = %err, "failed to create tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let mut server = match HelperServer::bind(config).await {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(error = %err, "failed to bind broomie-helper listener");
                return ExitCode::FAILURE;
            }
        };

        tracing::info!(
            socket = %server.socket_path().display(),
            "broomie-helper listening in foreground mode"
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok()
                && let Err(err) = shutdown_tx.send(true)
            {
                tracing::debug!(?err, "shutdown receiver already dropped");
            }
        });

        if let Err(err) = server.run_until_shutdown(shutdown_rx).await {
            tracing::error!(error = %err, "broomie-helper exited with error");
            return ExitCode::FAILURE;
        }

        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let opts = match parse_args() {
        Ok(o) => o,
        Err(err) => {
            eprintln!("broomie-helper argument error: {err}");
            return ExitCode::from(2);
        }
    };

    if opts.help {
        println!(
            "broomie-helper — opt-in minimal-privilege helper daemon\n\
             Usage: broomie-helper [--foreground] [--socket PATH] [--allowed-uid UID] [--allowed-sid SID]\n\
                                   [--print-systemd-unit] [--print-launchd-plist] [--probe-ebpf]"
        );
        return ExitCode::SUCCESS;
    }

    let self_bin =
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/broomie-helper"));

    #[cfg(unix)]
    let default_uid = nix::unistd::geteuid().as_raw();
    #[cfg(not(unix))]
    let default_uid = 0;

    let allowed_uid = opts.allowed_uid.unwrap_or(default_uid);

    if opts.print_systemd_unit {
        print!("{}", render_systemd_unit(&self_bin, allowed_uid));
        return ExitCode::SUCCESS;
    }
    if opts.print_launchd_plist {
        print!("{}", render_macos_launchd_plist(&self_bin, allowed_uid));
        return ExitCode::SUCCESS;
    }
    if opts.probe_ebpf {
        let report = probe_ebpf_support();
        println!(
            "platform={} kernel={:?} btf_present={} cap_bpf={} cap_perfmon={} mode={:?}",
            report.platform,
            report.kernel_version,
            report.btf_present,
            report.cap_bpf,
            report.cap_perfmon,
            report.mode
        );
        return ExitCode::SUCCESS;
    }

    let socket_path = match opts.socket {
        Some(p) => p,
        None => match resolve_helper_socket_endpoint() {
            Ok(p) => p,
            Err(err) => {
                tracing::error!(error = %err, "failed to resolve helper socket endpoint");
                return ExitCode::FAILURE;
            }
        },
    };

    let config = HelperServerConfig {
        socket_path,
        allowed_uid,
        allowed_sid: opts.allowed_sid,
    };

    #[cfg(windows)]
    {
        if !opts.foreground && config.allowed_sid.is_none() {
            tracing::warn!(
                "running broomie-helper Windows service without --allowed-sid; named pipe access will fall back to the service account SID (e.g., S-1-5-19 LOCAL SERVICE)"
            );
        }
        if opts.foreground {
            run_foreground_server(config)
        } else {
            windows_scm::run_windows_service(config)
        }
    }

    #[cfg(not(windows))]
    {
        let _ = opts.foreground;
        run_foreground_server(config)
    }
}

#[cfg(windows)]
mod windows_scm {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::process::ExitCode;
    use std::ptr;
    use std::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, Ordering};
    use std::sync::{Arc, OnceLock};

    use broomie_helper::server::{HelperServer, HelperServerConfig};
    use broomie_helper::templates::WINDOWS_HELPER_SERVICE_NAME;
    use tokio::sync::watch;
    use windows_sys::Win32::Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
        ERROR_SERVICE_SPECIFIC_ERROR, GetLastError, NO_ERROR,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };
    use windows_sys::core::PWSTR;

    struct ScmState {
        status_handle: AtomicPtr<c_void>,
        current_state: AtomicU32,
        controls_accepted: AtomicU32,
        checkpoint: AtomicU32,
        shutdown_tx: watch::Sender<bool>,
    }

    impl ScmState {
        fn new(shutdown_tx: watch::Sender<bool>) -> Self {
            Self {
                status_handle: AtomicPtr::new(ptr::null_mut()),
                current_state: AtomicU32::new(SERVICE_START_PENDING),
                controls_accepted: AtomicU32::new(0),
                checkpoint: AtomicU32::new(1),
                shutdown_tx,
            }
        }
    }

    static SCM_CONFIG: OnceLock<HelperServerConfig> = OnceLock::new();
    static SCM_STATE: OnceLock<Arc<ScmState>> = OnceLock::new();
    static SCM_EXIT_CODE: AtomicU8 = AtomicU8::new(0);

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn report_status(
        state: &ScmState,
        new_state: u32,
        controls_accepted: u32,
        wait_hint_ms: u32,
        win32_exit: u32,
        specific_exit: u32,
    ) {
        let handle: SERVICE_STATUS_HANDLE = state.status_handle.load(Ordering::Acquire);
        if handle.is_null() {
            return;
        }
        state.current_state.store(new_state, Ordering::Release);
        state
            .controls_accepted
            .store(controls_accepted, Ordering::Release);
        let check_point = if matches!(new_state, SERVICE_RUNNING | SERVICE_STOPPED) {
            state.checkpoint.store(0, Ordering::Release);
            0
        } else {
            state.checkpoint.fetch_add(1, Ordering::AcqRel)
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: new_state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit,
            dwServiceSpecificExitCode: specific_exit,
            dwCheckPoint: check_point,
            dwWaitHint: wait_hint_ms,
        };
        // SAFETY: `handle` came from `RegisterServiceCtrlHandlerExW` and `status` is initialized.
        if unsafe { SetServiceStatus(handle, &status) } == 0 {
            tracing::warn!(new_state, "SetServiceStatus failed");
        }
    }

    fn report_current_status(state: &ScmState) {
        let handle: SERVICE_STATUS_HANDLE = state.status_handle.load(Ordering::Acquire);
        if handle.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state.current_state.load(Ordering::Acquire),
            dwControlsAccepted: state.controls_accepted.load(Ordering::Acquire),
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: state.checkpoint.load(Ordering::Acquire),
            dwWaitHint: 0,
        };
        // SAFETY: `handle` came from `RegisterServiceCtrlHandlerExW` and `status` is initialized.
        if unsafe { SetServiceStatus(handle, &status) } == 0 {
            tracing::warn!("SetServiceStatus (interrogate) failed");
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        dw_control: u32,
        _dw_event_type: u32,
        _lp_event_data: *mut c_void,
        _lp_context: *mut c_void,
    ) -> u32 {
        let Some(state) = SCM_STATE.get() else {
            return ERROR_CALL_NOT_IMPLEMENTED;
        };
        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report_status(state, SERVICE_STOP_PENDING, 0, 5_000, NO_ERROR, 0);
                if let Err(err) = state.shutdown_tx.send(true) {
                    tracing::debug!(?err, "SCM shutdown receiver already dropped");
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => {
                report_current_status(state);
                NO_ERROR
            }
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn service_main(
        _dw_num_services_args: u32,
        _lp_service_arg_vectors: *mut PWSTR,
    ) {
        let Some(config) = SCM_CONFIG.get().cloned() else {
            SCM_EXIT_CODE.store(1, Ordering::Release);
            return;
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(ScmState::new(shutdown_tx));
        drop(SCM_STATE.set(Arc::clone(&state)));

        let service_name_w = encode_wide_nul(WINDOWS_HELPER_SERVICE_NAME);
        // SAFETY: `service_name_w` is NUL-terminated UTF-16 and `service_ctrl_handler` matches `LPHANDLER_FUNCTION_EX`.
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                service_name_w.as_ptr(),
                Some(service_ctrl_handler),
                ptr::null(),
            )
        };
        if handle.is_null() {
            tracing::error!("RegisterServiceCtrlHandlerExW returned null handle");
            SCM_EXIT_CODE.store(1, Ordering::Release);
            return;
        }
        state.status_handle.store(handle, Ordering::Release);
        report_status(&state, SERVICE_START_PENDING, 0, 5_000, NO_ERROR, 0);

        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                tracing::error!(error = %err, "failed to start helper Tokio runtime");
                report_status(
                    &state,
                    SERVICE_STOPPED,
                    0,
                    0,
                    ERROR_SERVICE_SPECIFIC_ERROR,
                    1,
                );
                SCM_EXIT_CODE.store(1, Ordering::Release);
                return;
            }
        };

        let run_result = rt.block_on(async move {
            let mut server = HelperServer::bind(config).await?;
            tracing::info!(
                socket = %server.socket_path().display(),
                "broomie-helper Windows service listening"
            );
            report_status(
                &state,
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
                NO_ERROR,
                0,
            );
            server.run_until_shutdown(shutdown_rx).await
        });

        let final_state = match SCM_STATE.get() {
            Some(s) => s,
            None => {
                SCM_EXIT_CODE.store(1, Ordering::Release);
                return;
            }
        };
        match run_result {
            Ok(()) => {
                report_status(final_state, SERVICE_STOPPED, 0, 0, NO_ERROR, 0);
                SCM_EXIT_CODE.store(0, Ordering::Release);
            }
            Err(err) => {
                tracing::error!(error = %err, "broomie-helper Windows service failed");
                report_status(
                    final_state,
                    SERVICE_STOPPED,
                    0,
                    0,
                    ERROR_SERVICE_SPECIFIC_ERROR,
                    1,
                );
                SCM_EXIT_CODE.store(1, Ordering::Release);
            }
        }
    }

    pub fn run_windows_service(config: HelperServerConfig) -> ExitCode {
        if SCM_CONFIG.set(config).is_err() {
            return ExitCode::FAILURE;
        }

        let mut service_name_w = encode_wide_nul(WINDOWS_HELPER_SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: service_name_w.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];

        // SAFETY: `table` is null-terminated with valid UTF-16 `lpServiceName` and `service_main` callback.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            // SAFETY: `GetLastError` retrieves the calling thread's Win32 error code immediately after failure.
            let code = unsafe { GetLastError() };
            if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
                tracing::error!(
                    "not started by Windows Service Control Manager (error 1063); pass --foreground for direct/debug execution"
                );
            } else {
                tracing::error!(win32_error = code, "StartServiceCtrlDispatcherW failed");
            }
            return ExitCode::FAILURE;
        }

        ExitCode::from(SCM_EXIT_CODE.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args_from;

    #[test]
    fn cli_rejects_invalid_allowed_sid_and_accepts_foreground() {
        let valid = parse_args_from(vec![
            "--foreground".to_string(),
            "--allowed-sid".to_string(),
            "S-1-5-21-100-200-300-1001".to_string(),
        ])
        .expect("valid CLI args");
        assert!(valid.foreground);
        assert_eq!(
            valid.allowed_sid.as_deref(),
            Some("S-1-5-21-100-200-300-1001")
        );

        for bad_sid in [
            "S-1-5-18 & calc.exe",
            "S-1-5-18;whoami",
            "S-1-5",
            "S-1-5-18 ",
            "evil\"arg",
        ] {
            assert!(
                parse_args_from(vec!["--allowed-sid".to_string(), bad_sid.to_string()]).is_err(),
                "--allowed-sid `{bad_sid}` must fail argument parsing"
            );
        }
    }
}
