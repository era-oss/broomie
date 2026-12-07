use std::path::PathBuf;
use std::process::ExitCode;

use broomie_helper::ebpf::probe_ebpf_support;
use broomie_helper::peer_auth::{resolve_helper_socket_endpoint, validate_helper_socket_override};
use broomie_helper::server::{HelperServer, HelperServerConfig};
use broomie_helper::templates::{render_macos_launchd_plist, render_systemd_unit};
use tokio::sync::watch;

struct CliOptions {
    socket: Option<PathBuf>,
    allowed_uid: Option<u32>,
    allowed_sid: Option<String>,
    print_systemd_unit: bool,
    print_launchd_plist: bool,
    probe_ebpf: bool,
    help: bool,
}

fn parse_args() -> Result<CliOptions, String> {
    let mut opts = CliOptions {
        socket: None,
        allowed_uid: None,
        allowed_sid: None,
        print_systemd_unit: false,
        print_launchd_plist: false,
        probe_ebpf: false,
        help: false,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--socket requires a path argument".to_string())?;
                let validated = validate_helper_socket_override(&raw).map_err(|e| e.to_string())?;
                opts.socket = Some(validated);
            }
            "--allowed-uid" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--allowed-uid requires a numeric UID".to_string())?;
                let uid = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --allowed-uid '{raw}': {e}"))?;
                opts.allowed_uid = Some(uid);
            }
            "--allowed-sid" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--allowed-sid requires a Windows SID".to_string())?;
                opts.allowed_sid = Some(raw);
            }
            "--print-systemd-unit" => opts.print_systemd_unit = true,
            "--print-launchd-plist" => opts.print_launchd_plist = true,
            "--probe-ebpf" => opts.probe_ebpf = true,
            "-h" | "--help" => opts.help = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(opts)
}

#[tokio::main]
async fn main() -> ExitCode {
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
             Usage: broomie-helper [--socket PATH] [--allowed-uid UID] [--allowed-sid SID]\n\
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

    let mut server = match HelperServer::bind(config).await {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to bind broomie-helper listener");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(socket = %server.socket_path().display(), allowed_uid, "broomie-helper listening");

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
}
