use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::platform::{OsKind, PlatformProfile, StandardPaths};
use broomie_core::{CoreBackend, CoreCommand, CoreEvent};
use miette::IntoDiagnostic;
use serde::{Deserialize, Serialize};

use crate::cli::DoctorArgs;
use crate::commands::run_command;
use crate::output::write_json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub platform: PlatformProfile,
    pub paths: StandardPaths,
    pub config_path: PathBuf,
    pub config_exists: bool,
    pub user_rules_dir: PathBuf,
    pub telemetry_db: PathBuf,
    pub log_file: PathBuf,
}

pub async fn run(
    args: DoctorArgs,
    backend: &Arc<dyn CoreBackend>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let events = run_command(backend, CoreCommand::DetectPlatform).await?;
    let platform = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::PlatformDetected(profile) => Some(*profile),
            _ => None,
        })
        .unwrap_or_else(|| backend.profile());

    let paths = backend.paths();
    let config_path = paths.broomie_config_path();
    let report = DoctorReport {
        platform,
        config_exists: config_path.exists(),
        config_path,
        user_rules_dir: paths.broomie_user_rules_dir(),
        telemetry_db: paths.broomie_telemetry_db(),
        log_file: paths.broomie_log_file(),
        paths,
    };

    if args.json {
        return write_json(out, &report);
    }

    write_human(out, &report)
}

fn write_human(out: &mut dyn Write, report: &DoctorReport) -> miette::Result<()> {
    let p = &report.platform;
    let os_desc = match &p.os {
        OsKind::Linux(distro) => format!("Linux ({distro:?})"),
        OsKind::MacOs { version } => format!("macOS ({version})"),
        OsKind::Windows { build } => format!("Windows ({build})"),
    };

    writeln!(out, "broomie doctor").into_diagnostic()?;
    writeln!(out, "==============").into_diagnostic()?;
    writeln!(out, "OS / Distro:      {os_desc}").into_diagnostic()?;
    writeln!(out, "Architecture:     {}", p.arch).into_diagnostic()?;
    writeln!(out, "Hostname:         {}", p.hostname).into_diagnostic()?;
    writeln!(
        out,
        "Environment:      wsl={}, container={}",
        p.is_wsl, p.is_container
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Desktop Session:  {}",
        p.desktop_env.as_deref().unwrap_or("none")
    )
    .into_diagnostic()?;
    writeln!(out, "Privilege:        {:?}", p.privilege).into_diagnostic()?;

    let pkg_list = if p.package_managers.is_empty() {
        "none".to_string()
    } else {
        p.package_managers
            .iter()
            .map(|pm| format!("{pm:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(out, "Package Managers: {pkg_list}").into_diagnostic()?;

    let tc_list = if p.toolchains.is_empty() {
        "none".to_string()
    } else {
        p.toolchains
            .iter()
            .map(|tc| format!("{tc:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(out, "Dev Toolchains:   {tc_list}").into_diagnostic()?;

    let elev_list = if p.elevation_tools.is_empty() {
        "none".to_string()
    } else {
        p.elevation_tools
            .iter()
            .map(|el| format!("{el:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(out, "Elevation Tools:  {elev_list}").into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(out, "Standard Paths").into_diagnostic()?;
    writeln!(out, "--------------").into_diagnostic()?;
    writeln!(out, "Home:             {}", report.paths.home.display()).into_diagnostic()?;
    writeln!(
        out,
        "Config File:      {} ({})",
        report.config_path.display(),
        if report.config_exists {
            "present"
        } else {
            "using defaults"
        }
    )
    .into_diagnostic()?;
    writeln!(out, "User Rules Dir:   {}", report.user_rules_dir.display()).into_diagnostic()?;
    writeln!(out, "Telemetry DB:     {}", report.telemetry_db.display()).into_diagnostic()?;
    writeln!(out, "Log File:         {}", report.log_file.display()).into_diagnostic()?;
    writeln!(
        out,
        "Cache Dir:        {}",
        report.paths.cache_dir.display()
    )
    .into_diagnostic()?;
    writeln!(out, "Temp Dir:         {}", report.paths.temp_dir.display()).into_diagnostic()?;

    Ok(())
}
