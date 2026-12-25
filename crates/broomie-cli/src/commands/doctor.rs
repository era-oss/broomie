use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::platform::{OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, MacosSignatureInfo, MacosSigningKind,
    inspect_current_app_signature,
};
use miette::IntoDiagnostic;
use serde::{Deserialize, Serialize};

use crate::cli::DoctorArgs;
use crate::commands::permissions::signing_mode_label;
use crate::commands::run_command;
use crate::output::{cli_tr, cli_tr_fmt, pad_display, write_json};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorMacosCodeSigning {
    pub signing_mode: String,
    pub authority: Option<String>,
    pub team_id: Option<String>,
    pub cert_sha1: Option<String>,
    pub identifier: Option<String>,
    pub designated_requirement: Option<String>,
    pub tcc_persists_across_updates: bool,
}

pub(crate) fn doctor_macos_signing_from_info(info: &MacosSignatureInfo) -> DoctorMacosCodeSigning {
    let (authority, team_id, cert_sha1) = match &info.kind {
        MacosSigningKind::AppleDeveloperId { authority, team_id } => {
            (Some(authority.clone()), team_id.clone(), None)
        }
        MacosSigningKind::LocalCertificate {
            authority,
            cert_sha1,
        } => (Some(authority.clone()), None, cert_sha1.clone()),
        MacosSigningKind::AdHoc { .. } | MacosSigningKind::Unsigned => (None, None, None),
    };
    DoctorMacosCodeSigning {
        signing_mode: signing_mode_label(&info.kind).to_string(),
        authority,
        team_id,
        cert_sha1,
        identifier: info.identifier.clone(),
        designated_requirement: info.designated_requirement.clone(),
        tcc_persists_across_updates: info.preserves_tcc_across_updates,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorToolAvailability {
    #[serde(default)]
    pub smartctl: bool,
    #[serde(default)]
    pub ddrescue: bool,
    #[serde(default)]
    pub testdisk: bool,
    #[serde(default)]
    pub photorec: bool,
    #[serde(default)]
    pub sqlite3: bool,
    #[serde(default)]
    pub git: bool,
}

impl DoctorToolAvailability {
    pub(crate) fn probe() -> Self {
        Self {
            smartctl: broomie_core::platform::find_executable_in_enriched_path("smartctl")
                .is_some(),
            ddrescue: broomie_core::platform::find_executable_in_enriched_path("ddrescue")
                .is_some(),
            testdisk: broomie_core::platform::find_executable_in_enriched_path("testdisk")
                .is_some(),
            photorec: broomie_core::platform::find_executable_in_enriched_path("photorec")
                .is_some(),
            sqlite3: broomie_core::platform::find_executable_in_enriched_path("sqlite3").is_some(),
            git: broomie_core::platform::find_executable_in_enriched_path("git").is_some(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub platform: PlatformProfile,
    pub paths: StandardPaths,
    pub config_path: PathBuf,
    pub config_exists: bool,
    pub user_rules_dir: PathBuf,
    pub telemetry_db: PathBuf,
    pub log_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_code_signing: Option<DoctorMacosCodeSigning>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<DoctorToolAvailability>,
}

fn check_config_validity(config_path: &std::path::Path, exists: bool) -> (bool, Option<String>) {
    if !exists {
        return (true, None);
    }
    match broomie_core::BroomieConfig::load_from(config_path) {
        Ok(_) => (true, None),
        Err(err) => (
            false,
            Some(broomie_core::redact_diagnostic_text(&err.to_string(), true)),
        ),
    }
}

pub async fn run(
    _args: DoctorArgs,
    json: bool,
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

    let macos_code_signing = if matches!(platform.os, OsKind::MacOs { .. }) {
        inspect_current_app_signature().map(|info| doctor_macos_signing_from_info(&info))
    } else {
        None
    };

    let paths = backend.paths();
    let config_path = paths.broomie_config_path();
    let config_exists = config_path.exists();
    let (config_valid, config_error) = check_config_validity(&config_path, config_exists);
    let runtime_mode = format!("{:?}", backend.runtime_info().mode);
    let tools = DoctorToolAvailability::probe();
    let report = DoctorReport {
        platform,
        config_exists,
        config_path,
        user_rules_dir: paths.broomie_user_rules_dir(),
        telemetry_db: paths.broomie_telemetry_db(),
        log_file: paths.broomie_log_file(),
        paths,
        macos_code_signing,
        runtime_mode: Some(runtime_mode),
        config_valid: Some(config_valid),
        config_error,
        tools: Some(tools),
    };

    if json {
        return write_json(out, &report);
    }

    write_human(out, &report)
}

pub(crate) fn write_human(out: &mut dyn Write, report: &DoctorReport) -> miette::Result<()> {
    let p = &report.platform;
    let os_desc = match &p.os {
        OsKind::Linux(distro) => format!("Linux ({distro:?})"),
        OsKind::MacOs { version } => format!("macOS ({version})"),
        OsKind::Windows { build } => format!("Windows ({build})"),
    };

    let title = cli_tr("cli.doctor.title");
    writeln!(out, "{title}").into_diagnostic()?;
    writeln!(out, "==============").into_diagnostic()?;
    writeln!(
        out,
        "{}{os_desc}",
        pad_display(cli_tr("cli.doctor.os_distro"), 18)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.arch"), 18),
        p.arch
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.hostname"), 18),
        p.hostname
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.env"), 18),
        cli_tr_fmt(
            "cli.doctor.env_value",
            &[
                ("wsl", &p.is_wsl.to_string()),
                ("container", &p.is_container.to_string()),
            ],
        )
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.desktop_session"), 18),
        p.desktop_env
            .as_deref()
            .unwrap_or_else(|| cli_tr("cli.common.none"))
    )
    .into_diagnostic()?;
    let priv_label = match p.privilege {
        PrivilegeLevel::User => cli_tr("cli.doctor.priv_user"),
        PrivilegeLevel::Root => cli_tr("cli.doctor.priv_root"),
        PrivilegeLevel::Administrator => cli_tr("cli.doctor.priv_admin"),
    };
    writeln!(
        out,
        "{}{priv_label}",
        pad_display(cli_tr("cli.doctor.privilege"), 18)
    )
    .into_diagnostic()?;

    let pkg_list = if p.package_managers.is_empty() {
        cli_tr("cli.common.none").to_string()
    } else {
        p.package_managers
            .iter()
            .map(|pm| format!("{pm:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(
        out,
        "{}{pkg_list}",
        pad_display(cli_tr("cli.doctor.pkg_managers"), 18)
    )
    .into_diagnostic()?;

    let tc_list = if p.toolchains.is_empty() {
        cli_tr("cli.common.none").to_string()
    } else {
        p.toolchains
            .iter()
            .map(|tc| format!("{tc:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(
        out,
        "{}{tc_list}",
        pad_display(cli_tr("cli.doctor.dev_toolchains"), 18)
    )
    .into_diagnostic()?;

    let elev_list = if p.elevation_tools.is_empty() {
        cli_tr("cli.common.none").to_string()
    } else {
        p.elevation_tools
            .iter()
            .map(|el| format!("{el:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(
        out,
        "{}{elev_list}",
        pad_display(cli_tr("cli.doctor.elev_tools"), 18)
    )
    .into_diagnostic()?;

    writeln!(out).into_diagnostic()?;
    writeln!(out, "{}", cli_tr("cli.doctor.paths_heading")).into_diagnostic()?;
    writeln!(out, "--------------").into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.home"), 18),
        report.paths.home.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{} ({})",
        pad_display(cli_tr("cli.doctor.config_file"), 18),
        report.config_path.display(),
        if report.config_exists {
            cli_tr("cli.doctor.config_present")
        } else {
            cli_tr("cli.doctor.config_defaults")
        }
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.user_rules_dir"), 18),
        report.user_rules_dir.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.telemetry_db"), 18),
        report.telemetry_db.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.log_file"), 18),
        report.log_file.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.cache_dir"), 18),
        report.paths.cache_dir.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "{}{}",
        pad_display(cli_tr("cli.doctor.temp_dir"), 18),
        report.paths.temp_dir.display()
    )
    .into_diagnostic()?;
    if let Some(ref mode) = report.runtime_mode {
        writeln!(out, "{}{mode}", pad_display("Runtime mode", 18)).into_diagnostic()?;
    }
    if let Some(valid) = report.config_valid {
        let status = match &report.config_error {
            Some(err) if !valid => format!("invalid ({err})"),
            _ if valid => "valid".to_string(),
            _ => "invalid".to_string(),
        };
        writeln!(out, "{}{status}", pad_display("Config status", 18)).into_diagnostic()?;
    }
    if let Some(ref tools) = report.tools {
        writeln!(
            out,
            "{}smartctl={}, ddrescue={}, testdisk={}, photorec={}, sqlite3={}, git={}",
            pad_display("Recovery tools", 18),
            tools.smartctl,
            tools.ddrescue,
            tools.testdisk,
            tools.photorec,
            tools.sqlite3,
            tools.git
        )
        .into_diagnostic()?;
    }

    if let Some(ref sig) = report.macos_code_signing {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.doctor.macos_signing_heading")).into_diagnostic()?;
        writeln!(out, "------------------").into_diagnostic()?;
        writeln!(
            out,
            "{}{}",
            pad_display(cli_tr("cli.doctor.signing_mode"), 18),
            sig.signing_mode
        )
        .into_diagnostic()?;
        if let Some(ref auth) = sig.authority {
            writeln!(
                out,
                "{}{auth}",
                pad_display(cli_tr("cli.doctor.authority"), 18)
            )
            .into_diagnostic()?;
        }
        if let Some(ref team) = sig.team_id {
            writeln!(
                out,
                "{}{team}",
                pad_display(cli_tr("cli.doctor.team_id"), 18)
            )
            .into_diagnostic()?;
        }
        if let Some(ref sha1) = sig.cert_sha1 {
            writeln!(
                out,
                "{}{sha1}",
                pad_display(cli_tr("cli.doctor.cert_sha1"), 18)
            )
            .into_diagnostic()?;
        }
        if let Some(ref dr) = sig.designated_requirement {
            writeln!(
                out,
                "{}{dr}",
                pad_display(cli_tr("cli.doctor.designated_req"), 18)
            )
            .into_diagnostic()?;
        }
        writeln!(
            out,
            "{}",
            cli_tr_fmt(
                "cli.doctor.tcc_persists",
                &[("value", &sig.tcc_persists_across_updates.to_string())],
            )
        )
        .into_diagnostic()?;
    }

    Ok(())
}
