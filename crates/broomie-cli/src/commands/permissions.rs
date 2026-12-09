use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::platform::OsKind;
use broomie_core::{
    CoreBackend, MacosSignatureInfo, MacosSigningKind, inspect_bundle_signature,
    inspect_current_app_signature, stabilize_installed_target,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::{PermissionsArgs, PermissionsSubcommand};
use crate::commands::{ConfirmPolicy, resolve_cwd_path};
use crate::output::{CliExitError, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionsSigningStatusOutput {
    pub supported: bool,
    pub target_path: Option<PathBuf>,
    pub signing_mode: String,
    pub authority: Option<String>,
    pub team_id: Option<String>,
    pub cert_sha1: Option<String>,
    pub identifier: Option<String>,
    pub designated_requirement: Option<String>,
    pub tcc_persists_across_updates: bool,
    pub note: Option<String>,
}

pub(crate) fn signing_mode_label(kind: &MacosSigningKind) -> &'static str {
    match kind {
        MacosSigningKind::AppleDeveloperId { .. } => "developer-id",
        MacosSigningKind::LocalCertificate { .. } => "local-certificate",
        MacosSigningKind::AdHoc { .. } => "adhoc",
        MacosSigningKind::Unsigned => "unsigned",
    }
}

pub(crate) fn signing_output_from_info(
    supported: bool,
    target_path: Option<PathBuf>,
    info: Option<&MacosSignatureInfo>,
    note: Option<String>,
) -> PermissionsSigningStatusOutput {
    let Some(info) = info else {
        return PermissionsSigningStatusOutput {
            supported,
            target_path,
            signing_mode: if supported { "unknown" } else { "unsupported" }.to_string(),
            authority: None,
            team_id: None,
            cert_sha1: None,
            identifier: None,
            designated_requirement: None,
            tcc_persists_across_updates: false,
            note,
        };
    };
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
    PermissionsSigningStatusOutput {
        supported,
        target_path,
        signing_mode: signing_mode_label(&info.kind).to_string(),
        authority,
        team_id,
        cert_sha1,
        identifier: info.identifier.clone(),
        designated_requirement: info.designated_requirement.clone(),
        tcc_persists_across_updates: info.preserves_tcc_across_updates,
        note,
    }
}

fn resolve_default_macos_signing_target() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(bundle) = broomie_core::update_install::enclosing_app_bundle(&exe) {
            return Some(bundle);
        }
        let default_app = PathBuf::from("/Applications/Broomie.app");
        if default_app.is_dir() {
            return Some(default_app);
        }
        return Some(exe);
    }
    let default_app = PathBuf::from("/Applications/Broomie.app");
    default_app.is_dir().then_some(default_app)
}

pub async fn run_permissions(
    args: PermissionsArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile = backend.profile();
    let is_macos = matches!(profile.os, OsKind::MacOs { .. });

    match args.command {
        PermissionsSubcommand::Status { path } => {
            let resolved_arg = path.map(resolve_cwd_path).transpose()?;
            if !is_macos {
                let output = signing_output_from_info(
                    false,
                    resolved_arg,
                    None,
                    Some("macOS code-signing status is only applicable on macOS.".to_string()),
                );
                if json {
                    return write_json(out, &output);
                }
                writeln!(
                    out,
                    "{}",
                    output.note.as_deref().unwrap_or("Unsupported OS")
                )
                .into_diagnostic()?;
                return Ok(());
            }

            let resolved_target = resolved_arg.or_else(resolve_default_macos_signing_target);
            let info = match resolved_target.as_deref() {
                Some(p) => inspect_bundle_signature(p).ok(),
                None => inspect_current_app_signature(),
            };
            let note = info.as_ref().map(|sig| {
                if sig.preserves_tcc_across_updates {
                    "Code signature is stable — macOS TCC permissions persist across updates."
                        .to_string()
                } else {
                    "Ad-hoc or unsigned build — macOS resets TCC grants on update. Run `broomie permissions stabilize-signing` to stabilize."
                        .to_string()
                }
            });
            let output = signing_output_from_info(true, resolved_target, info.as_ref(), note);
            if json {
                return write_json(out, &output);
            }
            write_signing_status_human(out, &output)
        }
        PermissionsSubcommand::StabilizeSigning {
            path,
            trust_codesign,
            reset_tcc,
            yes,
        } => {
            if !is_macos {
                return Err(miette!(
                    "`broomie permissions stabilize-signing` is only supported on macOS"
                ));
            }
            let target = path
                .map(resolve_cwd_path)
                .transpose()?
                .or_else(resolve_default_macos_signing_target)
                .ok_or_else(|| {
                    miette!("could not determine target .app bundle or binary; pass --path")
                })?;

            if !yes {
                let prompt = format!(
                    "Sign `{}` inside-out with persistent local certificate `Broomie Local Code Signing`{}?",
                    target.display(),
                    if reset_tcc {
                        " and reset macOS TCC grants (`tccutil reset All`) for a clean one-time re-grant"
                    } else {
                        ""
                    }
                );
                if !confirm.confirm_action(&prompt, "permissions stabilize-signing")? {
                    return Err(
                        CliExitError::cancelled("signing stabilization aborted by user").into(),
                    );
                }
            }

            let report = tokio::task::spawn_blocking(move || {
                stabilize_installed_target(&target, trust_codesign, reset_tcc)
            })
            .await
            .map_err(|e| miette!("signing task failed: {e}"))?
            .map_err(miette::Report::new)?;

            if json {
                return write_json(out, &report);
            }
            write_stabilize_report_human(out, &report)
        }
    }
}

pub(crate) fn write_signing_status_human(
    out: &mut dyn Write,
    status: &PermissionsSigningStatusOutput,
) -> miette::Result<()> {
    if let Some(ref target) = status.target_path {
        writeln!(out, "Target:                    {}", target.display()).into_diagnostic()?;
    }
    writeln!(out, "Signing Mode:              {}", status.signing_mode).into_diagnostic()?;
    if let Some(ref id) = status.identifier {
        writeln!(out, "Identifier:                {id}").into_diagnostic()?;
    }
    if let Some(ref auth) = status.authority {
        writeln!(out, "Authority:                 {auth}").into_diagnostic()?;
    }
    if let Some(ref team) = status.team_id {
        writeln!(out, "Team ID:                   {team}").into_diagnostic()?;
    }
    if let Some(ref sha1) = status.cert_sha1 {
        writeln!(out, "Certificate SHA-1:         {sha1}").into_diagnostic()?;
    }
    if let Some(ref dr) = status.designated_requirement {
        writeln!(out, "Designated Requirement:    {dr}").into_diagnostic()?;
    }
    writeln!(
        out,
        "TCC Persists On Update:    {}",
        status.tcc_persists_across_updates
    )
    .into_diagnostic()?;
    if let Some(ref note) = status.note {
        writeln!(out, "Note:                      {note}").into_diagnostic()?;
    }
    Ok(())
}

fn write_stabilize_report_human(
    out: &mut dyn Write,
    report: &broomie_core::StabilizeSigningReport,
) -> miette::Result<()> {
    writeln!(
        out,
        "Stabilized macOS signing for {}",
        report.target_path.display()
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Previous Mode:             {}",
        signing_mode_label(&report.previous.kind)
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "Current Mode:              {}",
        signing_mode_label(&report.current.kind)
    )
    .into_diagnostic()?;
    writeln!(out, "Identity SHA-1:            {}", report.identity_sha1).into_diagnostic()?;
    if let Some(ref dr) = report.current.designated_requirement {
        writeln!(out, "Designated Requirement:    {dr}").into_diagnostic()?;
    }
    writeln!(
        out,
        "TCC Persists On Update:    {}",
        report.current.preserves_tcc_across_updates
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "CodeSign Trust Added:      {}",
        report.trusted_for_codesign
    )
    .into_diagnostic()?;
    writeln!(
        out,
        "TCC Reset Executed:        {}",
        report.tcc_reset_executed
    )
    .into_diagnostic()?;
    if report.used_privileged_swap {
        writeln!(
            out,
            "Swap Mode:                 privileged (App Management / root fallback)"
        )
        .into_diagnostic()?;
    }
    if report.tcc_regrant_required {
        writeln!(
            out,
            "\nNext step: Restart Broomie and confirm macOS permissions once in System Settings -> Privacy & Security (future in-app updates will preserve them automatically)."
        )
        .into_diagnostic()?;
    }
    Ok(())
}
