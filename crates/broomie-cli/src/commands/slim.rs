use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use broomie_core::platform::{ElevationTool, OsKind, PlatformProfile, PrivilegeLevel};
use broomie_core::{
    CoreBackend, SlimCandidate, scan_universal_apps, slim_binary_command_plan,
    slim_verification_description, slim_verify_codesign_command,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::SlimArgs;
use crate::commands::ConfirmPolicy;
use crate::output::{format_bytes, truncate, write_json};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlimBinaryPlan {
    pub binary_path: PathBuf,
    pub output_path: PathBuf,
    pub program: String,
    pub args: Vec<String>,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlimBundlePlan {
    pub app_name: String,
    pub bundle_path: PathBuf,
    pub reclaimable_bytes: u64,
    pub lipo_commands: Vec<SlimBinaryPlan>,
    pub codesign_program: String,
    pub codesign_args: Vec<String>,
    pub codesign_command: String,
    pub verification_description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlimBundleResult {
    pub app_name: String,
    pub bundle_path: PathBuf,
    pub reclaimable_bytes: u64,
    pub binaries_slimmed: usize,
    pub codesign_verified: bool,
    pub status: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlimOutput {
    pub supported: bool,
    pub dry_run: bool,
    pub applied: bool,
    pub search_roots: Vec<PathBuf>,
    pub candidates: Vec<SlimCandidate>,
    pub total_reclaimable_bytes: u64,
    pub plans: Vec<SlimBundlePlan>,
    pub results: Vec<SlimBundleResult>,
    pub message: Option<String>,
}

fn is_macos_arm64(profile: &PlatformProfile) -> bool {
    matches!(profile.os, OsKind::MacOs { .. })
        && matches!(
            profile.arch.to_ascii_lowercase().as_str(),
            "aarch64" | "arm64"
        )
}

fn synthetic_arm64_inspection_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::MacOs {
            version: "15.0".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "inspection".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    }
}

fn temp_thin_output_path(binary_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.arm64.tmp", binary_path.display()))
}

fn format_cmd(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

fn build_bundle_plan(candidate: &SlimCandidate) -> SlimBundlePlan {
    let lipo_commands = candidate
        .binary_paths
        .iter()
        .map(|bin| {
            let out_path = temp_thin_output_path(bin);
            let (program, args) = slim_binary_command_plan(bin, &out_path);
            let command = format_cmd(&program, &args);
            SlimBinaryPlan {
                binary_path: bin.clone(),
                output_path: out_path,
                program,
                args,
                command,
            }
        })
        .collect();

    let (codesign_program, codesign_args) = slim_verify_codesign_command(&candidate.bundle_path);
    let codesign_command = format_cmd(&codesign_program, &codesign_args);
    let verification_description = slim_verification_description(&candidate.bundle_path);

    SlimBundlePlan {
        app_name: candidate.app_name.clone(),
        bundle_path: candidate.bundle_path.clone(),
        reclaimable_bytes: candidate.reclaimable_bytes,
        lipo_commands,
        codesign_program,
        codesign_args,
        codesign_command,
        verification_description,
    }
}

/// Runs `broomie slim [PATH] [--apply] [--dry-run] [-y] [--json]`.
pub async fn run_slim(
    args: SlimArgs,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    out: &mut dyn Write,
) -> miette::Result<()> {
    let profile = backend.profile();
    let supported = is_macos_arm64(&profile);

    if args.path.is_none() && !supported {
        let output = SlimOutput {
            supported: false,
            dry_run: args.dry_run,
            applied: false,
            search_roots: Vec::new(),
            candidates: Vec::new(),
            total_reclaimable_bytes: 0,
            plans: Vec::new(),
            results: Vec::new(),
            message: Some(format!(
                "Universal binary slimming is only supported on Apple Silicon (macOS arm64; current host: {:?} {}).",
                profile.os, profile.arch
            )),
        };
        if args.json {
            return write_json(out, &output);
        }
        return write_slim_human(out, &output);
    }

    let (display_roots, scan_roots, single_bundle_filter): (
        Vec<PathBuf>,
        Vec<PathBuf>,
        Option<PathBuf>,
    ) = match args.path {
        Some(ref p) if p.extension().and_then(|e| e.to_str()) == Some("app") => {
            let parent = p
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            (vec![p.clone()], vec![parent], Some(p.clone()))
        }
        Some(ref p) => (vec![p.clone()], vec![p.clone()], None),
        None => {
            let roots = vec![
                PathBuf::from("/Applications"),
                backend.paths().home.join("Applications"),
            ];
            (roots.clone(), roots, None)
        }
    };

    let scan_profile = if supported {
        profile.clone()
    } else {
        synthetic_arm64_inspection_profile()
    };

    let mut candidates = tokio::task::spawn_blocking(move || {
        let mut found = scan_universal_apps(&scan_roots, &scan_profile);
        if let Some(target_bundle) = single_bundle_filter {
            let canon_target = std::fs::canonicalize(&target_bundle).ok();
            found.retain(|c| {
                c.bundle_path == target_bundle
                    || canon_target.as_ref().is_some_and(|ct| {
                        std::fs::canonicalize(&c.bundle_path).ok().as_ref() == Some(ct)
                    })
            });
        }
        found
    })
    .await
    .into_diagnostic()?;

    candidates.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.app_name.cmp(&b.app_name))
    });

    let actionable: Vec<&SlimCandidate> = candidates
        .iter()
        .filter(|c| c.skipped_reason.is_none())
        .collect();
    let total_reclaimable_bytes = actionable
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.reclaimable_bytes));

    let plans: Vec<SlimBundlePlan> = if args.dry_run || args.apply {
        actionable.iter().map(|c| build_bundle_plan(c)).collect()
    } else {
        Vec::new()
    };

    if !args.apply || args.dry_run {
        let message = if !supported {
            Some(
                "Host is not Apple Silicon (macOS arm64); showing read-only bundle inspection."
                    .to_string(),
            )
        } else {
            None
        };
        let output = SlimOutput {
            supported,
            dry_run: args.dry_run,
            applied: false,
            search_roots: display_roots,
            candidates,
            total_reclaimable_bytes,
            plans,
            results: Vec::new(),
            message,
        };
        if args.json {
            return write_json(out, &output);
        }
        return write_slim_human(out, &output);
    }

    if !supported {
        return Err(miette!(
            "--apply requires an Apple Silicon (macOS arm64) host with `lipo` and `codesign`"
        ));
    }

    if actionable.is_empty() {
        let output = SlimOutput {
            supported,
            dry_run: false,
            applied: false,
            search_roots: display_roots,
            candidates,
            total_reclaimable_bytes: 0,
            plans: Vec::new(),
            results: Vec::new(),
            message: Some("No actionable universal app bundles to slim.".to_string()),
        };
        if args.json {
            return write_json(out, &output);
        }
        return write_slim_human(out, &output);
    }

    if !args.yes {
        let prompt = format!(
            "Proceed to slim {} universal app bundle(s) (~{} reclaimable) to arm64?",
            actionable.len(),
            format_bytes(total_reclaimable_bytes)
        );
        if !confirm.confirm_action(&prompt, "slim apply")? {
            return Err(miette!("slim aborted by user"));
        }
    }

    let results = tokio::task::spawn_blocking(move || {
        let mut out_results = Vec::with_capacity(plans.len());
        for plan in &plans {
            out_results.push(execute_bundle_slim(plan));
        }
        out_results
    })
    .await
    .into_diagnostic()?;

    let output = SlimOutput {
        supported,
        dry_run: false,
        applied: true,
        search_roots: display_roots,
        candidates,
        total_reclaimable_bytes,
        plans: Vec::new(),
        results,
        message: None,
    };

    if args.json {
        return write_json(out, &output);
    }

    write_slim_human(out, &output)
}

fn remove_temp_file_best_effort(path: &Path) {
    if std::fs::remove_file(path).is_err() {
        // Best-effort cleanup of temporary slimming output.
    }
}

fn execute_bundle_slim(plan: &SlimBundlePlan) -> SlimBundleResult {
    let mut binaries_slimmed = 0usize;

    for bin_plan in &plan.lipo_commands {
        match Command::new(&bin_plan.program)
            .args(&bin_plan.args)
            .output()
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                remove_temp_file_best_effort(&bin_plan.output_path);
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return SlimBundleResult {
                    app_name: plan.app_name.clone(),
                    bundle_path: plan.bundle_path.clone(),
                    reclaimable_bytes: plan.reclaimable_bytes,
                    binaries_slimmed,
                    codesign_verified: false,
                    status: "Failed".to_string(),
                    error: Some(if stderr.is_empty() {
                        format!("lipo exited with status {}", out.status)
                    } else {
                        stderr
                    }),
                };
            }
            Err(err) => {
                remove_temp_file_best_effort(&bin_plan.output_path);
                return SlimBundleResult {
                    app_name: plan.app_name.clone(),
                    bundle_path: plan.bundle_path.clone(),
                    reclaimable_bytes: plan.reclaimable_bytes,
                    binaries_slimmed,
                    codesign_verified: false,
                    status: "Failed".to_string(),
                    error: Some(format!("failed to execute lipo: {err}")),
                };
            }
        }

        if let Ok(orig_meta) = std::fs::metadata(&bin_plan.binary_path)
            && std::fs::set_permissions(&bin_plan.output_path, orig_meta.permissions()).is_err()
        {
            // Best-effort permission preservation before atomic replace.
        }
        if let Err(err) = std::fs::rename(&bin_plan.output_path, &bin_plan.binary_path) {
            remove_temp_file_best_effort(&bin_plan.output_path);
            return SlimBundleResult {
                app_name: plan.app_name.clone(),
                bundle_path: plan.bundle_path.clone(),
                reclaimable_bytes: plan.reclaimable_bytes,
                binaries_slimmed,
                codesign_verified: false,
                status: "Failed".to_string(),
                error: Some(format!(
                    "failed to replace {}: {err}",
                    bin_plan.binary_path.display()
                )),
            };
        }
        binaries_slimmed += 1;
    }

    let (codesign_verified, cs_err) = match Command::new(&plan.codesign_program)
        .args(&plan.codesign_args)
        .output()
    {
        Ok(out) if out.status.success() => (true, None),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            (
                false,
                Some(if stderr.is_empty() {
                    format!("codesign verification exited with status {}", out.status)
                } else {
                    stderr
                }),
            )
        }
        Err(err) => (false, Some(format!("failed to execute codesign: {err}"))),
    };

    SlimBundleResult {
        app_name: plan.app_name.clone(),
        bundle_path: plan.bundle_path.clone(),
        reclaimable_bytes: plan.reclaimable_bytes,
        binaries_slimmed,
        codesign_verified,
        status: if codesign_verified {
            "Slimmed".to_string()
        } else {
            "SlimmedUnverified".to_string()
        },
        error: cs_err,
    }
}

fn write_slim_human(out: &mut dyn Write, output: &SlimOutput) -> miette::Result<()> {
    writeln!(
        out,
        "Universal Binary Slimmer (supported: {}, dry-run: {}, candidates: {}, reclaimable: {})",
        output.supported,
        output.dry_run,
        output.candidates.len(),
        format_bytes(output.total_reclaimable_bytes)
    )
    .into_diagnostic()?;

    if let Some(ref msg) = output.message {
        writeln!(out, "  Note: {msg}").into_diagnostic()?;
    }

    if output.candidates.is_empty() {
        if output.supported {
            writeln!(out, "(no universal arm64+x86_64 app bundles detected)").into_diagnostic()?;
        }
        return Ok(());
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{:<24} {:>10}  {:>4}  {:<10}  BUNDLE",
        "APP", "RECLAIM", "BINS", "STATUS"
    )
    .into_diagnostic()?;
    for c in &output.candidates {
        let status = if c.skipped_reason.is_some() {
            "Skipped"
        } else {
            "Actionable"
        };
        writeln!(
            out,
            "{:<24} {:>10}  {:>4}  {:<10}  {}",
            truncate(&c.app_name, 24),
            format_bytes(c.reclaimable_bytes),
            c.binary_paths.len(),
            status,
            c.bundle_path.display()
        )
        .into_diagnostic()?;
        if let Some(ref reason) = c.skipped_reason {
            writeln!(out, "  Skip Reason: {reason}").into_diagnostic()?;
        }
    }

    if !output.plans.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Planned Commands (dry-run preview) ==").into_diagnostic()?;
        for plan in &output.plans {
            writeln!(out, "* {} ({})", plan.app_name, plan.bundle_path.display())
                .into_diagnostic()?;
            for cmd in &plan.lipo_commands {
                writeln!(out, "    {}", cmd.command).into_diagnostic()?;
            }
            writeln!(out, "    {}", plan.codesign_command).into_diagnostic()?;
            writeln!(out, "    {}", plan.verification_description).into_diagnostic()?;
        }
    }

    if !output.results.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "== Slim Results ==").into_diagnostic()?;
        for res in &output.results {
            let err_suffix = res
                .error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            writeln!(
                out,
                "  [{}] {} ({} binaries, codesign_verified={}): {}{}",
                res.status,
                res.app_name,
                res.binaries_slimmed,
                res.codesign_verified,
                res.bundle_path.display(),
                err_suffix
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}
