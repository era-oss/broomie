use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::platform::{
    BoundedCommandError, ElevationCredential, ElevationExecOutcome, ElevationPassword,
    ElevationRunner, ElevationTool, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
    run_command_bounded_os,
};
use broomie_core::{
    CoreBackend, SlimCandidate, SlimExecutionOutcome, SlimExecutionPlan, build_slim_execution_plan,
    execute_bundle_slim_with_runner, scan_universal_apps, slim_verification_description,
};
use miette::{IntoDiagnostic, miette};
use serde::{Deserialize, Serialize};

use crate::cli::SlimArgs;
use crate::commands::{
    ConfirmPolicy, ElevationAttempt, ElevationRetryConfig, ElevationRetryOutcome, PasswordPolicy,
    execute_with_elevation_retries, os_kind_short, resolve_cwd_path,
};
use crate::output::{
    CliExitError, cli_tr, cli_tr_fmt, cli_tr_plural_fmt, format_bytes, format_number, pad_display,
    write_json,
};

const ELEVATION_TIMEOUT: Duration = Duration::from_secs(120);
const ELEVATION_VALIDATE_TIMEOUT: Duration = Duration::from_secs(15);
const SLIM_STEP_TIMEOUT: Duration = Duration::from_secs(120);
const SLIM_STEP_MAX_BYTES: usize = 4 * 1024 * 1024;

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
    pub backup_path: PathBuf,
    pub reclaimable_bytes: u64,
    pub requires_elevation: bool,
    pub clone_backup_command: String,
    pub strip_xattr_command: String,
    pub lipo_commands: Vec<SlimBinaryPlan>,
    pub codesign_program: String,
    pub codesign_args: Vec<String>,
    pub codesign_command: String,
    pub verification_description: String,
    pub execution_plan: SlimExecutionPlan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlimBundleResult {
    pub app_name: String,
    pub bundle_path: PathBuf,
    pub backup_path: PathBuf,
    pub requires_elevation: bool,
    pub reclaimable_bytes: u64,
    pub binaries_slimmed: usize,
    pub codesign_verified: bool,
    pub rolled_back: bool,
    pub backup_trashed: bool,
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

fn format_cmd(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

#[cfg(unix)]
fn current_uid_hint(paths: &StandardPaths) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::metadata("/proc/self") {
        return Some(m.uid());
    }
    if let Ok(m) = std::fs::metadata(&paths.home) {
        return Some(m.uid());
    }
    if let Some(home) = std::env::var_os("HOME")
        && let Ok(m) = std::fs::metadata(home)
    {
        return Some(m.uid());
    }
    None
}

pub(crate) fn is_bundle_owned_by_current_user(bundle_path: &Path, paths: &StandardPaths) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(bundle_meta) = std::fs::metadata(bundle_path) else {
            return !bundle_path.starts_with("/Applications");
        };
        if let Some(uid) = current_uid_hint(paths) {
            return bundle_meta.uid() == uid;
        }
        bundle_meta.uid() != 0
    }
    #[cfg(not(unix))]
    {
        let _ = (bundle_path, paths);
        true
    }
}

pub(crate) fn build_bundle_plan(
    candidate: &SlimCandidate,
    profile: &PlatformProfile,
    owner_is_current_user: bool,
) -> SlimBundlePlan {
    let execution_plan = build_slim_execution_plan(candidate, profile, owner_is_current_user);

    let lipo_commands = execution_plan
        .lipo_steps
        .iter()
        .map(|(bin_path, program, args)| {
            let output_path = args
                .last()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(format!("{}.arm64", bin_path.display())));
            SlimBinaryPlan {
                binary_path: bin_path.clone(),
                output_path,
                program: program.clone(),
                args: args.clone(),
                command: format_cmd(program, args),
            }
        })
        .collect();

    let clone_backup_command = format_cmd(
        &execution_plan.clone_backup_cmd.0,
        &execution_plan.clone_backup_cmd.1,
    );
    let strip_xattr_command = format_cmd(
        &execution_plan.strip_xattr_cmd.0,
        &execution_plan.strip_xattr_cmd.1,
    );
    let codesign_program = execution_plan.verify_cmd.0.clone();
    let codesign_args = execution_plan.verify_cmd.1.clone();
    let codesign_command = format_cmd(&codesign_program, &codesign_args);
    let verification_description = slim_verification_description(&candidate.bundle_path);

    SlimBundlePlan {
        app_name: candidate.app_name.clone(),
        bundle_path: candidate.bundle_path.clone(),
        backup_path: execution_plan.backup_path.clone(),
        reclaimable_bytes: candidate.reclaimable_bytes,
        requires_elevation: execution_plan.requires_elevation,
        clone_backup_command,
        strip_xattr_command,
        lipo_commands,
        codesign_program,
        codesign_args,
        codesign_command,
        verification_description,
        execution_plan,
    }
}

/// Runs `broomie slim` with explicit confirmation, password, and elevation runner policies.
pub async fn run_slim_with_policies(
    args: SlimArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    runner: &Arc<dyn ElevationRunner>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    run_slim_with_owner_override(
        args,
        json,
        backend,
        confirm,
        password_policy,
        runner,
        None,
        out,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_slim_with_owner_override(
    args: SlimArgs,
    json: bool,
    backend: &Arc<dyn CoreBackend>,
    confirm: &ConfirmPolicy,
    password_policy: &PasswordPolicy,
    runner: &Arc<dyn ElevationRunner>,
    owner_is_current_user_override: Option<bool>,
    out: &mut dyn Write,
) -> miette::Result<()> {
    if args.password_stdin && !args.yes && args.apply && !args.dry_run {
        return Err(
            CliExitError::usage("usage_error", cli_tr("cli.common.pass_stdin_requires_y")).into(),
        );
    }

    let profile = backend.profile();
    let paths = backend.paths();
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
            message: Some(cli_tr_fmt(
                "cli.slim.unsupported_msg",
                &[("os", os_kind_short(&profile.os)), ("arch", &profile.arch)],
            )),
        };
        if json {
            return write_json(out, &output);
        }
        return write_slim_human(out, &output);
    }

    let resolved_path = args.path.map(resolve_cwd_path).transpose()?;

    let (display_roots, scan_roots, single_bundle_filter): (
        Vec<PathBuf>,
        Vec<PathBuf>,
        Option<PathBuf>,
    ) = match resolved_path {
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
                paths.home.join("Applications"),
            ];
            (roots.clone(), roots, None)
        }
    };

    let scan_profile = if supported {
        profile.clone()
    } else {
        synthetic_arm64_inspection_profile()
    };
    let scan_profile_bg = scan_profile.clone();

    let mut candidates = tokio::task::spawn_blocking(move || {
        let mut found = scan_universal_apps(&scan_roots, &scan_profile_bg);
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
        actionable
            .iter()
            .map(|c| {
                let owner_is_current_user = owner_is_current_user_override
                    .unwrap_or_else(|| is_bundle_owned_by_current_user(&c.bundle_path, &paths));
                build_bundle_plan(c, &scan_profile, owner_is_current_user)
            })
            .collect()
    } else {
        Vec::new()
    };

    if !args.apply || args.dry_run {
        let message = if !supported {
            Some(cli_tr("cli.slim.readonly_msg").to_string())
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
        if json {
            return write_json(out, &output);
        }
        return write_slim_human(out, &output);
    }

    if !supported {
        return Err(miette!("{}", cli_tr("cli.slim.requires_arm64")));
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
            message: Some(cli_tr("cli.slim.no_actionable").to_string()),
        };
        if json {
            return write_json(out, &output);
        }
        return write_slim_human(out, &output);
    }

    let elevated_bundles = plans.iter().filter(|p| p.requires_elevation).count();

    if !args.yes {
        let elev_note = if elevated_bundles > 0 {
            cli_tr_plural_fmt("cli.slim.elev_note", elevated_bundles, &[])
        } else {
            String::new()
        };
        let prompt = cli_tr_plural_fmt(
            "cli.slim.confirm_prompt",
            actionable.len(),
            &[
                ("bytes", &format_bytes(total_reclaimable_bytes)),
                ("elev", &elev_note),
            ],
        );
        if !confirm.confirm_action(&prompt, cli_tr("cli.slim.confirm_action"))? {
            return Err(CliExitError::cancelled(cli_tr("cli.slim.aborted")).into());
        }
    }

    let shared_credential: Option<ElevationCredential> = if elevated_bundles > 0 {
        Some(
            acquire_slim_credential(
                backend,
                &profile,
                password_policy,
                runner,
                args.password_stdin,
                elevated_bundles,
            )
            .await?,
        )
    } else {
        None
    };

    let plans_for_exec = plans.clone();
    let runner_bg = Arc::clone(runner);
    let results = tokio::task::spawn_blocking(move || {
        let mut out_results = Vec::with_capacity(plans_for_exec.len());
        for plan in &plans_for_exec {
            out_results.push(execute_bundle_slim(
                plan,
                runner_bg.as_ref(),
                shared_credential.as_ref(),
            ));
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
        plans,
        results,
        message: None,
    };

    if json {
        write_json(out, &output)?;
    } else {
        write_slim_human(out, &output)?;
    }

    if !output.results.is_empty() && output.results.iter().all(|r| r.error.is_some()) {
        return Err(miette!(
            "{}",
            cli_tr_plural_fmt("cli.slim.failed_all", output.results.len(), &[])
        ));
    }

    Ok(())
}

async fn validate_slim_password(
    runner: &Arc<dyn ElevationRunner>,
    pwd: &ElevationPassword,
) -> miette::Result<ElevationExecOutcome> {
    let runner_bg = Arc::clone(runner);
    let pwd_bg = pwd.clone();
    tokio::task::spawn_blocking(move || {
        runner_bg.validate_password(&pwd_bg, ELEVATION_VALIDATE_TIMEOUT, &|| false)
    })
    .await
    .into_diagnostic()
}

async fn acquire_slim_credential(
    backend: &Arc<dyn CoreBackend>,
    profile: &PlatformProfile,
    password_policy: &PasswordPolicy,
    runner: &Arc<dyn ElevationRunner>,
    password_stdin_flag: bool,
    elevated_bundles: usize,
) -> miette::Result<ElevationCredential> {
    let runner_pwless = if profile.supports_password_elevation() && !password_stdin_flag {
        let runner_probe = Arc::clone(runner);
        tokio::task::spawn_blocking(move || runner_probe.has_cached_or_nopasswd_sudo())
            .await
            .into_diagnostic()?
            || backend.has_passwordless_elevation()
    } else {
        false
    };

    let native_notice = cli_tr_plural_fmt("cli.slim.native_notice", elevated_bundles, &[]);
    let interactive_prompt = cli_tr_plural_fmt("cli.slim.sudo_prompt", elevated_bundles, &[]);
    let outcome = execute_with_elevation_retries(
        ElevationRetryConfig {
            profile,
            password_policy,
            password_stdin: password_stdin_flag,
            passwordless_available: runner_pwless,
            native_notice: Some(&native_notice),
            interactive_prompt: &interactive_prompt,
        },
        |credential| {
            let runner = Arc::clone(runner);
            async move {
                match credential {
                    ElevationCredential::NativePrompt => {
                        Ok(ElevationAttempt::Done(ElevationCredential::NativePrompt))
                    }
                    ElevationCredential::Password(pwd) => {
                        match validate_slim_password(&runner, &pwd).await? {
                            ElevationExecOutcome::Succeeded => {
                                Ok(ElevationAttempt::Done(ElevationCredential::Password(pwd)))
                            }
                            ElevationExecOutcome::AuthFailed(msg) => {
                                Ok(ElevationAttempt::AuthFailed(msg))
                            }
                            ElevationExecOutcome::Failed(msg) => {
                                Ok(ElevationAttempt::Failed(miette!(
                                    "{}",
                                    cli_tr_fmt(
                                        "cli.mod.elevation_auth_failed",
                                        &[("reason", &msg)],
                                    )
                                )))
                            }
                        }
                    }
                }
            }
        },
    )
    .await?;

    match outcome {
        ElevationRetryOutcome::Completed(cred) => Ok(cred),
        ElevationRetryOutcome::NonInteractive => Err(CliExitError::usage(
            "usage_error",
            cli_tr_plural_fmt("cli.slim.requires_admin", elevated_bundles, &[]),
        )
        .into()),
    }
}

fn run_step_command(program: &str, args: &[String], step_label: &str) -> Result<(), String> {
    let os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    match run_command_bounded_os(
        program,
        &os_args,
        &[],
        SLIM_STEP_TIMEOUT,
        SLIM_STEP_MAX_BYTES,
    ) {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if stderr.is_empty() {
                Err(cli_tr_fmt(
                    "cli.slim.step_exit_err",
                    &[("step", step_label), ("status", &out.status.to_string())],
                ))
            } else {
                Err(stderr)
            }
        }
        Err(BoundedCommandError::TimedOut) => Err(cli_tr_fmt(
            "cli.slim.step_exec_err",
            &[
                ("step", step_label),
                (
                    "error",
                    &format!("timed out after {}s", SLIM_STEP_TIMEOUT.as_secs()),
                ),
            ],
        )),
        Err(err) => Err(cli_tr_fmt(
            "cli.slim.step_exec_err",
            &[("step", step_label), ("error", &err.to_string())],
        )),
    }
}

pub(crate) fn slim_bundle_result_from_outcome(
    plan: &SlimBundlePlan,
    outcome: SlimExecutionOutcome,
) -> SlimBundleResult {
    let codesign_verified = outcome.error.is_none();
    let status = if codesign_verified {
        "Slimmed".to_string()
    } else if outcome.rolled_back {
        "RolledBack".to_string()
    } else {
        "Failed".to_string()
    };
    SlimBundleResult {
        app_name: plan.app_name.clone(),
        bundle_path: outcome.bundle_path,
        backup_path: outcome.backup_path,
        requires_elevation: plan.requires_elevation,
        reclaimable_bytes: plan.reclaimable_bytes,
        binaries_slimmed: outcome.binaries_slimmed,
        codesign_verified,
        rolled_back: outcome.rolled_back,
        backup_trashed: outcome.backup_trashed,
        status,
        error: outcome.error,
    }
}

fn failed_result(
    plan: &SlimBundlePlan,
    binaries_slimmed: usize,
    error: String,
) -> SlimBundleResult {
    SlimBundleResult {
        app_name: plan.app_name.clone(),
        bundle_path: plan.bundle_path.clone(),
        backup_path: plan.backup_path.clone(),
        requires_elevation: plan.requires_elevation,
        reclaimable_bytes: plan.reclaimable_bytes,
        binaries_slimmed,
        codesign_verified: false,
        rolled_back: false,
        backup_trashed: false,
        status: "Failed".to_string(),
        error: Some(error),
    }
}

fn execute_bundle_slim(
    plan: &SlimBundlePlan,
    runner: &dyn ElevationRunner,
    credential: Option<&ElevationCredential>,
) -> SlimBundleResult {
    if plan.requires_elevation {
        return execute_elevated_bundle_slim(plan, runner, credential);
    }

    let outcome = execute_bundle_slim_with_runner(&plan.execution_plan, |program, args| {
        run_step_command(program, args, program)
    });
    slim_bundle_result_from_outcome(plan, outcome)
}

fn execute_elevated_bundle_slim(
    plan: &SlimBundlePlan,
    runner: &dyn ElevationRunner,
    credential: Option<&ElevationCredential>,
) -> SlimBundleResult {
    let Some(ref elev_plan) = plan.execution_plan.elevation_plan else {
        return failed_result(plan, 0, cli_tr("cli.slim.no_elev_plan").to_string());
    };
    let cred = credential.unwrap_or(&ElevationCredential::NativePrompt);
    match runner.execute(elev_plan, cred, ELEVATION_TIMEOUT, &|| false) {
        ElevationExecOutcome::Succeeded => SlimBundleResult {
            app_name: plan.app_name.clone(),
            bundle_path: plan.bundle_path.clone(),
            backup_path: plan.backup_path.clone(),
            requires_elevation: true,
            reclaimable_bytes: plan.reclaimable_bytes,
            binaries_slimmed: plan.lipo_commands.len(),
            codesign_verified: true,
            rolled_back: false,
            backup_trashed: false,
            status: "Slimmed".to_string(),
            error: None,
        },
        ElevationExecOutcome::AuthFailed(msg) => failed_result(
            plan,
            0,
            cli_tr_fmt("cli.mod.elevation_auth_failed", &[("reason", &msg)]),
        ),
        ElevationExecOutcome::Failed(msg) => failed_result(plan, 0, msg),
    }
}

fn slim_status_human_label(status: &str) -> &str {
    match status {
        "Slimmed" => cli_tr("cli.slim.res_slimmed"),
        "RolledBack" => cli_tr("cli.slim.res_rolled_back"),
        "Failed" => cli_tr("cli.slim.res_failed"),
        other => other,
    }
}

pub(crate) fn write_slim_human(out: &mut dyn Write, output: &SlimOutput) -> miette::Result<()> {
    writeln!(
        out,
        "{}",
        cli_tr_fmt(
            "cli.slim.header",
            &[
                ("supported", &output.supported.to_string()),
                ("dry", &output.dry_run.to_string()),
                ("candidates", &format_number(output.candidates.len())),
                ("reclaimable", &format_bytes(output.total_reclaimable_bytes)),
            ],
        )
    )
    .into_diagnostic()?;

    if let Some(ref msg) = output.message {
        writeln!(
            out,
            "{}",
            cli_tr_fmt("cli.slim.note_line", &[("note", msg)])
        )
        .into_diagnostic()?;
    }

    if output.candidates.is_empty() {
        if output.supported {
            writeln!(out, "{}", cli_tr("cli.slim.empty")).into_diagnostic()?;
        }
        return Ok(());
    }

    writeln!(out).into_diagnostic()?;
    writeln!(
        out,
        "{} {:>10}  {:>4}  {}  {}",
        pad_display(cli_tr("cli.slim.col_app"), 24),
        cli_tr("cli.slim.col_reclaim"),
        cli_tr("cli.slim.col_bins"),
        pad_display(cli_tr("cli.slim.col_status"), 10),
        cli_tr("cli.slim.col_bundle"),
    )
    .into_diagnostic()?;
    for c in &output.candidates {
        let status = if c.skipped_reason.is_some() {
            cli_tr("cli.slim.status_skipped")
        } else {
            cli_tr("cli.slim.status_actionable")
        };
        writeln!(
            out,
            "{} {:>10}  {:>4}  {}  {}",
            pad_display(&c.app_name, 24),
            format_bytes(c.reclaimable_bytes),
            c.binary_paths.len(),
            pad_display(status, 10),
            c.bundle_path.display()
        )
        .into_diagnostic()?;
        if let Some(ref reason) = c.skipped_reason {
            writeln!(
                out,
                "{}",
                cli_tr_fmt("cli.slim.skip_reason", &[("reason", reason)])
            )
            .into_diagnostic()?;
        }
    }

    if !output.plans.is_empty() {
        writeln!(out).into_diagnostic()?;
        let heading = if output.dry_run {
            cli_tr("cli.slim.planned_heading")
        } else {
            cli_tr("cli.slim.pipeline_heading")
        };
        writeln!(out, "{heading}").into_diagnostic()?;
        for plan in &output.plans {
            let elev_tag = if plan.requires_elevation {
                cli_tr("cli.optimize.admin_tag")
            } else {
                ""
            };
            writeln!(
                out,
                "* {} ({}){}",
                plan.app_name,
                plan.bundle_path.display(),
                elev_tag
            )
            .into_diagnostic()?;
            writeln!(out, "    backup:  {}", plan.clone_backup_command).into_diagnostic()?;
            writeln!(out, "    xattr:   {}", plan.strip_xattr_command).into_diagnostic()?;
            for cmd in &plan.lipo_commands {
                writeln!(out, "    lipo:    {}", cmd.command).into_diagnostic()?;
            }
            writeln!(out, "    verify:  {}", plan.codesign_command).into_diagnostic()?;
            if let Some(ref elev) = plan.execution_plan.elevation_plan {
                writeln!(out, "    elevate: {}", elev.display_command()).into_diagnostic()?;
            }
            writeln!(out, "    note:    {}", plan.verification_description).into_diagnostic()?;
        }
    }

    if !output.results.is_empty() {
        writeln!(out).into_diagnostic()?;
        writeln!(out, "{}", cli_tr("cli.slim.results_heading")).into_diagnostic()?;
        for res in &output.results {
            let err_suffix = res
                .error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            let bins_str = cli_tr_plural_fmt("cli.unit.binaries", res.binaries_slimmed, &[]);
            writeln!(
                out,
                "{}",
                cli_tr_fmt(
                    "cli.slim.result_line",
                    &[
                        ("status", slim_status_human_label(&res.status)),
                        ("app", &res.app_name),
                        ("bins", &bins_str),
                        ("verified", &res.codesign_verified.to_string()),
                        ("rb", &res.rolled_back.to_string()),
                        ("trashed", &res.backup_trashed.to_string()),
                        ("backup", &res.backup_path.display().to_string()),
                        ("bundle", &res.bundle_path.display().to_string()),
                        ("err", &err_suffix),
                    ],
                )
            )
            .into_diagnostic()?;
        }
    }

    Ok(())
}
