use super::*;

impl RealCoreBackend {
    pub(in crate::engine) async fn cmd_scan_optimizations(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || {
            let ctx = OptimizeContext {
                profile: &profile,
                paths: &paths,
            };
            OptimizationRegistry::with_builtins().scan(&ctx)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("optimization scan join error: {e}")))?;
        Self::emit(&events, CoreEvent::OptimizationsReady(report)).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_apply_optimization(
        &self,
        recommendation: OptimizationRecommendation,
        dry_run: bool,
        credential: ElevationCredential,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if matches!(recommendation.action, OptimizationAction::Advisory { .. }) {
            let result = OptimizationApplyResult {
                id: recommendation.id,
                title: recommendation.title,
                outcome: OptimizationOutcome::Attention,
                detail: "Advisory optimization requires manual steps; not executed automatically."
                    .to_string(),
                dry_run,
            };
            Self::emit(&events, CoreEvent::OptimizationApplied(result)).await;
            return Ok(());
        }

        let profile = self.profile.clone();
        let storage = self.storage.clone();
        let elevation_runner = self.elevation_runner.clone();
        let inspector = self.inspector.clone();
        let guard = self.guard.clone();
        let pre_mutation_guard = self.pre_mutation_guard();
        let cancel_bg = cancel.clone();

        let res = tokio::task::spawn_blocking(
            move || -> Result<OptimizationApplyResult, BroomieError> {
                execute_optimization_command_impl_with_pre_mutation(
                    &recommendation,
                    dry_run,
                    &credential,
                    Some(&profile),
                    profile.privilege,
                    elevation_runner.as_ref(),
                    inspector.as_ref(),
                    &guard,
                    Some(&pre_mutation_guard),
                    storage.as_deref(),
                    &cancel_bg,
                    None,
                    None,
                )
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("apply optimization join error: {e}")))?;

        match res {
            Ok(result) => {
                Self::emit(&events, CoreEvent::OptimizationApplied(result)).await;
                Ok(())
            }
            Err(BroomieError::ElevationAuthFailed(msg)) => {
                Self::emit(&events, CoreEvent::ElevationAuthFailed(msg.clone())).await;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            Err(err) => Err(err),
        }
    }
}

pub(in crate::engine) fn optimization_risk_str(risk: OptimizationRisk) -> &'static str {
    match risk {
        OptimizationRisk::Safe => "Safe",
        OptimizationRisk::Moderate => "Moderate",
        OptimizationRisk::Caution => "Caution",
    }
}

pub(in crate::engine) fn format_optimization_command(program: &str, args: &[String]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

pub(super) fn record_real_optimization_audit(
    storage: Option<&StorageDb>,
    rule_id: &str,
    command_display: &str,
    risk: OptimizationRisk,
    outcome: &str,
    error_msg: Option<String>,
) -> Result<(), BroomieError> {
    record_real_optimization_audit_with_snapshot(
        storage,
        rule_id,
        command_display,
        risk,
        outcome,
        error_msg,
        None,
    )
}

pub(super) fn record_real_optimization_audit_with_snapshot(
    storage: Option<&StorageDb>,
    rule_id: &str,
    command_display: &str,
    risk: OptimizationRisk,
    outcome: &str,
    error_msg: Option<String>,
    snapshot_ref_json: Option<&str>,
) -> Result<(), BroomieError> {
    let Some(db) = storage else {
        return Ok(());
    };
    let record = AuditRecord {
        id: None,
        session_id: format!("opt-{}", Utc::now().timestamp_millis()),
        timestamp: Utc::now(),
        cleaner_id: rule_id.to_string(),
        path: command_display.to_string(),
        size_bytes: 0,
        deletion_mode: "Optimize".to_string(),
        risk_level: optimization_risk_str(risk).to_string(),
        outcome: outcome.to_string(),
        error_msg,
    };
    db.record_audit_with_snapshot(&record, snapshot_ref_json)?;
    Ok(())
}

pub(crate) const OPT_LONG_TIMEOUT: Duration = Duration::from_secs(1800);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BtrfsManagedRule {
    MetadataBalance,
    HealthBalance,
    ResizeMax,
}

fn rule_id_matches(id: &str, base: &str) -> bool {
    id.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
}

fn classify_btrfs_managed_rule(id: &str) -> Option<BtrfsManagedRule> {
    if rule_id_matches(id, "opt.storage.btrfs_metadata_balance") {
        Some(BtrfsManagedRule::MetadataBalance)
    } else if rule_id_matches(id, "opt.storage.btrfs_health") {
        Some(BtrfsManagedRule::HealthBalance)
    } else if rule_id_matches(id, "opt.storage.btrfs_resize_max") {
        Some(BtrfsManagedRule::ResizeMax)
    } else {
        None
    }
}

fn is_safe_mount_arg(raw: &str) -> bool {
    if raw.is_empty() || raw.contains(['\0', '\n', '\r', '\\']) || !raw.starts_with('/') {
        return false;
    }
    // Validate POSIX mount points explicitly so Linux Btrfs paths like `/` and `/home` behave
    // identically across cross-platform unit tests (where Windows `Path::is_absolute` rejects `/`).
    !raw.split('/').any(|seg| seg == "." || seg == "..")
}

fn live_writable_btrfs_mounts() -> Vec<PathBuf> {
    collect_writable_btrfs_uuid_mounts()
        .into_iter()
        .flat_map(|um| um.mount_points)
        .collect()
}

pub(super) fn build_elevation_plan_with_tool(
    tool: ElevationTool,
    supports_password_stdin: bool,
    target_program: &str,
    target_args: &[&str],
    description: impl Into<String>,
) -> Option<ElevationPlan> {
    let elevation_tools = match tool {
        ElevationTool::Pkexec => {
            if supports_password_stdin {
                vec![ElevationTool::Pkexec, ElevationTool::Sudo]
            } else {
                vec![ElevationTool::Pkexec]
            }
        }
        ElevationTool::Sudo => vec![ElevationTool::Sudo],
        ElevationTool::Osascript => {
            if supports_password_stdin {
                vec![ElevationTool::Osascript, ElevationTool::Sudo]
            } else {
                vec![ElevationTool::Osascript]
            }
        }
        ElevationTool::WindowsUac => vec![ElevationTool::WindowsUac],
    };
    let os = match tool {
        ElevationTool::Pkexec | ElevationTool::Sudo => {
            OsKind::Linux(broomie_platform::LinuxDistro::Other("linux".to_string()))
        }
        ElevationTool::Osascript => OsKind::MacOs {
            version: "15.0".to_string(),
        },
        ElevationTool::WindowsUac => OsKind::Windows {
            build: "26100".to_string(),
        },
    };
    let synthetic_profile = PlatformProfile {
        os,
        arch: String::new(),
        hostname: String::new(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools,
    };
    ElevationPlan::for_command(&synthetic_profile, target_program, target_args, description)
}

pub(super) fn build_subcommand_elevation_plan(
    base_plan: &ElevationPlan,
    target_program: &str,
    target_args: &[&str],
    description: impl Into<String>,
) -> Option<ElevationPlan> {
    build_elevation_plan_with_tool(
        base_plan.tool,
        base_plan.supports_password_stdin,
        target_program,
        target_args,
        description,
    )
}

const MACOS_LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptimizationRuleFamily {
    Standard,
    BtrfsManaged(BtrfsManagedRule),
    BtrfsDiscard,
    MacosSqliteVacuum,
}

#[derive(Debug, Clone)]
pub(super) struct ValidatedOptimizationSpec {
    family: OptimizationRuleFamily,
    program: String,
    args: Vec<String>,
    allows_elevation: bool,
    requires_elevation_when_user: bool,
    description: String,
}

pub(super) fn verify_btrfs_command_shape(
    rule_id: &str,
    program: &str,
    args: &[String],
    requires_elevation: Option<&ElevationPlan>,
) -> Result<PathBuf, String> {
    let Some(kind) = classify_btrfs_managed_rule(rule_id) else {
        return Err(format!("Unsupported Btrfs rule id `{rule_id}`."));
    };

    if program != "btrfs" {
        return Err(format!(
            "Safety guard rejected non-`btrfs` program `{program}` for rule `{rule_id}`."
        ));
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let mp_str = match (kind, arg_refs.as_slice()) {
        (BtrfsManagedRule::MetadataBalance, ["balance", "start", "-musage=50", mp]) => *mp,
        (BtrfsManagedRule::HealthBalance, ["balance", "start", "-dusage=50", "-musage=50", mp]) => {
            *mp
        }
        (BtrfsManagedRule::ResizeMax, ["filesystem", "resize", "max", mp]) => *mp,
        _ => {
            let hint = match kind {
                BtrfsManagedRule::MetadataBalance => "btrfs balance start -musage=50 <mount>",
                BtrfsManagedRule::HealthBalance => {
                    "btrfs balance start -dusage=50 -musage=50 <mount>"
                }
                BtrfsManagedRule::ResizeMax => "btrfs filesystem resize max <mount>",
            };
            return Err(format!(
                "Safety guard rejected non-allowlisted Btrfs command `{program} {}`; strictly `{hint}` is permitted.",
                args.join(" ")
            ));
        }
    };

    if !is_safe_mount_arg(mp_str) {
        return Err(format!(
            "Safety guard rejected unsafe Btrfs mount argument `{mp_str}`."
        ));
    }
    if let Some((_, suffix)) = rule_id.split_once(':') {
        if mp_str != suffix {
            return Err(format!(
                "Safety guard rejected Btrfs mount `{mp_str}` not matching rule suffix `{suffix}`."
            ));
        }
    } else if mp_str != "/" {
        return Err(format!(
            "Safety guard rejected non-root Btrfs mount `{mp_str}` for unsuffixed rule `{rule_id}`."
        ));
    }

    if let Some(plan) = requires_elevation {
        let Some((target_prog, target_args)) = plan.target_command() else {
            return Err("Elevation plan missing target command for Btrfs operation".to_string());
        };
        if target_prog != program || target_args != args {
            return Err(format!(
                "Safety guard rejected mismatched elevated Btrfs command `{target_prog} {}`; expected `{program} {}`.",
                target_args.join(" "),
                args.join(" "),
            ));
        }
    }

    Ok(PathBuf::from(mp_str))
}

fn is_allowed_macos_sqlite_vacuum_target(rule_id: &str, db_path: &Path, home: &Path) -> bool {
    let raw = db_path.to_string_lossy();
    if raw.is_empty()
        || raw.contains(['\0', '\n', '\r'])
        || db_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    let Ok(rel) = db_path.strip_prefix(home) else {
        return false;
    };
    let comps: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if comps.len() != rel.components().count() {
        return false;
    }
    let suffix = rule_id.split_once(':').map(|(_, s)| s);
    match comps.as_slice() {
        [lib, dir, file] if lib == "Library" && dir == "Safari" && file == "History.db" => {
            matches!(suffix, None | Some("safari_history"))
        }
        [lib, dir, file] if lib == "Library" && dir == "Messages" && file == "chat.db" => {
            matches!(suffix, None | Some("messages_database"))
        }
        [lib, mail, ver, mail_data, file]
            if lib == "Library"
                && mail == "Mail"
                && ver.starts_with('V')
                && mail_data == "MailData"
                && file == "Envelope Index" =>
        {
            let ver_slug: String = ver
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            let expected = format!("apple_mail_envelope_index_{ver_slug}");
            suffix.is_none() || suffix == Some(expected.as_str())
        }
        _ => false,
    }
}

pub(super) fn verify_elevation_plan_matches_spec(
    rule_id: &str,
    plan: &ElevationPlan,
    expected_program: &str,
    expected_args: &[String],
) -> Result<(), String> {
    let Some((target_prog, target_args)) = plan.target_command() else {
        return Err(format!(
            "Safety guard rejected elevation plan missing target command for rule `{rule_id}`."
        ));
    };
    if target_prog != expected_program || target_args != expected_args {
        return Err(format!(
            "Safety guard rejected mismatched elevation plan target `{target_prog} {}` for rule `{rule_id}`; expected `{expected_program} {}`.",
            target_args.join(" "),
            expected_args.join(" "),
        ));
    }
    if matches!(plan.tool, ElevationTool::Sudo | ElevationTool::Pkexec)
        && (plan.args.first().map(String::as_str) != Some(expected_program)
            || plan.args.get(1..) != Some(expected_args))
    {
        return Err(format!(
            "Safety guard rejected mismatched outer elevation arguments for rule `{rule_id}`."
        ));
    }
    Ok(())
}

pub(super) fn validate_optimization_command_registry(
    recommendation: &OptimizationRecommendation,
    guard: &SafetyGuard,
    privilege: PrivilegeLevel,
    profile_opt: Option<&PlatformProfile>,
) -> Result<ValidatedOptimizationSpec, String> {
    let OptimizationAction::Command {
        program,
        args,
        requires_elevation,
    } = &recommendation.action
    else {
        return Err("Optimization recommendation is not an actionable Command".to_string());
    };

    if program.is_empty() || program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err("invalid optimization command or NUL byte in argument".to_string());
    }

    let id = recommendation.id.as_str();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    let spec = if let Some(btrfs_kind) = classify_btrfs_managed_rule(id) {
        let mp = verify_btrfs_command_shape(id, program, args, requires_elevation.as_ref())?;
        let mp_display = mp.display();
        let description = match btrfs_kind {
            BtrfsManagedRule::MetadataBalance => {
                format!("Run safe light Btrfs metadata balance (-musage=50) on {mp_display}")
            }
            BtrfsManagedRule::HealthBalance => {
                format!("Balance fragmented Btrfs filesystem on {mp_display}")
            }
            BtrfsManagedRule::ResizeMax => {
                format!("Expand Btrfs filesystem on {mp_display} to fill backing device")
            }
        };
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::BtrfsManaged(btrfs_kind),
            program: program.clone(),
            args: args.clone(),
            allows_elevation: true,
            requires_elevation_when_user: true,
            description,
        }
    } else if rule_id_matches(id, "opt.storage.btrfs_discard") {
        let Some(mp) = (match arg_refs.as_slice() {
            ["-o", "remount,discard=async", mp] if program == "mount" => Some(*mp),
            _ => None,
        }) else {
            return Err(format!(
                "Safety guard rejected invalid command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        };
        if !is_safe_mount_arg(mp) {
            return Err(format!(
                "Safety guard rejected invalid command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        if let Some((_, suffix)) = id.split_once(':')
            && mp != suffix
        {
            return Err(format!(
                "Safety guard rejected Btrfs discard mount `{mp}` not matching rule suffix `{suffix}`."
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::BtrfsDiscard,
            program: "mount".to_string(),
            args: vec![
                "-o".to_string(),
                "remount,discard=async".to_string(),
                mp.to_string(),
            ],
            allows_elevation: true,
            requires_elevation_when_user: true,
            description: format!("Remount {mp} with Btrfs discard=async"),
        }
    } else if rule_id_matches(id, "opt.macos.sqlite_vacuum") {
        if program != "sqlite3" || arg_refs.len() != 2 || arg_refs[1] != "VACUUM;" {
            return Err(format!(
                "Safety guard rejected invalid SQLite vacuum command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        let db_path = Path::new(arg_refs[0]);
        if !is_allowed_macos_sqlite_vacuum_target(id, db_path, &guard.paths().home) {
            return Err(format!(
                "Safety guard rejected non-allowlisted SQLite database `{}` for rule `{id}`.",
                db_path.display()
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::MacosSqliteVacuum,
            program: "sqlite3".to_string(),
            args: vec![arg_refs[0].to_string(), "VACUUM;".to_string()],
            allows_elevation: false,
            requires_elevation_when_user: false,
            description: format!("Compact SQLite database {}", db_path.display()),
        }
    } else if let Some(vm_name) = id.strip_prefix("opt.storage.colima_fstrim.") {
        if !is_valid_vm_instance_name(vm_name)
            || program != "colima"
            || arg_refs.as_slice() != ["ssh", "--profile", vm_name, "--", "sudo", "fstrim", "-av"]
        {
            return Err(format!(
                "Safety guard rejected invalid Colima fstrim command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::Standard,
            program: "colima".to_string(),
            args: args.clone(),
            allows_elevation: false,
            requires_elevation_when_user: false,
            description: format!("Run fstrim inside Colima profile {vm_name}"),
        }
    } else if let Some(vm_name) = id.strip_prefix("opt.storage.lima_fstrim.") {
        if !is_valid_vm_instance_name(vm_name)
            || program != "limactl"
            || arg_refs.as_slice() != ["shell", vm_name, "--", "sudo", "fstrim", "-av"]
        {
            return Err(format!(
                "Safety guard rejected invalid Lima fstrim command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }
        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::Standard,
            program: "limactl".to_string(),
            args: args.clone(),
            allows_elevation: false,
            requires_elevation_when_user: false,
            description: format!("Run fstrim inside Lima instance {vm_name}"),
        }
    } else {
        let (exp_prog, exp_args, allows_elev, req_elev_user, desc): (
            &str,
            &[&str],
            bool,
            bool,
            &str,
        ) = match id {
            "opt.storage.fstrim_timer" => (
                "systemctl",
                &["enable", "--now", "fstrim.timer"],
                true,
                true,
                "Enable and start weekly fstrim.timer",
            ),
            "opt.storage.fstrim_now" => (
                "fstrim",
                &["-av"],
                true,
                true,
                "Run fstrim -av to reclaim unused storage blocks",
            ),
            "opt.system.journald_cap" => (
                "journalctl",
                &["--vacuum-size=500M"],
                true,
                true,
                "Vacuum systemd journal logs to 500 MiB",
            ),
            "opt.system.paccache_keep1" => (
                "paccache",
                &["-rk1"],
                true,
                true,
                "Clean pacman package cache keeping 1 version (-rk1)",
            ),
            "opt.system.paccache_uninstalled" => (
                "paccache",
                &["-ruk0"],
                true,
                true,
                "Remove uninstalled packages from pacman cache (-ruk0)",
            ),
            "opt.system.apt_cache_clean" => (
                "apt-get",
                &["clean"],
                true,
                true,
                "Clean APT package archive cache (apt-get clean)",
            ),
            "opt.system.dnf_cache_clean" => (
                "dnf",
                &["clean", "all"],
                true,
                true,
                "Clean DNF package and metadata cache (dnf clean all)",
            ),
            "opt.system.flatpak_unused_cleanup" => (
                "flatpak",
                &["uninstall", "--unused", "-y"],
                false,
                false,
                "Remove unused Flatpak runtimes and extensions (flatpak uninstall --unused -y)",
            ),
            "opt.linux.dns_flush" => (
                "resolvectl",
                &["flush-caches"],
                false,
                false,
                "Flush systemd-resolved DNS cache",
            ),
            "opt.macos.dsstore_network" => (
                "defaults",
                &[
                    "write",
                    "com.apple.desktopservices",
                    "DSDontWriteNetworkStores",
                    "-bool",
                    "true",
                ],
                false,
                false,
                "Disable .DS_Store files on network volumes",
            ),
            "opt.macos.quicklook_cache" => (
                "qlmanage",
                &["-r", "cache"],
                false,
                false,
                "Reset macOS QuickLook cache",
            ),
            "macos.launchservices_rebuild" => (
                MACOS_LSREGISTER_PATH,
                &["-gc", "-r", "-all", "local,system,user"],
                false,
                false,
                "Rebuild macOS LaunchServices database",
            ),
            "macos.quicklook_reset" => (
                "sh",
                &["-c", "qlmanage -r && qlmanage -r cache"],
                false,
                false,
                "Reset macOS QuickLook server and cache",
            ),
            "macos.font_cache_reset" => (
                "atsutil",
                &["databases", "-removeUser"],
                false,
                false,
                "Reset macOS user font cache",
            ),
            "opt.macos.dns_flush" => (
                "sh",
                &[
                    "-c",
                    "dscacheutil -flushcache && killall -HUP mDNSResponder",
                ],
                true,
                true,
                "Flush macOS DNS cache and signal mDNSResponder",
            ),
            "opt.windows.trim_disabled" => (
                "fsutil",
                &["behavior", "set", "DisableDeleteNotify", "0"],
                true,
                true,
                "Enable Windows TRIM (DisableDeleteNotify = 0)",
            ),
            "win.winsxs_cleanup" => (
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                true,
                true,
                "Run DISM StartComponentCleanup to reclaim WinSxS space",
            ),
            "win.delivery_optimization_cache" => (
                "powershell.exe",
                &[
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Delete-DeliveryOptimizationCache -Force",
                ],
                true,
                true,
                "Clear Windows Update Delivery Optimization cache",
            ),
            "opt.windows.dns_flush" => (
                "ipconfig",
                &["/flushdns"],
                false,
                false,
                "Flush Windows DNS resolver cache",
            ),
            _ => {
                return Err(format!(
                    "Safety guard rejected unknown or non-allowlisted optimization rule `{id}`."
                ));
            }
        };

        if program != exp_prog || arg_refs.as_slice() != exp_args {
            return Err(format!(
                "Safety guard rejected non-allowlisted command `{program} {}` for rule `{id}`.",
                args.join(" ")
            ));
        }

        ValidatedOptimizationSpec {
            family: OptimizationRuleFamily::Standard,
            program: exp_prog.to_string(),
            args: exp_args.iter().map(|s| (*s).to_string()).collect(),
            allows_elevation: allows_elev,
            requires_elevation_when_user: req_elev_user,
            description: desc.to_string(),
        }
    };

    match requires_elevation {
        Some(caller_plan) => {
            if !spec.allows_elevation {
                return Err(format!(
                    "Safety guard rejected unexpected privilege elevation plan for unprivileged rule `{id}`."
                ));
            }
            verify_elevation_plan_matches_spec(id, caller_plan, &spec.program, &spec.args)?;
            if let Some(profile) = profile_opt {
                if profile.preferred_elevation().is_none() {
                    return Err(format!(
                        "No supported elevation tool available on host for rule `{id}`."
                    ));
                }
                if !profile.elevation_tools.contains(&caller_plan.tool) {
                    return Err(format!(
                        "Safety guard rejected unsupported elevation tool {:?} for rule `{id}`.",
                        caller_plan.tool
                    ));
                }
            }
        }
        None => {
            if spec.requires_elevation_when_user && privilege == PrivilegeLevel::User {
                return Err(format!(
                    "Safety guard rejected unprivileged execution of elevation-required rule `{id}`."
                ));
            }
        }
    }

    Ok(spec)
}

/// Validates an [`OptimizationRecommendation`] command payload against the server-side registry.
#[allow(dead_code)]
pub(crate) fn validate_server_optimization_recommendation(
    recommendation: &OptimizationRecommendation,
    guard: &SafetyGuard,
    privilege: PrivilegeLevel,
) -> Result<(), String> {
    if matches!(recommendation.action, OptimizationAction::Advisory { .. }) {
        return Ok(());
    }
    validate_optimization_command_registry(recommendation, guard, privilege, None).map(|_| ())
}

/// Validates Btrfs optimization commands (`btrfs_metadata_balance`, `btrfs_health`, and
/// `btrfs_resize_max`, including `:<mount>` suffixes) against strict allowlisted shapes and live
/// writable Btrfs mount points. Never permits unfiltered `btrfs balance start <mp>`, shell wrappers,
/// or path traversal.
pub(crate) fn verify_btrfs_command(
    rule_id: &str,
    program: &str,
    args: &[String],
    requires_elevation: Option<&ElevationPlan>,
    writable_btrfs_mounts: &[PathBuf],
) -> Result<PathBuf, String> {
    let mount_path = verify_btrfs_command_shape(rule_id, program, args, requires_elevation)?;
    if !writable_btrfs_mounts.iter().any(|m| m == &mount_path) {
        return Err(format!(
            "Safety guard rejected `{}`: target is not a live mounted writable Btrfs filesystem.",
            mount_path.display()
        ));
    }

    Ok(mount_path)
}

/// Pure pre-flight collision evaluator for Btrfs operations given
/// `/sys/fs/btrfs/<uuid>/exclusive_operation` and optional parsed `btrfs balance status <mp>` output.
pub(crate) fn verify_btrfs_balance_preflight_from_status(
    mount_point: &Path,
    exclusive_op: Option<&str>,
    balance_status: Option<&BtrfsBalanceStatus>,
) -> Result<(), String> {
    let mp = mount_point.display();
    if let Some(op) = exclusive_op.map(str::trim).filter(|s| !s.is_empty())
        && !op.eq_ignore_ascii_case("none")
    {
        return Err(format!(
            "Skipped Btrfs operation: exclusive operation already active on {mp} ({op})."
        ));
    }
    match balance_status {
        Some(BtrfsBalanceStatus::Running { detail }) => Err(format!(
            "Skipped Btrfs operation: a balance is already running on {mp} ({detail})."
        )),
        Some(BtrfsBalanceStatus::Paused { detail }) => Err(format!(
            "Skipped Btrfs operation: a paused balance exists on {mp} ({detail}); inspect or cancel before retrying."
        )),
        _ => Ok(()),
    }
}

pub(super) enum BtrfsPreflightError {
    Skipped(String),
    Fatal(BroomieError),
}

pub(super) fn validate_elevation_credential(
    recommendation: &OptimizationRecommendation,
    cmd_display: &str,
    credential: &ElevationCredential,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    if let ElevationCredential::Password(pwd) = credential {
        if pwd.expose().contains(['\0', '\n', '\r']) {
            let msg = "password cannot contain NUL or newline characters".to_string();
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                cmd_display,
                recommendation.risk,
                "Failed",
                Some(msg.clone()),
            )?;
            return Err(BroomieError::ElevationAuthFailed(msg));
        }
        if pwd.is_empty() {
            if !elevation_runner.has_cached_or_nopasswd_sudo() {
                // Fail cleanly without invoking `sudo -S -k` so TOCTOU ticket expiry never
                // triggers a failed PAM password attempt (e.g. `pam_faillock`).
                let msg = "sudo passwordless session is not active; password required".to_string();
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                return Err(BroomieError::ElevationAuthFailed(msg));
            }
        } else {
            let is_cancelled = || cancel.is_cancelled();
            match elevation_runner.validate_password(pwd, ELEVATION_VALIDATE_TIMEOUT, &is_cancelled)
            {
                ElevationExecOutcome::Succeeded => {}
                ElevationExecOutcome::AuthFailed(msg) => {
                    record_real_optimization_audit(
                        storage,
                        &recommendation.id,
                        cmd_display,
                        recommendation.risk,
                        "Failed",
                        Some(msg.clone()),
                    )?;
                    return Err(BroomieError::ElevationAuthFailed(msg));
                }
                ElevationExecOutcome::Failed(msg) => {
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    record_real_optimization_audit(
                        storage,
                        &recommendation.id,
                        cmd_display,
                        recommendation.risk,
                        "Failed",
                        Some(msg.clone()),
                    )?;
                    return Err(BroomieError::Other(msg));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_btrfs_balance_preflight_idle_with_probes(
    recommendation: &OptimizationRecommendation,
    mount_point: &Path,
    cmd_display: &str,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    requires_elevation: Option<&ElevationPlan>,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    exclusive_op: Option<String>,
    status_probe: Option<BtrfsBalanceStatus>,
    credential_validated: &mut bool,
) -> Result<(), BtrfsPreflightError> {
    let mp_str = mount_point.to_string_lossy().into_owned();
    let sysfs_confirmed_idle = exclusive_op
        .as_deref()
        .map(str::trim)
        .is_some_and(|op| op.eq_ignore_ascii_case("none"));

    verify_btrfs_balance_preflight_from_status(
        mount_point,
        exclusive_op.as_deref(),
        status_probe.as_ref(),
    )
    .map_err(BtrfsPreflightError::Skipped)?;

    let needs_elevated_status_check = !sysfs_confirmed_idle
        && matches!(
            status_probe,
            None | Some(BtrfsBalanceStatus::PermissionDenied)
        );
    if needs_elevated_status_check
        && privilege == PrivilegeLevel::User
        && matches!(credential, ElevationCredential::Password(_))
        && let Some(base_plan) = requires_elevation
    {
        if !*credential_validated {
            validate_elevation_credential(
                recommendation,
                cmd_display,
                credential,
                elevation_runner,
                storage,
                cancel,
            )
            .map_err(BtrfsPreflightError::Fatal)?;
            *credential_validated = true;
        }
        let Some(status_plan) = build_subcommand_elevation_plan(
            base_plan,
            "btrfs",
            &["balance", "status", &mp_str],
            format!("Pre-flight check `btrfs balance status {mp_str}`"),
        ) else {
            return Err(BtrfsPreflightError::Fatal(BroomieError::Other(
                "could not build elevation plan for `btrfs balance status`".to_string(),
            )));
        };
        let is_cancelled = || cancel.is_cancelled();
        match elevation_runner.execute(
            &status_plan,
            credential,
            ELEVATION_VALIDATE_TIMEOUT,
            &is_cancelled,
        ) {
            ElevationExecOutcome::Succeeded => {}
            ElevationExecOutcome::AuthFailed(msg) => {
                if let Err(err) = record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                ) {
                    return Err(BtrfsPreflightError::Fatal(err));
                }
                return Err(BtrfsPreflightError::Fatal(
                    BroomieError::ElevationAuthFailed(msg),
                ));
            }
            ElevationExecOutcome::Failed(msg) => {
                if cancel.is_cancelled() {
                    return Err(BtrfsPreflightError::Fatal(BroomieError::Cancelled));
                }
                return Err(BtrfsPreflightError::Skipped(format!(
                    "Skipped Btrfs operation: pre-flight `btrfs balance status {mp_str}` reported an active/non-idle status ({msg})."
                )));
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check_btrfs_balance_preflight_idle(
    recommendation: &OptimizationRecommendation,
    mount_point: &Path,
    cmd_display: &str,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    requires_elevation: Option<&ElevationPlan>,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    credential_validated: &mut bool,
) -> Result<(), BtrfsPreflightError> {
    let mp_str = mount_point.to_string_lossy().into_owned();
    let audit = probe_btrfs_volume_audit(Some(mount_point));
    let exclusive_op = audit
        .as_ref()
        .and_then(|a| a.metadata.as_ref())
        .and_then(|m| m.exclusive_operation.clone());
    let status_probe = broomie_platform::run_command_bounded(
        "btrfs",
        &["balance", "status", &mp_str],
        &[("LC_ALL", "C")],
        Duration::from_secs(3),
        16 * 1024,
    )
    .ok()
    .map(|out| {
        parse_btrfs_balance_status(
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
            out.status.code(),
        )
    });

    check_btrfs_balance_preflight_idle_with_probes(
        recommendation,
        mount_point,
        cmd_display,
        privilege,
        credential,
        requires_elevation,
        elevation_runner,
        storage,
        cancel,
        exclusive_op,
        status_probe,
        credential_validated,
    )
}

pub(super) fn cancel_active_btrfs_balance_best_effort(
    mount_point: &Path,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    requires_elevation: Option<&ElevationPlan>,
    elevation_runner: &dyn ElevationRunner,
) -> Option<String> {
    let mp_str = mount_point.to_string_lossy().into_owned();
    if privilege == PrivilegeLevel::User
        && let Some(base_plan) = requires_elevation
    {
        let cancel_plan = build_subcommand_elevation_plan(
            base_plan,
            "btrfs",
            &["balance", "cancel", &mp_str],
            format!("Cancel aborted Btrfs balance on {mp_str}"),
        )?;
        return match elevation_runner.execute(
            &cancel_plan,
            credential,
            ELEVATION_VALIDATE_TIMEOUT,
            &|| false,
        ) {
            ElevationExecOutcome::Succeeded => Some(format!("ran `btrfs balance cancel {mp_str}`")),
            ElevationExecOutcome::AuthFailed(e) | ElevationExecOutcome::Failed(e) => {
                tracing::debug!(error = %e, mount = %mp_str, "best-effort btrfs balance cancel did not succeed");
                None
            }
        };
    }

    let cancel_args = vec!["balance".to_string(), "cancel".to_string(), mp_str.clone()];
    let noop_cancel = CancellationToken::new();
    match run_bounded_cli_command(
        "btrfs",
        &cancel_args,
        ELEVATION_VALIDATE_TIMEOUT,
        None,
        &noop_cancel,
    ) {
        Ok(_) => Some(format!("ran `btrfs balance cancel {mp_str}`")),
        Err(err) => {
            tracing::debug!(%err, mount = %mp_str, "best-effort btrfs balance cancel did not succeed");
            None
        }
    }
}

pub(super) fn format_applied_optimization_detail(
    rule_id: &str,
    cmd_display: &str,
    elevated: bool,
    stdout: &str,
) -> String {
    let prefix = if elevated {
        format!("Applied elevated command `{cmd_display}`")
    } else {
        format!("Applied `{cmd_display}`")
    };
    let trimmed = stdout.trim();
    if rule_id_matches(rule_id, "opt.storage.fstrim_now")
        && let Some(fstrim_summary) = parse_fstrim_verbose_summary(trimmed)
    {
        return format!("{prefix} — {fstrim_summary}");
    }
    if trimmed.is_empty() {
        prefix
    } else {
        format!("{prefix}: {trimmed}")
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_single_command_step(
    recommendation: &OptimizationRecommendation,
    step_cmd_display: &str,
    program: &str,
    args: &[String],
    plan: Option<&ElevationPlan>,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Result<String, (OptimizationOutcome, String)>, BroomieError> {
    if let Some(elevation_plan) = plan
        && privilege == PrivilegeLevel::User
    {
        let is_cancelled = || cancel.is_cancelled();
        let output = elevation_runner.execute_capturing_output(
            elevation_plan,
            credential,
            timeout,
            &is_cancelled,
        );
        return match output.outcome {
            ElevationExecOutcome::Succeeded => Ok(Ok(output.stdout)),
            ElevationExecOutcome::AuthFailed(msg) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    step_cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            ElevationExecOutcome::Failed(msg) => {
                if cancel.is_cancelled() {
                    Err(BroomieError::Cancelled)
                } else {
                    Ok(Err((OptimizationOutcome::Failed, msg)))
                }
            }
        };
    }

    match run_bounded_cli_command(program, args, timeout, None, cancel) {
        Ok(stdout) => Ok(Ok(stdout)),
        Err(BroomieError::Cancelled) => Err(BroomieError::Cancelled),
        Err(err) => Ok(Err((OptimizationOutcome::Failed, err.to_string()))),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_btrfs_resize_max_steps(
    recommendation: &OptimizationRecommendation,
    target_mount: &Path,
    cmd_display: &str,
    program: &str,
    args: &[String],
    requires_elevation: Option<&ElevationPlan>,
    privilege: PrivilegeLevel,
    credential: &ElevationCredential,
    elevation_runner: &dyn ElevationRunner,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    discard_supported: bool,
    snapshot_ref_json: Option<&str>,
) -> Result<OptimizationApplyResult, BroomieError> {
    let mp_str = target_mount.to_string_lossy().into_owned();
    let elevated = requires_elevation.is_some() && privilege == PrivilegeLevel::User;

    // Step 1: Discrete `btrfs filesystem resize max <mount>` (never shell-chained with &&).
    let step1_stdout = match execute_single_command_step(
        recommendation,
        cmd_display,
        program,
        args,
        requires_elevation,
        privilege,
        credential,
        elevation_runner,
        storage,
        ELEVATION_TIMEOUT,
        cancel,
    )? {
        Ok(stdout) => stdout,
        Err((outcome, msg)) => {
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                cmd_display,
                recommendation.risk,
                "Failed",
                Some(msg.clone()),
            )?;
            return Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome,
                detail: msg,
                dry_run: false,
            });
        }
    };

    let step1_detail = format_applied_optimization_detail(
        &recommendation.id,
        cmd_display,
        elevated,
        &step1_stdout,
    );

    // Step 2: ONLY if Step 1 succeeded AND backing device supports discard, run discrete `fstrim -v <mount>`.
    if !discard_supported {
        let detail = format!(
            "{step1_detail}; post-resize `fstrim` skipped (backing device discard unsupported)"
        );
        record_real_optimization_audit_with_snapshot(
            storage,
            &recommendation.id,
            cmd_display,
            recommendation.risk,
            "Applied",
            None,
            snapshot_ref_json,
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Applied,
            detail,
            dry_run: false,
        });
    }

    let trim_args = vec!["-v".to_string(), mp_str.clone()];
    let trim_cmd_display = format!("fstrim -v {mp_str}");
    let trim_plan = if let Some(base) = requires_elevation {
        let Some(plan) = build_subcommand_elevation_plan(
            base,
            "fstrim",
            &["-v", &mp_str],
            format!("Trim freed space on {mp_str} after Btrfs resize"),
        ) else {
            let detail = format!(
                "{step1_detail}; post-resize `{trim_cmd_display}` failed: could not build elevation plan"
            );
            record_real_optimization_audit_with_snapshot(
                storage,
                &recommendation.id,
                &format!("{cmd_display}; {trim_cmd_display}"),
                recommendation.risk,
                "Attention",
                Some("could not build elevation plan for post-resize fstrim".to_string()),
                snapshot_ref_json,
            )?;
            return Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Attention,
                detail,
                dry_run: false,
            });
        };
        Some(plan)
    } else {
        None
    };

    match execute_single_command_step(
        recommendation,
        &trim_cmd_display,
        "fstrim",
        &trim_args,
        trim_plan.as_ref(),
        privilege,
        credential,
        elevation_runner,
        storage,
        ELEVATION_TIMEOUT,
        cancel,
    )? {
        Ok(trim_stdout) => {
            let trim_summary = parse_fstrim_verbose_summary(&trim_stdout)
                .unwrap_or_else(|| trim_stdout.trim().to_string());
            let detail = if trim_summary.is_empty() {
                format!("{step1_detail}; completed `{trim_cmd_display}`")
            } else {
                format!("{step1_detail}; `{trim_cmd_display}` — {trim_summary}")
            };
            record_real_optimization_audit_with_snapshot(
                storage,
                &recommendation.id,
                &format!("{cmd_display}; {trim_cmd_display}"),
                recommendation.risk,
                "Applied",
                None,
                snapshot_ref_json,
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Applied,
                detail,
                dry_run: false,
            })
        }
        Err((_, trim_err)) => {
            let detail =
                format!("{step1_detail}; post-resize `{trim_cmd_display}` failed: {trim_err}");
            record_real_optimization_audit_with_snapshot(
                storage,
                &recommendation.id,
                &format!("{cmd_display}; {trim_cmd_display}"),
                recommendation.risk,
                "Attention",
                Some(trim_err),
                snapshot_ref_json,
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Attention,
                detail,
                dry_run: false,
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_optimization_command_with_probes(
    recommendation: &OptimizationRecommendation,
    dry_run: bool,
    credential: &ElevationCredential,
    privilege: PrivilegeLevel,
    elevation_runner: &dyn ElevationRunner,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    writable_btrfs_mounts_override: Option<&[PathBuf]>,
    resize_post_trim_override: Option<bool>,
) -> Result<OptimizationApplyResult, BroomieError> {
    execute_optimization_command_impl(
        recommendation,
        dry_run,
        credential,
        None,
        privilege,
        elevation_runner,
        inspector,
        guard,
        storage,
        cancel,
        writable_btrfs_mounts_override,
        resize_post_trim_override,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_optimization_command_impl(
    recommendation: &OptimizationRecommendation,
    dry_run: bool,
    credential: &ElevationCredential,
    profile_opt: Option<&PlatformProfile>,
    privilege: PrivilegeLevel,
    elevation_runner: &dyn ElevationRunner,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    writable_btrfs_mounts_override: Option<&[PathBuf]>,
    resize_post_trim_override: Option<bool>,
) -> Result<OptimizationApplyResult, BroomieError> {
    execute_optimization_command_impl_with_pre_mutation(
        recommendation,
        dry_run,
        credential,
        profile_opt,
        privilege,
        elevation_runner,
        inspector,
        guard,
        None,
        storage,
        cancel,
        writable_btrfs_mounts_override,
        resize_post_trim_override,
    )
}

fn optimization_pre_mutation_plan(
    recommendation: &OptimizationRecommendation,
    spec: &ValidatedOptimizationSpec,
    btrfs_target_mount: Option<&PathBuf>,
    dry_run: bool,
) -> crate::pre_mutation::PreMutationPlan {
    if spec.family == OptimizationRuleFamily::MacosSqliteVacuum {
        let targets = spec.args.first().map(PathBuf::from).into_iter().collect();
        return crate::pre_mutation::PreMutationPlan::for_optimization(
            recommendation,
            targets,
            true,
            dry_run,
        );
    }
    if let Some(mount) = btrfs_target_mount {
        return crate::pre_mutation::PreMutationPlan::for_optimization(
            recommendation,
            vec![mount.clone()],
            false,
            dry_run,
        );
    }
    let file_targets: Vec<PathBuf> = spec
        .args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .filter(|p| {
            std::fs::symlink_metadata(p)
                .ok()
                .is_some_and(|m| m.is_file() && !m.file_type().is_symlink())
        })
        .collect();
    if !file_targets.is_empty() {
        return crate::pre_mutation::PreMutationPlan::for_optimization(
            recommendation,
            file_targets,
            true,
            dry_run,
        );
    }
    let dir_targets: Vec<PathBuf> = spec
        .args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .filter(|p| {
            std::fs::symlink_metadata(p)
                .ok()
                .is_some_and(|m| m.is_dir() && !m.file_type().is_symlink())
        })
        .collect();
    crate::pre_mutation::PreMutationPlan::for_optimization(
        recommendation,
        dir_targets,
        false,
        dry_run,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_optimization_command_impl_with_pre_mutation(
    recommendation: &OptimizationRecommendation,
    dry_run: bool,
    credential: &ElevationCredential,
    profile_opt: Option<&PlatformProfile>,
    privilege: PrivilegeLevel,
    elevation_runner: &dyn ElevationRunner,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
    pre_mutation_guard: Option<&crate::pre_mutation::PreMutationGuard>,
    storage: Option<&StorageDb>,
    cancel: &CancellationToken,
    writable_btrfs_mounts_override: Option<&[PathBuf]>,
    resize_post_trim_override: Option<bool>,
) -> Result<OptimizationApplyResult, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let OptimizationAction::Command {
        program,
        args,
        requires_elevation,
    } = &recommendation.action
    else {
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Attention,
            detail: "Advisory optimization requires manual steps; not executed automatically."
                .to_string(),
            dry_run,
        });
    };

    let cmd_display = format_optimization_command(program, args);
    let spec =
        match validate_optimization_command_registry(recommendation, guard, privilege, profile_opt)
        {
            Ok(spec) => spec,
            Err(reason) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(reason.clone()),
                )?;
                return Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Failed,
                    detail: reason,
                    dry_run,
                });
            }
        };

    // Reconstruct the ElevationPlan strictly server-side from validated registry program + args;
    // never execute a caller-supplied ElevationPlan directly (CORE-05).
    let reconstructed_plan: Option<ElevationPlan> = if spec.allows_elevation
        && privilege == PrivilegeLevel::User
    {
        if let Some(caller_plan) = requires_elevation.as_ref() {
            let arg_refs: Vec<&str> = spec.args.iter().map(String::as_str).collect();
            let plan = match profile_opt {
                Some(profile) => {
                    ElevationPlan::for_command(profile, &spec.program, &arg_refs, &spec.description)
                }
                None => build_elevation_plan_with_tool(
                    caller_plan.tool,
                    caller_plan.supports_password_stdin,
                    &spec.program,
                    &arg_refs,
                    &spec.description,
                ),
            };
            if plan.is_none() {
                let msg = format!(
                    "Could not reconstruct server-side elevation plan for rule `{}`.",
                    recommendation.id
                );
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                )?;
                return Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Failed,
                    detail: msg,
                    dry_run,
                });
            }
            plan
        } else {
            None
        }
    } else {
        None
    };

    let btrfs_rule = match spec.family {
        OptimizationRuleFamily::BtrfsManaged(kind) => Some(kind),
        _ => None,
    };
    let validated_cmd_display = format_optimization_command(&spec.program, &spec.args);

    if dry_run {
        let detail = if matches!(
            recommendation.id.as_str(),
            "opt.system.paccache_keep1" | "opt.system.paccache_uninstalled"
        ) && spec.program == "paccache"
        {
            let uninstalled_only = recommendation.id == "opt.system.paccache_uninstalled";
            if let Some(preview) = probe_paccache_dry_run_preview(uninstalled_only) {
                format!(
                    "Dry-run (`{validated_cmd_display}`): {} candidate package(s), {} reclaimable",
                    preview.candidate_count, preview.size_display
                )
            } else {
                format!("Dry-run: would execute `{validated_cmd_display}`")
            }
        } else if btrfs_rule == Some(BtrfsManagedRule::ResizeMax)
            && let Some(mp_arg) = spec.args.get(3)
        {
            let discard_supported = resize_post_trim_override.unwrap_or_else(|| {
                btrfs_mount_supports_discard(Path::new(mp_arg))
                    && broomie_platform::find_executable_in_enriched_path("fstrim").is_some()
            });
            if discard_supported {
                format!(
                    "Dry-run: would execute `{validated_cmd_display}` followed by discrete `fstrim -v {mp_arg}`"
                )
            } else {
                format!(
                    "Dry-run: would execute `{validated_cmd_display}` (post-resize `fstrim` skipped: backing device discard unsupported)"
                )
            }
        } else {
            format!("Dry-run: would execute `{validated_cmd_display}`")
        };
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &validated_cmd_display,
            recommendation.risk,
            "DryRun",
            None,
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::DryRun,
            detail,
            dry_run: true,
        });
    }

    let mut credential_validated = false;
    let mut btrfs_target_mount: Option<PathBuf> = None;
    if btrfs_rule.is_some() {
        let live_mounts;
        let btrfs_mounts: &[PathBuf] = match writable_btrfs_mounts_override {
            Some(m) => m,
            None => {
                live_mounts = live_writable_btrfs_mounts();
                &live_mounts
            }
        };
        let target_mount = match verify_btrfs_command(
            &recommendation.id,
            &spec.program,
            &spec.args,
            reconstructed_plan.as_ref(),
            btrfs_mounts,
        ) {
            Ok(mp) => mp,
            Err(reason) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &validated_cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(reason.clone()),
                )?;
                return Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Failed,
                    detail: reason,
                    dry_run: false,
                });
            }
        };
        match check_btrfs_balance_preflight_idle(
            recommendation,
            &target_mount,
            &validated_cmd_display,
            privilege,
            credential,
            reconstructed_plan.as_ref(),
            elevation_runner,
            storage,
            cancel,
            &mut credential_validated,
        ) {
            Ok(()) => {}
            Err(BtrfsPreflightError::Skipped(skip_reason)) => {
                record_real_optimization_audit(
                    storage,
                    &recommendation.id,
                    &validated_cmd_display,
                    recommendation.risk,
                    "Skipped",
                    Some(skip_reason.clone()),
                )?;
                return Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Skipped,
                    detail: skip_reason,
                    dry_run: false,
                });
            }
            Err(BtrfsPreflightError::Fatal(err)) => return Err(err),
        }
        btrfs_target_mount = Some(target_mount);
    } else if spec.family == OptimizationRuleFamily::BtrfsDiscard
        && let Some(mp_arg) = spec.args.get(2)
    {
        let live_mounts;
        let btrfs_mounts: &[PathBuf] = match writable_btrfs_mounts_override {
            Some(m) => m,
            None => {
                live_mounts = live_writable_btrfs_mounts();
                &live_mounts
            }
        };
        let mount_path = Path::new(mp_arg);
        if !btrfs_mounts.iter().any(|m| m == mount_path) {
            let reason = format!(
                "Safety guard rejected `{mp_arg}`: target is not a live mounted writable Btrfs filesystem."
            );
            record_real_optimization_audit(
                storage,
                &recommendation.id,
                &validated_cmd_display,
                recommendation.risk,
                "Failed",
                Some(reason.clone()),
            )?;
            return Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Failed,
                detail: reason,
                dry_run: false,
            });
        }
    }

    if spec.family == OptimizationRuleFamily::MacosSqliteVacuum
        && let Some(db_arg) = spec.args.first()
        && let Err(reason) = verify_sqlite_vacuum_safe_at_apply(Path::new(db_arg), inspector, guard)
    {
        record_real_optimization_audit(
            storage,
            &recommendation.id,
            &validated_cmd_display,
            recommendation.risk,
            "Skipped",
            Some(reason.clone()),
        )?;
        return Ok(OptimizationApplyResult {
            id: recommendation.id.clone(),
            title: recommendation.title.clone(),
            outcome: OptimizationOutcome::Skipped,
            detail: reason,
            dry_run: false,
        });
    }

    if reconstructed_plan.is_some() && privilege == PrivilegeLevel::User && !credential_validated {
        validate_elevation_credential(
            recommendation,
            &validated_cmd_display,
            credential,
            elevation_runner,
            storage,
            cancel,
        )?;
    }

    let snapshot_ref_json = if let Some(pm_guard) = pre_mutation_guard {
        let pm_plan = optimization_pre_mutation_plan(
            recommendation,
            &spec,
            btrfs_target_mount.as_ref(),
            dry_run,
        );
        pm_guard.protect(&pm_plan)?.snapshot_ref_json
    } else {
        None
    };

    if btrfs_rule == Some(BtrfsManagedRule::ResizeMax)
        && let Some(ref target_mount) = btrfs_target_mount
    {
        let discard_supported = resize_post_trim_override.unwrap_or_else(|| {
            btrfs_mount_supports_discard(target_mount)
                && broomie_platform::find_executable_in_enriched_path("fstrim").is_some()
        });
        return execute_btrfs_resize_max_steps(
            recommendation,
            target_mount,
            &validated_cmd_display,
            &spec.program,
            &spec.args,
            reconstructed_plan.as_ref(),
            privilege,
            credential,
            elevation_runner,
            storage,
            cancel,
            discard_supported,
            snapshot_ref_json.as_deref(),
        );
    }

    let is_btrfs_balance = matches!(
        btrfs_rule,
        Some(BtrfsManagedRule::MetadataBalance | BtrfsManagedRule::HealthBalance)
    );
    let elevated_timeout = if is_btrfs_balance {
        OPT_LONG_TIMEOUT
    } else {
        ELEVATION_TIMEOUT
    };
    let cli_timeout = if is_btrfs_balance {
        OPT_LONG_TIMEOUT
    } else {
        DEFAULT_CLI_TIMEOUT
    };

    if let Some(ref plan) = reconstructed_plan
        && privilege == PrivilegeLevel::User
    {
        let is_cancelled = || cancel.is_cancelled();
        let output = elevation_runner.execute_capturing_output(
            plan,
            credential,
            elevated_timeout,
            &is_cancelled,
        );
        return match output.outcome {
            ElevationExecOutcome::Succeeded => {
                record_real_optimization_audit_with_snapshot(
                    storage,
                    &recommendation.id,
                    &validated_cmd_display,
                    recommendation.risk,
                    "Applied",
                    None,
                    snapshot_ref_json.as_deref(),
                )?;
                Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Applied,
                    detail: format_applied_optimization_detail(
                        &recommendation.id,
                        &validated_cmd_display,
                        true,
                        &output.stdout,
                    ),
                    dry_run: false,
                })
            }
            ElevationExecOutcome::AuthFailed(msg) => {
                record_real_optimization_audit_with_snapshot(
                    storage,
                    &recommendation.id,
                    &validated_cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                    snapshot_ref_json.as_deref(),
                )?;
                Err(BroomieError::ElevationAuthFailed(msg))
            }
            ElevationExecOutcome::Failed(msg) => {
                let is_timeout = msg.starts_with("timed out after");
                if is_btrfs_balance
                    && (cancel.is_cancelled() || is_timeout)
                    && let Some(ref target_mount) = btrfs_target_mount
                {
                    let cancel_note = cancel_active_btrfs_balance_best_effort(
                        target_mount,
                        privilege,
                        credential,
                        reconstructed_plan.as_ref(),
                        elevation_runner,
                    );
                    if cancel.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    let full_msg = match cancel_note {
                        Some(note) => format!("{msg} ({note})"),
                        None => msg,
                    };
                    record_real_optimization_audit_with_snapshot(
                        storage,
                        &recommendation.id,
                        &validated_cmd_display,
                        recommendation.risk,
                        "Failed",
                        Some(full_msg.clone()),
                        snapshot_ref_json.as_deref(),
                    )?;
                    return Ok(OptimizationApplyResult {
                        id: recommendation.id.clone(),
                        title: recommendation.title.clone(),
                        outcome: OptimizationOutcome::Failed,
                        detail: full_msg,
                        dry_run: false,
                    });
                }
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                record_real_optimization_audit_with_snapshot(
                    storage,
                    &recommendation.id,
                    &validated_cmd_display,
                    recommendation.risk,
                    "Failed",
                    Some(msg.clone()),
                    snapshot_ref_json.as_deref(),
                )?;
                Ok(OptimizationApplyResult {
                    id: recommendation.id.clone(),
                    title: recommendation.title.clone(),
                    outcome: OptimizationOutcome::Failed,
                    detail: msg,
                    dry_run: false,
                })
            }
        };
    }

    match run_bounded_cli_command(&spec.program, &spec.args, cli_timeout, None, cancel) {
        Ok(stdout) => {
            record_real_optimization_audit_with_snapshot(
                storage,
                &recommendation.id,
                &validated_cmd_display,
                recommendation.risk,
                "Applied",
                None,
                snapshot_ref_json.as_deref(),
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Applied,
                detail: format_applied_optimization_detail(
                    &recommendation.id,
                    &validated_cmd_display,
                    false,
                    &stdout,
                ),
                dry_run: false,
            })
        }
        Err(BroomieError::Cancelled) => {
            if is_btrfs_balance && let Some(ref target_mount) = btrfs_target_mount {
                let _ = cancel_active_btrfs_balance_best_effort(
                    target_mount,
                    privilege,
                    credential,
                    None,
                    elevation_runner,
                );
            }
            Err(BroomieError::Cancelled)
        }
        Err(err) => {
            let msg = err.to_string();
            let full_msg = if is_btrfs_balance
                && msg.contains("timed out")
                && let Some(ref target_mount) = btrfs_target_mount
            {
                match cancel_active_btrfs_balance_best_effort(
                    target_mount,
                    privilege,
                    credential,
                    None,
                    elevation_runner,
                ) {
                    Some(note) => format!("{msg} ({note})"),
                    None => msg,
                }
            } else {
                msg
            };
            record_real_optimization_audit_with_snapshot(
                storage,
                &recommendation.id,
                &validated_cmd_display,
                recommendation.risk,
                "Failed",
                Some(full_msg.clone()),
                snapshot_ref_json.as_deref(),
            )?;
            Ok(OptimizationApplyResult {
                id: recommendation.id.clone(),
                title: recommendation.title.clone(),
                outcome: OptimizationOutcome::Failed,
                detail: full_msg,
                dry_run: false,
            })
        }
    }
}
