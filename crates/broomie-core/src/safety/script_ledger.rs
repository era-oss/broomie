use super::*;

pub(super) fn has_unsafe_control_or_nul(s: &str) -> bool {
    s.contains('\0') || s.contains('\r') || s.contains('\n')
}

fn program_stem_lower(program: &str) -> String {
    let file_name = basename_any_os(program).to_ascii_lowercase();
    file_name
        .strip_suffix(".exe")
        .unwrap_or(&file_name)
        .to_string()
}

pub(super) fn is_destructive_file_program(program: &str) -> bool {
    matches!(
        program_stem_lower(program).as_str(),
        "rm" | "rmdir" | "unlink" | "shred"
    )
}

pub(super) fn is_bare_or_trusted_system_exe(program: &str) -> bool {
    is_bare_or_trusted_system_exe_with(program, |var| std::env::var_os(var))
}

pub(super) fn is_bare_or_trusted_system_exe_with<F>(program: &str, mut get_env: F) -> bool
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    if program.is_empty() || program.starts_with('-') || has_unsafe_control_or_nul(program) {
        return false;
    }
    if !program.contains('/') && !program.contains('\\') {
        return true;
    }
    let norm = program.replace('\\', "/").to_ascii_lowercase();
    let mut prefixes: Vec<String> = vec![
        "/usr/bin/".to_string(),
        "/bin/".to_string(),
        "/usr/sbin/".to_string(),
        "/sbin/".to_string(),
        "/usr/local/bin/".to_string(),
        "/opt/homebrew/bin/".to_string(),
    ];
    let mut has_win_root = false;
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(val) = get_env(var)
            && !val.is_empty()
        {
            has_win_root = true;
            let root = val
                .to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_ascii_lowercase();
            if !root.is_empty() {
                prefixes.push(format!("{root}/system32/"));
                prefixes.push(format!("{root}/syswow64/"));
            }
        }
    }
    if !has_win_root {
        prefixes.push("c:/windows/system32/".to_string());
        prefixes.push("c:/windows/syswow64/".to_string());
    }
    prefixes.iter().any(|prefix| {
        norm.strip_prefix(prefix.as_str())
            .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
    })
}

fn is_safe_pkg_token(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.starts_with('/')
        && !s.contains('\\')
        && !s.contains("..")
        && !has_unsafe_control_or_nul(s)
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | ':' | '@' | '/')
        })
}

/// Validates a Docker `--context` identifier against strict character and path rules.
pub fn is_valid_docker_context_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with(['-', '.', '_'])
        && !name.contains("..")
        && !has_unsafe_control_or_nul(name)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn is_valid_cln01_windows_powershell_script(script: &str) -> bool {
    const EXACT_CLEAR_FN: &str = "$rp=[System.IO.FileAttributes]::ReparsePoint;$ro=[System.IO.FileAttributes]::ReadOnly;\
$grantAcl={param([string]$ip) & icacls $ip /setowner '*S-1-5-32-544' /L /C /Q | Out-Null; & icacls $ip /grant '*S-1-5-32-544:(F)' /L /C /Q | Out-Null};\
$unlinkFile={param([string]$fp) try{$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}catch{if($takeAcl){& $grantAcl $fp;$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}else{throw}}};\
$unlinkDir={param([string]$dp) try{$a=[System.IO.File]::GetAttributes($dp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($dp,[System.IO.FileAttributes]::Directory)};[System.IO.Directory]::Delete($dp,$false)}catch{if($takeAcl){& $grantAcl $dp;[System.IO.Directory]::Delete($dp,$false)}else{throw}}};\
$clearTree={param([string]$target,[bool]$remSelf,[bool]$takeAcl) if(-not (Test-Path -LiteralPath $target)){return};if(([System.IO.File]::GetAttributes($target) -band $rp) -ne 0){throw \"Refusing reparse-point root: $target\"};$stk=New-Object System.Collections.Generic.Stack[string];$post=New-Object System.Collections.Generic.Stack[string];$stk.Push($target);while($stk.Count -gt 0){$cur=$stk.Pop();if(([System.IO.File]::GetAttributes($cur) -band $rp) -ne 0){continue};if($cur -ne $target -or $remSelf){$post.Push($cur)};$di=New-Object System.IO.DirectoryInfo($cur);try{$entries=$di.GetFileSystemInfos()}catch{if($takeAcl){& $grantAcl $cur;$entries=$di.GetFileSystemInfos()}else{throw}};foreach($e in $entries){if(($e.Attributes -band $rp) -ne 0){if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){& $unlinkDir $e.FullName}else{& $unlinkFile $e.FullName};continue};if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){$stk.Push($e.FullName)}else{& $unlinkFile $e.FullName}}};while($post.Count -gt 0){& $unlinkDir $post.Pop()}};";
    let Some(rest) = script
        .strip_prefix(EXACT_CLEAR_FN)
        .and_then(|s| s.strip_prefix(' '))
    else {
        return false;
    };
    matches!(
        rest,
        "$root = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive 'ProgramData' }; $p = Join-Path $root 'Microsoft\\Windows\\WER\\ReportQueue'; & $clearTree $p $false $false"
            | "$root = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive 'ProgramData' }; $p = Join-Path $root 'Microsoft\\Windows\\WER\\ReportArchive'; & $clearTree $p $false $false"
            | "$p = Join-Path $env:WINDIR 'ServiceProfiles\\LocalService\\AppData\\Local\\FontCache'; Stop-Service -Name 'FontCache' -Force -ErrorAction SilentlyContinue; try { & $clearTree $p $false $false } finally { Start-Service -Name 'FontCache' -ErrorAction SilentlyContinue }"
            | "$p = Join-Path $env:WINDIR 'SoftwareDistribution\\DeliveryOptimization\\Cache'; & $clearTree $p $false $false"
            | "$p = Join-Path $env:WINDIR 'ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache'; Stop-Service -Name 'dosvc' -Force -ErrorAction SilentlyContinue; try { & $clearTree $p $false $false } finally { Start-Service -Name 'dosvc' -ErrorAction SilentlyContinue }"
            | "$p = Join-Path $env:WINDIR 'SoftwareDistribution\\Download'; Stop-Service -Name 'wuauserv' -Force -ErrorAction Stop; try { & $clearTree $p $false $false } finally { Start-Service -Name 'wuauserv' -ErrorAction SilentlyContinue }"
            | "$root = if ($env:SystemDrive.EndsWith(':')) { $env:SystemDrive + '\\' } else { $env:SystemDrive }; $p = Join-Path $root 'Windows.old'; & $clearTree $p $true $true"
    )
}

fn is_valid_msi_guid_arg(arg: &str) -> bool {
    let Some(guid) = arg.strip_prefix("/X").or_else(|| arg.strip_prefix("/x")) else {
        return false;
    };
    let Some(inner) = guid.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Strictly validates the Antigravity CLI conversation pruner argument vector
/// (`conversations clean [--older-than <duration>] [--keep-recent <n>] [--min-size <size>] [--yes]`).
///
/// Broomie never unlinks Antigravity conversation stores itself; the CLI owns the lifecycle and
/// skips conversations whose cross-process presence lock is held.
fn validate_agy_conversations_args(item: &CleanItem, arg_refs: &[&str]) -> Result<(), SafetyError> {
    if item.cleaner_id != "ai.agent_storage" {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "`agy conversations` cleanup is only allowed for the agent storage cleaner"
                .to_string(),
        });
    }
    if arg_refs.len() < 3 || arg_refs[0] != "conversations" {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("unsupported agy args: {}", arg_refs.join(" ")),
        });
    }
    match arg_refs[1] {
        "clean" => validate_agy_clean_flags(item, arg_refs),
        "compact" => validate_agy_compact_flags(item, arg_refs),
        _ => Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("unsupported agy args: {}", arg_refs.join(" ")),
        }),
    }
}

fn validate_agy_compact_flags(item: &CleanItem, arg_refs: &[&str]) -> Result<(), SafetyError> {
    let mut idx = 2;
    let mut ok = true;
    while idx < arg_refs.len() {
        match arg_refs[idx] {
            "--yes" | "-y" | "--delete-backups" => idx += 1,
            _ => {
                ok = false;
                break;
            }
        }
    }
    if ok {
        Ok(())
    } else {
        Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("unsupported agy args: {}", arg_refs.join(" ")),
        })
    }
}

fn validate_agy_clean_flags(item: &CleanItem, arg_refs: &[&str]) -> Result<(), SafetyError> {
    let mut idx = 2;
    let mut seen_flags = 0usize;
    let mut ok = true;
    while idx < arg_refs.len() {
        match arg_refs[idx] {
            "--yes" | "-y" => idx += 1,
            flag @ ("--older-than" | "--keep-recent" | "--min-size") => {
                let Some(value) = arg_refs.get(idx + 1) else {
                    ok = false;
                    break;
                };
                let value_ok = match flag {
                    "--older-than" => is_agy_duration_token(value),
                    "--keep-recent" => {
                        !value.is_empty()
                            && value.chars().all(|c| c.is_ascii_digit())
                            && value.len() <= 4
                    }
                    _ => is_agy_size_token(value),
                };
                if !value_ok {
                    ok = false;
                    break;
                }
                seen_flags += 1;
                idx += 2;
            }
            _ => {
                ok = false;
                break;
            }
        }
    }
    let valid = ok && seen_flags > 0;
    if valid {
        Ok(())
    } else {
        Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("unsupported agy args: {}", arg_refs.join(" ")),
        })
    }
}

fn is_agy_duration_token(raw: &str) -> bool {
    let Some(split_at) = raw.len().checked_sub(1) else {
        return false;
    };
    let (num, unit) = raw.split_at(split_at);
    !num.is_empty()
        && num.chars().all(|c| c.is_ascii_digit())
        && num.len() <= 4
        && matches!(unit, "d" | "w" | "h")
}

fn is_agy_size_token(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    let core = lower
        .strip_suffix("gb")
        .or_else(|| lower.strip_suffix("mb"))
        .or_else(|| lower.strip_suffix("kb"));
    match core {
        Some(num) => {
            !num.is_empty() && num.chars().all(|c| c.is_ascii_digit() || c == '.') && num.len() <= 8
        }
        None => false,
    }
}

fn validate_crictl_cli_args(item: &CleanItem, arg_refs: &[&str]) -> Result<(), SafetyError> {
    let valid = matches!(
        arg_refs,
        ["rmi", "--prune"]
            | ["image", "prune"]
            | ["image", "prune", "-f"]
            | ["image", "prune", "--all"]
            | ["image", "prune", "-a"]
    ) || matches!(arg_refs, ["rmi", id] if is_safe_pkg_token(id));
    if valid {
        Ok(())
    } else {
        Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("unsupported crictl args: {}", arg_refs.join(" ")),
        })
    }
}

pub(super) fn validate_find_cli_args(
    guard: &SafetyGuard,
    item: &CleanItem,
    args: &[String],
) -> Result<(), SafetyError> {
    if args.is_empty() {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "`find` command requires explicit target directory".to_string(),
        });
    }
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        let flag_name = lower.split('=').next().unwrap_or(lower.as_str());
        if matches!(
            flag_name,
            "-exec"
                | "-execdir"
                | "-ok"
                | "-okdir"
                | "-fprint"
                | "-fprint0"
                | "-fprintf"
                | "-fls"
                | "-follow"
                | "-l"
                | "-h"
        ) || arg == "-L"
            || arg == "-H"
        {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: format!("forbidden `find` flag '{arg}' rejected"),
            });
        }
    }

    let mut idx = 0usize;
    if args.first().map(String::as_str) == Some("-P") {
        idx = 1;
    }
    let mut leading_paths = Vec::new();
    while idx < args.len() {
        let a = &args[idx];
        if a.starts_with('-') || a == "(" || a == ")" || a == "!" {
            break;
        }
        leading_paths.push(a.as_str());
        idx += 1;
    }
    if leading_paths.is_empty() {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "`find` command missing validated target path".to_string(),
        });
    }
    let is_empty_trash_cleaner = item.cleaner_id == "system.common"
        && (item.id == "system.common:empty_trash"
            || item.id.starts_with("system.common:empty_trash:")
            || item.id.starts_with("system.common:empty_trash_"));
    for raw_p in &leading_paths {
        let p = Path::new(raw_p);
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(SafetyError::InvalidPath {
                path: p.to_path_buf(),
                reason: "`find` path cannot contain '..' traversal".to_string(),
            });
        }
        if guard.is_protected_path(p) {
            return Err(SafetyError::ProtectedPath {
                path: p.to_path_buf(),
                reason: "`find` targets protected path".to_string(),
            });
        }
        if let Ok(meta) = std::fs::symlink_metadata(p)
            && is_link_like(&meta)
        {
            return Err(SafetyError::SymlinkEscape {
                path: p.to_path_buf(),
                target: resolve_symlink_target(p).unwrap_or_else(|_| p.to_path_buf()),
                allowed_root: item.path.clone(),
            });
        }
        let matches_item = elevated_paths_match(p, &item.path)
            || (is_empty_trash_cleaner
                && ["files", "info", "expunged"]
                    .iter()
                    .any(|sub| elevated_paths_match(p, &item.path.join(sub))));
        if !matches_item {
            return Err(SafetyError::SymlinkEscape {
                path: p.to_path_buf(),
                target: p.to_path_buf(),
                allowed_root: item.path.clone(),
            });
        }
    }

    let mut has_mindepth_ge_1 = false;
    let mut saw_delete = false;
    let pred_args = &args[idx..];
    let mut pidx = 0usize;
    while pidx < pred_args.len() {
        let tok = pred_args[pidx].as_str();
        match tok {
            "-mindepth" => {
                let Some(val) = pred_args.get(pidx + 1) else {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "`find -mindepth` missing depth argument".to_string(),
                    });
                };
                let depth = val.parse::<u32>().map_err(|_| SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("invalid `find -mindepth` value '{val}'"),
                })?;
                if depth >= 1 {
                    has_mindepth_ge_1 = true;
                }
                pidx += 2;
            }
            "-maxdepth" => {
                let Some(val) = pred_args.get(pidx + 1) else {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "`find -maxdepth` missing depth argument".to_string(),
                    });
                };
                let _ = val.parse::<u32>().map_err(|_| SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("invalid `find -maxdepth` value '{val}'"),
                })?;
                pidx += 2;
            }
            "-type" => {
                let Some(val) = pred_args.get(pidx + 1) else {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: "`find -type` missing type argument".to_string(),
                    });
                };
                if !matches!(val.as_str(), "f" | "d" | "l") {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: format!("unsupported `find -type` '{val}'"),
                    });
                }
                pidx += 2;
            }
            "-name" | "-iname" | "-path" => {
                if pred_args.get(pidx + 1).is_none() {
                    return Err(SafetyError::InvalidPath {
                        path: item.path.clone(),
                        reason: format!("`find {tok}` missing pattern argument"),
                    });
                }
                pidx += 2;
            }
            "!" | "-not" | "-and" | "-or" | "-o" | "-empty" | "-print" => {
                pidx += 1;
            }
            "-delete" => {
                saw_delete = true;
                pidx += 1;
            }
            other => {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported `find` predicate '{other}'"),
                });
            }
        }
    }

    if saw_delete {
        const HOMELAB_FIND_DELETE_ALLOWLIST: [&str; 8] = [
            "/var/cache/libvirt",
            "/var/cache/incus",
            "/var/lib/rancher/k3s/agent/images",
            "/var/lib/plexmediaserver/Library/Application Support/Plex Media Server/Cache/Transcode",
            "/var/cache/jellyfin/transcodes",
            "/var/lib/jellyfin/transcodes",
            "/var/cache/immich",
            "/var/lib/incus/images",
        ];
        let homelab_cache_allowed = item.cleaner_id == "system.k8s_homelab"
            && leading_paths
                .iter()
                .all(|p| HOMELAB_FIND_DELETE_ALLOWLIST.contains(p));
        let delete_cleaner_allowed = (item.cleaner_id == "system.linux"
            && matches!(
                item.id.as_str(),
                "system.linux:coredump" | "system.linux:snap"
            ))
            || is_empty_trash_cleaner
            || homelab_cache_allowed;
        if !delete_cleaner_allowed || !has_mindepth_ge_1 {
            return Err(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "arbitrary `find -delete` is forbidden outside allowlisted cleaner profiles with -mindepth >= 1".to_string(),
            });
        }
    }
    Ok(())
}

pub(super) fn validate_allowlisted_cli_command(
    guard: &SafetyGuard,
    item: &CleanItem,
    program: &str,
    args: &[String],
) -> Result<(), SafetyError> {
    if has_unsafe_control_or_nul(program) || args.iter().any(|a| has_unsafe_control_or_nul(a)) {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "CLI command contains NUL or newline control characters".to_string(),
        });
    }
    if is_disallowed_shell_program(program) {
        let stem = program_stem_lower(program);
        if stem == "powershell" {
            if !is_bare_or_trusted_system_exe(program) {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "powershell path must be bare or standard Windows System32 path"
                        .to_string(),
                });
            }
            if item.cleaner_id == "uninstaller.app"
                && item.id.starts_with("app.windows:")
                && args.len() == 4
                && args[0] == "-NoProfile"
                && args[1] == "-NonInteractive"
                && args[2] == "-Command"
                && let Some(pkg) = args[3]
                    .strip_prefix("Remove-AppxPackage -Package '")
                    .and_then(|s| s.strip_suffix('\''))
                && !pkg.is_empty()
                && pkg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
            {
                return Ok(());
            }
            if item.cleaner_id == "system.windows"
                && args.len() == 3
                && args[0] == "-NoProfile"
                && args[1] == "-Command"
                && is_valid_cln01_windows_powershell_script(&args[2])
            {
                return Ok(());
            }
        }
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("disallowed shell interpreter '{program}' in CLI command"),
        });
    }
    if is_env_wrapper_program(program) {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "env wrapper is forbidden in CLI commands".to_string(),
        });
    }

    let stem = program_stem_lower(program);
    let is_win_uninstaller_item =
        item.cleaner_id == "uninstaller.app" && item.id.starts_with("app.windows:");

    if stem != "control"
        && stem != "msiexec"
        && !is_win_uninstaller_item
        && !is_bare_or_trusted_system_exe(program)
    {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!(
                "CLI executable '{program}' must be a bare binary name or trusted system path"
            ),
        });
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match stem.as_str() {
        "git" => validate_git_cli_command(guard, item, args),
        "find" => validate_find_cli_args(guard, item, args),
        "journalctl" => {
            let valid = matches!(arg_refs.as_slice(), [flag] if (flag.starts_with("--vacuum-time=")
            || flag.starts_with("--vacuum-size="))
            && flag
                .split_once('=')
                .is_some_and(|(_, v)| {
                    !v.is_empty()
                        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
                }));
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported journalctl args: {}", args.join(" ")),
                })
            }
        }
        "paccache" => {
            if matches!(arg_refs.as_slice(), ["-r", "-k", k] if !k.is_empty() && k.chars().all(|c| c.is_ascii_digit()))
            {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported paccache args: {}", args.join(" ")),
                })
            }
        }
        "pacman" => {
            let valid = matches!(arg_refs.as_slice(), ["-Sc"] | ["-Sc", "--noconfirm"])
                || matches!(
                    arg_refs.as_slice(),
                    ["-Rs", "--noconfirm", pkg] if is_safe_pkg_token(pkg) && !pkg.contains('/')
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported pacman args: {}", args.join(" ")),
                })
            }
        }
        "apt-get" => {
            let valid = matches!(arg_refs.as_slice(), ["clean"])
                || matches!(
                    arg_refs.as_slice(),
                    ["remove", "-y", pkg] if is_safe_pkg_token(pkg) && !pkg.contains('/')
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported apt-get args: {}", args.join(" ")),
                })
            }
        }
        "dnf" => {
            let valid = matches!(arg_refs.as_slice(), ["clean", "all"])
                || matches!(
                    arg_refs.as_slice(),
                    ["remove", "-y", pkg] if is_safe_pkg_token(pkg) && !pkg.contains('/')
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported dnf args: {}", args.join(" ")),
                })
            }
        }
        "flatpak" => {
            let valid = matches!(
                arg_refs.as_slice(),
                ["uninstall", "--user" | "--system", "--unused", "-y"]
            ) || matches!(
                arg_refs.as_slice(),
                ["uninstall", "-y", pkg] if is_safe_pkg_token(pkg)
            );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported flatpak args: {}", args.join(" ")),
                })
            }
        }
        "brew" => {
            let valid = matches!(arg_refs.as_slice(), ["cleanup", "--prune=all"])
                || matches!(arg_refs.as_slice(), ["uninstall", pkg] if is_safe_pkg_token(pkg))
                || matches!(
                    arg_refs.as_slice(),
                    ["uninstall", "--cask", pkg] if is_safe_pkg_token(pkg)
                );
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported brew args: {}", args.join(" ")),
                })
            }
        }
        "nix-collect-garbage" => {
            if matches!(arg_refs.as_slice(), ["-d"]) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported nix-collect-garbage args: {}", args.join(" ")),
                })
            }
        }
        "nix-env" => {
            let valid_prefix = arg_refs.len() >= 4
                && arg_refs[0] == "--profile"
                && arg_refs[2] == "--delete-generations";
            if !valid_prefix {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported nix-env args: {}", args.join(" ")),
                });
            }
            let prof_path = Path::new(arg_refs[1]);
            if prof_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
                || guard.is_protected_path(prof_path)
            {
                return Err(SafetyError::ProtectedPath {
                    path: prof_path.to_path_buf(),
                    reason: "nix-env profile path is protected or invalid".to_string(),
                });
            }
            let gens_ok = arg_refs[3..].iter().all(|g| {
                *g == "old"
                    || (!g.is_empty() && g.chars().all(|c| c.is_ascii_digit()))
                    || g.strip_prefix('+')
                        .is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
            });
            if gens_ok {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "invalid nix-env generation specifiers".to_string(),
                })
            }
        }
        "nh" => {
            if matches!(arg_refs.as_slice(), ["clean", "all", "--keep", k] if !k.is_empty() && k.chars().all(|c| c.is_ascii_digit()))
            {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported nh args: {}", args.join(" ")),
                })
            }
        }
        "tmutil" => {
            if matches!(
                arg_refs.as_slice(),
                ["thinlocalsnapshots", "/", a, b]
                    if !a.is_empty()
                        && a.chars().all(|c| c.is_ascii_digit())
                        && !b.is_empty()
                        && b.chars().all(|c| c.is_ascii_digit())
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported tmutil args: {}", args.join(" ")),
                })
            }
        }
        "xcrun" => {
            if matches!(
                arg_refs.as_slice(),
                ["simctl", "runtime", "delete", rid] if is_safe_pkg_token(rid) && !rid.contains('/')
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported xcrun args: {}", args.join(" ")),
                })
            }
        }
        "mise" => {
            if matches!(
                arg_refs.as_slice(),
                ["uninstall", "--yes", spec] if is_safe_pkg_token(spec)
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported mise args: {}", args.join(" ")),
                })
            }
        }
        "uv" => {
            let valid_sub = matches!(
                arg_refs.as_slice(),
                ["cache", "clean" | "prune", "--cache-dir", _]
            );
            if !valid_sub {
                return Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported uv args: {}", args.join(" ")),
                });
            }
            let dir = Path::new(arg_refs[3]);
            if dir.components().any(|c| matches!(c, Component::ParentDir))
                || guard.is_protected_path(dir)
            {
                return Err(SafetyError::ProtectedPath {
                    path: dir.to_path_buf(),
                    reason: "uv --cache-dir target is protected or invalid".to_string(),
                });
            }
            if !elevated_paths_match(dir, &item.path) {
                return Err(SafetyError::SymlinkEscape {
                    path: dir.to_path_buf(),
                    target: dir.to_path_buf(),
                    allowed_root: item.path.clone(),
                });
            }
            Ok(())
        }
        "go" => {
            if matches!(arg_refs.as_slice(), ["clean", "-modcache"]) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported go args: {}", args.join(" ")),
                })
            }
        }
        "agy" => validate_agy_conversations_args(item, &arg_refs),
        "container" => {
            if matches!(
                arg_refs.as_slice(),
                ["prune"]
                    | ["image", "prune"]
                    | ["image", "prune", "--all"]
                    | ["image", "prune", "-a"]
                    | ["volume", "prune"]
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported container args: {}", args.join(" ")),
                })
            }
        }
        "docker" | "podman" | "nerdctl" | "finch" => {
            let (context_valid, effective_args): (bool, &[&str]) =
                if stem == "docker" && arg_refs.first() == Some(&"--context") {
                    match arg_refs.as_slice() {
                        ["--context", ctx_name, rest @ ..] => {
                            (is_valid_docker_context_name(ctx_name), rest)
                        }
                        _ => (false, &[]),
                    }
                } else {
                    (true, arg_refs.as_slice())
                };
            let valid_prune = context_valid
                && matches!(
                    effective_args,
                    [
                        "system" | "builder" | "image" | "container" | "volume" | "network",
                        "prune",
                        "-f" | "--force"
                    ] | [
                        "system" | "builder" | "image" | "container" | "volume" | "network",
                        "prune",
                        "-a" | "--all",
                        "-f" | "--force"
                    ] | [
                        "system" | "builder" | "image" | "container" | "volume" | "network",
                        "prune",
                        "-f" | "--force",
                        "-a" | "--all"
                    ]
                );
            let valid_buildx = context_valid
                && stem == "docker"
                && effective_args.len() >= 4
                && effective_args[0] == "buildx"
                && effective_args[1] == "rm"
                && effective_args[2] == "-f"
                && effective_args[3..].iter().all(|b| {
                    !b.is_empty()
                        && !b.starts_with('-')
                        && b.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                });
            if valid_prune || valid_buildx {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported {stem} args: {}", args.join(" ")),
                })
            }
        }
        "crictl" => validate_crictl_cli_args(item, &arg_refs),
        "k3s" => {
            if arg_refs.first() == Some(&"crictl") {
                validate_crictl_cli_args(item, &arg_refs[1..])
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported k3s args: {}", args.join(" ")),
                })
            }
        }
        "incus" => {
            if matches!(
                arg_refs.as_slice(),
                ["image", "delete", id] if is_safe_pkg_token(id) && !id.contains('/')
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported incus args: {}", args.join(" ")),
                })
            }
        }
        "dism" => {
            if matches!(
                arg_refs.as_slice(),
                ["/Online", "/Cleanup-Image", "/StartComponentCleanup"]
                    | [
                        "/Online",
                        "/Cleanup-Image",
                        "/StartComponentCleanup",
                        "/ResetBase"
                    ]
            ) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported dism args: {}", args.join(" ")),
                })
            }
        }
        "control" => {
            if matches!(arg_refs.as_slice(), ["appwiz.cpl"]) {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported control.exe args: {}", args.join(" ")),
                })
            }
        }
        "msiexec" if is_win_uninstaller_item => {
            let valid = !arg_refs.is_empty()
                && is_valid_msi_guid_arg(arg_refs[0])
                && arg_refs[1..].iter().all(|a| {
                    *a == "/qn"
                        || *a == "/norestart"
                        || (a.contains('=')
                            && !a.starts_with(['/', '-'])
                            && !a
                                .chars()
                                .any(|c| matches!(c, '&' | '|' | ';' | '<' | '>' | '`' | '$')))
                });
            if valid {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("unsupported msiexec uninstall args: {}", args.join(" ")),
                })
            }
        }
        _ if is_win_uninstaller_item => {
            let blocked_host = matches!(
                stem.as_str(),
                "wscript"
                    | "cscript"
                    | "mshta"
                    | "rundll32"
                    | "regsvr32"
                    | "python"
                    | "python3"
                    | "perl"
                    | "ruby"
                    | "node"
                    | "curl"
                    | "wget"
            );
            let prog_path = Path::new(program);
            let is_exe = program.to_ascii_lowercase().ends_with(".exe")
                && !prog_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir));
            let args_safe = !args.is_empty()
                && args.iter().all(|a| {
                    let lower = a.to_ascii_lowercase();
                    lower != "/c"
                        && lower != "-c"
                        && lower != "-command"
                        && lower != "-encodedcommand"
                        && !a
                            .chars()
                            .any(|c| matches!(c, '&' | '|' | ';' | '<' | '>' | '`' | '$'))
                });
            if !blocked_host && is_exe && args_safe {
                Ok(())
            } else {
                Err(SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: format!("rejected unallowlisted Windows uninstaller '{program}'"),
                })
            }
        }
        _ => Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: format!("executable '{program}' is not in the CLI cleanup allowlist"),
        }),
    }
}

pub(super) fn validate_cli_command(
    guard: &SafetyGuard,
    item: &CleanItem,
    program: &str,
    args: &[String],
) -> Result<(), BroomieError> {
    validate_allowlisted_cli_command(guard, item, program, args)
        .map_err(BroomieError::SafetyViolation)
}

pub(super) fn validate_git_cli_command(
    guard: &SafetyGuard,
    item: &CleanItem,
    args: &[String],
) -> Result<(), SafetyError> {
    if args.iter().any(|a| has_forbidden_git_override_flag(a)) {
        return Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "forbidden git override flag in CLI command".to_string(),
        });
    }

    let Some(wt_idx) = args.iter().position(|a| a == "worktree") else {
        return validate_git_optimize_args(guard, None, args).map_err(|e| match e {
            BroomieError::SafetyViolation(se) => se,
            other => SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: other.to_string(),
            },
        });
    };

    let mut repo_arg: Option<&str> = None;
    let mut idx = 0usize;
    while idx < wt_idx {
        if args[idx] == "-C" {
            repo_arg = args.get(idx + 1).map(String::as_str);
            idx += 2;
        } else {
            idx += 1;
        }
    }
    let repo_raw = repo_arg.ok_or_else(|| SafetyError::InvalidPath {
        path: item.path.clone(),
        reason: "git worktree cleanup requires explicit `-C <repo_root>` argument".to_string(),
    })?;
    let repo_path = Path::new(repo_raw);
    if !repo_path.is_absolute()
        || repo_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || guard.is_protected_path(repo_path)
    {
        return Err(SafetyError::ProtectedPath {
            path: repo_path.to_path_buf(),
            reason: "invalid or protected repository root for git worktree cleanup".to_string(),
        });
    }

    let subcmd = args.get(wt_idx + 1).map(String::as_str);
    match subcmd {
        Some("prune") => Ok(()),
        Some("remove") => {
            let target_raw = args[wt_idx + 2..]
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
                .ok_or_else(|| SafetyError::InvalidPath {
                    path: item.path.clone(),
                    reason: "git worktree remove requires a target worktree path".to_string(),
                })?;
            let wt_path = Path::new(target_raw);
            if !wt_path.is_absolute()
                || wt_path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
                || guard.is_protected_path(wt_path)
            {
                return Err(SafetyError::ProtectedPath {
                    path: wt_path.to_path_buf(),
                    reason: "target worktree path is invalid or protected".to_string(),
                });
            }

            let repo_canon = canonicalize_or_lexical(repo_path);
            let wt_canon = canonicalize_or_lexical(wt_path);
            if guard.is_protected_path(&repo_canon) {
                return Err(SafetyError::ProtectedPath {
                    path: repo_canon,
                    reason:
                        "repository root resolves into a protected path for git worktree cleanup"
                            .to_string(),
                });
            }
            if guard.is_protected_path(&wt_canon) {
                return Err(SafetyError::ProtectedPath {
                    path: wt_canon,
                    reason: "target worktree path resolves into a protected path".to_string(),
                });
            }
            if canonical_path_within(&repo_canon, &wt_canon) {
                return Err(SafetyError::ProtectedPath {
                    path: wt_path.to_path_buf(),
                    reason: "refusing to remove the primary git repository worktree".to_string(),
                });
            }
            Ok(())
        }
        _ => Err(SafetyError::InvalidPath {
            path: item.path.clone(),
            reason: "unsupported git worktree subcommand".to_string(),
        }),
    }
}

fn has_forbidden_git_override_flag(arg: &str) -> bool {
    arg.contains('\0')
        || arg.contains('\r')
        || arg.contains('\n')
        || arg == "-c"
        || arg.starts_with("-c=")
        || (arg.starts_with("-c") && arg.len() > 2 && arg != "-commit")
        || arg == "--config-env"
        || arg.starts_with("--config-env=")
        || arg == "--exec-path"
        || arg.starts_with("--exec-path=")
        || arg == "--git-dir"
        || arg.starts_with("--git-dir=")
        || arg == "--work-tree"
        || arg.starts_with("--work-tree=")
        || arg == "--upload-pack"
        || arg.starts_with("--upload-pack=")
        || arg == "--receive-pack"
        || arg.starts_with("--receive-pack=")
        || arg == "--no-replace-objects"
        || arg == "-P"
        || arg == "--paginate"
        || (arg.starts_with("--prune=") && arg != "--prune=14.days.ago")
}

/// Strictly validates an allowlisted non-destructive Git maintenance / optimization argument vector
/// (`-C <repo_root>` followed by `worktree prune`, `gc`, `repack`, `commit-graph write`, `lfs prune`,
/// or `count-objects -v`).
pub fn validate_git_optimize_args(
    guard: &SafetyGuard,
    expected_repo_root: Option<&Path>,
    args: &[String],
) -> Result<(), BroomieError> {
    if args.iter().any(|a| has_forbidden_git_override_flag(a)) {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: expected_repo_root
                .map(Path::to_path_buf)
                .unwrap_or_default(),
            reason: "forbidden git override or unsafe prune flag".to_string(),
        }));
    }
    if args.len() < 3 || args[0] != "-C" {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: expected_repo_root
                .map(Path::to_path_buf)
                .unwrap_or_default(),
            reason: "git maintenance command must begin with `-C <repo_root>`".to_string(),
        }));
    }
    let repo_path = Path::new(&args[1]);
    if !repo_path.is_absolute()
        || repo_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || guard.is_protected_path(repo_path)
    {
        return Err(BroomieError::SafetyViolation(SafetyError::ProtectedPath {
            path: repo_path.to_path_buf(),
            reason: "invalid or protected repository root for git optimization".to_string(),
        }));
    }
    if let Some(expected) = expected_repo_root
        && canonicalize_or_lexical(repo_path) != canonicalize_or_lexical(expected)
    {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: repo_path.to_path_buf(),
            reason: "git `-C` path does not match requested repository root".to_string(),
        }));
    }
    if !std::fs::symlink_metadata(repo_path.join(".git"))
        .is_ok_and(|m| !is_link_like(&m) && m.file_type().is_dir())
    {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: repo_path.to_path_buf(),
            reason: "target directory does not contain a `.git` repository directory".to_string(),
        }));
    }

    let rest: Vec<&str> = args[2..].iter().map(String::as_str).collect();
    let allowed = matches!(
        rest.as_slice(),
        ["worktree", "prune"]
            | ["worktree", "prune", "--dry-run"]
            | ["gc", "--auto"]
            | ["gc", "--prune=14.days.ago"]
            | ["gc", "--aggressive", "--prune=14.days.ago"]
            | ["repack", "-a", "-d", "-f", "--depth=50", "--window=250"]
            | ["repack", "-a", "-d", "--depth=50", "--window=250"]
            | ["commit-graph", "write", "--reachable", "--changed-paths"]
            | ["lfs", "prune"]
            | ["lfs", "prune", "--dry-run"]
            | ["count-objects", "-v"]
    );
    if !allowed {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: repo_path.to_path_buf(),
            reason: format!("unsupported git optimization command: {}", rest.join(" ")),
        }));
    }
    Ok(())
}

fn is_virtual_container_path(program: &str, path: &Path) -> bool {
    let bin = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    let is_container_cli = bin.eq_ignore_ascii_case("docker")
        || bin.eq_ignore_ascii_case("docker.exe")
        || bin.eq_ignore_ascii_case("podman")
        || bin.eq_ignore_ascii_case("podman.exe")
        || bin.eq_ignore_ascii_case("nerdctl")
        || bin.eq_ignore_ascii_case("nerdctl.exe")
        || bin.eq_ignore_ascii_case("finch")
        || bin.eq_ignore_ascii_case("finch.exe")
        || bin.eq_ignore_ascii_case("container");
    is_container_cli
        || bin.eq_ignore_ascii_case("agy")
        || bin.eq_ignore_ascii_case("agy.exe")
        || path == Path::new("/var/lib/docker")
        || path == Path::new("/var/lib/containers")
        || path == Path::new("/var/lib/containerd")
}

pub(super) fn parse_reclaimed_bytes_from_cli_stdout(stdout: &str) -> Option<u64> {
    for line in stdout.lines().rev() {
        let lower = line.to_ascii_lowercase();
        // `agy conversations clean` reports:
        // `Deleted 4701 conversation(s), reclaimed 30.89 GB.`
        // `agy conversations compact` reports:
        // `Compacted 12 conversation(s), reclaimed 1.25 GB.`
        if (lower.contains("conversation") || lower.contains("compacted"))
            && let Some(pos) = lower.find("reclaimed")
        {
            let tail = line[pos + "reclaimed".len()..].trim_start_matches([':', ' ']);
            let value: String = tail
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            return Some(broomie_cleaners::dev::docker::parse_human_size(
                value.trim_end_matches('.'),
            ));
        }
        if let Some(pos) = lower.find("total reclaimed space:") {
            let value_part = &line[pos + "total reclaimed space:".len()..];
            return Some(broomie_cleaners::dev::docker::parse_human_size(
                value_part.trim(),
            ));
        }
        if let Some(pos) = lower.find("reclaimed space:") {
            let value_part = &line[pos + "reclaimed space:".len()..];
            return Some(broomie_cleaners::dev::docker::parse_human_size(
                value_part.trim(),
            ));
        }
    }
    None
}

pub(super) fn execute_cli_command_measured(
    program: &str,
    args: &[String],
    path: &Path,
    estimated_size_bytes: u64,
    cancel: &CancellationToken,
) -> Result<u64, BroomieError> {
    execute_cli_command_measured_with_prepend_path(
        program,
        args,
        path,
        estimated_size_bytes,
        None,
        cancel,
    )
}

pub(super) fn execute_cli_command_measured_with_prepend_path(
    program: &str,
    args: &[String],
    path: &Path,
    estimated_size_bytes: u64,
    prepend_path_dir: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<u64, BroomieError> {
    let is_virtual = is_virtual_container_path(program, path);
    let pre_local_meta = if !is_virtual && !path.as_os_str().is_empty() {
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| !m.file_type().is_symlink())
    } else {
        None
    };

    let before_bytes = if pre_local_meta.is_some() {
        broomie_cleaners::fs_util::measure_path(path, cancel)
            .map(|(bytes, _)| bytes)
            .unwrap_or(0)
    } else {
        0
    };

    let stdout = run_bounded_cli_command_inner(
        program,
        args,
        None,
        DEFAULT_CLI_TIMEOUT,
        Some(path),
        prepend_path_dir,
        cancel,
    )?;

    if pre_local_meta.is_some() {
        let after_bytes = if std::fs::symlink_metadata(path).is_ok() {
            broomie_cleaners::fs_util::measure_path(path, cancel)
                .map(|(bytes, _)| bytes)
                .unwrap_or(0)
        } else {
            0
        };
        return Ok(before_bytes.saturating_sub(after_bytes));
    }

    if let Some(parsed) = parse_reclaimed_bytes_from_cli_stdout(&stdout) {
        return Ok(parsed);
    }

    if is_virtual {
        return Ok(estimated_size_bytes);
    }

    // For non-virtual filesystem paths that no longer exist before execution, report 0 rather
    // than claiming phantom freed space.
    Ok(0)
}

pub(super) enum CliFallbackOutcome {
    Cleaned {
        outcome_label: String,
        freed_bytes: u64,
    },
    Skipped {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CliToolUnavailableKind {
    MissingBinary,
    UnconfiguredShim,
}

fn is_version_manager_program(program: &str) -> bool {
    matches!(
        program_stem_lower(program).as_str(),
        "mise"
            | "asdf"
            | "rtx"
            | "pyenv"
            | "rbenv"
            | "nodenv"
            | "goenv"
            | "phpenv"
            | "jenv"
            | "tfenv"
            | "rustup"
            | "volta"
    )
}

fn strip_ansi_and_normalize_controls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI: ESC [ params/intermediates final
                Some('[') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if ('\x40'..='\x7e').contains(&next) {
                            chars.next();
                            break;
                        }
                        if !('\x20'..='\x3f').contains(&next) {
                            break;
                        }
                        chars.next();
                    }
                }
                // OSC / DCS / SOS / PM / APC: terminated by BEL, ST (ESC \), or newline
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if next == '\n' || next == '\r' {
                            break;
                        }
                        chars.next();
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // nF / Fe / Fp sequences
                Some(c) if ('\x20'..='\x2f').contains(&c) => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if ('\x30'..='\x7e').contains(&next) {
                            chars.next();
                            break;
                        }
                        if !('\x20'..='\x2f').contains(&next) {
                            break;
                        }
                        chars.next();
                    }
                }
                Some(c) if ('\x30'..='\x7e').contains(&c) => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn is_unconfigured_shim_text(lower: &str) -> bool {
    let is_mise_shim = lower.contains("no version is set for shim")
        || (lower.contains("mise error")
            && (lower.contains("shim:")
                || lower.contains("no version")
                || lower.contains("not installed")));
    let is_asdf_rtx_shim = lower.contains("no preset version installed for command")
        || lower.contains("no version is set for command")
        || (lower.contains("asdf:") && lower.contains("no version"));
    let is_langenv_shim = [
        "pyenv:", "rbenv:", "nodenv:", "goenv:", "phpenv:", "jenv:", "tfenv:",
    ]
    .iter()
    .any(|prefix| lower.contains(prefix))
        && (lower.contains("command not found")
            || lower.contains("is not installed")
            || lower.contains("no version"));
    let is_rustup_shim = lower.contains("no default is configured for toolchain")
        || lower.contains("rustup could not choose a version");
    let is_volta_shim = (lower.contains("volta:") || lower.contains("volta error:"))
        && (lower.contains("is not available")
            || lower.contains("could not locate")
            || lower.contains("no default"));

    is_mise_shim || is_asdf_rtx_shim || is_langenv_shim || is_rustup_shim || is_volta_shim
}

fn is_mise_shim_boilerplate_line(lower: &str) -> bool {
    lower.starts_with("mise error version:")
        || lower.starts_with("mise error run with --verbose")
        || lower.starts_with("mise error run with `mise")
}

pub(super) fn truncate_middle_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return text.to_string();
    }
    if max_chars <= 4 {
        let end = text
            .char_indices()
            .nth(max_chars.saturating_sub(1))
            .map_or(text.len(), |(idx, _)| idx);
        return format!("{}…", &text[..end]);
    }
    let budget = max_chars - 1;
    let head_chars = (budget * 2) / 5;
    let tail_chars = budget - head_chars;
    let head_end = text
        .char_indices()
        .nth(head_chars)
        .map_or(text.len(), |(idx, _)| idx);
    let tail_start = text
        .char_indices()
        .nth(total_chars - tail_chars)
        .map_or(0, |(idx, _)| idx);
    let head = text[..head_end].trim_end();
    let tail = text[tail_start..].trim_start();
    format!("{head}…{tail}")
}

fn looks_like_long_path_token(core: &str, min_chars: usize) -> bool {
    if core.chars().count() <= min_chars {
        return false;
    }
    let bytes = core.as_bytes();
    let looks_rooted = core.starts_with('/')
        || core.starts_with(r"\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'));
    if !looks_rooted {
        return false;
    }
    core.bytes().filter(|&b| b == b'/' || b == b'\\').count() >= 3
}

fn compact_path_str(core: &str, max_chars: usize) -> String {
    if core.chars().count() <= max_chars {
        return core.to_string();
    }
    let backslash_count = core.bytes().filter(|&b| b == b'\\').count();
    let slash_count = core.bytes().filter(|&b| b == b'/').count();
    let sep = if backslash_count > slash_count {
        '\\'
    } else {
        '/'
    };

    let (prefix_tag, rest) = if core.as_bytes().get(..8).is_some_and(|prefix| {
        prefix.eq_ignore_ascii_case(br"\\?\unc\") || prefix.eq_ignore_ascii_case(b"//?/unc/")
    }) {
        (&core[..8], &core[8..])
    } else if let Some(after) = core
        .strip_prefix(r"\\?\")
        .or_else(|| core.strip_prefix("//?/"))
    {
        (&core[..4], after)
    } else if let Some(after) = core.strip_prefix(r"\\").or_else(|| core.strip_prefix("//")) {
        (&core[..2], after)
    } else if let Some(after) = core.strip_prefix('/') {
        ("/", after)
    } else {
        ("", core)
    };

    let segs: Vec<&str> = rest.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    if segs.len() >= 4 {
        let head = format!("{prefix_tag}{}{sep}{}", segs[0], segs[1]);
        let tail = format!("{}{sep}{}", segs[segs.len() - 2], segs[segs.len() - 1]);
        let compacted = format!("{head}{sep}…{sep}{tail}");
        if compacted.chars().count() <= max_chars {
            return compacted;
        }
        if compacted.chars().count() < core.chars().count() {
            return truncate_middle_chars(&compacted, max_chars);
        }
    }
    truncate_middle_chars(core, max_chars)
}

pub(super) fn compact_path_display(path: &Path, max_chars: usize) -> String {
    let raw = path.to_string_lossy();
    compact_path_str(&raw, max_chars)
}

pub(super) fn compact_embedded_long_paths(text: &str) -> String {
    const LONG_PATH_THRESHOLD_CHARS: usize = 64;
    const COMPACTED_PATH_MAX_CHARS: usize = 48;

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(ws_end) = rest.find(|c: char| !c.is_whitespace()) {
            if ws_end > 0 {
                out.push_str(&rest[..ws_end]);
                rest = &rest[ws_end..];
            }
        } else {
            out.push_str(rest);
            break;
        }

        let tok_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let tok = &rest[..tok_end];
        rest = &rest[tok_end..];

        let lead_trim: &[char] = &['(', '[', '{', '"', '\'', '`'];
        let trail_trim: &[char] = &[')', ']', '}', '"', '\'', '`', ':', ',', ';', '.'];
        let core_start = tok
            .find(|c: char| !lead_trim.contains(&c))
            .unwrap_or(tok.len());
        let after_lead = &tok[core_start..];
        let core_len = after_lead
            .rfind(|c: char| !trail_trim.contains(&c))
            .map_or(0, |idx| {
                idx + after_lead[idx..].chars().next().map_or(1, char::len_utf8)
            });
        let lead = &tok[..core_start];
        let core = &after_lead[..core_len];
        let trail = &after_lead[core_len..];

        if looks_like_long_path_token(core, LONG_PATH_THRESHOLD_CHARS) {
            out.push_str(lead);
            out.push_str(&compact_path_str(core, COMPACTED_PATH_MAX_CHARS));
            out.push_str(trail);
        } else {
            out.push_str(tok);
        }
    }
    out
}

fn truncate_chars_with_ellipsis(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = text.char_indices();
    if let Some((cutoff_byte, _)) = iter.nth(max_chars) {
        let prefix_end = text
            .char_indices()
            .nth(max_chars - 1)
            .map_or(cutoff_byte, |(idx, _)| idx);
        let trimmed = text[..prefix_end].trim_end();
        format!("{trimmed}…")
    } else {
        text.to_string()
    }
}

pub(super) fn classify_cli_tool_unavailable_reason(
    program: &str,
    reason: &str,
) -> Option<CliToolUnavailableKind> {
    let cleaned = strip_ansi_and_normalize_controls(reason);
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("was not found in path or standard toolchain directories") {
        return Some(CliToolUnavailableKind::MissingBinary);
    }
    if is_version_manager_program(program) {
        return None;
    }
    if is_unconfigured_shim_text(&lower) {
        Some(CliToolUnavailableKind::UnconfiguredShim)
    } else {
        None
    }
}

pub(crate) fn is_cli_tool_unavailable(err: &BroomieError) -> bool {
    matches!(
        err,
        BroomieError::CommandFailed { program, reason }
            if classify_cli_tool_unavailable_reason(program, reason).is_some()
    )
}

pub(crate) fn sanitize_cli_shim_error(program: &str, err: BroomieError) -> BroomieError {
    const MAX_SHIM_ERROR_DETAIL_CHARS: usize = 240;

    let BroomieError::CommandFailed {
        program: err_prog,
        reason,
    } = err
    else {
        return err;
    };
    if is_version_manager_program(program)
        || is_version_manager_program(&err_prog)
        || classify_cli_tool_unavailable_reason(program, &reason)
            != Some(CliToolUnavailableKind::UnconfiguredShim)
    {
        return BroomieError::CommandFailed {
            program: err_prog,
            reason,
        };
    }

    let cleaned_full = strip_ansi_and_normalize_controls(&reason);
    let lines: Vec<&str> = cleaned_full
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();

    let primary_line = lines
        .iter()
        .copied()
        .find(|line| {
            let lower = line.to_ascii_lowercase();
            !is_mise_shim_boilerplate_line(&lower) && is_unconfigured_shim_text(&lower)
        })
        .or_else(|| {
            lines
                .iter()
                .copied()
                .find(|line| !is_mise_shim_boilerplate_line(&line.to_ascii_lowercase()))
        })
        .unwrap_or(cleaned_full.as_str())
        .trim();

    let without_prefix = if primary_line.len() >= 11
        && primary_line.is_char_boundary(11)
        && primary_line[..11].eq_ignore_ascii_case("mise error ")
    {
        primary_line[11..].trim()
    } else {
        primary_line
    };

    let single_line = without_prefix
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let compacted = compact_embedded_long_paths(&single_line);
    let detail = truncate_chars_with_ellipsis(&compacted, MAX_SHIM_ERROR_DETAIL_CHARS);

    BroomieError::CommandFailed {
        program: err_prog,
        reason: format!(
            "version-manager shim for `{program}` has no configured toolchain ({detail})"
        ),
    }
}

/// Returns `true` only for allowlisted non-elevated `CliCommand` items whose `item.path` is a
/// safe, self-contained disposable cache directory where direct `SafetyGuard` cleanup is equivalent
/// to running the CLI tool. Virtual/opaque commands (`docker`, `brew`, `pacman`, `flatpak`,
/// `git`, `tmutil`, `nix-env`, `uv cache prune`, etc.) ALWAYS return `false`.
pub fn cli_command_supports_safe_dir_fallback(
    item: &CleanItem,
    program: &str,
    args: &[String],
) -> bool {
    if item.requires_elevation.is_some() || item.path.as_os_str().is_empty() {
        return false;
    }
    let stem = program_stem_lower(program);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match stem.as_str() {
        "go" => {
            item.cleaner_id == "dev.go" && matches!(arg_refs.as_slice(), ["clean", "-modcache"])
        }
        "uv" => {
            item.cleaner_id == "dev.python"
                && matches!(arg_refs.as_slice(), ["cache", "clean", "--cache-dir", _])
                && elevated_paths_match(Path::new(arg_refs[3]), &item.path)
        }
        _ => false,
    }
}

impl SafetyGuard {
    pub(super) fn execute_cli_safe_dir_fallback(
        &self,
        item: &CleanItem,
        mode: DeletionMode,
        policy: DescendantExemptionPolicy,
        enforce_basket_hard_floor: bool,
        active_swaps: &HashSet<PathBuf>,
        cancel: &CancellationToken,
    ) -> Result<CliFallbackOutcome, BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if enforce_basket_hard_floor
            && let Err(err) = self.validate_basket_hard_floor_with_swaps(&item.path, active_swaps)
        {
            if is_not_found_safety_error(&err) {
                return Ok(CliFallbackOutcome::Skipped {
                    reason: VANISHED_SKIP_REASON.to_string(),
                });
            }
            return Err(safety_to_broomie(err));
        }
        if let Err(err) =
            self.validate_path_with_swaps(&item.path, item.allowed_root.as_deref(), active_swaps)
        {
            if is_not_found_safety_error(&err) {
                return Ok(CliFallbackOutcome::Skipped {
                    reason: VANISHED_SKIP_REASON.to_string(),
                });
            }
            return Err(safety_to_broomie(err));
        }

        let clean_target = normalize_leaf_target(&item.path);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(m) => m,
            Err(err) if is_not_found_io_err(&err) => {
                return Ok(CliFallbackOutcome::Skipped {
                    reason: VANISHED_SKIP_REASON.to_string(),
                });
            }
            Err(source) => {
                return Err(safety_to_broomie(SafetyError::Io {
                    path: item.path.clone(),
                    source,
                }));
            }
        };
        if is_link_like(&meta) {
            let resolved =
                resolve_symlink_target(&clean_target).unwrap_or_else(|_| item.path.clone());
            return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
                path: item.path.clone(),
                target: resolved,
                allowed_root: item
                    .allowed_root
                    .clone()
                    .or_else(|| clean_target.parent().map(Path::to_path_buf))
                    .unwrap_or_else(|| item.path.clone()),
            }));
        }
        if !meta.file_type().is_dir() {
            return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
                path: item.path.clone(),
                reason: "CLI fallback cleanup requires an existing directory target".to_string(),
            }));
        }

        if !enforce_basket_hard_floor && self.is_cloud_placeholder_path(&item.path) {
            return Ok(CliFallbackOutcome::Skipped {
                reason: "Cloud-only dataless placeholder skipped (0 local bytes)".to_string(),
            });
        }

        let before_bytes = broomie_cleaners::fs_util::measure_path(&item.path, cancel)
            .map(|(bytes, _)| bytes)
            .unwrap_or(item.size_bytes);

        let fallback_res = match mode {
            DeletionMode::Trash => self
                .safe_trash_target_with_policy_inner(
                    &item.path,
                    item.allowed_root.as_deref(),
                    policy,
                    active_swaps,
                    true,
                )
                .map(|()| "Trashed".to_string()),
            DeletionMode::Permanent => self
                .safe_remove_target_with_policy_inner(
                    &item.path,
                    item.allowed_root.as_deref(),
                    false,
                    policy,
                    active_swaps,
                    true,
                    StagingPolicy::SyncOnly,
                )
                .map(|()| "Deleted".to_string()),
            DeletionMode::Shred => self
                .safe_remove_target_with_policy_inner(
                    &item.path,
                    item.allowed_root.as_deref(),
                    true,
                    policy,
                    active_swaps,
                    true,
                    StagingPolicy::SyncOnly,
                )
                .map(|()| "Deleted".to_string()),
            DeletionMode::DryRun => unreachable!("DryRun returns before executing CleanMethod"),
        };

        match fallback_res {
            Ok(outcome_label) => {
                let after_bytes = if mode != DeletionMode::Trash
                    && std::fs::symlink_metadata(&clean_target).is_ok()
                {
                    broomie_cleaners::fs_util::measure_path(&item.path, cancel)
                        .map(|(bytes, _)| bytes)
                        .unwrap_or(0)
                } else {
                    0
                };
                Ok(CliFallbackOutcome::Cleaned {
                    outcome_label,
                    freed_bytes: before_bytes.saturating_sub(after_bytes),
                })
            }
            Err(err) if is_not_found_safety_error(&err) => Ok(CliFallbackOutcome::Skipped {
                reason: VANISHED_SKIP_REASON.to_string(),
            }),
            Err(err) if is_directory_not_empty_safety_error(&err) => {
                Ok(CliFallbackOutcome::Skipped {
                    reason: ACTIVE_MODIFICATION_SKIP_REASON.to_string(),
                })
            }
            Err(err) => Err(safety_to_broomie(err)),
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(super) fn execute_cli_command(
    program: &str,
    args: &[String],
    path: &Path,
    cancel: &CancellationToken,
) -> Result<(), BroomieError> {
    run_bounded_cli_command(program, args, DEFAULT_CLI_TIMEOUT, Some(path), cancel).map(|_| ())
}

pub(super) const MAX_CLI_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) fn run_bounded_cli_command(
    program: &str,
    args: &[String],
    timeout: Duration,
    error_path: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<String, BroomieError> {
    run_bounded_cli_command_with_stdin(program, args, None, timeout, error_path, cancel)
}

pub(super) fn prepend_dir_to_path_os(
    prepend_dir: &Path,
    base_path: Option<&std::ffi::OsStr>,
) -> Option<std::ffi::OsString> {
    let mut dirs: Vec<PathBuf> = vec![prepend_dir.to_path_buf()];
    if let Some(raw) = base_path {
        for dir in std::env::split_paths(raw) {
            if !dir.as_os_str().is_empty() && dir != prepend_dir {
                dirs.push(dir);
            }
        }
    }
    std::env::join_paths(dirs).ok()
}

pub(crate) fn run_bounded_cli_command_with_stdin(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    error_path: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<String, BroomieError> {
    run_bounded_cli_command_inner(
        program,
        args,
        stdin_bytes,
        timeout,
        error_path,
        None,
        cancel,
    )
}

fn run_bounded_cli_command_inner(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    error_path: Option<&Path>,
    prepend_path_dir: Option<&Path>,
    cancel: &CancellationToken,
) -> Result<String, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    if program.is_empty() || program.contains('\0') || args.iter().any(|a| a.contains('\0')) {
        return Err(BroomieError::CommandFailed {
            program: program.to_string(),
            reason: "invalid command or NUL byte in argument".to_string(),
        });
    }

    let io_err = |source: std::io::Error| {
        if source.kind() == std::io::ErrorKind::NotFound {
            return BroomieError::CommandFailed {
                program: program.to_string(),
                reason: format!(
                    "executable '{program}' was not found in PATH or standard toolchain directories"
                ),
            };
        }
        if let Some(path) = error_path {
            BroomieError::Other(
                SafetyError::Io {
                    path: path.to_path_buf(),
                    source,
                }
                .to_string(),
            )
        } else {
            BroomieError::CommandFailed {
                program: program.to_string(),
                reason: source.to_string(),
            }
        }
    };

    let resolved_program = broomie_platform::find_executable_in_enriched_path(program);
    let mut cmd = match resolved_program.as_deref() {
        Some(exe) => Command::new(exe),
        None => Command::new(program),
    };
    if let Some(prepend_dir) = prepend_path_dir {
        let base_path = broomie_platform::enriched_path_os().or_else(|| std::env::var_os("PATH"));
        if let Some(merged_path) = prepend_dir_to_path_os(prepend_dir, base_path.as_deref()) {
            cmd.env("PATH", merged_path);
        } else {
            broomie_platform::apply_enriched_path(&mut cmd);
        }
    } else {
        broomie_platform::apply_enriched_path(&mut cmd);
    }
    cmd.args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(io_err)?;
    #[cfg(target_os = "windows")]
    let _job_guard = broomie_platform::WindowsJobGuard::new()
        .ok()
        .filter(|job| job.assign_child_best_effort(&child));
    if let (Some(bytes), Some(mut stdin_pipe)) = (stdin_bytes, child.stdin.take()) {
        let payload = bytes.to_vec();
        std::thread::spawn(move || {
            if let Err(err) = stdin_pipe.write_all(&payload) {
                tracing::debug!(%err, "failed writing child stdin");
            } else if let Err(err) = stdin_pipe.flush() {
                tracing::debug!(%err, "failed flushing child stdin");
            }
        });
    }
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();

    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();

    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            if let Err(err) = r.by_ref().take(MAX_CLI_OUTPUT_BYTES).read_to_end(&mut buf) {
                tracing::debug!(%err, "failed reading child stdout");
            }
            drop(std::io::copy(&mut r, &mut std::io::sink()));
        }
        drop(out_tx.send(buf));
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            if let Err(err) = r.by_ref().take(MAX_CLI_OUTPUT_BYTES).read_to_end(&mut buf) {
                tracing::debug!(%err, "failed reading child stderr");
            }
            drop(std::io::copy(&mut r, &mut std::io::sink()));
        }
        drop(err_tx.send(buf));
    });

    let status = loop {
        if cancel.is_cancelled() {
            terminate_child(&mut child);
            return Err(BroomieError::Cancelled);
        }
        if started.elapsed() >= timeout {
            terminate_child(&mut child);
            return Err(BroomieError::CommandFailed {
                program: program.to_string(),
                reason: format!("timed out after {}s", timeout.as_secs()),
            });
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(source) => {
                terminate_child(&mut child);
                return Err(io_err(source));
            }
        }
    };

    let stdout_bytes = out_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();
    let stderr_bytes = err_rx
        .recv_timeout(Duration::from_millis(250))
        .unwrap_or_default();

    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    if status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        let reason = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exited with status {status}")
        };
        Err(BroomieError::CommandFailed {
            program: program.to_string(),
            reason,
        })
    }
}

pub(super) fn terminate_child(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pgid) = i32::try_from(child.id())
        && let Err(err) = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pgid),
            nix::sys::signal::Signal::SIGKILL,
        )
    {
        tracing::debug!(%err, "killpg on timed-out/cancelled child returned error");
    }
    if let Err(err) = child.kill() {
        tracing::debug!(%err, "failed to kill timed-out/cancelled child");
    }
    if let Err(err) = child.wait() {
        tracing::debug!(%err, "failed to reap timed-out/cancelled child");
    }
}

type CachedProcessSnapshot = (Vec<ProcessInfo>, HashSet<u32>);

pub(super) struct BatchProcessSnapshot {
    snapshot: std::sync::OnceLock<Result<CachedProcessSnapshot, String>>,
}

impl BatchProcessSnapshot {
    pub(super) fn new() -> Self {
        Self {
            snapshot: std::sync::OnceLock::new(),
        }
    }

    pub(super) fn get_or_probe_procs(
        &self,
        inspector: &dyn ProcessInspector,
    ) -> Result<(&[ProcessInfo], &HashSet<u32>), &str> {
        let res = self.snapshot.get_or_init(|| {
            inspector
                .list_processes_light()
                .map(|procs| {
                    let pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
                    (procs, pids)
                })
                .map_err(|err| err.to_string())
        });
        match res {
            Ok((procs, pids)) => Ok((procs.as_slice(), pids)),
            Err(reason) => Err(reason.as_str()),
        }
    }
}

pub(super) const MAX_OPERATIONS_LOG_BYTES: u64 = 10 * 1024 * 1024;

pub(super) fn append_operations_log(path: &Path, audits: &[AuditRecord]) {
    append_operations_log_with_max_bytes(path, audits, MAX_OPERATIONS_LOG_BYTES);
}

fn operations_log_rotated_path(path: &Path) -> PathBuf {
    let mut rotated = path.as_os_str().to_os_string();
    rotated.push(".1");
    PathBuf::from(rotated)
}

pub(super) fn append_operations_log_with_max_bytes(
    path: &Path,
    audits: &[AuditRecord],
    max_bytes: u64,
) {
    if audits.is_empty() {
        return;
    }
    if let Some(parent) = path.parent()
        && let Err(err) = std::fs::create_dir_all(parent)
    {
        tracing::warn!(?parent, %err, "failed to create state directory for operations.log");
        return;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            tracing::warn!(?path, "refusing to append operations.log through symlink");
            return;
        }
        if max_bytes > 0 && meta.len() >= max_bytes {
            let rotated = operations_log_rotated_path(path);
            let rot_is_symlink = std::fs::symlink_metadata(&rotated)
                .is_ok_and(|rot_meta| rot_meta.file_type().is_symlink());
            if rot_is_symlink {
                tracing::warn!(?rotated, "refusing to rotate operations.log onto symlink");
            } else if let Err(err) = std::fs::rename(path, &rotated) {
                tracing::warn!(
                    ?path,
                    ?rotated,
                    %err,
                    "failed rotating operations.log; continuing append so audit records are not dropped"
                );
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                    if let Ok(rf) = OpenOptions::new()
                        .read(true)
                        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
                        .open(&rotated)
                        && let Err(err) = rf.set_permissions(std::fs::Permissions::from_mode(0o600))
                    {
                        tracing::warn!(
                            ?rotated,
                            %err,
                            "failed tightening rotated operations.log.1 permissions to 0600"
                        );
                    }
                }
            }
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) => {
            tracing::warn!(?path, %err, "failed to open operations.log for append");
            return;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata() {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0
                && let Err(err) = file.set_permissions(std::fs::Permissions::from_mode(0o600))
            {
                tracing::warn!(?path, %err, "failed tightening operations.log permissions to 0600");
            }
        }
    }
    for rec in audits {
        let clean_path = rec.path.replace(['\r', '\n', '\t', '\0'], " ");
        let clean_err = rec
            .error_msg
            .as_deref()
            .unwrap_or("")
            .replace(['\r', '\n', '\t', '\0'], " ");
        if let Err(err) = writeln!(
            file,
            "{}\tsession={}\tmode={}\tcleaner={}\toutcome={}\tsize={}\tpath={}\terror={}",
            rec.timestamp.to_rfc3339(),
            rec.session_id,
            rec.deletion_mode,
            rec.cleaner_id,
            rec.outcome,
            rec.size_bytes,
            clean_path,
            clean_err
        ) {
            tracing::warn!(?path, %err, "failed writing audit line to operations.log");
            break;
        }
    }
}

impl SafetyGuard {
    /// Appends safety-audited operation records to `operations.log` in the state directory.
    pub(crate) fn record_operations_log(&self, audits: &[AuditRecord]) {
        append_operations_log(&self.paths.state_dir.join("operations.log"), audits);
    }
}

pub(super) struct CleanBatchAcc {
    pub(super) session_id: String,
    pub(super) mode: DeletionMode,
    pub(super) operations_log_path: PathBuf,
    pub(super) freed_bytes: u64,
    pub(super) succeeded_count: usize,
    pub(super) failed_count: usize,
    pub(super) skipped_count: usize,
    pub(super) outcomes: Vec<CleanItemOutcome>,
    pub(super) pending_audits: Vec<AuditRecord>,
    pub(super) snapshot_ref_json: Option<String>,
}

impl CleanBatchAcc {
    pub(super) fn new(capacity: usize, mode: DeletionMode, state_dir: &Path) -> Self {
        let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("clean-{}-{seq}", Utc::now().timestamp_millis());
        Self {
            session_id,
            mode,
            operations_log_path: state_dir.join("operations.log"),
            freed_bytes: 0,
            succeeded_count: 0,
            failed_count: 0,
            skipped_count: 0,
            outcomes: Vec::with_capacity(capacity),
            pending_audits: Vec::with_capacity(capacity),
            snapshot_ref_json: None,
        }
    }

    pub(super) fn set_snapshot_ref_json(&mut self, snapshot_ref_json: Option<String>) {
        self.snapshot_ref_json = snapshot_ref_json;
    }

    pub(super) fn set_session_id(&mut self, session_id: String) {
        self.session_id = session_id;
    }

    pub(super) fn push_audit(
        &mut self,
        item: &CleanItem,
        mode: DeletionMode,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        self.push_audit_with_size(item, item.size_bytes, mode, outcome, error_msg);
    }

    pub(super) fn push_audit_with_size(
        &mut self,
        item: &CleanItem,
        size_bytes: u64,
        mode: DeletionMode,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        self.push_audit_with_mode_label(
            item,
            size_bytes,
            deletion_mode_str(mode),
            outcome,
            error_msg,
        );
    }

    pub(super) fn push_audit_with_mode_label(
        &mut self,
        item: &CleanItem,
        size_bytes: u64,
        deletion_mode_label: &str,
        outcome: &str,
        error_msg: Option<String>,
    ) {
        self.pending_audits.push(AuditRecord {
            id: None,
            session_id: self.session_id.clone(),
            timestamp: Utc::now(),
            cleaner_id: item.cleaner_id.clone(),
            path: item.path.to_string_lossy().into_owned(),
            size_bytes,
            deletion_mode: deletion_mode_label.to_string(),
            risk_level: risk_level_str(item.risk).to_string(),
            outcome: outcome.to_string(),
            error_msg,
        });
    }

    pub(super) fn flush_audits(&mut self, storage: Option<&StorageDb>) -> Result<(), BroomieError> {
        if self.pending_audits.is_empty() {
            return Ok(());
        }
        if let Some(db) = storage {
            if self.snapshot_ref_json.is_some() {
                let pairs: Vec<(&AuditRecord, Option<&str>)> = self
                    .pending_audits
                    .iter()
                    .map(|rec| (rec, self.snapshot_ref_json.as_deref()))
                    .collect();
                db.record_audits_batch_with_snapshots(&pairs)?;
            } else {
                db.record_audits_batch(&self.pending_audits)?;
            }
        }
        append_operations_log(&self.operations_log_path, &self.pending_audits);
        self.pending_audits.clear();
        Ok(())
    }

    pub(super) fn push_succeeded(&mut self, item: &CleanItem, outcome: String, freed: u64) {
        self.succeeded_count += 1;
        self.freed_bytes = self.freed_bytes.saturating_add(freed);
        self.outcomes.push(CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: freed,
            outcome,
            error: None,
        });
    }

    pub(super) fn push_skipped(&mut self, item: &CleanItem, err_msg: String) {
        self.skipped_count += 1;
        self.outcomes.push(CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: item.size_bytes,
            outcome: "Skipped".to_string(),
            error: Some(err_msg),
        });
    }

    pub(super) fn push_failed(&mut self, item: &CleanItem, err_msg: String) {
        self.failed_count += 1;
        self.outcomes.push(CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: item.size_bytes,
            outcome: "Failed".to_string(),
            error: Some(err_msg),
        });
    }

    pub(super) fn into_summary(self) -> CleanSummary {
        CleanSummary {
            session_id: self.session_id,
            mode: self.mode,
            freed_bytes: self.freed_bytes,
            succeeded_count: self.succeeded_count,
            failed_count: self.failed_count,
            skipped_count: self.skipped_count,
            outcomes: self.outcomes,
        }
    }
}

fn format_bytes_ledger(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

/// Writes a human-readable Broomie Clean Ledger report to `report_path`, creating parent
/// directories if needed.
pub fn write_clean_report_ledger(
    report_path: &Path,
    summary: &CleanSummary,
    selected_items: &[CleanItem],
) -> Result<(), BroomieError> {
    use std::collections::{HashMap, HashSet};
    use std::fmt::Write as _;

    if let Some(parent) = report_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let mut risk_by_pair: HashMap<(&str, &Path), RiskLevel> = HashMap::new();
    let mut risk_by_id: HashMap<&str, RiskLevel> = HashMap::new();
    for item in selected_items {
        risk_by_pair.insert((item.id.as_str(), item.path.as_path()), item.risk);
        risk_by_id.insert(item.id.as_str(), item.risk);
    }

    let mut seen: HashSet<(String, PathBuf)> = HashSet::new();
    let mut rows = Vec::new();
    for outcome in &summary.outcomes {
        let key = (outcome.item_id.clone(), outcome.path.clone());
        if !seen.insert(key) {
            continue;
        }
        let risk = risk_by_pair
            .get(&(outcome.item_id.as_str(), outcome.path.as_path()))
            .or_else(|| risk_by_id.get(outcome.item_id.as_str()))
            .map(|r| format!("{r:?}"))
            .unwrap_or_else(|| "Unknown".to_string());
        rows.push((outcome, risk));
    }

    let mut buf = String::new();
    let fmt_err = |e: std::fmt::Error| BroomieError::Other(format!("ledger format error: {e}"));
    writeln!(buf, "Broomie Clean Ledger").map_err(fmt_err)?;
    writeln!(buf, "Session: {}", summary.session_id).map_err(fmt_err)?;
    writeln!(buf, "Mode: {:?}", summary.mode).map_err(fmt_err)?;
    writeln!(
        buf,
        "Items: {} | Total Size: {} | Succeeded: {} | Skipped: {} | Failed: {}",
        rows.len(),
        format_bytes_ledger(summary.freed_bytes),
        summary.succeeded_count,
        summary.skipped_count,
        summary.failed_count
    )
    .map_err(fmt_err)?;
    writeln!(buf).map_err(fmt_err)?;

    if rows.is_empty() {
        writeln!(buf, "(no items selected)").map_err(fmt_err)?;
    } else {
        writeln!(
            buf,
            "{:<36} {:>10} {:<8} {:<10} PATH",
            "ID", "SIZE", "RISK", "OUTCOME"
        )
        .map_err(fmt_err)?;
        for (o, risk) in rows {
            writeln!(
                buf,
                "{:<36} {:>10} {:<8} {:<10} {}",
                o.item_id,
                format_bytes_ledger(o.size_bytes),
                risk,
                o.outcome,
                o.path.display()
            )
            .map_err(fmt_err)?;
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(report_path)
        && meta.file_type().is_symlink()
    {
        return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
            path: report_path.to_path_buf(),
            target: std::fs::read_link(report_path).unwrap_or_else(|_| report_path.to_path_buf()),
            allowed_root: report_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf(),
        }));
    }

    let parent = report_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        report_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("clean-report"),
        std::process::id(),
        seq
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(buf.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, report_path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(std::fs::remove_file(&tmp_path));
        return Err(BroomieError::Io(err));
    }
    Ok(())
}
