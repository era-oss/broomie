pub(super) use super::*;

#[cfg(feature = "mutating-engine")]
pub(crate) mod helper_service_support {
    use super::*;

    pub(in crate::engine::tools_optimize) const TRUSTED_UNIX_HELPER_INSTALL_PATH: &str =
        "/usr/local/libexec/broomie-helper";
    const MACOS_BUNDLE_HELPER_REL_SUBPATH: &str = "Library/LaunchServices/dev.broomie.helper";

    pub(super) fn is_non_symlink_regular_file(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    }

    pub(in crate::engine::tools_optimize) fn resolve_helper_binary_path_from(
        startup_exe: &Path,
        current_exe: Option<&Path>,
        program_files: Option<&OsStr>,
        os: &OsKind,
    ) -> Option<PathBuf> {
        let exe_name = if matches!(os, OsKind::Windows { .. }) {
            "broomie-helper.exe"
        } else {
            "broomie-helper"
        };

        for exe in std::iter::once(startup_exe).chain(current_exe) {
            if let Some(parent) = exe.parent()
                && !parent.as_os_str().is_empty()
            {
                if matches!(os, OsKind::MacOs { .. })
                    && let Some(contents_dir) = parent.parent()
                {
                    let bundle_helper = contents_dir.join(MACOS_BUNDLE_HELPER_REL_SUBPATH);
                    if is_non_symlink_regular_file(&bundle_helper) {
                        return Some(bundle_helper);
                    }
                }
                let sibling = parent.join(exe_name);
                if is_non_symlink_regular_file(&sibling) {
                    return Some(sibling);
                }
            }
        }

        match os {
            OsKind::Linux(_) => {
                for candidate in [
                    Path::new("/usr/local/libexec/broomie-helper"),
                    Path::new("/usr/libexec/broomie-helper"),
                ] {
                    if is_non_symlink_regular_file(candidate) {
                        return Some(candidate.to_path_buf());
                    }
                }
            }
            OsKind::MacOs { .. } => {
                for candidate in [
                    Path::new("/usr/local/libexec/broomie-helper"),
                    Path::new("/usr/libexec/broomie-helper"),
                    Path::new(
                        "/Applications/Broomie.app/Contents/Library/LaunchServices/dev.broomie.helper",
                    ),
                ] {
                    if is_non_symlink_regular_file(candidate) {
                        return Some(candidate.to_path_buf());
                    }
                }
            }
            OsKind::Windows { .. } => {
                if let Some(pf) = program_files
                    && !pf.is_empty()
                {
                    let pf_path = Path::new(pf);
                    if pf_path.is_absolute() {
                        let candidate = pf_path.join("Broomie").join("broomie-helper.exe");
                        if is_non_symlink_regular_file(&candidate) {
                            return Some(candidate);
                        }
                    }
                }
                #[cfg(windows)]
                {
                    let fallback = Path::new(r"C:\Program Files\Broomie\broomie-helper.exe");
                    if is_non_symlink_regular_file(fallback) {
                        return Some(fallback.to_path_buf());
                    }
                }
            }
        }

        None
    }

    pub(super) fn resolve_helper_binary_path_for_os(os: &OsKind) -> Option<PathBuf> {
        let startup = crate::daemon::startup_exe();
        let current = std::env::current_exe().ok();
        let program_files = std::env::var_os("ProgramFiles");
        resolve_helper_binary_path_from(&startup, current.as_deref(), program_files.as_deref(), os)
    }

    #[cfg(unix)]
    fn verify_unix_dir_trust(dir: &Path) -> Result<(), String> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let meta = std::fs::symlink_metadata(dir)
            .map_err(|err| format!("failed to stat directory {}: {err}", dir.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlinked system directory {}",
                dir.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!("path {} is not a directory", dir.display()));
        }
        if meta.uid() != 0 {
            return Err(format!(
                "directory {} must be owned by root (uid=0, found uid={})",
                dir.display(),
                meta.uid()
            ));
        }
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o022) != 0 {
            return Err(format!(
                "directory {} has insecure group/world write permissions ({mode:#o})",
                dir.display()
            ));
        }
        Ok(())
    }

    fn is_unix_or_native_absolute(path: &Path) -> bool {
        path.is_absolute() || path.to_str().is_some_and(|s| s.starts_with('/'))
    }

    fn verify_unix_existing_ancestors_trusted(path: &Path) -> Result<(), String> {
        if !is_unix_or_native_absolute(path)
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "privileged Unix path must be absolute without '..': {}",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!("refusing symlinked target {}", path.display()));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!("failed to stat {}: {err}", path.display()));
                }
            }
            for ancestor in path.ancestors().skip(1) {
                if ancestor.as_os_str().is_empty() {
                    continue;
                }
                match std::fs::symlink_metadata(ancestor) {
                    Ok(_) => verify_unix_dir_trust(ancestor)?,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(format!(
                            "failed to stat ancestor {}: {err}",
                            ancestor.display()
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(in crate::engine::tools_optimize) fn verify_unix_trusted_binary_and_parents(
        path: &Path,
    ) -> Result<(), String> {
        if !is_unix_or_native_absolute(path)
            || path.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "helper binary path must be absolute without '..': {}",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            let meta = std::fs::symlink_metadata(path)
                .map_err(|err| format!("failed to stat helper binary {}: {err}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked helper binary {}",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "helper binary {} is not a regular file",
                    path.display()
                ));
            }
            if meta.uid() != 0 {
                return Err(format!(
                    "helper binary {} must be root-owned (uid=0, found uid={})",
                    path.display(),
                    meta.uid()
                ));
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o022) != 0 {
                return Err(format!(
                    "helper binary {} must not be group- or world-writable ({mode:#o})",
                    path.display()
                ));
            }
            for ancestor in path.ancestors().skip(1) {
                if ancestor.as_os_str().is_empty() {
                    continue;
                }
                verify_unix_dir_trust(ancestor)?;
            }
        }
        Ok(())
    }

    fn default_trusted_helper_install_path(os: &OsKind) -> PathBuf {
        match os {
            OsKind::Windows { .. } => {
                if let Some(pf) = std::env::var_os("ProgramFiles")
                    && !pf.is_empty()
                    && Path::new(&pf).is_absolute()
                {
                    return PathBuf::from(pf).join("Broomie").join("broomie-helper.exe");
                }
                PathBuf::from(r"C:\Program Files\Broomie\broomie-helper.exe")
            }
            OsKind::Linux(_) | OsKind::MacOs { .. } => {
                PathBuf::from(TRUSTED_UNIX_HELPER_INSTALL_PATH)
            }
        }
    }

    fn is_trusted_system_unix_helper_location(path: &Path) -> bool {
        path.starts_with("/usr/local/libexec")
            || path.starts_with("/usr/libexec")
            || path.starts_with("/usr/bin")
            || path.starts_with("/usr/local/bin")
    }

    pub(super) fn resolve_helper_install_target(
        profile: &PlatformProfile,
        resolved_bin: Option<&Path>,
    ) -> PathBuf {
        let default_target = default_trusted_helper_install_path(&profile.os);
        let Some(candidate) = resolved_bin else {
            return default_target;
        };
        match profile.os {
            OsKind::Linux(_) | OsKind::MacOs { .. } => {
                if is_trusted_system_unix_helper_location(candidate)
                    && verify_unix_trusted_binary_and_parents(candidate).is_ok()
                {
                    candidate.to_path_buf()
                } else {
                    default_target
                }
            }
            OsKind::Windows { .. } => {
                if let Some(default_dir) = default_target.parent()
                    && candidate.starts_with(default_dir)
                {
                    candidate.to_path_buf()
                } else {
                    default_target
                }
            }
        }
    }

    pub(in crate::engine::tools_optimize) fn build_windows_helper_install_ps_script(
        src_bin: &Path,
        dst_bin: &Path,
        win_plan: &WindowsHelperServicePlan,
    ) -> Result<String, BroomieError> {
        let src_str = src_bin.to_string_lossy();
        let dst_str = dst_bin.to_string_lossy();
        if src_str.contains(['\0', '\r', '\n']) || dst_str.contains(['\0', '\r', '\n']) {
            return Err(BroomieError::Other(
                "invalid NUL or newline in helper binary path".to_string(),
            ));
        }
        for arg in win_plan
            .sc_create_args
            .iter()
            .chain(win_plan.sc_privs_args.iter())
        {
            if arg.contains(['\0', '\r', '\n']) {
                return Err(BroomieError::Other(
                    "invalid NUL or newline in Windows helper service argument".to_string(),
                ));
            }
        }

        let ps_b64_expr = |raw: &str| {
            let b64 = encode_base64(raw.as_bytes());
            format!("[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))")
        };

        let dst_expr = ps_b64_expr(&dst_str);
        let copy_block = if src_bin != dst_bin {
            let src_expr = ps_b64_expr(&src_str);
            format!(
                "$src={src_expr};$dstDir=Split-Path -Parent $dst;if(-not (Test-Path -LiteralPath $dstDir)){{New-Item -ItemType Directory -Path $dstDir -Force|Out-Null}};Copy-Item -LiteralPath $src -Destination $dst -Force;"
            )
        } else {
            String::new()
        };

        let create_exprs: Vec<String> = win_plan
            .sc_create_args
            .iter()
            .map(|a| ps_b64_expr(a))
            .collect();
        let privs_exprs: Vec<String> = win_plan
            .sc_privs_args
            .iter()
            .map(|a| ps_b64_expr(a))
            .collect();

        Ok(format!(
            "$ErrorActionPreference='Stop';if(Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue){{$PSNativeCommandUseErrorActionPreference=$false}};$dst={dst_expr};& sc.exe stop {WINDOWS_HELPER_SERVICE_NAME}|Out-Null;& sc.exe delete {WINDOWS_HELPER_SERVICE_NAME}|Out-Null;Start-Sleep -Milliseconds 300;{copy_block}$createArgs=@({create_joined});& sc.exe @createArgs;if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}};$privsArgs=@({privs_joined});& sc.exe @privsArgs;if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}};& sc.exe start {WINDOWS_HELPER_SERVICE_NAME};if($LASTEXITCODE -ne 0){{exit $LASTEXITCODE}}",
            create_joined = create_exprs.join(","),
            privs_joined = privs_exprs.join(","),
        ))
    }

    pub(in crate::engine::tools_optimize) fn build_windows_helper_uninstall_ps_script() -> String {
        format!(
            "$ErrorActionPreference='Stop';if(Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue){{$PSNativeCommandUseErrorActionPreference=$false}};& sc.exe stop {WINDOWS_HELPER_SERVICE_NAME}|Out-Null;if($LASTEXITCODE -eq 0){{Start-Sleep -Milliseconds 300}};& sc.exe delete {WINDOWS_HELPER_SERVICE_NAME};if($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1060){{exit $LASTEXITCODE}};exit 0"
        )
    }

    pub(in crate::engine::tools_optimize) fn build_helper_uninstall_plan(
        profile: &PlatformProfile,
    ) -> Option<ElevationPlan> {
        match profile.os {
            OsKind::Linux { .. } => {
                let unit_path = format!("/etc/systemd/system/{SYSTEMD_HELPER_UNIT_NAME}");
                let script = format!(
                    "systemctl disable --now {SYSTEMD_HELPER_UNIT_NAME} >/dev/null 2>&1 || true; rm -f {} && systemctl daemon-reload",
                    shell_single_quote(&unit_path),
                );
                ElevationPlan::for_command(
                    profile,
                    "sh",
                    &["-c", &script],
                    "Disable and remove broomie-helper systemd service",
                )
            }
            OsKind::MacOs { .. } => {
                let plist_path = format!("/Library/LaunchDaemons/{MACOS_HELPER_LABEL}.plist");
                let script = format!(
                    "launchctl bootout system/{MACOS_HELPER_LABEL} >/dev/null 2>&1 || true; rm -f {}",
                    shell_single_quote(&plist_path),
                );
                ElevationPlan::for_command(
                    profile,
                    "sh",
                    &["-c", &script],
                    "Unload and remove broomie-helper LaunchDaemon",
                )
            }
            OsKind::Windows { .. } => {
                let ps_script = build_windows_helper_uninstall_ps_script();
                let encoded = encode_powershell_utf16le(&ps_script);
                ElevationPlan::for_command(
                    profile,
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded],
                    "Stop and remove BroomieHelper Windows Service",
                )
            }
        }
    }

    pub(in crate::engine::tools_optimize) fn build_helper_install_plan(
        profile: &PlatformProfile,
        src_bin: &Path,
        target_bin: &Path,
        rendered_template: &str,
        win_plan: Option<&WindowsHelperServicePlan>,
    ) -> Result<ElevationPlan, BroomieError> {
        if rendered_template.contains('\0') {
            return Err(BroomieError::Other(
                "helper service template contains NUL byte".to_string(),
            ));
        }
        let src_str = src_bin.to_string_lossy();
        let target_str = target_bin.to_string_lossy();
        if src_str.contains(['\0', '\n', '\r']) || target_str.contains(['\0', '\n', '\r']) {
            return Err(BroomieError::Other(
                "helper binary path contains forbidden control character".to_string(),
            ));
        }

        match profile.os {
            OsKind::Linux { .. } => {
                if src_bin == target_bin {
                    verify_unix_trusted_binary_and_parents(src_bin).map_err(BroomieError::Other)?;
                } else {
                    if !is_non_symlink_regular_file(src_bin) {
                        return Err(BroomieError::Other(format!(
                            "refusing non-regular or symlinked helper source {}",
                            src_bin.display()
                        )));
                    }
                    verify_unix_existing_ancestors_trusted(target_bin)
                        .map_err(BroomieError::Other)?;
                }

                let unit_dst = format!("/etc/systemd/system/{SYSTEMD_HELPER_UNIT_NAME}");
                #[cfg(target_os = "linux")]
                verify_unix_existing_ancestors_trusted(Path::new(&unit_dst))
                    .map_err(BroomieError::Other)?;

                let target_dir = target_bin.parent().ok_or_else(|| {
                    BroomieError::Other("helper target missing parent dir".into())
                })?;
                let q_target_dir = shell_single_quote(&target_dir.to_string_lossy());
                let q_src = shell_single_quote(&src_str);
                let q_target = shell_single_quote(&target_str);
                let q_unit_dst = shell_single_quote(&unit_dst);
                let q_unit_content = shell_single_quote(rendered_template);

                let copy_step = if src_bin != target_bin {
                    format!(
                        "install -d -o root -g root -m 0755 {q_target_dir} && install -o root -g root -m 0755 {q_src} {q_target} && "
                    )
                } else {
                    String::new()
                };
                let script = format!(
                    "{copy_step}[ ! -L {q_target} ] && [ -f {q_target} ] && install -d -o root -g root -m 0755 /etc/systemd/system && tmp_unit=$(mktemp /etc/systemd/system/.broomie-helper.service.XXXXXX) && trap 'rm -f \"$tmp_unit\"' EXIT && printf '%s' {q_unit_content} > \"$tmp_unit\" && chown root:root \"$tmp_unit\" && chmod 0644 \"$tmp_unit\" && mv -f \"$tmp_unit\" {q_unit_dst} && trap - EXIT && systemctl daemon-reload && systemctl enable --now {SYSTEMD_HELPER_UNIT_NAME}"
                );
                ElevationPlan::for_command(
                    profile,
                    "sh",
                    &["-c", &script],
                    "Install and start broomie-helper systemd service",
                )
                .ok_or_else(|| {
                    BroomieError::Other(
                        "no elevation tool available to install broomie-helper".to_string(),
                    )
                })
            }
            OsKind::MacOs { .. } => {
                if src_bin == target_bin {
                    verify_unix_trusted_binary_and_parents(src_bin).map_err(BroomieError::Other)?;
                } else {
                    if !is_non_symlink_regular_file(src_bin) {
                        return Err(BroomieError::Other(format!(
                            "refusing non-regular or symlinked helper source {}",
                            src_bin.display()
                        )));
                    }
                    verify_unix_existing_ancestors_trusted(target_bin)
                        .map_err(BroomieError::Other)?;
                }

                let plist_dst = format!("/Library/LaunchDaemons/{MACOS_HELPER_LABEL}.plist");
                #[cfg(target_os = "macos")]
                verify_unix_existing_ancestors_trusted(Path::new(&plist_dst))
                    .map_err(BroomieError::Other)?;

                let target_dir = target_bin.parent().ok_or_else(|| {
                    BroomieError::Other("helper target missing parent dir".into())
                })?;
                let q_target_dir = shell_single_quote(&target_dir.to_string_lossy());
                let q_src = shell_single_quote(&src_str);
                let q_target = shell_single_quote(&target_str);
                let q_plist_dst = shell_single_quote(&plist_dst);
                let q_plist_content = shell_single_quote(rendered_template);

                let copy_step = if src_bin != target_bin {
                    format!(
                        "install -d -o root -g wheel -m 0755 {q_target_dir} && install -o root -g wheel -m 0755 {q_src} {q_target} && "
                    )
                } else {
                    String::new()
                };
                let script = format!(
                    "{copy_step}[ ! -L {q_target} ] && [ -f {q_target} ] && install -d -o root -g wheel -m 0755 /Library/LaunchDaemons && tmp_plist=$(mktemp /Library/LaunchDaemons/.{MACOS_HELPER_LABEL}.plist.XXXXXX) && trap 'rm -f \"$tmp_plist\"' EXIT && printf '%s' {q_plist_content} > \"$tmp_plist\" && chown root:wheel \"$tmp_plist\" && chmod 0644 \"$tmp_plist\" && mv -f \"$tmp_plist\" {q_plist_dst} && trap - EXIT && {{ launchctl bootout system/{MACOS_HELPER_LABEL} >/dev/null 2>&1 || true; }} && launchctl bootstrap system {q_plist_dst} && launchctl kickstart -k system/{MACOS_HELPER_LABEL}"
                );
                ElevationPlan::for_command(
                    profile,
                    "sh",
                    &["-c", &script],
                    "Install and load broomie-helper LaunchDaemon",
                )
                .ok_or_else(|| {
                    BroomieError::Other(
                        "no elevation tool available to install broomie-helper".to_string(),
                    )
                })
            }
            OsKind::Windows { .. } => {
                let owned_plan;
                let plan_ref = match win_plan {
                    Some(p) => p,
                    None => {
                        #[cfg(windows)]
                        let sid = resolve_windows_current_user_sid();
                        #[cfg(not(windows))]
                        let sid = "S-1-5-32-544".to_string();
                        owned_plan = render_windows_service_install_plan(target_bin, &sid)
                            .map_err(|e| BroomieError::Other(e.to_string()))?;
                        &owned_plan
                    }
                };
                let ps_script =
                    build_windows_helper_install_ps_script(src_bin, target_bin, plan_ref)?;
                let encoded = encode_powershell_utf16le(&ps_script);
                ElevationPlan::for_command(
                    profile,
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded],
                    "Install, configure, and start BroomieHelper Windows Service",
                )
                .ok_or_else(|| {
                    BroomieError::Other(
                        "no elevation tool available to install broomie-helper".to_string(),
                    )
                })
            }
        }
    }

    fn current_unix_uid_or_zero() -> u32 {
        #[cfg(unix)]
        {
            nix::unistd::geteuid().as_raw()
        }
        #[cfg(not(unix))]
        {
            0
        }
    }

    #[cfg(windows)]
    fn resolve_windows_current_user_sid() -> String {
        let args = [
            std::ffi::OsStr::new("/user"),
            std::ffi::OsStr::new("/fo"),
            std::ffi::OsStr::new("csv"),
            std::ffi::OsStr::new("/nh"),
        ];
        let output = broomie_platform::run_command_bounded_os(
            "whoami",
            &args,
            &[],
            std::time::Duration::from_secs(10),
            64 * 1024,
        );
        if let Ok(out) = output
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(last_col) = text.trim().rsplit(',').next() {
                let sid = last_col.trim().trim_matches('"');
                if sid.starts_with("S-1-") {
                    return sid.to_string();
                }
            }
        }
        "S-1-5-32-544".to_string()
    }

    pub(in crate::engine::tools_optimize) fn render_helper_template_for_os(
        profile: &PlatformProfile,
        helper_bin: &Path,
    ) -> Result<(String, String), BroomieError> {
        match profile.os {
            OsKind::Linux { .. } => {
                let uid = current_unix_uid_or_zero();
                Ok((
                    SYSTEMD_HELPER_UNIT_NAME.to_string(),
                    render_systemd_unit(helper_bin, uid),
                ))
            }
            OsKind::MacOs { .. } => {
                let uid = current_unix_uid_or_zero();
                let plan = render_macos_sm_app_service_plan(helper_bin, uid);
                Ok((MACOS_HELPER_LABEL.to_string(), plan.launchd_plist))
            }
            OsKind::Windows { .. } => {
                #[cfg(windows)]
                let sid = resolve_windows_current_user_sid();
                #[cfg(not(windows))]
                let sid = "S-1-5-32-544".to_string();
                let plan = render_windows_service_install_plan(helper_bin, &sid)
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                Ok((
                    WINDOWS_HELPER_SERVICE_NAME.to_string(),
                    serde_json::to_string_pretty(&plan).unwrap_or_default(),
                ))
            }
        }
    }

    pub(super) fn helper_binary_matches(src_bin: &Path, target_bin: &Path) -> bool {
        if src_bin == target_bin {
            return is_non_symlink_regular_file(target_bin);
        }
        if !is_non_symlink_regular_file(src_bin) || !is_non_symlink_regular_file(target_bin) {
            return false;
        }
        const MAX_HELPER_HASH_BYTES: u64 = 256 * 1024 * 1024;
        match (
            broomie_platform::sha256_file_hex(src_bin, MAX_HELPER_HASH_BYTES),
            broomie_platform::sha256_file_hex(target_bin, MAX_HELPER_HASH_BYTES),
        ) {
            (Some(src_sha), Some(dst_sha)) => src_sha.eq_ignore_ascii_case(&dst_sha),
            _ => false,
        }
    }

    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub(in crate::engine::tools_optimize) fn parse_linux_systemd_service_state(
        stdout: &str,
    ) -> (bool, bool) {
        let mut load_state: Option<&str> = None;
        let mut active_state: Option<&str> = None;
        let mut unit_file_state: Option<&str> = None;
        for line in stdout.lines() {
            let Some((k, v)) = line.trim().split_once('=') else {
                continue;
            };
            match k.trim() {
                "LoadState" => load_state = Some(v.trim()),
                "ActiveState" => active_state = Some(v.trim()),
                "UnitFileState" => unit_file_state = Some(v.trim()),
                _ => {}
            }
        }
        let installed = load_state.is_none_or(|s| !s.eq_ignore_ascii_case("not-found"))
            && unit_file_state.is_none_or(|s| !s.eq_ignore_ascii_case("masked"));
        let running = active_state.is_some_and(|s| s.eq_ignore_ascii_case("active"));
        (installed, running)
    }

    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(in crate::engine::tools_optimize) fn parse_macos_launchctl_service_state(
        success: bool,
        stdout: &str,
        plist_exists: bool,
    ) -> (bool, bool) {
        let installed = plist_exists || success;
        let running = success
            && stdout.lines().any(|line| {
                let trimmed = line.trim();
                trimmed.eq_ignore_ascii_case("state = running")
                    || trimmed
                        .strip_prefix("pid = ")
                        .is_some_and(|rest| rest.trim().parse::<u32>().is_ok_and(|p| p > 0))
            });
        (installed, running)
    }

    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    pub(in crate::engine::tools_optimize) fn parse_windows_sc_query_state(
        success: bool,
        stdout: &str,
    ) -> (bool, bool) {
        if !success || stdout.trim().is_empty() {
            return (false, false);
        }
        // `sc.exe query` emits `STATE              : 4  RUNNING` (`: <num>` is locale-invariant).
        let running = stdout.lines().any(|line| {
            let trimmed = line.trim();
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let code = rhs.split_whitespace().next().unwrap_or("");
                code == "4" || rhs.to_ascii_uppercase().contains("RUNNING")
            } else {
                false
            }
        });
        (true, running)
    }

    pub(super) fn inspect_helper_os_service_state(profile: &PlatformProfile) -> (bool, bool) {
        match profile.os {
            OsKind::Linux { .. } => {
                let unit_exists = Path::new("/etc/systemd/system")
                    .join(SYSTEMD_HELPER_UNIT_NAME)
                    .exists();
                if !unit_exists {
                    return (false, false);
                }
                match broomie_platform::run_command_bounded(
                    "systemctl",
                    &[
                        "show",
                        "-p",
                        "LoadState,ActiveState,UnitFileState",
                        SYSTEMD_HELPER_UNIT_NAME,
                    ],
                    &[],
                    Duration::from_secs(3),
                    16 * 1024,
                ) {
                    Ok(out) if out.status.success() => {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        let (installed, running) = parse_linux_systemd_service_state(&stdout);
                        (unit_exists && installed, running)
                    }
                    _ => (unit_exists, false),
                }
            }
            OsKind::MacOs { .. } => {
                let plist_exists = Path::new("/Library/LaunchDaemons")
                    .join(format!("{MACOS_HELPER_LABEL}.plist"))
                    .exists();
                let target = format!("system/{MACOS_HELPER_LABEL}");
                match broomie_platform::run_command_bounded(
                    "/bin/launchctl",
                    &["print", &target],
                    &[],
                    Duration::from_secs(3),
                    64 * 1024,
                ) {
                    Ok(out) => {
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        parse_macos_launchctl_service_state(
                            out.status.success(),
                            &stdout,
                            plist_exists,
                        )
                    }
                    Err(_) => (plist_exists, false),
                }
            }
            OsKind::Windows { .. } => {
                #[cfg(windows)]
                {
                    match broomie_platform::run_command_bounded(
                        "sc.exe",
                        &["query", WINDOWS_HELPER_SERVICE_NAME],
                        &[],
                        Duration::from_secs(3),
                        16 * 1024,
                    ) {
                        Ok(out) => {
                            let stdout = String::from_utf8_lossy(&out.stdout);
                            parse_windows_sc_query_state(out.status.success(), &stdout)
                        }
                        Err(_) => (false, false),
                    }
                }
                #[cfg(not(windows))]
                {
                    (false, false)
                }
            }
        }
    }

    pub(super) fn check_helper_service_installed(profile: &PlatformProfile) -> bool {
        inspect_helper_os_service_state(profile).0
    }

    /// Re-syncs the installed macOS privileged helper binary at
    /// `/usr/local/libexec/broomie-helper` with `bundle` after a `.app` swap whenever the
    /// LaunchDaemon plist is already installed on the host.
    #[cfg(target_os = "macos")]
    pub(crate) fn sync_installed_macos_helper_for_bundle(
        bundle: &Path,
    ) -> Result<bool, BroomieError> {
        let plist_path = Path::new("/Library/LaunchDaemons/dev.broomie.helper.plist");
        if !plist_path.is_file() {
            return Ok(false);
        }
        let bundle_helper = [
            bundle.join("Contents/Library/LaunchServices/dev.broomie.helper"),
            bundle.join("Contents/MacOS/broomie-helper"),
        ]
        .into_iter()
        .find(|p| is_non_symlink_regular_file(p));
        let Some(src_bin) = bundle_helper else {
            return Ok(false);
        };

        let target_bin = Path::new(TRUSTED_UNIX_HELPER_INSTALL_PATH);
        if helper_binary_matches(&src_bin, target_bin) {
            return Ok(false);
        }

        let profile = PlatformProfile::detect();
        let (_, rendered) = render_helper_template_for_os(&profile, target_bin)?;
        let plan = build_helper_install_plan(&profile, &src_bin, target_bin, &rendered, None)?;
        match SystemElevationRunner.execute(
            &plan,
            &ElevationCredential::NativePrompt,
            ELEVATION_TIMEOUT,
            &|| false,
        ) {
            ElevationExecOutcome::Succeeded => Ok(true),
            ElevationExecOutcome::AuthFailed(msg) => Err(BroomieError::ElevationAuthFailed(msg)),
            ElevationExecOutcome::Failed(msg) => Err(BroomieError::Other(format!(
                "failed updating installed helper alongside app bundle: {msg}"
            ))),
        }
    }

    fn shell_single_quote(raw: &str) -> String {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }

    pub(super) fn format_ebpf_probe_mode(mode: &EbpfProbeMode) -> String {
        match mode {
            EbpfProbeMode::CoreEbpfActive => "CoreEbpfActive".to_string(),
            EbpfProbeMode::UserSpaceFallback { reason } => format!("UserSpaceFallback: {reason}"),
        }
    }
}

#[cfg(feature = "mutating-engine")]
pub(super) use helper_service_support::*;

impl RealCoreBackend {
    #[cfg(not(feature = "mutating-engine"))]
    pub(in crate::engine) async fn cmd_get_helper_status(
        &self,
        _events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        Err(BroomieError::ReadOnly(
            "read-only backend cannot access broomie-helper or mutate state".to_string(),
        ))
    }

    #[cfg(feature = "mutating-engine")]
    pub(in crate::engine) async fn cmd_get_helper_status(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let binary_path = resolve_helper_binary_path_for_os(&self.profile.os);
        let socket_endpoint = resolve_helper_socket_endpoint()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/run/broomie-helper/helper.sock".to_string());
        let install_target_bin =
            resolve_helper_install_target(&self.profile, binary_path.as_deref());
        let (service_name, rendered_template) =
            render_helper_template_for_os(&self.profile, &install_target_bin)?;
        let (installed, os_running) = inspect_helper_os_service_state(&self.profile);
        let local_ebpf = probe_ebpf_support();

        let mut status = HelperServiceStatus {
            opt_in_enabled: cfg.helper_opt_in_enabled,
            binary_path: binary_path.clone(),
            socket_endpoint,
            service_name,
            installed,
            running: os_running,
            protocol_version: None,
            ebpf_mode: format_ebpf_probe_mode(&local_ebpf.mode),
            capabilities: None,
            rendered_service_template: Some(rendered_template),
            notes: Vec::new(),
        };

        if let Some(ref src_bin) = binary_path
            && installed
            && !helper_binary_matches(src_bin, &install_target_bin)
        {
            status.notes.push(format!(
                "Installed helper binary `{}` differs from bundled `{}`; reinstall helper service to sync versions.",
                install_target_bin.display(),
                src_bin.display()
            ));
        }

        if binary_path.is_none() {
            status.notes.push(
                "broomie-helper binary not found in trusted application or system directories."
                    .to_string(),
            );
        }

        if cfg.helper_opt_in_enabled {
            match HelperClient::from_env() {
                Ok(client) => {
                    match tokio::time::timeout(Duration::from_millis(500), client.ping()).await {
                        Ok(Ok((ver, caps))) => {
                            status.running = true;
                            status.protocol_version = Some(ver);
                            status.ebpf_mode = format_ebpf_probe_mode(&caps.ebpf_mode);
                            status.capabilities = Some(caps.into());
                        }
                        Ok(Err(err)) => {
                            status.notes.push(format!(
                                "Helper ping failed (service may be stopped): {err}"
                            ));
                        }
                        Err(_) => {
                            status
                                .notes
                                .push("Helper ping timed out after 500ms.".to_string());
                        }
                    }
                }
                Err(err) => {
                    status
                        .notes
                        .push(format!("Helper socket configuration invalid: {err}"));
                }
            }
        } else {
            status.notes.push(
                "Helper IPC is opt-in disabled (`helper_opt_in_enabled = false`).".to_string(),
            );
        }

        Self::emit(&events, CoreEvent::HelperStatusReady(Box::new(status))).await;
        Ok(())
    }

    #[cfg(not(feature = "mutating-engine"))]
    pub(in crate::engine) async fn cmd_install_helper_service(
        &self,
        _dry_run: bool,
        _events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        Err(BroomieError::ReadOnly(
            "read-only backend cannot access broomie-helper or mutate state".to_string(),
        ))
    }

    #[cfg(feature = "mutating-engine")]
    pub(in crate::engine) async fn cmd_install_helper_service(
        &self,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let resolved_bin = resolve_helper_binary_path_for_os(&self.profile.os);
        if !dry_run && resolved_bin.is_none() {
            return Err(BroomieError::NotFound(
                "could not locate `broomie-helper` binary in trusted application or system directories"
                    .to_string(),
            ));
        }

        let target_bin = resolve_helper_install_target(&self.profile, resolved_bin.as_deref());
        let (service_name, rendered) = render_helper_template_for_os(&self.profile, &target_bin)?;
        let socket_endpoint = resolve_helper_socket_endpoint()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/run/broomie-helper/helper.sock".to_string());

        if dry_run {
            let status = HelperServiceStatus {
                opt_in_enabled: self.read_config().helper_opt_in_enabled,
                binary_path: resolved_bin,
                socket_endpoint,
                service_name,
                installed: check_helper_service_installed(&self.profile),
                running: false,
                protocol_version: None,
                ebpf_mode: format_ebpf_probe_mode(&probe_ebpf_support().mode),
                capabilities: None,
                rendered_service_template: Some(rendered),
                notes: vec![
                    "Dry-run: rendered helper service template without modifying system files."
                        .to_string(),
                ],
            };
            Self::emit(&events, CoreEvent::HelperStatusReady(Box::new(status))).await;
            return Ok(());
        }

        let src_bin = resolved_bin.ok_or_else(|| {
            BroomieError::NotFound(
                "could not locate `broomie-helper` binary in trusted application or system directories"
                    .to_string(),
            )
        })?;
        let profile = self.profile.clone();
        let elevation_runner = self.elevation_runner.clone();
        let cancel_bg = cancel.clone();
        let rendered_clone = rendered.clone();

        tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
            let plan =
                build_helper_install_plan(&profile, &src_bin, &target_bin, &rendered_clone, None)?;

            match elevation_runner.execute(
                &plan,
                &ElevationCredential::NativePrompt,
                ELEVATION_TIMEOUT,
                &|| cancel_bg.is_cancelled(),
            ) {
                ElevationExecOutcome::Succeeded => Ok(()),
                ElevationExecOutcome::AuthFailed(msg) | ElevationExecOutcome::Failed(msg) => Err(
                    BroomieError::Other(format!("failed to install broomie-helper service: {msg}")),
                ),
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("install helper service join error: {e}")))??;

        let mut cfg = self.read_config();
        cfg.helper_opt_in_enabled = true;
        {
            let _save_guard = self.config_save_lock.lock().await;
            let paths = self.paths.clone();
            let cfg_to_save = cfg.clone();
            tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                .await
                .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
            self.write_config(cfg);
        }
        self.cmd_get_helper_status(events).await
    }

    #[cfg(not(feature = "mutating-engine"))]
    pub(in crate::engine) async fn cmd_uninstall_helper_service(
        &self,
        _dry_run: bool,
        _events: mpsc::Sender<CoreEvent>,
        _cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        Err(BroomieError::ReadOnly(
            "read-only backend cannot access broomie-helper or mutate state".to_string(),
        ))
    }

    #[cfg(feature = "mutating-engine")]
    pub(in crate::engine) async fn cmd_uninstall_helper_service(
        &self,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let resolved_bin = resolve_helper_binary_path_for_os(&self.profile.os);
        let install_target_bin =
            resolve_helper_install_target(&self.profile, resolved_bin.as_deref());
        let (service_name, rendered) =
            render_helper_template_for_os(&self.profile, &install_target_bin)?;
        let socket_endpoint = resolve_helper_socket_endpoint()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/run/broomie-helper/helper.sock".to_string());

        if dry_run {
            let status = HelperServiceStatus {
                opt_in_enabled: self.read_config().helper_opt_in_enabled,
                binary_path: resolved_bin,
                socket_endpoint,
                service_name,
                installed: check_helper_service_installed(&self.profile),
                running: false,
                protocol_version: None,
                ebpf_mode: format_ebpf_probe_mode(&probe_ebpf_support().mode),
                capabilities: None,
                rendered_service_template: Some(rendered),
                notes: vec![
                    "Dry-run: would disable and remove broomie-helper system service.".to_string(),
                ],
            };
            Self::emit(&events, CoreEvent::HelperStatusReady(Box::new(status))).await;
            return Ok(());
        }

        let profile = self.profile.clone();
        let elevation_runner = self.elevation_runner.clone();
        let cancel_bg = cancel.clone();

        tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
            let plan = build_helper_uninstall_plan(&profile).ok_or_else(|| {
                BroomieError::Other(
                    "no elevation tool available to uninstall broomie-helper".to_string(),
                )
            })?;

            match elevation_runner.execute(
                &plan,
                &ElevationCredential::NativePrompt,
                ELEVATION_TIMEOUT,
                &|| cancel_bg.is_cancelled(),
            ) {
                ElevationExecOutcome::Succeeded => Ok(()),
                ElevationExecOutcome::AuthFailed(msg) | ElevationExecOutcome::Failed(msg) => {
                    Err(BroomieError::Other(format!(
                        "failed to uninstall broomie-helper service: {msg}"
                    )))
                }
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("uninstall helper service join error: {e}")))??;

        let mut cfg = self.read_config();
        cfg.helper_opt_in_enabled = false;
        {
            let _save_guard = self.config_save_lock.lock().await;
            let paths = self.paths.clone();
            let cfg_to_save = cfg.clone();
            tokio::task::spawn_blocking(move || cfg_to_save.save(&paths))
                .await
                .map_err(|e| BroomieError::Other(format!("save config join error: {e}")))??;
            self.write_config(cfg);
        }
        self.cmd_get_helper_status(events).await
    }
}
