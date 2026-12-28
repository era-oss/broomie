use super::*;

pub(super) const UNIX_PROTECTED_PREFIXES: &[&str] = &[
    "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/System",
];

pub(super) fn collect_windows_protected_prefixes_with<F>(mut get_env: F) -> Vec<String>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let mut out = Vec::new();
    let mut push_norm = |raw: &std::ffi::OsStr| {
        let norm = normalize_slashes_lower(Path::new(raw));
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    };

    let mut has_win_root = false;
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(val) = get_env(var)
            && !val.is_empty()
        {
            has_win_root = true;
            push_norm(&val);
        }
    }
    if !has_win_root {
        push_norm(std::ffi::OsStr::new(r"C:\Windows"));
    }

    let mut has_program_files = false;
    for var in ["ProgramFiles", "ProgramW6432"] {
        if let Some(val) = get_env(var)
            && !val.is_empty()
        {
            has_program_files = true;
            push_norm(&val);
        }
    }
    if !has_program_files {
        push_norm(std::ffi::OsStr::new(r"C:\Program Files"));
    }

    let mut has_program_files_x86 = false;
    if let Some(val) = get_env("ProgramFiles(x86)")
        && !val.is_empty()
    {
        has_program_files_x86 = true;
        push_norm(&val);
    }
    if !has_program_files_x86 {
        push_norm(std::ffi::OsStr::new(r"C:\Program Files (x86)"));
    }

    out
}

impl SafetyGuard {
    /// Returns `true` if `path` matches any rule in `<config_dir>/whitelist`.
    pub fn is_whitelisted_path(&self, path: &Path) -> bool {
        let excludes = load_plain_whitelist_file(&self.paths);
        if excludes.is_empty() {
            return false;
        }
        is_excluded(path, &excludes)
    }

    /// Returns the active whitelist snapshot (creating or reusing the thread-local cache).
    pub(super) fn whitelist_snapshot_arc(&self) -> std::sync::Arc<Vec<String>> {
        WHITELIST_SNAPSHOT.with(|cell| {
            let mut slot = cell.borrow_mut();
            if let Some(existing) = slot.as_ref() {
                std::sync::Arc::clone(existing)
            } else {
                let arc = std::sync::Arc::new(load_plain_whitelist_file(&self.paths));
                *slot = Some(std::sync::Arc::clone(&arc));
                arc
            }
        })
    }

    /// Installs an already-loaded whitelist snapshot on the current thread (e.g. a Rayon worker).
    pub(super) fn whitelist_scope_with_arc(
        &self,
        arc: std::sync::Arc<Vec<String>>,
    ) -> WhitelistScope {
        WHITELIST_SNAPSHOT.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_some() {
                WhitelistScope { owner: false }
            } else {
                *slot = Some(arc);
                WhitelistScope { owner: true }
            }
        })
    }

    /// Loads `<config_dir>/whitelist` once for the duration of a recursive descendant walk on the
    /// current thread (nested scopes reuse the outer snapshot).
    pub(super) fn whitelist_scope(&self) -> WhitelistScope {
        WHITELIST_SNAPSHOT.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_some() {
                WhitelistScope { owner: false }
            } else {
                *slot = Some(std::sync::Arc::new(load_plain_whitelist_file(&self.paths)));
                WhitelistScope { owner: true }
            }
        })
    }

    /// Whitelist check for descendants encountered during recursive validation or deletion
    /// (CORE-08): user whitelist entries protect nested paths, not only top-level targets.
    pub(super) fn is_whitelisted_descendant(&self, path: &Path) -> bool {
        enum SnapshotMatch {
            Hit(bool),
            Unscoped,
        }
        let result = WHITELIST_SNAPSHOT.with(|cell| match &*cell.borrow() {
            Some(entries) => SnapshotMatch::Hit(!entries.is_empty() && is_excluded(path, entries)),
            None => SnapshotMatch::Unscoped,
        });
        match result {
            SnapshotMatch::Hit(matched) => matched,
            SnapshotMatch::Unscoped => self.is_whitelisted_path(path),
        }
    }

    /// Returns the privilege level enforced by this guard.
    /// Returns `true` if `path` is unconditionally protected from automated or manual cleaning.
    pub fn is_protected_path(&self, path: &Path) -> bool {
        self.is_protected_path_with_policy(path, DescendantExemptionPolicy::default())
    }

    pub(super) fn descendant_policy_for_automated_root(
        &self,
        root: &Path,
    ) -> DescendantExemptionPolicy {
        let mut allow_ephemeral_git = false;
        let mut allow_ephemeral_env = false;
        let mut allow_package_cache_env = false;
        let lex = lexical_normalize(root);
        let canon = std::fs::canonicalize(root).ok();

        for cand in [Some(&lex), canon.as_ref()].into_iter().flatten() {
            let segs = normal_segments(cand);
            if let Some(eph_len) = longest_matching_prefix_len(&segs, &self.ephemeral_root_segments)
            {
                if segs.len() > eph_len {
                    allow_ephemeral_git = true;
                    let suffix = &segs[eph_len..];
                    if suffix[0].eq_ignore_ascii_case("nx")
                        || is_ephemeral_env_build_cache_root(
                            &synthetic_path_from_suffix(suffix),
                            &[],
                        )
                    {
                        allow_ephemeral_env = true;
                    }
                    if is_dependency_package_cache_root_segments(suffix) {
                        allow_package_cache_env = true;
                    }
                }
            } else if let Some(home_len) =
                longest_matching_prefix_len(&segs, &self.home_prefix_segments)
            {
                let suffix = &segs[home_len..];
                if !suffix.is_empty() {
                    let syn = synthetic_path_from_suffix(suffix);
                    if is_ephemeral_git_cache_root(&syn, &[]) {
                        allow_ephemeral_git = true;
                    }
                    if is_ephemeral_env_build_cache_root(&syn, &[]) {
                        allow_ephemeral_env = true;
                    }
                    if is_dependency_package_cache_root_segments(suffix) {
                        allow_package_cache_env = true;
                    }
                }
            } else {
                if is_ephemeral_git_cache_root(cand, &self.ephemeral_cache_roots) {
                    allow_ephemeral_git = true;
                }
                if is_ephemeral_env_build_cache_root(cand, &self.ephemeral_cache_roots) {
                    allow_ephemeral_env = true;
                }
                if is_dependency_package_cache_root_segments(&segs) {
                    allow_package_cache_env = true;
                }
            }
        }

        DescendantExemptionPolicy {
            allow_ephemeral_git,
            allow_ephemeral_env,
            allow_package_cache_env,
            allow_user_confirmed_project_markers: false,
        }
    }

    #[cfg(unix)]
    pub(super) fn is_protected_path_lexical_with_policy(
        &self,
        normalized_path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if normalized_path.as_os_str().is_empty() {
            return true;
        }
        if cfg!(any(windows, target_os = "macos")) || !normalized_path.starts_with("/") {
            let slash_norm = normalize_slashes_lower(normalized_path);
            if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
                return true;
            }
        }
        self.matches_protected_components_fast(normalized_path, policy)
            || self.matches_protected_roots(normalized_path)
    }

    pub(super) fn is_protected_path_lexical_check(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() || broomie_cleaners::is_protected_messenger_artifact(path) {
            return true;
        }
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }
        let lex = lexical_normalize(path);
        self.matches_protected_components_fast(&lex, policy) || self.matches_protected_roots(&lex)
    }

    pub(super) fn is_protected_path_without_deref_leaf(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if self.is_protected_path_lexical_check(path, policy) {
            return true;
        }
        let parent_resolved = canonicalize_parent_preserve_leaf(path);
        self.is_protected_path_lexical_check(&parent_resolved, policy)
    }

    pub(super) fn matches_protected_roots_for_nested_symlink(
        &self,
        path: &Path,
        case_insensitive_prefixes: bool,
    ) -> bool {
        let is_toolchain_leaf_allowed = |prefix: &Path| -> bool {
            if !is_unix_toolchain_prefix(prefix) {
                return false;
            }
            let same_as_prefix = if case_insensitive_prefixes {
                normalize_slashes_lower(path) == normalize_slashes_lower(prefix)
            } else {
                path == prefix
            };
            if same_as_prefix {
                return false;
            }
            match std::fs::metadata(path) {
                Ok(m) if m.is_file() => true,
                Err(err) if is_not_found_io_err(&err) => true,
                _ => false,
            }
        };

        if case_insensitive_prefixes {
            let path_norm = normalize_slashes_lower(path);
            if self
                .exact_protected
                .iter()
                .any(|p| normalize_slashes_lower(p) == path_norm)
            {
                return true;
            }
            return self.prefix_protected.iter().any(|prefix| {
                path_starts_with_ci(&path_norm, prefix) && !is_toolchain_leaf_allowed(prefix)
            });
        }

        if self.exact_protected.iter().any(|p| p == path) {
            return true;
        }
        self.prefix_protected.iter().any(|prefix| {
            (path == prefix || path.starts_with(prefix)) && !is_toolchain_leaf_allowed(prefix)
        })
    }

    pub(super) fn is_protected_nested_symlink_target_candidate(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() || broomie_cleaners::is_protected_messenger_artifact(path) {
            return true;
        }
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }
        let lex = lexical_normalize(path);
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
        self.matches_protected_components_fast(&lex, policy)
            || self.matches_protected_roots_for_nested_symlink(&lex, case_insensitive)
    }

    pub(super) fn is_protected_nested_symlink_target(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if self.is_protected_nested_symlink_target_candidate(path, policy) {
            return true;
        }
        if let Ok(canon) = std::fs::canonicalize(path)
            && self.is_protected_nested_symlink_target_candidate(&canon, policy)
        {
            return true;
        }
        false
    }

    pub(super) fn is_protected_path_with_policy(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() || broomie_cleaners::is_protected_messenger_artifact(path) {
            return true;
        }

        // Check normalized Windows-style prefixes (including `\\?\` verbatim UNC paths and
        // arbitrary drive roots) case-insensitively on all platforms.
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_or_case_insensitive_roots(&slash_norm) {
            return true;
        }

        let lex = lexical_normalize(path);
        if self.matches_protected_components_fast(&lex, policy)
            || self.matches_protected_roots(&lex)
        {
            return true;
        }

        // Also check canonicalized path if the target exists on disk (catches e.g. /private/etc
        // or symlinked aliases into protected directories).
        if let Ok(canon) = std::fs::canonicalize(path) {
            let canon_slash = normalize_slashes_lower(&canon);
            if self.matches_windows_or_case_insensitive_roots(&canon_slash)
                || self.matches_protected_components_fast(&canon, policy)
                || self.matches_protected_roots(&canon)
            {
                return true;
            }
        }

        false
    }

    pub(super) fn matches_protected_components_fast(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        let mut needs_ephemeral_segment_check = false;
        for comp in path.components() {
            let Component::Normal(seg_os) = comp else {
                continue;
            };
            let raw = seg_os.to_string_lossy();
            let seg = if cfg!(windows) {
                raw.trim_end_matches(['.', ' '])
            } else {
                raw.as_ref()
            };
            if is_protected_credential_component_name(seg) {
                return true;
            }
            if seg.eq_ignore_ascii_case(".git") {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                if !policy.allow_ephemeral_git {
                    return true;
                }
                needs_ephemeral_segment_check = true;
            } else if is_protected_env_component_name(seg) {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                if !policy.allow_ephemeral_env && !policy.allow_package_cache_env {
                    return true;
                }
                needs_ephemeral_segment_check = true;
            }
        }
        if !needs_ephemeral_segment_check {
            return false;
        }
        self.matches_protected_components(path, policy)
    }

    pub(super) fn matches_windows_or_case_insensitive_roots(&self, slash_norm: &str) -> bool {
        self.matches_windows_system_or_cred_roots(slash_norm, true)
    }

    pub(super) fn matches_windows_system_or_cred_roots(
        &self,
        slash_norm: &str,
        include_exact_home_and_drive_roots: bool,
    ) -> bool {
        // Reject Windows NT namespace / volume mount / raw physical drive paths (CORE-08).
        if slash_norm == "globalroot"
            || slash_norm.starts_with("globalroot/")
            || slash_norm.starts_with("volume{")
            || slash_norm
                .strip_prefix("physicaldrive")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
        {
            return true;
        }

        for win_prefix in &self.win_prefix_protected {
            if slash_norm == win_prefix
                || slash_norm
                    .strip_prefix(win_prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                return true;
            }
        }

        if include_exact_home_and_drive_roots {
            // Protect any Windows drive root (`c:`, `c:/`, `d:`, `d:/`, ...).
            let bytes = slash_norm.as_bytes();
            if (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
                || (bytes.len() == 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == b'/')
            {
                return true;
            }
        }

        // On case-insensitive filesystems (Windows & macOS), enforce case-insensitive matching
        // for home directory (including canonicalized symlinked home aliases like `/private/var/...`)
        // and credential directories (`.ssh`, `.gnupg`, `.aws`).
        if cfg!(any(windows, target_os = "macos")) {
            let home_aliases = std::iter::once(self.home_norm_lower.as_str())
                .chain(self.canon_home_norm_lower.as_deref());
            for home_lower in home_aliases {
                if include_exact_home_and_drive_roots && slash_norm == home_lower {
                    return true;
                }
                for cred in [".ssh", ".gnupg", ".aws"] {
                    let cred_prefix = format!("{}/{cred}", home_lower.trim_end_matches('/'));
                    if slash_norm == cred_prefix
                        || slash_norm
                            .strip_prefix(&cred_prefix)
                            .is_some_and(|rest| rest.starts_with('/'))
                    {
                        return true;
                    }
                }
            }
        }

        false
    }

    pub(super) fn is_protected_non_toolchain_prefix_ancestor(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        if path.as_os_str().is_empty() || broomie_cleaners::is_protected_messenger_artifact(path) {
            return true;
        }
        let slash_norm = normalize_slashes_lower(path);
        if self.matches_windows_system_or_cred_roots(&slash_norm, false) {
            return true;
        }
        let lex = lexical_normalize(path);
        if self.matches_protected_components_fast(&lex, policy) {
            return true;
        }
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
        self.prefix_protected.iter().any(|prefix| {
            if is_unix_toolchain_prefix(prefix) {
                return false;
            }
            if case_insensitive {
                path_starts_with_ci(&slash_norm, prefix)
            } else {
                lex == *prefix || lex.starts_with(prefix)
            }
        })
    }

    pub(super) fn check_non_toolchain_ancestor(
        &self,
        candidate: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
    ) -> Result<(), SafetyError> {
        let step_policy = if policy.allow_user_confirmed_project_markers
            && cleanup_root.is_some_and(|root| path_stays_inside_root(candidate, root))
        {
            policy
        } else {
            DescendantExemptionPolicy::default()
        };
        if self.is_protected_non_toolchain_prefix_ancestor(candidate, step_policy) {
            return Err(SafetyError::ProtectedPath {
                path: candidate.to_path_buf(),
                reason: "symlink resolves into a protected path".to_string(),
            });
        }
        Ok(())
    }

    pub(super) fn canonicalize_parent_preserve_leaf_guarded(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
        cleanup_root: Option<&Path>,
    ) -> Result<PathBuf, SafetyError> {
        let mut check_step = |candidate: &Path| -> Result<(), SafetyError> {
            self.check_non_toolchain_ancestor(candidate, policy, cleanup_root)
        };
        match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => {
                let existing_parent = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                Ok(walk_and_canonicalize_prefix(existing_parent, &mut check_step)?.join(name))
            }
            _ if path.as_os_str().is_empty() => Err(SafetyError::ProtectedPath {
                path: path.to_path_buf(),
                reason: "symlink resolves into a protected path".to_string(),
            }),
            _ => walk_and_canonicalize_prefix(path, &mut check_step),
        }
    }

    pub(super) fn matches_protected_components(
        &self,
        path: &Path,
        policy: DescendantExemptionPolicy,
    ) -> bool {
        let segments = normal_segments(path);
        // Never allow ephemeral cache heuristics (e.g. `.cache/...`) to match path components
        // strictly above `home_dir` or an explicit `ephemeral_cache_root` (such as when `$HOME` or
        // a test `TempDir` resides beneath a `.cache` directory).
        let base_idx = longest_matching_prefix_len(&segments, &self.ephemeral_root_segments)
            .into_iter()
            .chain(longest_matching_prefix_len(
                &segments,
                &self.home_prefix_segments,
            ))
            .max()
            .unwrap_or(0);

        for (idx, seg) in segments.iter().enumerate() {
            if is_protected_credential_component_name(seg) {
                return true;
            }
            if seg.eq_ignore_ascii_case(".git") {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                if !policy.allow_ephemeral_git
                    || idx < base_idx
                    || (!is_ephemeral_cache_git_at(&segments[base_idx..], idx - base_idx)
                        && !is_ephemeral_cache_git_under_roots(
                            &segments,
                            idx,
                            &self.ephemeral_cache_roots,
                        ))
                {
                    return true;
                }
            } else if is_protected_env_component_name(seg) {
                if policy.allow_user_confirmed_project_markers {
                    continue;
                }
                let allowed_build_cache = policy.allow_ephemeral_env
                    && idx >= base_idx
                    && (is_ephemeral_build_cache_env_at(&segments[base_idx..], idx - base_idx)
                        || is_ephemeral_build_cache_env_under_roots(
                            &segments,
                            idx,
                            &self.ephemeral_cache_roots,
                        ));
                let allowed_pkg_cache = policy.allow_package_cache_env
                    && idx >= base_idx
                    && is_dependency_package_cache_env_at(&segments, idx, base_idx);
                if !allowed_build_cache && !allowed_pkg_cache {
                    return true;
                }
            }
        }
        false
    }

    pub(super) fn matches_protected_roots(&self, path: &Path) -> bool {
        self.matches_protected_roots_inner(
            path,
            cfg!(any(target_os = "macos", target_os = "windows")),
        )
    }

    pub(super) fn matches_protected_roots_inner(
        &self,
        path: &Path,
        case_insensitive_prefixes: bool,
    ) -> bool {
        if case_insensitive_prefixes {
            let path_norm = normalize_slashes_lower(path);
            if self
                .exact_protected
                .iter()
                .any(|p| normalize_slashes_lower(p) == path_norm)
            {
                return true;
            }
            return self
                .prefix_protected
                .iter()
                .any(|prefix| path_starts_with_ci(&path_norm, prefix));
        }

        if self.exact_protected.iter().any(|p| p == path) {
            return true;
        }
        self.prefix_protected
            .iter()
            .any(|prefix| path == prefix || path.starts_with(prefix))
    }

    /// Validates `target` using `symlink_metadata()`, rejecting protected paths, active swapfiles,
    /// and symlink escapes outside `allowed_root`.
    pub fn validate_path(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
    ) -> Result<(), SafetyError> {
        let active_swaps = load_active_linux_swapfiles();
        self.validate_path_with_swaps(target, allowed_root, &active_swaps)
    }

    pub(super) fn validate_path_with_swaps(
        &self,
        target: &Path,
        allowed_root: Option<&Path>,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        if self.is_protected_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches protected OS, home, credential, .git, or .env path".to_string(),
            });
        }
        if self.is_whitelisted_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches user whitelist entry in <config_dir>/whitelist".to_string(),
            });
        }
        if is_active_swapfile(target, active_swaps)
            || contains_active_swapfile(target, active_swaps)
        {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is or contains an active swapfile".to_string(),
            });
        }

        let clean_target = normalize_leaf_target(target);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(meta) => meta,
            Err(source) => {
                if is_not_found_io_err(&source)
                    && let Some(root) = allowed_root
                {
                    let norm_root = canonicalize_or_lexical(root);
                    let resolved = canonicalize_or_lexical(&clean_target);
                    if self.is_protected_path(&resolved) {
                        return Err(SafetyError::ProtectedPath {
                            path: resolved,
                            reason: "path resolves into a protected path".to_string(),
                        });
                    }
                    if !canonical_path_within(&resolved, &norm_root) {
                        return Err(SafetyError::SymlinkEscape {
                            path: target.to_path_buf(),
                            target: resolved,
                            allowed_root: norm_root,
                        });
                    }
                }
                return Err(SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                });
            }
        };

        let norm_root = allowed_root.map(canonicalize_or_lexical);

        if is_link_like(&meta) {
            let resolved = resolve_symlink_target(&clean_target)?;
            if self.is_protected_path(&resolved) {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into a protected path".to_string(),
                });
            }
            if is_active_swapfile(&resolved, active_swaps)
                || contains_active_swapfile(&resolved, active_swaps)
            {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into an active swapfile".to_string(),
                });
            }
            if let Some(ref root) = norm_root
                && !canonical_path_within(&resolved, root)
            {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved,
                    allowed_root: root.clone(),
                });
            }
            return Ok(());
        }

        if let Some(ref root) = norm_root {
            let resolved = canonicalize_or_lexical(&clean_target);
            if self.is_protected_path(&resolved) {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "path resolves into a protected path".to_string(),
                });
            }
            if !canonical_path_within(&resolved, root) {
                return Err(SafetyError::SymlinkEscape {
                    path: target.to_path_buf(),
                    target: resolved,
                    allowed_root: root.clone(),
                });
            }
        }

        Ok(())
    }

    /// Validates a recovery restore, export, or disk-image destination path (which may not exist
    /// yet on disk), rejecting traversal, non-absolute paths, protected OS/home/credential/`.git`/`.env`
    /// paths, and symlink escapes into protected prefixes.
    pub fn validate_recovery_target(&self, target: &Path) -> Result<PathBuf, SafetyError> {
        if target.as_os_str().is_empty() || target.to_string_lossy().contains('\0') {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "recovery target path is empty or contains null bytes".to_string(),
            });
        }
        if target
            .components()
            .any(|comp| matches!(comp, Component::ParentDir))
        {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "parent traversal '..' is not permitted in recovery targets".to_string(),
            });
        }

        let lex = lexical_normalize(target);
        if !lex.is_absolute() {
            return Err(SafetyError::InvalidPath {
                path: target.to_path_buf(),
                reason: "recovery target must be an absolute path".to_string(),
            });
        }

        if self.is_protected_path(&lex) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches protected OS, home, credential, .git, or .env path".to_string(),
            });
        }

        let mut cursor = lex.as_path();
        loop {
            if let Ok(meta) = std::fs::symlink_metadata(cursor)
                && meta.file_type().is_symlink()
            {
                let resolved = resolve_symlink_target(cursor)?;
                // Ancestor symlinks (e.g. macOS `/var` -> `/private/var`) are only unsafe when
                // they resolve into a protected prefix/component, not an `exact_protected` root.
                let is_protected = if cursor == lex.as_path() {
                    self.is_protected_path(&resolved)
                } else {
                    self.is_protected_path(&resolved.join("__broomie_ancestor_probe__"))
                };
                if is_protected {
                    return Err(SafetyError::ProtectedPath {
                        path: resolved,
                        reason: "symlink resolves into a protected path".to_string(),
                    });
                }
            }
            match cursor.parent() {
                Some(parent) if !parent.as_os_str().is_empty() && parent != cursor => {
                    cursor = parent;
                }
                _ => break,
            }
        }

        let resolved = canonicalize_with_existing_prefix(&lex);
        if self.is_protected_path(&resolved) {
            return Err(SafetyError::ProtectedPath {
                path: resolved,
                reason: "path resolves into a protected path".to_string(),
            });
        }

        Ok(lex)
    }

    /// Returns forbidden prefix paths derived from this guard's protected OS and credential roots
    /// (excluding `home_dir` itself so subdirectories like `~/Recovered` remain permitted).
    pub fn recovery_forbidden_prefixes(&self) -> Vec<PathBuf> {
        let mut prefixes = self.prefix_protected.clone();
        for extra_cred in [".kube", ".docker"] {
            let p = self.home_dir.join(extra_cred);
            if !prefixes.contains(&p) {
                prefixes.push(p);
            }
        }
        #[cfg(windows)]
        {
            for win in &self.win_prefix_protected {
                let p = PathBuf::from(win);
                if !prefixes.contains(&p) {
                    prefixes.push(p);
                }
            }
        }
        prefixes
    }

    /// Verifies no active process is using `item` unless `allow_active` is `true`.
    pub(super) fn validate_basket_hard_floor_with_swaps(
        &self,
        target: &Path,
        active_swaps: &HashSet<PathBuf>,
    ) -> Result<(), SafetyError> {
        if self.is_protected_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches protected OS, home, credential, .git, or .env path".to_string(),
            });
        }
        if self.is_whitelisted_path(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "matches user whitelist entry in <config_dir>/whitelist".to_string(),
            });
        }
        if self.is_protected_root_ancestor(target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is an ancestor of a protected OS or user home directory"
                    .to_string(),
            });
        }
        if is_active_swapfile(target, active_swaps)
            || contains_active_swapfile(target, active_swaps)
        {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is or contains an active swapfile".to_string(),
            });
        }

        let clean_target = normalize_leaf_target(target);
        let meta = match std::fs::symlink_metadata(&clean_target) {
            Ok(m) => m,
            Err(err) if is_not_found_io_err(&err) => return Ok(()),
            Err(source) => {
                return Err(SafetyError::Io {
                    path: target.to_path_buf(),
                    source,
                });
            }
        };

        if is_link_like(&meta) {
            let resolved = resolve_symlink_target(&clean_target)?;
            if self.is_protected_path(&resolved) || self.is_protected_root_ancestor(&resolved) {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into a protected path or ancestor".to_string(),
                });
            }
            if is_active_swapfile(&resolved, active_swaps)
                || contains_active_swapfile(&resolved, active_swaps)
            {
                return Err(SafetyError::ProtectedPath {
                    path: resolved,
                    reason: "symlink resolves into an active swapfile".to_string(),
                });
            }
        } else if meta.file_type().is_dir() && is_mountpoint_boundary(&clean_target, &meta) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target is an active filesystem mountpoint".to_string(),
            });
        }

        if broomie_platform::is_read_only_filesystem(&clean_target) {
            return Err(SafetyError::ProtectedPath {
                path: target.to_path_buf(),
                reason: "target resides on a read-only filesystem".to_string(),
            });
        }

        Ok(())
    }

    pub(super) fn is_protected_root_ancestor(&self, target: &Path) -> bool {
        let lex = lexical_normalize(target);
        let canon = std::fs::canonicalize(target).ok();
        let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));

        for cand in [Some(&lex), canon.as_ref()].into_iter().flatten() {
            let cand_slash = normalize_slashes_lower(cand);
            if cand_is_ancestor_of(cand, &cand_slash, &self.home_dir, case_insensitive) {
                return true;
            }
            if let Some(ref canon_home) = self.canon_home_norm_lower
                && cand_is_ancestor_of(cand, &cand_slash, Path::new(canon_home), true)
            {
                return true;
            }
            if self
                .prefix_protected
                .iter()
                .chain(self.exact_protected.iter())
                .any(|p| cand_is_ancestor_of(cand, &cand_slash, p, case_insensitive))
            {
                return true;
            }
        }
        false
    }
}

/// Strips redundant trailing path separators and trailing `/.` without collapsing `..` or
/// stripping trailing whitespace in entry names (e.g. macOS Sparkle DMG `" "` symlinks).
pub(super) fn normalize_leaf_target(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

pub(super) enum SymlinkChainOutcome {
    Resolved(PathBuf),
    Cycle,
}

pub(super) fn resolve_symlink_target(symlink_path: &Path) -> Result<PathBuf, SafetyError> {
    if let Ok(canon) = std::fs::canonicalize(symlink_path) {
        return Ok(canon);
    }
    match resolve_symlink_chain(
        symlink_path,
        None,
        None,
        DescendantExemptionPolicy::default(),
        None,
    )? {
        SymlinkChainOutcome::Resolved(path) => Ok(path),
        SymlinkChainOutcome::Cycle => Err(SafetyError::InvalidPath {
            path: symlink_path.to_path_buf(),
            reason: "symlink loop detected while resolving target".to_string(),
        }),
    }
}

pub(super) fn resolve_symlink_chain(
    symlink_path: &Path,
    first_raw_target: Option<PathBuf>,
    guard: Option<&SafetyGuard>,
    policy: DescendantExemptionPolicy,
    cleanup_root: Option<&Path>,
) -> Result<SymlinkChainOutcome, SafetyError> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut visited = std::collections::HashSet::new();
    let mut current = symlink_path.to_path_buf();
    let mut pending_raw_target = first_raw_target;

    for hop in 0..MAX_SYMLINK_HOPS {
        if let Some(g) = guard {
            let hop_policy = if hop == 0
                || (policy.allow_user_confirmed_project_markers
                    && cleanup_root.is_some_and(|root| path_stays_inside_root(&current, root)))
            {
                policy
            } else {
                DescendantExemptionPolicy::default()
            };
            let blocked = if hop == 0 {
                g.is_protected_path_without_deref_leaf(&current, hop_policy)
            } else {
                g.is_protected_nested_symlink_target(&current, hop_policy)
            };
            if blocked {
                return Err(SafetyError::ProtectedPath {
                    path: current,
                    reason: "symlink resolves into a protected path".to_string(),
                });
            }
        }
        if guard.is_none()
            && pending_raw_target.is_none()
            && let Ok(canon) = std::fs::canonicalize(&current)
        {
            return Ok(SymlinkChainOutcome::Resolved(canon));
        }
        let visit_key = canonicalize_parent_preserve_leaf(&current);
        if let Some(g) = guard {
            let hop_policy = if hop == 0
                || (policy.allow_user_confirmed_project_markers
                    && cleanup_root.is_some_and(|root| path_stays_inside_root(&visit_key, root)))
            {
                policy
            } else {
                DescendantExemptionPolicy::default()
            };
            let blocked = if hop == 0 {
                g.is_protected_path_without_deref_leaf(&visit_key, hop_policy)
            } else {
                g.is_protected_nested_symlink_target(&visit_key, hop_policy)
            };
            if blocked {
                return Err(SafetyError::ProtectedPath {
                    path: visit_key,
                    reason: "symlink resolves into a protected path".to_string(),
                });
            }
        }
        if !visited.insert(visit_key) {
            return Ok(SymlinkChainOutcome::Cycle);
        }

        let raw_target = if let Some(raw) = pending_raw_target.take() {
            raw
        } else {
            match std::fs::symlink_metadata(&current) {
                Ok(meta) if is_link_like(&meta) => {
                    std::fs::read_link(&current).map_err(|source| SafetyError::Io {
                        path: current.clone(),
                        source,
                    })?
                }
                Ok(_) | Err(_) => {
                    return Ok(SymlinkChainOutcome::Resolved(
                        canonicalize_with_existing_prefix(&current),
                    ));
                }
            }
        };

        let combined = if raw_target.is_absolute() {
            raw_target
        } else {
            let parent = current
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            canonicalize_with_existing_prefix(parent).join(raw_target)
        };
        current = if let Some(g) = guard {
            g.canonicalize_parent_preserve_leaf_guarded(&combined, policy, cleanup_root)?
        } else {
            canonicalize_parent_preserve_leaf(&combined)
        };
    }

    Err(SafetyError::InvalidPath {
        path: symlink_path.to_path_buf(),
        reason: format!("too many levels of symbolic links (>{MAX_SYMLINK_HOPS})"),
    })
}

fn is_unix_toolchain_prefix(prefix: &Path) -> bool {
    let norm = normalize_slashes_lower(prefix);
    matches!(
        norm.as_str(),
        "/usr"
            | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/usr/bin"
            | "/usr/sbin"
            | "/usr/lib"
            | "/usr/lib64"
    )
}

pub(super) fn canonicalize_parent_preserve_leaf(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            let existing_parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            canonicalize_with_existing_prefix(existing_parent).join(name)
        }
        _ if path.as_os_str().is_empty() => PathBuf::new(),
        _ => canonicalize_with_existing_prefix(path),
    }
}

pub(super) fn canonicalize_or_lexical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| canonicalize_with_existing_prefix(path))
}

pub(super) fn canonicalize_with_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }

    if !path.components().any(|c| matches!(c, Component::ParentDir)) {
        let lex = lexical_normalize(path);
        if let Ok(canon) = std::fs::canonicalize(&lex) {
            return canon;
        }
        let mut existing = lex.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        while let Some(parent) = existing.parent() {
            if let Some(name) = existing.file_name() {
                tail.push(name.to_os_string());
            }
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                let mut out = canon_parent;
                for part in tail.into_iter().rev() {
                    out.push(part);
                }
                return lexical_normalize(&out);
            }
            existing = parent;
        }
        return lex;
    }

    match walk_and_canonicalize_prefix(path, &mut |_| Ok(())) {
        Ok(resolved) => resolved,
        Err(_) => lexical_normalize(path),
    }
}

/// Resolves existing prefix components left-to-right before collapsing `..` so `symlink/..`
/// cannot be bypassed via premature lexical normalization.
pub(super) fn walk_and_canonicalize_prefix<F>(
    path: &Path,
    check_step: &mut F,
) -> Result<PathBuf, SafetyError>
where
    F: FnMut(&Path) -> Result<(), SafetyError>,
{
    let mut out = PathBuf::new();
    let mut hit_missing = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {
                if out.as_os_str().is_empty() {
                    if let Ok(canon) = std::fs::canonicalize(Path::new(".")) {
                        out = canon;
                        check_step(&out)?;
                    } else {
                        out.push(".");
                        hit_missing = true;
                    }
                }
            }
            Component::ParentDir => {
                if !hit_missing {
                    let parent_candidate = if out.as_os_str().is_empty() {
                        PathBuf::from("..")
                    } else {
                        out.join("..")
                    };
                    if let Ok(canon) = std::fs::canonicalize(&parent_candidate) {
                        out = canon;
                        check_step(&out)?;
                        continue;
                    }
                    hit_missing = true;
                }
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
                check_step(&out)?;
            }
            Component::Normal(seg) => {
                out.push(seg);
                check_step(&out)?;
                if !hit_missing {
                    if let Ok(canon) = std::fs::canonicalize(&out) {
                        out = canon;
                        check_step(&out)?;
                    } else {
                        hit_missing = true;
                    }
                }
            }
        }
    }
    if out.as_os_str().is_empty() {
        Ok(PathBuf::from("."))
    } else {
        Ok(out)
    }
}

pub(super) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn path_starts_with_ci(path_norm: &str, prefix: &Path) -> bool {
    let prefix_norm = normalize_slashes_lower(prefix);
    path_norm == prefix_norm
        || path_norm
            .strip_prefix(&prefix_norm)
            .is_some_and(|rest| rest.starts_with('/'))
}

pub(super) fn cand_is_ancestor_of(
    cand: &Path,
    cand_slash: &str,
    protected: &Path,
    case_insensitive: bool,
) -> bool {
    if case_insensitive {
        let prot_slash = normalize_slashes_lower(protected);
        prot_slash == cand_slash
            || (cand_slash == "/" && prot_slash.starts_with('/'))
            || prot_slash
                .strip_prefix(cand_slash)
                .is_some_and(|rest| rest.starts_with('/'))
    } else {
        protected.starts_with(cand)
    }
}

pub(super) fn canonical_path_within(resolved: &Path, norm_root: &Path) -> bool {
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        let cand_slash = normalize_slashes_lower(resolved);
        path_starts_with_ci(&cand_slash, norm_root)
    } else {
        resolved.starts_with(norm_root)
    }
}

pub(super) fn path_stays_inside_root(candidate: &Path, root: &Path) -> bool {
    let norm_root = canonicalize_or_lexical(root);
    let norm_cand = canonicalize_or_lexical(candidate);
    canonical_path_within(&norm_cand, &norm_root)
}

pub(super) fn is_mountpoint_boundary(dir: &Path, dir_meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        std::fs::symlink_metadata(parent)
            .is_ok_and(|parent_meta| dir_meta.dev() != parent_meta.dev())
    }
    #[cfg(windows)]
    {
        let _ = dir_meta;
        let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        match (windows_volume_root(dir), windows_volume_root(parent)) {
            (Some(v_dir), Some(v_parent)) => !v_dir.eq_ignore_ascii_case(&v_parent),
            _ => false,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (dir, dir_meta);
        false
    }
}

#[cfg(windows)]
pub(super) fn windows_volume_root(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut buf = vec![0u16; wide.len().max(260)];
    // SAFETY: `wide` is NUL-terminated and `buf` has capacity `buf.len()`.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        return None;
    }
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..nul_pos]))
}

pub(super) fn record_basket_marker(name: &str, path: &Path, report: &mut BasketItemRiskReport) {
    let clean_name = if cfg!(windows) {
        name.trim_end_matches(['.', ' '])
    } else {
        name
    };
    if clean_name.eq_ignore_ascii_case(".git") {
        report.nested_git_count += 1;
        if report.nested_git_samples.len() < MAX_BASKET_RISK_SAMPLES {
            report.nested_git_samples.push(path.to_path_buf());
        }
    } else if is_protected_env_component_name(clean_name) {
        report.nested_env_count += 1;
        if report.nested_env_samples.len() < MAX_BASKET_RISK_SAMPLES {
            report.nested_env_samples.push(path.to_path_buf());
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn parse_active_swapfiles_from_proc_swaps(contents: &str) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    for line in contents.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(path_col) = cols.next() else {
            continue;
        };
        let Some(kind_col) = cols.next() else {
            continue;
        };
        if kind_col == "file" {
            let unescaped = path_col.replace("\\040", " ");
            let p = PathBuf::from(&unescaped);
            out.insert(lexical_normalize(&p));
            if let Ok(canon) = std::fs::canonicalize(&p) {
                out.insert(canon);
            }
        }
    }
    out
}

pub(super) fn load_active_linux_swapfiles() -> HashSet<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/swaps")
            .map(|raw| parse_active_swapfiles_from_proc_swaps(&raw))
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "linux"))]
    {
        HashSet::new()
    }
}

#[cfg(unix)]
pub(super) fn is_active_swapfile_lexical(
    normalized_path: &Path,
    active_swaps: &HashSet<PathBuf>,
) -> bool {
    if active_swaps.is_empty() {
        return false;
    }
    active_swaps.contains(normalized_path)
}

pub(super) fn is_active_swapfile(path: &Path, active_swaps: &HashSet<PathBuf>) -> bool {
    if active_swaps.is_empty() {
        return false;
    }
    if active_swaps.contains(&lexical_normalize(path)) {
        return true;
    }
    std::fs::canonicalize(path)
        .ok()
        .is_some_and(|canon| active_swaps.contains(&canon))
}

pub(super) fn contains_active_swapfile(dir: &Path, active_swaps: &HashSet<PathBuf>) -> bool {
    if active_swaps.is_empty() {
        return false;
    }
    let lex_dir = lexical_normalize(dir);
    let canon_dir = std::fs::canonicalize(dir).ok();
    active_swaps.iter().any(|swap| {
        let norm_swap = lexical_normalize(swap);
        canonical_path_within(&norm_swap, &lex_dir)
            || canon_dir
                .as_ref()
                .is_some_and(|canon| canonical_path_within(&norm_swap, canon))
    })
}

pub(super) fn normal_segments(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => {
                let raw = seg.to_string_lossy();
                let trimmed = if cfg!(windows) {
                    raw.trim_end_matches(['.', ' '])
                } else {
                    raw.as_ref()
                };
                Some(trimmed.to_string())
            }
            _ => None,
        })
        .collect()
}

pub(super) fn longest_matching_prefix_len(
    segments: &[String],
    prefixes: &[Vec<String>],
) -> Option<usize> {
    let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
    prefixes
        .iter()
        .filter(|prefix| !prefix.is_empty() && segments.len() >= prefix.len())
        .filter(|prefix| {
            prefix.iter().zip(segments.iter()).all(|(p, s)| {
                if case_insensitive {
                    p.eq_ignore_ascii_case(s)
                } else {
                    p == s
                }
            })
        })
        .map(Vec::len)
        .max()
}

pub(super) fn synthetic_path_from_suffix(suffix: &[String]) -> PathBuf {
    let mut out = PathBuf::from("/__broomie_scope__");
    for seg in suffix {
        out.push(seg);
    }
    out
}

pub(super) fn normalize_slashes_lower(path: &Path) -> String {
    let raw_owned = path.to_string_lossy().replace('\\', "/");
    let had_win_device_prefix = raw_owned.starts_with("//?/")
        || raw_owned.starts_with("//./")
        || raw_owned.starts_with("//");
    let raw = if let Some(rest) = raw_owned
        .strip_prefix("//?/UNC/")
        .or_else(|| raw_owned.strip_prefix("//?/unc/"))
        .or_else(|| raw_owned.strip_prefix("//./UNC/"))
        .or_else(|| raw_owned.strip_prefix("//./unc/"))
    {
        format!("//{rest}")
    } else if let Some(rest) = raw_owned
        .strip_prefix("//?/")
        .or_else(|| raw_owned.strip_prefix("//./"))
    {
        rest.to_string()
    } else {
        raw_owned
    };
    let is_windows_style = cfg!(windows)
        || had_win_device_prefix
        || path.to_string_lossy().contains('\\')
        || (raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':');
    let mut parts: Vec<&str> = Vec::new();
    let has_leading_slash = raw.starts_with('/');
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last()
                    && !last.ends_with(':')
                {
                    parts.pop();
                }
            }
            other => {
                let cleaned = if is_windows_style {
                    other.trim_end_matches(['.', ' '])
                } else {
                    other
                };
                if !cleaned.is_empty() {
                    parts.push(cleaned);
                }
            }
        }
    }
    let joined = parts.join("/");
    if has_leading_slash {
        format!("/{joined}").to_ascii_lowercase()
    } else {
        joined.to_ascii_lowercase()
    }
}

pub(super) fn deletion_mode_str(mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => "DryRun",
        DeletionMode::Trash => "Trash",
        DeletionMode::Permanent => "Permanent",
        DeletionMode::Shred => "Shred",
    }
}

pub(super) fn risk_level_str(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "Safe",
        RiskLevel::Moderate => "Moderate",
        RiskLevel::Caution => "Caution",
    }
}

pub(super) fn item_has_process_guard(item: &CleanItem) -> bool {
    !item.active_pids.is_empty()
        || !item.guard_process_names.is_empty()
        || item.activity.is_some()
        || matches!(
            item.method,
            CleanMethod::SqliteVacuum | CleanMethod::SqliteDomainPrune { .. }
        )
        || matches!(
            item.category,
            CleanerCategory::Browser
                | CleanerCategory::Privacy
                | CleanerCategory::AiAgent
                | CleanerCategory::DevProject
        )
}
