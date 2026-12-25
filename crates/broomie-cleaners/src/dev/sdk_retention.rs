//! Keep Latest N Active SDKs Retention Engine (`v0.12.0`).
//!
//! Computes numeric/semver-ordered retention plans across:
//! - Xcode CoreSimulator runtime `.dmg` images & DeviceSupport symbols (`dev/xcode.rs`)
//! - Android NDK installations & Gradle wrapper distributions (`dev/android_gradle.rs`)
//! - JetBrains versioned IDE caches (`dev/sdk_retention.rs`)
//! - Nix system/user profiles & generations (`dev/toolchains.rs` & `system/linux.rs`)
//!
//! Strictly protects:
//! - The newest `keep_latest_n` (default `2`) versions per `(SdkFamily, group)`
//! - Any SDK actively used by running Xcode, Simulator, Android Studio, Gradle, or JetBrains processes
//! - Nix `/run/current-system`, `/run/booted-system`, and active user profile symlink targets.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, PlatformProfile, PrivilegeLevel, ProcessInfo, StandardPaths, SupportStatus,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::android_gradle::collect_android_gradle_retention_candidates;
use crate::dev::toolchains::{NixProfileRoots, collect_nix_retention_candidates};
use crate::dev::xcode::collect_xcode_retention_candidates;
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_protected_cleaner_target, is_real_dir,
    list_processes_blocking_safe, make_item_id, measure_path, normalize_proc_token,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule,
    DEFAULT_KEEP_LATEST_SDK_COUNT, RiskLevel, ScanContext,
};

/// Retention policy configuration for "Keep Latest N Active SDKs".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkRetentionPolicy {
    pub keep_latest_n: usize,
}

impl Default for SdkRetentionPolicy {
    fn default() -> Self {
        Self {
            keep_latest_n: DEFAULT_KEEP_LATEST_SDK_COUNT,
        }
    }
}

/// SDK / versioned cache family managed by [`SdkRetentionCleaner`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SdkFamily {
    XcodeSimulatorRuntime,
    XcodeDeviceSupport,
    AndroidNdk,
    GradleWrapperDist,
    JetBrainsCache,
    NixGeneration,
}

impl SdkFamily {
    /// Human-readable family title.
    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::XcodeSimulatorRuntime => "Xcode Simulator Runtime",
            Self::XcodeDeviceSupport => "Xcode DeviceSupport",
            Self::AndroidNdk => "Android NDK",
            Self::GradleWrapperDist => "Gradle Wrapper Dist",
            Self::JetBrainsCache => "JetBrains Cache",
            Self::NixGeneration => "Nix Generation",
        }
    }
}

/// A single versioned SDK, cache, or Nix generation evaluated against `keep_latest_n`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkVersionedEntry {
    pub id: String,
    pub family: SdkFamily,
    /// Sub-group within `family` (e.g. `"iOS"`, `"IntelliJIdea"`, `"system"`, `"profile"`).
    pub group: String,
    pub label: String,
    pub version: String,
    pub path: PathBuf,
    pub allowed_root: Option<PathBuf>,
    pub size_bytes: u64,
    pub file_count: u64,
    /// Rank inside `(family, group)` sorted newest-first (`0` = newest).
    pub rank_newest_first: usize,
    pub is_latest_n_kept: bool,
    pub is_protected_by_process: bool,
    pub is_protected_by_system_link: bool,
    pub protected_reasons: Vec<String>,
    pub active_pids: Vec<u32>,
    pub prunable: bool,
    pub risk: RiskLevel,
    pub method: CleanMethod,
}

/// Aggregated Keep-Latest-N SDK retention report across all supported families.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkRetentionReport {
    pub keep_latest_n: usize,
    pub entries: Vec<SdkVersionedEntry>,
    pub kept_count: usize,
    pub protected_count: usize,
    pub prunable_count: usize,
    pub reclaimable_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VersionTok {
    Num(u128),
    Word(String),
}

/// Parsed numeric/semver sort key for SDK version strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkVersionKey {
    prefix_words: Vec<String>,
    nums: Vec<u128>,
    prerelease: Option<(u8, Vec<u128>, String)>,
    tail: Vec<VersionTok>,
    raw: String,
}

fn tokenize_version_string(raw: &str) -> Vec<VersionTok> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut cur_is_digit: Option<bool> = None;

    let flush =
        |cur: &mut String, cur_is_digit: &mut Option<bool>, tokens: &mut Vec<VersionTok>| {
            if cur.is_empty() {
                *cur_is_digit = None;
                return;
            }
            if *cur_is_digit == Some(true) {
                if let Ok(n) = cur.parse::<u128>() {
                    tokens.push(VersionTok::Num(n));
                } else {
                    tokens.push(VersionTok::Word(cur.to_ascii_lowercase()));
                }
            } else {
                tokens.push(VersionTok::Word(cur.to_ascii_lowercase()));
            }
            cur.clear();
            *cur_is_digit = None;
        };

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            let is_dig = ch.is_ascii_digit();
            if let Some(prev) = cur_is_digit
                && prev != is_dig
            {
                flush(&mut cur, &mut cur_is_digit, &mut tokens);
            }
            cur_is_digit = Some(is_dig);
            cur.push(ch);
        } else {
            flush(&mut cur, &mut cur_is_digit, &mut tokens);
        }
    }
    flush(&mut cur, &mut cur_is_digit, &mut tokens);
    tokens
}

fn prerelease_rank(word: &str) -> Option<u8> {
    match word {
        "alpha" | "dev" | "snapshot" | "canary" => Some(1),
        "pre" | "preview" | "eap" => Some(2),
        "beta" => Some(3),
        "rc" => Some(4),
        _ => None,
    }
}

fn is_packaging_noise_word(word: &str) -> bool {
    matches!(
        word,
        "bin" | "all" | "src" | "dmg" | "link" | "zip" | "tar" | "gz" | "xz"
    )
}

/// Parses `raw` into a numeric/semver [`SdkVersionKey`] where `100 > 99` and `2.0.0 > 2.0.0-rc1`.
#[must_use]
pub fn parse_sdk_version_key(raw: &str) -> SdkVersionKey {
    let tokens = tokenize_version_string(raw);
    let mut idx = 0usize;
    let mut prefix_words = Vec::new();
    while idx < tokens.len() {
        match &tokens[idx] {
            VersionTok::Word(w) => {
                prefix_words.push(w.clone());
                idx += 1;
            }
            VersionTok::Num(_) => break,
        }
    }

    let mut nums = Vec::new();
    while idx < tokens.len() {
        match &tokens[idx] {
            VersionTok::Num(n) => {
                nums.push(*n);
                idx += 1;
            }
            VersionTok::Word(w) if is_packaging_noise_word(w) => {
                idx += 1;
            }
            VersionTok::Word(_) => break,
        }
    }

    let mut prerelease: Option<(u8, Vec<u128>, String)> = None;
    let mut tail = Vec::new();

    if idx < tokens.len()
        && let VersionTok::Word(w) = &tokens[idx]
        && let Some(rank) = prerelease_rank(w)
    {
        let mut pre_nums = Vec::new();
        let pre_word = w.clone();
        idx += 1;
        while idx < tokens.len() {
            match &tokens[idx] {
                VersionTok::Num(n) => {
                    pre_nums.push(*n);
                    idx += 1;
                }
                VersionTok::Word(nw) if is_packaging_noise_word(nw) => {
                    idx += 1;
                }
                _ => break,
            }
        }
        prerelease = Some((rank, pre_nums, pre_word));
    }

    while idx < tokens.len() {
        match &tokens[idx] {
            VersionTok::Word(w) if is_packaging_noise_word(w) => {}
            other => tail.push(other.clone()),
        }
        idx += 1;
    }

    SdkVersionKey {
        prefix_words,
        nums,
        prerelease,
        tail,
        raw: raw.to_string(),
    }
}

fn compare_padded_nums(a: &[u128], b: &[u128]) -> std::cmp::Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let va = a.get(i).copied().unwrap_or(0);
        let vb = b.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    a.len().cmp(&b.len())
}

fn compare_tok_slice(a: &[VersionTok], b: &[VersionTok]) -> std::cmp::Ordering {
    for (ta, tb) in a.iter().zip(b.iter()) {
        let ord = match (ta, tb) {
            (VersionTok::Num(na), VersionTok::Num(nb)) => na.cmp(nb),
            (VersionTok::Word(wa), VersionTok::Word(wb)) => wa.cmp(wb),
            (VersionTok::Num(_), VersionTok::Word(_)) => std::cmp::Ordering::Greater,
            (VersionTok::Word(_), VersionTok::Num(_)) => std::cmp::Ordering::Less,
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Compares two SDK/toolchain/generation version strings using numeric/semver ordering.
///
/// Guarantees `100 > 99`, `8.10.2 > 8.7`, `2025.1 > 2024.3`, and `2.0.0 > 2.0.0-rc2 > 2.0.0-rc1`.
#[must_use]
pub fn compare_sdk_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let ka = parse_sdk_version_key(a);
    let kb = parse_sdk_version_key(b);

    ka.prefix_words
        .cmp(&kb.prefix_words)
        .then_with(|| compare_padded_nums(&ka.nums, &kb.nums))
        .then_with(|| match (&ka.prerelease, &kb.prerelease) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some((ra, na, wa)), Some((rb, nb, wb))) => ra
                .cmp(rb)
                .then_with(|| compare_padded_nums(na, nb))
                .then_with(|| wa.cmp(wb)),
        })
        .then_with(|| compare_tok_slice(&ka.tail, &kb.tail))
        .then_with(|| ka.raw.cmp(&kb.raw))
}

/// Parses a versioned JetBrains cache directory name such as `"IntelliJIdea2025.1"` or
/// `"RustRover2024.3"` into `(product_group, version)`.
#[must_use]
pub fn parse_jetbrains_product_and_version(dir_name: &str) -> Option<(String, String)> {
    let trimmed = dir_name.trim();
    let digit_idx = trimmed.find(|c: char| c.is_ascii_digit())?;
    let raw_product = trimmed[..digit_idx].trim_end_matches(['-', '_', '.', ' ']);
    let version = trimmed[digit_idx..].trim();
    if raw_product.is_empty()
        || version.is_empty()
        || !raw_product.chars().any(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    Some((raw_product.to_string(), version.to_string()))
}

fn jetbrains_process_tokens_for_group(group: &str) -> Vec<&'static str> {
    let lower = group.to_ascii_lowercase();
    if lower.starts_with("intellijidea") || lower.starts_with("idea") {
        vec!["idea", "idea64", "intellij"]
    } else if lower.starts_with("pycharm") {
        vec!["pycharm", "pycharm64"]
    } else if lower.starts_with("rustrover") {
        vec!["rustrover", "rustrover64"]
    } else if lower.starts_with("webstorm") {
        vec!["webstorm", "webstorm64"]
    } else if lower.starts_with("clion") {
        vec!["clion", "clion64"]
    } else if lower.starts_with("goland") {
        vec!["goland", "goland64"]
    } else if lower.starts_with("rider") {
        vec!["rider", "rider64"]
    } else if lower.starts_with("datagrip") {
        vec!["datagrip", "datagrip64"]
    } else if lower.starts_with("phpstorm") {
        vec!["phpstorm", "phpstorm64"]
    } else if lower.starts_with("rubymine") {
        vec!["rubymine", "rubymine64"]
    } else if lower.starts_with("androidstudio") {
        vec!["studio", "studio64", "android-studio", "androidstudio"]
    } else if lower.starts_with("fleet") {
        vec!["fleet", "fleet64"]
    } else if lower.starts_with("dataspell") {
        vec!["dataspell", "dataspell64"]
    } else if lower.starts_with("aqua") {
        vec!["aqua", "aqua64"]
    } else if lower.starts_with("writerside") {
        vec!["writerside", "writerside64"]
    } else {
        Vec::new()
    }
}

fn proc_matches_token(proc_info: &ProcessInfo, token: &str) -> bool {
    let norm_proc = normalize_proc_token(&proc_info.name);
    if norm_proc == token || norm_proc.starts_with(&format!("{token}-")) {
        return true;
    }
    if let Some(exe) = &proc_info.exe
        && let Some(file) = exe.file_name().and_then(|n| n.to_str())
    {
        let norm_exe = normalize_proc_token(file);
        if norm_exe == token || norm_exe.starts_with(&format!("{token}-")) {
            return true;
        }
    }
    proc_info.cmd.first().is_some_and(|arg0| {
        let file = Path::new(arg0)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(arg0);
        let norm_arg0 = normalize_proc_token(file);
        norm_arg0 == token || norm_arg0.starts_with(&format!("{token}-"))
    })
}

fn proc_references_path(proc_info: &ProcessInfo, target_path: &Path) -> bool {
    let canon_target = std::fs::canonicalize(target_path).ok();
    let check = |candidate: &Path| -> bool {
        if candidate == target_path || candidate.starts_with(target_path) {
            return true;
        }
        if let Some(ref ct) = canon_target {
            if candidate == ct || candidate.starts_with(ct) {
                return true;
            }
            if let Ok(cc) = std::fs::canonicalize(candidate) {
                return cc == *ct || cc.starts_with(ct);
            }
        }
        false
    };
    proc_info.cwd.as_deref().is_some_and(check)
        || proc_info.exe.as_deref().is_some_and(check)
        || proc_info
            .cmd
            .iter()
            .any(|arg| !arg.is_empty() && check(Path::new(arg)))
}

fn proc_haystack_lower(proc_info: &ProcessInfo) -> String {
    let mut parts = Vec::new();
    parts.push(proc_info.name.to_ascii_lowercase());
    if let Some(exe) = &proc_info.exe {
        parts.push(exe.to_string_lossy().to_ascii_lowercase());
    }
    if let Some(cwd) = &proc_info.cwd {
        parts.push(cwd.to_string_lossy().to_ascii_lowercase());
    }
    for arg in &proc_info.cmd {
        parts.push(arg.to_ascii_lowercase());
    }
    parts.join(" ")
}

fn haystack_mentions_any_version_hint(haystack: &str) -> bool {
    // Detects embedded version numbers like `2024.3`, `17.5`, `27.0`, `8.10.2`, `iOS_17_5`.
    let bytes = haystack.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i].is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j + 1 < bytes.len()
                && matches!(bytes[j], b'.' | b'_')
                && bytes[j + 1].is_ascii_digit()
            {
                return true;
            }
        }
    }
    false
}

fn contains_bounded_token(haystack: &str, needle: &str, allow_alpha_prefix: bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let prev = idx.checked_sub(1).and_then(|i| bytes.get(i).copied());
        let next = bytes.get(end).copied();

        let prev_ok = match prev {
            None => true,
            Some(b) if allow_alpha_prefix => !b.is_ascii_digit() && b != b'.',
            Some(b) => !b.is_ascii_alphanumeric(),
        };
        let next_ok = match next {
            None => true,
            Some(b) if allow_alpha_prefix => !b.is_ascii_digit() && b != b'.',
            Some(b) => !b.is_ascii_alphanumeric(),
        };
        if prev_ok && next_ok {
            return true;
        }
        start = idx + haystack[idx..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

/// Evaluates whether a running process in `processes` protects the given SDK entry.
///
/// Returns `(matching_pids, is_protected, reasons)`.
#[must_use]
pub fn evaluate_sdk_process_protection(
    processes: &[ProcessInfo],
    family: SdkFamily,
    group: &str,
    version: &str,
    path: &Path,
) -> (Vec<u32>, bool, Vec<String>) {
    let mut pids = Vec::new();
    let mut reasons = Vec::new();

    let dir_name_lower = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned().to_ascii_lowercase())
        .unwrap_or_default();
    let version_lower = version.to_ascii_lowercase();
    let version_underscore = version_lower.replace('.', "_");

    for proc_info in processes {
        if proc_references_path(proc_info, path) {
            pids.push(proc_info.pid);
            reasons.push(format!(
                "Active process {} (PID {}) references SDK path",
                proc_info.name, proc_info.pid
            ));
            continue;
        }

        let family_match = match family {
            SdkFamily::XcodeSimulatorRuntime | SdkFamily::XcodeDeviceSupport => [
                "xcode",
                "xcodebuild",
                "simulator",
                "simctl",
                "coresimulator",
                "com.apple.coresimulator.coresimulatorservice",
                "ibtool",
                "sourcekit-lsp",
            ]
            .iter()
            .any(|tok| proc_matches_token(proc_info, tok)),
            SdkFamily::AndroidNdk | SdkFamily::GradleWrapperDist => {
                let direct = [
                    "studio",
                    "studio64",
                    "android-studio",
                    "androidstudio",
                    "gradle",
                    "gradled",
                    "emulator",
                    "adb",
                ]
                .iter()
                .any(|tok| proc_matches_token(proc_info, tok));
                let java_gradle = proc_matches_token(proc_info, "java") && {
                    let hay = proc_haystack_lower(proc_info);
                    hay.contains("gradle") || hay.contains("android") || hay.contains("ndk")
                };
                direct || java_gradle
            }
            SdkFamily::JetBrainsCache => {
                let toks = jetbrains_process_tokens_for_group(group);
                let matched_known = toks.iter().any(|tok| proc_matches_token(proc_info, tok));
                let group_lower = group.to_ascii_lowercase();
                matched_known || proc_matches_token(proc_info, &group_lower)
            }
            SdkFamily::NixGeneration => false,
        };

        if !family_match {
            continue;
        }

        let haystack = proc_haystack_lower(proc_info);
        let mentions_this_version = contains_bounded_token(&haystack, &dir_name_lower, false)
            || contains_bounded_token(&haystack, &version_lower, true)
            || contains_bounded_token(&haystack, &version_underscore, true);

        if mentions_this_version || !haystack_mentions_any_version_hint(&haystack) {
            pids.push(proc_info.pid);
            reasons.push(format!(
                "Running {} process (PID {})",
                proc_info.name, proc_info.pid
            ));
        }
    }

    pids.sort_unstable();
    pids.dedup();
    reasons.sort();
    reasons.dedup();
    let is_protected = !pids.is_empty();
    (pids, is_protected, reasons)
}

/// Ranks `entries` per `(family, group)` using [`compare_sdk_versions`] newest-first and marks
/// entries beyond `keep_latest_n` as `prunable` only if neither process-protected nor system-link-protected.
pub(crate) fn apply_keep_latest_n_retention(
    entries: &mut [SdkVersionedEntry],
    keep_latest_n: usize,
) {
    let mut grouped: BTreeMap<(SdkFamily, String), Vec<usize>> = BTreeMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        grouped
            .entry((entry.family, entry.group.clone()))
            .or_default()
            .push(idx);
    }

    for (_key, mut indices) in grouped {
        indices.sort_by(|&ia, &ib| {
            compare_sdk_versions(&entries[ib].version, &entries[ia].version)
                .then_with(|| entries[ia].path.cmp(&entries[ib].path))
        });

        for (rank, idx) in indices.into_iter().enumerate() {
            let entry = &mut entries[idx];
            entry.rank_newest_first = rank;
            entry.is_latest_n_kept = rank < keep_latest_n;
            if entry.is_latest_n_kept
                && !entry.protected_reasons.iter().any(|r| r.contains("latest"))
            {
                entry.protected_reasons.push(format!(
                    "Kept by Keep-Latest-{} policy (rank #{})",
                    keep_latest_n,
                    rank + 1
                ));
            }
            entry.prunable = !entry.is_latest_n_kept
                && !entry.is_protected_by_process
                && !entry.is_protected_by_system_link;
        }
    }
}

/// Discovers versioned JetBrains IDE caches and evaluates Keep-Latest-N retention.
pub fn collect_jetbrains_retention_candidates(
    paths: &StandardPaths,
    keep_latest_n: usize,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> Result<Vec<SdkVersionedEntry>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    for (template, require_android_studio_prefix) in [
        ("$XDG_CACHE_HOME/JetBrains", false),
        ("~/.cache/JetBrains", false),
        ("~/Library/Caches/JetBrains", false),
        ("%LOCALAPPDATA%/JetBrains", false),
        ("$XDG_CACHE_HOME/Google", true),
        ("~/.cache/Google", true),
        ("~/Library/Caches/Google", true),
        ("%LOCALAPPDATA%/Google", true),
    ] {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let Some(jb_root) = paths.expand_template(template) else {
            continue;
        };
        if !is_real_dir(&jb_root) {
            continue;
        }
        let Ok(children) = std::fs::read_dir(&jb_root) else {
            continue;
        };
        let mut child_dirs: Vec<PathBuf> = children.flatten().map(|e| e.path()).collect();
        child_dirs.sort();
        for dir in child_dirs {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            if !is_real_dir(&dir) || !seen.insert(dir.clone()) || is_protected_cleaner_target(&dir)
            {
                continue;
            }
            let Some(dir_name) = dir.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            if require_android_studio_prefix
                && !dir_name.to_ascii_lowercase().starts_with("androidstudio")
            {
                continue;
            }
            let Some((product, version)) = parse_jetbrains_product_and_version(&dir_name) else {
                continue;
            };
            let (size_bytes, file_count) = measure_path(&dir, cancel)?;
            if size_bytes == 0 && file_count == 0 {
                continue;
            }

            let (active_pids, is_protected_by_process, protected_reasons) =
                evaluate_sdk_process_protection(
                    processes,
                    SdkFamily::JetBrainsCache,
                    &product,
                    &version,
                    &dir,
                );

            entries.push(SdkVersionedEntry {
                id: make_item_id("dev.sdk_retention.jetbrains", &dir.to_string_lossy()),
                family: SdkFamily::JetBrainsCache,
                group: product,
                label: format!("JetBrains Cache: {dir_name}"),
                version,
                allowed_root: dir.parent().map(Path::to_path_buf),
                path: dir,
                size_bytes,
                file_count,
                rank_newest_first: 0,
                is_latest_n_kept: false,
                is_protected_by_process,
                is_protected_by_system_link: false,
                protected_reasons,
                active_pids,
                prunable: false,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
            });
        }
    }

    apply_keep_latest_n_retention(&mut entries, keep_latest_n);
    Ok(entries)
}

/// Scans all SDK families under `paths` using `keep_latest_n` (default `2`) and live `processes`.
pub fn scan_sdk_retention_report(
    paths: &StandardPaths,
    keep_latest_n: usize,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> Result<SdkRetentionReport, CleanerError> {
    let nix_roots = NixProfileRoots::for_paths(paths);
    scan_sdk_retention_report_with_nix_roots(paths, &nix_roots, keep_latest_n, processes, cancel)
}

/// Variant of [`scan_sdk_retention_report`] accepting explicit [`NixProfileRoots`] for testing.
pub fn scan_sdk_retention_report_with_nix_roots(
    paths: &StandardPaths,
    nix_roots: &NixProfileRoots,
    keep_latest_n: usize,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> Result<SdkRetentionReport, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let mut entries = Vec::new();
    entries.extend(collect_xcode_retention_candidates(
        paths,
        keep_latest_n,
        processes,
        cancel,
    )?);
    entries.extend(collect_android_gradle_retention_candidates(
        paths,
        keep_latest_n,
        processes,
        cancel,
    )?);
    entries.extend(collect_jetbrains_retention_candidates(
        paths,
        keep_latest_n,
        processes,
        cancel,
    )?);
    entries.extend(collect_nix_retention_candidates(
        nix_roots,
        keep_latest_n,
        cancel,
    )?);

    entries.sort_by(|a, b| {
        a.family
            .cmp(&b.family)
            .then_with(|| a.group.cmp(&b.group))
            .then_with(|| a.rank_newest_first.cmp(&b.rank_newest_first))
            .then_with(|| a.path.cmp(&b.path))
    });

    let kept_count = entries.iter().filter(|e| e.is_latest_n_kept).count();
    let protected_count = entries
        .iter()
        .filter(|e| e.is_protected_by_process || e.is_protected_by_system_link)
        .count();
    let prunable_count = entries.iter().filter(|e| e.prunable).count();
    let reclaimable_bytes = entries
        .iter()
        .filter(|e| e.prunable)
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));

    Ok(SdkRetentionReport {
        keep_latest_n,
        entries,
        kept_count,
        protected_count,
        prunable_count,
        reclaimable_bytes,
    })
}

/// Converts prunable entries in [`SdkRetentionReport`] into [`CleanItem`]s.
///
/// Entries kept by `keep_latest_n`, protected by running processes, or protected by Nix
/// `/run/current-system`, `/run/booted-system`, or active profile symlinks are NEVER emitted.
#[must_use]
pub fn sdk_retention_to_clean_items(report: &SdkRetentionReport) -> Vec<CleanItem> {
    sdk_retention_to_clean_items_with_profile(report, None)
}

fn guard_process_names_for_sdk_entry(e: &SdkVersionedEntry) -> Vec<String> {
    match e.family {
        SdkFamily::XcodeSimulatorRuntime | SdkFamily::XcodeDeviceSupport => vec![
            "Xcode".to_string(),
            "xcodebuild".to_string(),
            "Simulator".to_string(),
            "com.apple.CoreSimulator.CoreSimulatorService".to_string(),
            "simctl".to_string(),
        ],
        SdkFamily::AndroidNdk | SdkFamily::GradleWrapperDist => vec![
            "studio".to_string(),
            "studio64".to_string(),
            "studio64.exe".to_string(),
            "android-studio".to_string(),
            "gradle".to_string(),
            "gradled".to_string(),
            "adb".to_string(),
            "emulator".to_string(),
        ],
        SdkFamily::JetBrainsCache => {
            let mut names: Vec<String> = jetbrains_process_tokens_for_group(&e.group)
                .into_iter()
                .map(str::to_string)
                .collect();
            for tok in jetbrains_process_tokens_for_group(&e.group) {
                if tok.ends_with("64") {
                    names.push(format!("{tok}.exe"));
                }
            }
            if names.is_empty() && !e.group.is_empty() {
                names.push(e.group.to_ascii_lowercase());
            }
            names
        }
        SdkFamily::NixGeneration => vec!["nix".to_string(), "nix-daemon".to_string()],
    }
}

fn nix_profile_needs_elevation(e: &SdkVersionedEntry, profile: &PlatformProfile) -> bool {
    if e.family != SdkFamily::NixGeneration || profile.privilege == PrivilegeLevel::Root {
        return false;
    }
    let Some(dir) = e.allowed_root.as_deref() else {
        return false;
    };
    let is_system_nix =
        dir == Path::new("/nix/var/nix/profiles") || dir.starts_with("/nix/var/nix/profiles/");
    #[cfg(unix)]
    {
        is_system_nix || nix::unistd::access(dir, nix::unistd::AccessFlags::W_OK).is_err()
    }
    #[cfg(not(unix))]
    {
        is_system_nix
    }
}

fn sdk_retention_to_clean_items_with_profile(
    report: &SdkRetentionReport,
    profile: Option<&PlatformProfile>,
) -> Vec<CleanItem> {
    report
        .entries
        .iter()
        .filter(|e| e.prunable && !is_protected_cleaner_target(&e.path))
        .map(|e| {
            let notes = format!(
                "{} '{}' superseded beyond keep-latest-{} policy (rank #{})",
                e.family.display_name(),
                e.version,
                report.keep_latest_n,
                e.rank_newest_first + 1
            );
            let requires_elevation = profile.and_then(|prof| {
                if nix_profile_needs_elevation(e, prof)
                    && let CleanMethod::CliCommand { program, args } = &e.method
                {
                    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    ElevationPlan::for_command(
                        prof,
                        program,
                        &arg_refs,
                        format!("Delete superseded Nix generation {}", e.version),
                    )
                } else {
                    None
                }
            });
            CleanItem {
                id: e.id.clone(),
                cleaner_id: "dev.sdk_retention".to_string(),
                label: e.label.clone(),
                path: e.path.clone(),
                allowed_root: e.allowed_root.clone(),
                size_bytes: e.size_bytes,
                file_count: e.file_count,
                category: CleanerCategory::DevGlobal,
                risk: e.risk,
                method: e.method.clone(),
                selected_by_default: false,
                requires_elevation,
                active_pids: e.active_pids.clone(),
                activity: None,
                guard_process_names: guard_process_names_for_sdk_entry(e),
                guard_app_label: Some(e.family.display_name().to_string()),
                notes: Some(notes),
            }
        })
        .collect()
}

/// Built-in cleaner module implementing "Keep Latest N Active SDKs" across Xcode, Android/Gradle,
/// JetBrains caches, and Nix generations.
pub struct SdkRetentionCleaner;

#[async_trait]
impl CleanerModule for SdkRetentionCleaner {
    fn governed_roots(&self, ctx: &ScanContext<'_>) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        for tmpl in [
            "~/Library/Developer/Xcode/iOS DeviceSupport",
            "~/Library/Developer/Xcode/watchOS DeviceSupport",
            "~/Library/Developer/Xcode/tvOS DeviceSupport",
            "~/Library/Developer/Xcode/visionOS DeviceSupport",
            "~/.gradle/wrapper/dists",
            "~/Library/Android/sdk/ndk",
            "~/Android/Sdk/ndk",
            "%LOCALAPPDATA%/Android/Sdk/ndk",
        ] {
            if let Some(p) = ctx.paths.expand_template(tmpl) {
                roots.push(p);
            }
        }
        roots.extend(crate::dev::resolve_env_override_paths(
            "GRADLE_USER_HOME",
            "wrapper/dists",
            &ctx.paths.home,
        ));
        for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
            roots.extend(crate::dev::resolve_env_override_paths(
                var,
                "ndk",
                &ctx.paths.home,
            ));
        }
        for (tmpl, studio_only) in [
            ("$XDG_CACHE_HOME/JetBrains", false),
            ("~/.cache/JetBrains", false),
            ("~/Library/Caches/JetBrains", false),
            ("%LOCALAPPDATA%/JetBrains", false),
            ("$XDG_CACHE_HOME/Google", true),
            ("~/.cache/Google", true),
            ("~/Library/Caches/Google", true),
            ("%LOCALAPPDATA%/Google", true),
        ] {
            if let Some(base) = ctx.paths.expand_template(tmpl)
                && is_real_dir(&base)
                && let Ok(entries) = std::fs::read_dir(&base)
            {
                for entry in entries.flatten() {
                    let dir = entry.path();
                    if !is_real_dir(&dir) {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if studio_only && !name.to_ascii_lowercase().starts_with("androidstudio") {
                        continue;
                    }
                    if parse_jetbrains_product_and_version(&name).is_some() {
                        if studio_only {
                            roots.push(dir);
                        } else {
                            roots.push(dir.join("caches"));
                            roots.push(dir.join("index"));
                            roots.push(dir.join("tmp"));
                        }
                    }
                }
            }
        }
        roots
    }
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.sdk_retention".to_string(),
            name: "Superseded SDKs & Versioned Caches".to_string(),
            description: "Keeps the latest N active SDKs/caches (Xcode, Android NDK, Gradle dists, JetBrains, Nix generations) while protecting running IDEs and active system links".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Moderate,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let profile = ctx.profile.clone();
        let keep_latest_n = ctx.keep_latest_sdk_count();
        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let report = scan_sdk_retention_report(&paths, keep_latest_n, &processes, &cancel_bg)?;
            let mut items = sdk_retention_to_clean_items_with_profile(&report, Some(&profile));
            items.retain(|item| !is_excluded(&item.path, &excludes));
            let total_files = items
                .iter()
                .fold(0u64, |acc, i| acc.saturating_add(i.file_count));
            let total_bytes = items
                .iter()
                .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "dev.sdk_retention", total_files, total_bytes);
        }

        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{LinuxDistro, MockProcessBackend, OsKind, PrivilegeLevel};
    use tempfile::TempDir;

    #[test]
    fn governed_roots_includes_all_xcode_devicesupport_platforms() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Ubuntu),
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };

        let roots = SdkRetentionCleaner.governed_roots(&ctx);
        for platform in [
            "iOS DeviceSupport",
            "watchOS DeviceSupport",
            "tvOS DeviceSupport",
            "visionOS DeviceSupport",
        ] {
            let expected = tmp.path().join("Library/Developer/Xcode").join(platform);
            assert!(
                roots.contains(&expected),
                "missing governed root for {platform}: {roots:?}"
            );
        }
    }
}
