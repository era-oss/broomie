use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use broomie_platform::{ElevationPlan, OsKind, PlatformProfile, PrivilegeLevel};
use serde::{Deserialize, Serialize};

/// Mach-O universal ("fat") binary magic number (32-bit offsets, big-endian).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
/// Mach-O universal ("fat") binary magic number (64-bit offsets, big-endian).
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
/// Mach-O `CPU_TYPE_X86` (32-bit x86).
pub const CPU_TYPE_X86: u32 = 0x0000_0007;
/// Mach-O `CPU_TYPE_ARM` (32-bit ARM).
pub const CPU_TYPE_ARM: u32 = 0x0000_000C;
/// Mach-O `CPU_TYPE_ARM64` (`CPU_TYPE_ARM | CPU_ARCH_ABI64`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
/// Mach-O `CPU_TYPE_ARM64_32` (`CPU_TYPE_ARM | CPU_ARCH_ABI64_32`).
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000C;
/// Mach-O `CPU_TYPE_X86_64` (`CPU_TYPE_X86 | CPU_ARCH_ABI64`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// Mach-O `CPU_TYPE_POWERPC` (32-bit PowerPC).
pub const CPU_TYPE_POWERPC: u32 = 0x0000_0012;
/// Mach-O `CPU_TYPE_POWERPC64` (`CPU_TYPE_POWERPC | CPU_ARCH_ABI64`).
pub const CPU_TYPE_POWERPC64: u32 = 0x0100_0012;

const MAX_FAT_ARCH_COUNT: usize = 64;
const HEADER_READ_BYTES: usize = 4096;

/// Single architecture slice descriptor parsed from a Mach-O Fat Binary header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoSliceInfo {
    pub cputype: u32,
    pub offset: u64,
    pub size: u64,
}

/// Discovered macOS universal `.app` bundle candidate for Apple Silicon slimming.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimCandidate {
    pub app_name: String,
    pub bundle_path: PathBuf,
    pub binary_paths: Vec<PathBuf>,
    pub reclaimable_bytes: u64,
    pub skipped_reason: Option<String>,
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(slice))
}

fn read_be_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(slice))
}

fn is_valid_macho_cputype(cputype: u32) -> bool {
    matches!(
        cputype,
        CPU_TYPE_X86
            | CPU_TYPE_X86_64
            | CPU_TYPE_ARM
            | CPU_TYPE_ARM64
            | CPU_TYPE_ARM64_32
            | CPU_TYPE_POWERPC
            | CPU_TYPE_POWERPC64
    )
}

/// Pure-Rust, zero-`unsafe`, bounds-checked Mach-O Fat Binary (`FAT_MAGIC` / `FAT_MAGIC_64`)
/// header parser.
///
/// Returns `None` if `header_bytes` is truncated, has an unknown magic, or fails structural bounds
/// validation (including rejecting Java `.class` files that share `0xCAFEBABE`).
pub fn parse_macho_fat_slices(header_bytes: &[u8]) -> Option<Vec<MachoSliceInfo>> {
    parse_macho_fat_slices_inner(header_bytes, None)
}

/// Bounds-checked Mach-O Fat Binary header parser that additionally verifies every slice fits
/// within `file_len` (`offset + size <= file_len`).
pub fn parse_macho_fat_slices_with_file_len(
    header_bytes: &[u8],
    file_len: u64,
) -> Option<Vec<MachoSliceInfo>> {
    parse_macho_fat_slices_inner(header_bytes, Some(file_len))
}

fn parse_macho_fat_slices_inner(
    header_bytes: &[u8],
    file_len: Option<u64>,
) -> Option<Vec<MachoSliceInfo>> {
    let magic = read_be_u32(header_bytes, 0)?;
    let entry_size: usize = match magic {
        FAT_MAGIC => 20,
        FAT_MAGIC_64 => 32,
        _ => return None,
    };

    let nfat_arch = usize::try_from(read_be_u32(header_bytes, 4)?).ok()?;
    if nfat_arch == 0 || nfat_arch > MAX_FAT_ARCH_COUNT {
        return None;
    }

    let table_bytes = nfat_arch.checked_mul(entry_size)?;
    let total_header_bytes = 8usize.checked_add(table_bytes)?;
    if header_bytes.len() < total_header_bytes {
        return None;
    }
    if let Some(len) = file_len
        && (total_header_bytes as u64) > len
    {
        return None;
    }

    let mut slices = Vec::with_capacity(nfat_arch);
    for idx in 0..nfat_arch {
        let base = 8usize.checked_add(idx.checked_mul(entry_size)?)?;
        let cputype = read_be_u32(header_bytes, base)?;
        if !is_valid_macho_cputype(cputype) {
            return None;
        }
        let (offset, size) = if magic == FAT_MAGIC {
            let off = u64::from(read_be_u32(header_bytes, base + 8)?);
            let sz = u64::from(read_be_u32(header_bytes, base + 12)?);
            (off, sz)
        } else {
            let off = read_be_u64(header_bytes, base + 8)?;
            let sz = read_be_u64(header_bytes, base + 16)?;
            (off, sz)
        };
        if size == 0 || offset < (total_header_bytes as u64) {
            return None;
        }
        let end = offset.checked_add(size)?;
        if let Some(len) = file_len
            && end > len
        {
            return None;
        }
        slices.push(MachoSliceInfo {
            cputype,
            offset,
            size,
        });
    }

    Some(slices)
}

/// Calculates exact reclaimable `x86_64` slice bytes from parsed Mach-O fat slices.
///
/// Returns `0` unless an `arm64` (`CPU_TYPE_ARM64`) slice is also present so `x86_64`-only
/// binaries are never misclassified as slim candidates.
pub fn reclaimable_x86_64_bytes(slices: &[MachoSliceInfo]) -> u64 {
    let has_arm64 = slices.iter().any(|s| s.cputype == CPU_TYPE_ARM64);
    if !has_arm64 {
        return 0;
    }
    slices
        .iter()
        .filter(|s| s.cputype == CPU_TYPE_X86_64)
        .fold(0u64, |acc, s| acc.saturating_add(s.size))
}

fn is_apple_silicon_profile(profile: &PlatformProfile) -> bool {
    matches!(profile.os, OsKind::MacOs { .. })
        && matches!(
            profile.arch.to_ascii_lowercase().as_str(),
            "aarch64" | "arm64"
        )
}

fn is_system_apple_bundle(bundle_path: &Path) -> bool {
    if bundle_path.starts_with("/System") {
        return true;
    }
    std::fs::canonicalize(bundle_path)
        .ok()
        .is_some_and(|canon| canon.starts_with("/System"))
}

fn info_plist_forces_rosetta(plist: &broomie_platform::plist::PlistValue) -> bool {
    plist.contains_key("LSArchitecturesForX86_64")
}

fn extract_app_name(
    bundle_path: &Path,
    plist: Option<&broomie_platform::plist::PlistValue>,
) -> String {
    if let Some(doc) = plist {
        for key in ["CFBundleDisplayName", "CFBundleName"] {
            if let Some(val) = doc.get_str(key).map(str::trim).filter(|s| !s.is_empty()) {
                return val.to_string();
            }
        }
    }
    bundle_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| bundle_path.to_string_lossy().into_owned())
}

fn collect_app_bundles(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut bundles = Vec::new();
    let mut seen = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|r| (r.clone(), 0)).collect();

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                if seen.insert(path.clone()) {
                    bundles.push(path);
                }
                continue;
            }
            if depth < 2 {
                stack.push((path, depth + 1));
            }
        }
    }

    bundles.sort();
    bundles
}

fn inspect_fat_binary_reclaimable(path: &Path) -> u64 {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    let mut buf = Vec::with_capacity(512);
    if file
        .take(HEADER_READ_BYTES as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return 0;
    }
    let Some(slices) = parse_macho_fat_slices(&buf) else {
        return 0;
    };
    reclaimable_x86_64_bytes(&slices)
}

fn scan_bundle_fat_binaries(bundle_path: &Path) -> (Vec<PathBuf>, u64) {
    let contents_dir = bundle_path.join("Contents");
    if !contents_dir.is_dir() {
        return (Vec::new(), 0);
    }

    let mut binary_paths = Vec::new();
    let mut reclaimable_total = 0u64;
    let mut stack = vec![contents_dir];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) == Some("Resources") {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() {
                let reclaimable = inspect_fat_binary_reclaimable(&path);
                if reclaimable > 0 {
                    reclaimable_total = reclaimable_total.saturating_add(reclaimable);
                    binary_paths.push(path);
                }
            }
        }
    }

    binary_paths.sort();
    (binary_paths, reclaimable_total)
}

/// Scans `.app` bundles under `search_roots` for macOS Universal (arm64 + x86_64) binaries.
///
/// Works on live macOS ARM64 systems as well as synthetic `.app` tempdirs in unit tests when
/// `profile` targets macOS Apple Silicon (`aarch64`/`arm64`).
///
/// Safety skip guards:
/// - Apple system apps under `/System/*`
/// - App Store apps containing `Contents/_MASReceipt`
/// - Rosetta-forced apps declaring `LSArchitecturesForX86_64` in `Contents/Info.plist`
pub fn scan_universal_apps(
    search_roots: &[PathBuf],
    profile: &PlatformProfile,
) -> Vec<SlimCandidate> {
    if !is_apple_silicon_profile(profile) {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    for bundle_path in collect_app_bundles(search_roots) {
        let plist_path = bundle_path.join("Contents/Info.plist");
        let parsed_plist = broomie_platform::plist::parse_plist_file(&plist_path).ok();
        let app_name = extract_app_name(&bundle_path, parsed_plist.as_ref());

        let (binary_paths, reclaimable_bytes) = scan_bundle_fat_binaries(&bundle_path);
        if binary_paths.is_empty() && !is_system_apple_bundle(&bundle_path) {
            continue;
        }

        let skipped_reason = if is_system_apple_bundle(&bundle_path) {
            Some("Apple system application (/System/*) is SIP-protected".to_string())
        } else if bundle_path.join("Contents/_MASReceipt").exists() {
            Some(
                "App Store receipt (_MASReceipt) present; slimming breaks App Store signature/updates"
                    .to_string(),
            )
        } else if parsed_plist.as_ref().is_some_and(info_plist_forces_rosetta) {
            Some(
                "Rosetta x86_64 execution is forced (LSArchitecturesForX86_64 in Info.plist)"
                    .to_string(),
            )
        } else {
            None
        };

        if binary_paths.is_empty() && skipped_reason.is_none() {
            continue;
        }

        candidates.push(SlimCandidate {
            app_name,
            bundle_path,
            binary_paths,
            reclaimable_bytes,
            skipped_reason,
        });
    }

    candidates.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.app_name.cmp(&b.app_name))
    });
    candidates
}

/// Builds the non-destructive `lipo -thin arm64 <src> -output <dst>` command plan for slimming
/// a universal Mach-O binary to Apple Silicon (`arm64`).
pub fn slim_binary_command_plan(binary_path: &Path, output_path: &Path) -> (String, Vec<String>) {
    (
        "lipo".to_string(),
        vec![
            "-thin".to_string(),
            "arm64".to_string(),
            binary_path.to_string_lossy().into_owned(),
            "-output".to_string(),
            output_path.to_string_lossy().into_owned(),
        ],
    )
}

/// Builds the post-slim code signature verification command:
/// `codesign --verify --deep --strict <bundle_path>`.
pub fn slim_verify_codesign_command(bundle_path: &Path) -> (String, Vec<String>) {
    (
        "codesign".to_string(),
        vec![
            "--verify".to_string(),
            "--deep".to_string(),
            "--strict".to_string(),
            bundle_path.to_string_lossy().into_owned(),
        ],
    )
}

/// Human-readable verification step description required after slimming a `.app` bundle.
pub fn slim_verification_description(bundle_path: &Path) -> String {
    format!(
        "Verify bundle signature integrity after slimming: `codesign --verify --deep --strict \"{}\"` (restore backup or ad-hoc re-sign only if explicitly desired)",
        bundle_path.display()
    )
}

/// Complete hardened execution plan for slimming a universal macOS `.app` bundle.
///
/// Sequences an APFS clone backup (`ditto --clone`), Finder detritus cleanup (`xattr -cr`),
/// per-binary `lipo -thin arm64` + atomic replace steps, `codesign --verify --deep --strict`,
/// and an optional [`ElevationPlan`] when the bundle is not writable by the current user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimExecutionPlan {
    pub bundle_path: PathBuf,
    pub backup_path: PathBuf,
    pub requires_elevation: bool,
    pub clone_backup_cmd: (String, Vec<String>),
    pub strip_xattr_cmd: (String, Vec<String>),
    pub lipo_steps: Vec<(PathBuf, String, Vec<String>)>,
    pub verify_cmd: (String, Vec<String>),
    pub elevation_plan: Option<ElevationPlan>,
}

fn shell_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Builds a [`SlimExecutionPlan`] for `candidate` on `profile`.
///
/// When `owner_is_current_user` is `false` and `profile.privilege == PrivilegeLevel::User`
/// (e.g., root-owned `/Applications/*.app`), `requires_elevation` is `true` and
/// `elevation_plan` is constructed via [`ElevationPlan::for_command`].
pub fn build_slim_execution_plan(
    candidate: &SlimCandidate,
    profile: &PlatformProfile,
    owner_is_current_user: bool,
) -> SlimExecutionPlan {
    let bundle_path = candidate.bundle_path.clone();
    let backup_path = PathBuf::from(format!("{}.broomie-backup", bundle_path.display()));
    let bundle_str = bundle_path.to_string_lossy().into_owned();
    let backup_str = backup_path.to_string_lossy().into_owned();

    let clone_backup_cmd = (
        "ditto".to_string(),
        vec![
            "--clone".to_string(),
            bundle_str.clone(),
            backup_str.clone(),
        ],
    );
    let strip_xattr_cmd = (
        "xattr".to_string(),
        vec!["-cr".to_string(), bundle_str.clone()],
    );

    let mut lipo_steps = Vec::with_capacity(candidate.binary_paths.len());
    let mut lipo_shell_parts = Vec::with_capacity(candidate.binary_paths.len());
    let mut tmp_shell_quotes = Vec::with_capacity(candidate.binary_paths.len());
    for bin_path in &candidate.binary_paths {
        let tmp_arm64 = PathBuf::from(format!("{}.arm64", bin_path.display()));
        let (prog, args) = slim_binary_command_plan(bin_path, &tmp_arm64);
        lipo_steps.push((bin_path.clone(), prog, args));

        let bin_q = shell_single_quote(&bin_path.to_string_lossy());
        let tmp_q = shell_single_quote(&tmp_arm64.to_string_lossy());
        tmp_shell_quotes.push(tmp_q.clone());
        lipo_shell_parts.push(format!(
            "lipo -thin arm64 {bin_q} -output {tmp_q} && mv -f {tmp_q} {bin_q}"
        ));
    }

    let verify_cmd = slim_verify_codesign_command(&bundle_path);
    let requires_elevation = profile.privilege == PrivilegeLevel::User && !owner_is_current_user;

    let elevation_plan = if requires_elevation {
        let has_nul = bundle_str.contains('\0')
            || backup_str.contains('\0')
            || candidate
                .binary_paths
                .iter()
                .any(|p| p.to_string_lossy().contains('\0'));
        if has_nul {
            None
        } else {
            let bundle_q = shell_single_quote(&bundle_str);
            let backup_q = shell_single_quote(&backup_str);
            let mut inner_cmds = vec![format!("xattr -cr {bundle_q}")];
            inner_cmds.extend(lipo_shell_parts);
            inner_cmds.push(format!("codesign --verify --deep --strict {bundle_q}"));
            let inner_chain = inner_cmds.join(" && ");
            let rm_tmps = if tmp_shell_quotes.is_empty() {
                String::new()
            } else {
                format!("rm -f {} && ", tmp_shell_quotes.join(" "))
            };
            // On verified success, remove the root-owned backup so `.broomie-backup` does not
            // accumulate in `/Applications`. On any failure after `ditto --clone`, clean up `.arm64`
            // temp files and restore the bundle from `backup_path` (rollback).
            let script = format!(
                "ditto --clone {bundle_q} {backup_q} && if {inner_chain}; then {rm_tmps}rm -rf {backup_q}; else {rm_tmps}rm -rf {bundle_q} && mv -f {backup_q} {bundle_q}; exit 1; fi"
            );
            ElevationPlan::for_command(
                profile,
                "sh",
                &["-c", &script],
                format!("Slim universal application bundle {}", candidate.app_name),
            )
        }
    } else {
        None
    };

    SlimExecutionPlan {
        bundle_path,
        backup_path,
        requires_elevation,
        clone_backup_cmd,
        strip_xattr_cmd,
        lipo_steps,
        verify_cmd,
        elevation_plan,
    }
}

/// Outcome of executing a non-elevated [`SlimExecutionPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimExecutionOutcome {
    pub bundle_path: PathBuf,
    pub backup_path: PathBuf,
    pub binaries_slimmed: usize,
    pub rolled_back: bool,
    pub backup_trashed: bool,
    pub error: Option<String>,
}

/// Executes a non-elevated [`SlimExecutionPlan`] with automatic rollback on `lipo` or
/// `codesign --verify` failure and automatic `trash::delete` cleanup of `backup_path` on success.
pub fn execute_bundle_slim_with_runner<F>(
    plan: &SlimExecutionPlan,
    mut run_cmd: F,
) -> SlimExecutionOutcome
where
    F: FnMut(&str, &[String]) -> Result<(), String>,
{
    if let Err(err) = run_cmd(&plan.clone_backup_cmd.0, &plan.clone_backup_cmd.1) {
        return SlimExecutionOutcome {
            bundle_path: plan.bundle_path.clone(),
            backup_path: plan.backup_path.clone(),
            binaries_slimmed: 0,
            rolled_back: false,
            backup_trashed: false,
            error: Some(format!("ditto --clone failed: {err}")),
        };
    }

    let tmp_paths: Vec<PathBuf> = plan
        .lipo_steps
        .iter()
        .map(|(bin_path, _, _)| PathBuf::from(format!("{}.arm64", bin_path.display())))
        .collect();

    if let Err(err) = run_cmd(&plan.strip_xattr_cmd.0, &plan.strip_xattr_cmd.1) {
        let rolled_back = rollback_slim_bundle(&plan.bundle_path, &plan.backup_path, &tmp_paths);
        return SlimExecutionOutcome {
            bundle_path: plan.bundle_path.clone(),
            backup_path: plan.backup_path.clone(),
            binaries_slimmed: 0,
            rolled_back,
            backup_trashed: false,
            error: Some(format!("xattr -cr failed: {err}")),
        };
    }

    let mut binaries_slimmed = 0usize;
    for ((bin_path, prog, args), tmp_path) in plan.lipo_steps.iter().zip(tmp_paths.iter()) {
        if let Err(err) = run_cmd(prog, args) {
            let rolled_back =
                rollback_slim_bundle(&plan.bundle_path, &plan.backup_path, &tmp_paths);
            return SlimExecutionOutcome {
                bundle_path: plan.bundle_path.clone(),
                backup_path: plan.backup_path.clone(),
                binaries_slimmed,
                rolled_back,
                backup_trashed: false,
                error: Some(format!("lipo failed for {}: {err}", bin_path.display())),
            };
        }
        if let Ok(orig_meta) = std::fs::metadata(bin_path)
            && let Err(err) = std::fs::set_permissions(tmp_path, orig_meta.permissions())
        {
            tracing::debug!(%err, path = %tmp_path.display(), "failed preserving binary permissions");
        }
        if let Err(err) = std::fs::rename(tmp_path, bin_path) {
            let rolled_back =
                rollback_slim_bundle(&plan.bundle_path, &plan.backup_path, &tmp_paths);
            return SlimExecutionOutcome {
                bundle_path: plan.bundle_path.clone(),
                backup_path: plan.backup_path.clone(),
                binaries_slimmed,
                rolled_back,
                backup_trashed: false,
                error: Some(format!("failed to replace {}: {err}", bin_path.display())),
            };
        }
        binaries_slimmed += 1;
    }

    if let Err(err) = run_cmd(&plan.verify_cmd.0, &plan.verify_cmd.1) {
        let rolled_back = rollback_slim_bundle(&plan.bundle_path, &plan.backup_path, &tmp_paths);
        return SlimExecutionOutcome {
            bundle_path: plan.bundle_path.clone(),
            backup_path: plan.backup_path.clone(),
            binaries_slimmed,
            rolled_back,
            backup_trashed: false,
            error: Some(format!("codesign verification failed: {err}")),
        };
    }

    remove_temp_arm64_files(&tmp_paths);
    #[cfg(feature = "mutating-engine")]
    let backup_trashed = plan.backup_path.exists()
        && crate::safety::trash_path_platform_safe(&plan.backup_path).is_ok();
    #[cfg(not(feature = "mutating-engine"))]
    let backup_trashed = false;

    SlimExecutionOutcome {
        bundle_path: plan.bundle_path.clone(),
        backup_path: plan.backup_path.clone(),
        binaries_slimmed,
        rolled_back: false,
        backup_trashed,
        error: None,
    }
}

fn remove_temp_arm64_files(tmp_paths: &[PathBuf]) {
    for tmp in tmp_paths {
        if tmp.exists()
            && let Err(err) = std::fs::remove_file(tmp)
        {
            tracing::debug!(%err, path = %tmp.display(), "failed removing temporary .arm64 file");
        }
    }
}

fn unique_slim_stale_sibling(bundle_path: &Path) -> PathBuf {
    static STALE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let pid = std::process::id();
    let base_name = bundle_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle".to_string());
    let parent = bundle_path.parent().unwrap_or_else(|| Path::new("."));
    loop {
        let seq = STALE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(".{base_name}.broomie-stale-{pid}-{seq}"));
        if std::fs::symlink_metadata(&candidate).is_err() {
            return candidate;
        }
    }
}

fn remove_stale_path(stale_path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(stale_path) else {
        return;
    };
    let res = if !meta.file_type().is_symlink() && meta.is_dir() {
        std::fs::remove_dir_all(stale_path)
    } else {
        std::fs::remove_file(stale_path)
    };
    if let Err(err) = res {
        tracing::warn!(%err, path = %stale_path.display(), "failed cleaning stale slim bundle");
    }
}

fn rollback_slim_bundle_with_rename<R>(
    bundle_path: &Path,
    backup_path: &Path,
    tmp_paths: &[PathBuf],
    mut rename_fn: R,
) -> bool
where
    R: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    remove_temp_arm64_files(tmp_paths);
    if std::fs::symlink_metadata(backup_path).is_err() {
        return false;
    }
    if std::fs::symlink_metadata(bundle_path).is_err() {
        return rename_fn(backup_path, bundle_path).is_ok();
    }

    let stale_path = unique_slim_stale_sibling(bundle_path);
    if rename_fn(bundle_path, &stale_path).is_err() {
        return false;
    }
    if rename_fn(backup_path, bundle_path).is_err() {
        if let Err(err) = rename_fn(&stale_path, bundle_path) {
            tracing::error!(
                %err,
                stale = %stale_path.display(),
                bundle = %bundle_path.display(),
                "failed restoring stale bundle after failed backup rename"
            );
        }
        return false;
    }
    remove_stale_path(&stale_path);
    true
}

fn rollback_slim_bundle(bundle_path: &Path, backup_path: &Path, tmp_paths: &[PathBuf]) -> bool {
    rollback_slim_bundle_with_rename(bundle_path, backup_path, tmp_paths, |src, dst| {
        std::fs::rename(src, dst)
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_platform::OsKind;
    use tempfile::TempDir;

    use super::*;

    fn mac_arm64_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "mac-arm64".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    #[test]
    fn java_class_files_with_cafebabe_and_valid_major_version_are_rejected() {
        // Real minimal Java 17 .class file (major version 61 = 0x3D <= MAX_FAT_ARCH_COUNT=64)
        // padded past 8 + 61*20 = 1228 bytes so header length alone does not reject it.
        let mut class_bytes = vec![
            0xCA, 0xFE, 0xBA, 0xBE, // magic
            0x00, 0x00, // minor_version
            0x00, 0x3D, // major_version (61 = Java 17)
            0x00, 0x05, // constant_pool_count
            0x01, 0x00, 0x04, b'M', b'a', b'i', b'n', // Utf8 "Main"
            0x07, 0x00, 0x01, // Class #1
            0x01, 0x00, 0x10, b'j', b'a', b'v', b'a', b'/', b'l', b'a', b'n', b'g', b'/', b'O',
            b'b', b'j', b'e', b'c', b't', // Utf8 "java/lang/Object"
            0x07, 0x00, 0x03, // Class #3
        ];
        class_bytes.resize(1500, 0x00);
        assert!(
            parse_macho_fat_slices(&class_bytes).is_none(),
            "Java .class with 0xCAFEBABE must be rejected"
        );
        assert!(
            parse_macho_fat_slices_with_file_len(&class_bytes, class_bytes.len() as u64).is_none()
        );
    }

    #[test]
    fn execute_bundle_slim_rolls_back_on_lipo_or_codesign_failure_and_cleans_temp_files() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle = tmp.path().join("Demo.app");
        let macos_dir = bundle.join("Contents/MacOS");
        std::fs::create_dir_all(&macos_dir).expect("mkdir");
        let bin = macos_dir.join("Demo");
        std::fs::write(&bin, b"ORIGINAL_FAT_BINARY").expect("write orig");

        let candidate = SlimCandidate {
            app_name: "Demo".to_string(),
            bundle_path: bundle.clone(),
            binary_paths: vec![bin.clone()],
            reclaimable_bytes: 1024,
            skipped_reason: None,
        };
        let plan = build_slim_execution_plan(&candidate, &mac_arm64_profile(), true);
        let tmp_arm64 = PathBuf::from(format!("{}.arm64", bin.display()));

        // 1. Fail during `lipo` -> `.arm64` temp removed, original binary restored, backup gone.
        let outcome_lipo_fail = execute_bundle_slim_with_runner(&plan, |prog, args| {
            if prog == "ditto" {
                std::fs::create_dir_all(plan.backup_path.join("Contents/MacOS")).expect("mkbak");
                std::fs::write(
                    plan.backup_path.join("Contents/MacOS/Demo"),
                    b"ORIGINAL_FAT_BINARY",
                )
                .expect("write bak");
                Ok(())
            } else if prog == "lipo" {
                let out_path = Path::new(&args[4]);
                std::fs::write(out_path, b"PARTIAL_ARM64").expect("write partial");
                Err("simulated lipo error".to_string())
            } else {
                Ok(())
            }
        });
        assert!(outcome_lipo_fail.error.is_some());
        assert!(outcome_lipo_fail.rolled_back);
        assert!(!tmp_arm64.exists(), ".arm64 temp file must be removed");
        assert!(!plan.backup_path.exists());
        assert_eq!(
            std::fs::read(&bin).expect("read restored"),
            b"ORIGINAL_FAT_BINARY"
        );

        // 2. Fail during `codesign --verify` -> bundle rolled back from backup!
        let outcome_cs_fail = execute_bundle_slim_with_runner(&plan, |prog, args| {
            if prog == "ditto" {
                std::fs::create_dir_all(plan.backup_path.join("Contents/MacOS")).expect("mkbak");
                std::fs::write(
                    plan.backup_path.join("Contents/MacOS/Demo"),
                    b"ORIGINAL_FAT_BINARY",
                )
                .expect("write bak");
                Ok(())
            } else if prog == "lipo" {
                let out_path = Path::new(&args[4]);
                std::fs::write(out_path, b"SLIMMED_ARM64").expect("write slim");
                Ok(())
            } else if prog == "codesign" {
                Err("invalid signature".to_string())
            } else {
                Ok(())
            }
        });
        assert!(outcome_cs_fail.error.is_some());
        assert!(outcome_cs_fail.rolled_back);
        assert!(!plan.backup_path.exists());
        assert_eq!(
            std::fs::read(&bin).expect("read restored after codesign fail"),
            b"ORIGINAL_FAT_BINARY"
        );
    }

    fn fake_universal_macho_header_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 4096];
        // FAT_MAGIC 0xcafebabe + nfat_arch = 2 (arm64 + x86_64)
        bytes[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
        bytes[4..8].copy_from_slice(&2u32.to_be_bytes());
        // arch 0: CPU_TYPE_X86_64 (0x01000007), offset 1024, size 1024
        bytes[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        bytes[16..20].copy_from_slice(&1024u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&1024u32.to_be_bytes());
        // arch 1: CPU_TYPE_ARM64 (0x0100000c), offset 2048, size 1024
        bytes[28..32].copy_from_slice(&0x0100_000cu32.to_be_bytes());
        bytes[36..40].copy_from_slice(&2048u32.to_be_bytes());
        bytes[40..44].copy_from_slice(&1024u32.to_be_bytes());
        bytes
    }

    #[test]
    fn binary_bplist_info_plist_triggers_rosetta_skip_and_extracts_name() {
        let tmp = TempDir::new().expect("tempdir");
        let app_dir = tmp.path().join("LegacyRosetta.app");
        std::fs::create_dir_all(app_dir.join("Contents/MacOS")).expect("mkdir app");
        std::fs::write(
            app_dir.join("Contents/MacOS/LegacyRosetta"),
            fake_universal_macho_header_bytes(),
        )
        .expect("write fat macho");

        let mut dict = std::collections::BTreeMap::new();
        dict.insert(
            "CFBundleDisplayName".to_string(),
            broomie_platform::PlistValue::String("Legacy Rosetta App".to_string()),
        );
        dict.insert(
            "LSArchitecturesForX86_64".to_string(),
            broomie_platform::PlistValue::Array(vec![broomie_platform::PlistValue::String(
                "x86_64".to_string(),
            )]),
        );
        let bplist_bytes =
            broomie_platform::encode_bplist00(&broomie_platform::PlistValue::Dict(dict))
                .expect("encode bplist00");
        assert!(bplist_bytes.starts_with(b"bplist00"));
        std::fs::write(app_dir.join("Contents/Info.plist"), bplist_bytes).expect("write bplist");

        let candidates = scan_universal_apps(&[tmp.path().to_path_buf()], &mac_arm64_profile());
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].app_name, "Legacy Rosetta App");
        assert!(
            candidates[0]
                .skipped_reason
                .as_deref()
                .is_some_and(|r| r.contains("LSArchitecturesForX86_64")),
            "binary bplist00 LSArchitecturesForX86_64 must trigger Rosetta guard: {:?}",
            candidates[0].skipped_reason
        );
    }

    #[cfg(unix)]
    #[test]
    fn collect_app_bundles_skips_symlinked_app_bundles() {
        let tmp = TempDir::new().expect("tempdir");
        let real_target = tmp.path().join("RealTargetDir");
        std::fs::create_dir_all(real_target.join("Contents/MacOS")).expect("mkdir target");
        let symlink_app = tmp.path().join("Linked.app");
        std::os::unix::fs::symlink(&real_target, &symlink_app).expect("symlink .app");

        let bundles = collect_app_bundles(&[tmp.path().to_path_buf()]);
        assert!(
            bundles.is_empty(),
            "symlinked .app bundle must not be collected: {bundles:?}"
        );
    }

    #[test]
    fn atomic_rollback_restores_stale_if_backup_rename_fails() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle = tmp.path().join("Demo.app");
        let backup = tmp.path().join("Demo.app.bak");
        std::fs::create_dir_all(bundle.join("Contents")).expect("mkdir bundle");
        std::fs::create_dir_all(backup.join("Contents")).expect("mkdir backup");
        std::fs::write(bundle.join("Contents/state.txt"), b"partial").expect("write bundle");
        std::fs::write(backup.join("Contents/state.txt"), b"backup").expect("write backup");

        let mut rename_calls = 0usize;
        let ok = rollback_slim_bundle_with_rename(&bundle, &backup, &[], |src, dst| {
            rename_calls += 1;
            if rename_calls == 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated rename backup failure",
                ));
            }
            std::fs::rename(src, dst)
        });
        assert!(!ok, "rollback must return false when backup rename fails");
        assert!(
            bundle.exists(),
            "original bundle must be restored from stale"
        );
        assert!(
            backup.exists(),
            "backup must remain intact when rename fails"
        );
        assert_eq!(
            std::fs::read(bundle.join("Contents/state.txt")).expect("read restored state"),
            b"partial"
        );
    }
}
