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
/// Mach-O `CPU_TYPE_ARM64` (`CPU_TYPE_ARM | CPU_ARCH_ABI64`).
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
/// Mach-O `CPU_TYPE_X86_64` (`CPU_TYPE_X86 | CPU_ARCH_ABI64`).
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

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

/// Pure-Rust, zero-`unsafe`, bounds-checked Mach-O Fat Binary (`FAT_MAGIC` / `FAT_MAGIC_64`)
/// header parser.
///
/// Returns `None` if `header_bytes` is truncated, has an unknown magic, or fails structural bounds
/// validation (including rejecting Java `.class` files that share `0xCAFEBABE`).
pub fn parse_macho_fat_slices(header_bytes: &[u8]) -> Option<Vec<MachoSliceInfo>> {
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

    let mut slices = Vec::with_capacity(nfat_arch);
    for idx in 0..nfat_arch {
        let base = 8usize.checked_add(idx.checked_mul(entry_size)?)?;
        let cputype = read_be_u32(header_bytes, base)?;
        let (offset, size) = if magic == FAT_MAGIC {
            let off = u64::from(read_be_u32(header_bytes, base + 8)?);
            let sz = u64::from(read_be_u32(header_bytes, base + 12)?);
            (off, sz)
        } else {
            let off = read_be_u64(header_bytes, base + 8)?;
            let sz = read_be_u64(header_bytes, base + 16)?;
            (off, sz)
        };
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

fn info_plist_forces_rosetta(plist_content: &str) -> bool {
    plist_content.contains("<key>LSArchitecturesForX86_64</key>")
}

fn extract_app_name(bundle_path: &Path, plist_content: Option<&str>) -> String {
    if let Some(content) = plist_content {
        for key in ["CFBundleDisplayName", "CFBundleName"] {
            let tag = format!("<key>{key}</key>");
            if let Some(idx) = content.find(&tag) {
                let rest = content[idx + tag.len()..].trim_start();
                if let Some(after_open) = rest.strip_prefix("<string>")
                    && let Some(end) = after_open.find("</string>")
                {
                    let val = after_open[..end].trim();
                    if !val.is_empty() {
                        return val.to_string();
                    }
                }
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
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                if seen.insert(path.clone()) {
                    bundles.push(path);
                }
                continue;
            }
            if depth < 2
                && let Ok(meta) = std::fs::symlink_metadata(&path)
                && meta.is_dir()
                && !meta.file_type().is_symlink()
            {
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
        let plist_content = std::fs::read_to_string(&plist_path).ok();
        let app_name = extract_app_name(&bundle_path, plist_content.as_deref());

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
        } else if plist_content
            .as_deref()
            .is_some_and(info_plist_forces_rosetta)
        {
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
    for bin_path in &candidate.binary_paths {
        let tmp_arm64 = PathBuf::from(format!("{}.arm64", bin_path.display()));
        let (prog, args) = slim_binary_command_plan(bin_path, &tmp_arm64);
        lipo_steps.push((bin_path.clone(), prog, args));

        let bin_q = shell_single_quote(&bin_path.to_string_lossy());
        let tmp_q = shell_single_quote(&tmp_arm64.to_string_lossy());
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
            let mut cmds = vec![
                "set -e".to_string(),
                format!("ditto --clone {bundle_q} {backup_q}"),
                format!("xattr -cr {bundle_q}"),
            ];
            cmds.extend(lipo_shell_parts);
            cmds.push(format!("codesign --verify --deep --strict {bundle_q}"));
            let script = cmds.join(" && ");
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
