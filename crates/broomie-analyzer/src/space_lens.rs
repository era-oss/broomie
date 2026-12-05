//! Space-lens visualization classification, OS/APFS volume space breakdown, and collector basket.

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(unix)]
const VOLUME_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(unix)]
const VOLUME_PROBE_MAX_BYTES: usize = 1024 * 1024;

/// Coloring mode used by disk space treemap/sunburst views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiskColorMode {
    /// Color entries by file category ([`FileVisualCategory`]).
    ByType,
    /// Color entries by modification age ([`FileAgeBucket`]).
    ByAge,
    /// Color entries by relative size gradient.
    BySize,
}

/// Visual file type category for space-lens treemap and collector basket items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileVisualCategory {
    /// Video, audio, and image assets.
    Media,
    /// Compressed archives and disk images (`.zip`, `.tar`, `.dmg`, `.iso`).
    Archive,
    /// Source code, scripts, and structured config/markup files.
    Code,
    /// Documents, spreadsheets, presentations, and PDFs.
    Document,
    /// Application bundles, executables, and native libraries.
    AppOrBinary,
    /// Logs, caches, temporary files, and swap artifacts.
    SystemOrCache,
    /// Any other file or directory.
    Other,
}

/// Age bucket relative to an inspection reference timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileAgeBucket {
    /// Modified less than 30 days ago.
    FreshLt30d,
    /// Modified 30 to 179 days ago.
    Recent30To180d,
    /// Modified 180 to 364 days ago.
    Aging180To365d,
    /// Modified 365+ days ago.
    StaleGt1y,
    /// Modification timestamp unavailable.
    Unknown,
}

/// Classifies `path` into a [`FileVisualCategory`] using extension and path heuristics.
#[must_use]
pub fn classify_file_visual_category(path: &Path) -> FileVisualCategory {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    if let Some(ext) = ext.as_deref() {
        match ext {
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "flv" | "wmv" | "mp3" | "wav"
            | "flac" | "aac" | "ogg" | "m4a" | "opus" | "aiff" | "jpg" | "jpeg" | "png" | "gif"
            | "webp" | "heic" | "heif" | "tiff" | "tif" | "bmp" | "raw" | "cr2" | "nef" | "arw"
            | "svg" | "psd" => return FileVisualCategory::Media,
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "dmg" | "iso"
            | "img" | "pkg" | "cab" | "lz4" => return FileVisualCategory::Archive,
            "rs" | "py" | "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "go" | "c" | "h" | "cc"
            | "cpp" | "cxx" | "hpp" | "java" | "kt" | "kts" | "swift" | "rb" | "php" | "sh"
            | "bash" | "zsh" | "fish" | "ps1" | "sql" | "html" | "htm" | "css" | "scss"
            | "sass" | "less" | "json" | "yaml" | "yml" | "toml" | "xml" | "ini" | "lock"
            | "vue" | "svelte" | "lua" | "zig" | "ex" | "exs" | "erl" | "hs" | "ml" | "r"
            | "dart" => return FileVisualCategory::Code,
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md"
            | "markdown" | "rtf" | "csv" | "tsv" | "odt" | "ods" | "odp" | "pages" | "numbers"
            | "key" | "epub" | "tex" => return FileVisualCategory::Document,
            "app" | "exe" | "msi" | "msix" | "appx" | "dll" | "so" | "dylib" | "deb" | "rpm"
            | "appimage" | "apk" | "ipa" | "wasm" | "bin" | "elf" | "sys" | "kext" => {
                return FileVisualCategory::AppOrBinary;
            }
            "log" | "tmp" | "temp" | "bak" | "old" | "cache" | "swp" | "swo" | "part"
            | "crdownload" | "dmp" | "etl" | "ds_store" => {
                return FileVisualCategory::SystemOrCache;
            }
            _ => {}
        }
    }

    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if lower.ends_with(".ds_store")
        || lower.contains("/caches/")
        || lower.contains("/.cache/")
        || lower.contains("/tmp/")
        || lower.contains("/temp/")
    {
        return FileVisualCategory::SystemOrCache;
    }

    FileVisualCategory::Other
}

/// Classifies `modified_at` into a [`FileAgeBucket`] relative to `now`.
#[must_use]
pub fn classify_file_age_bucket(
    modified_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> FileAgeBucket {
    let Some(ts) = modified_at else {
        return FileAgeBucket::Unknown;
    };
    let age_days = now.signed_duration_since(ts).num_days();
    if age_days < 30 {
        FileAgeBucket::FreshLt30d
    } else if age_days < 180 {
        FileAgeBucket::Recent30To180d
    } else if age_days < 365 {
        FileAgeBucket::Aging180To365d
    } else {
        FileAgeBucket::StaleGt1y
    }
}

/// A single APFS local Time Machine / OS update snapshot entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsLocalSnapshotEntry {
    /// Snapshot name (e.g. `com.apple.TimeMachine.2025-11-10-120304.local`).
    pub name: String,
    /// Extracted timestamp token if present in the snapshot name.
    pub timestamp: Option<String>,
    /// Optional estimated size in bytes if reported by OS tooling.
    pub estimated_bytes: Option<u64>,
}

/// APFS container-level storage accounting parsed from `diskutil apfs list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsContainerAccounting {
    /// Total container capacity ceiling in bytes.
    pub container_capacity_bytes: u64,
    /// Unallocated free space in the APFS container in bytes.
    pub container_free_bytes: u64,
    /// Bytes consumed by the target APFS volume.
    pub target_volume_used_bytes: u64,
    /// Bytes consumed by sibling APFS volumes sharing the same container.
    pub other_volumes_bytes: u64,
    /// Purgeable space reported for the volume/container in bytes.
    pub purgeable_bytes: u64,
    /// Total snapshot space reported inside the container in bytes.
    pub local_snapshots_bytes: u64,
}

/// Reconciled disk usage breakdown explaining gaps between scanned files and OS volume usage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSpaceBreakdown {
    /// Volume mount point or root drive path.
    pub mount_point: PathBuf,
    /// Filesystem device or identifier string.
    pub filesystem: String,
    /// Total volume capacity in bytes.
    pub total_bytes: u64,
    /// OS-reported used bytes on the volume.
    pub used_bytes: u64,
    /// OS-reported available bytes on the volume.
    pub available_bytes: u64,
    /// Bytes directly accounted for by the filesystem scan.
    pub scanned_bytes: u64,
    /// macOS purgeable space in bytes.
    pub purgeable_bytes: u64,
    /// Bytes pinned by APFS local snapshots.
    pub apfs_local_snapshots_bytes: u64,
    /// Individual APFS local snapshot entries discovered via `tmutil`.
    pub apfs_snapshots: Vec<ApfsLocalSnapshotEntry>,
    /// Bytes consumed by sibling volumes in the same APFS container.
    pub container_other_volumes_bytes: u64,
    /// Remaining `used_bytes` not explained by scanned files, purgeable, snapshots, or siblings.
    pub unreadable_or_hidden_bytes: u64,
    /// Apparent size of cloud-only placeholders (`SF_DATALESS` / Cloud Filter) occupying 0 local bytes.
    pub cloud_placeholder_apparent_bytes: u64,
    /// Human-readable explanatory notes for UI/CLI display.
    pub notes: Vec<String>,
    /// Read-only Linux Btrfs metadata chunk & Snapper audit when the inspected mount is Btrfs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btrfs_audit: Option<crate::btrfs::BtrfsVolumeAudit>,
}

fn extract_tm_timestamp(name: &str) -> Option<String> {
    // Pattern: `com.apple.TimeMachine.2025-11-10-120304.local`
    let after = name.strip_prefix("com.apple.TimeMachine.")?;
    let ts_part = after.split('.').next()?.trim();
    if ts_part.len() >= 10 && ts_part.chars().take(4).all(|c| c.is_ascii_digit()) {
        Some(ts_part.to_string())
    } else {
        None
    }
}

/// Parses `tmutil listlocalsnapshots <mount>` output into [`ApfsLocalSnapshotEntry`] records.
#[must_use]
pub fn parse_tmutil_local_snapshots(raw: &str) -> Vec<ApfsLocalSnapshotEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Snapshots for ")
            || trimmed.starts_with("No local snapshots")
        {
            continue;
        }
        let name = trimmed.split_whitespace().next().unwrap_or("").trim();
        if name.is_empty() || !name.contains('.') {
            continue;
        }
        let timestamp = extract_tm_timestamp(name);
        entries.push(ApfsLocalSnapshotEntry {
            name: name.to_string(),
            timestamp,
            estimated_bytes: None,
        });
    }
    entries
}

fn parse_bytes_after_colon(line: &str) -> Option<u64> {
    let (_, rhs) = line.split_once(':')?;
    let trimmed = rhs.trim();
    // Common `diskutil apfs list` format: `494384795648 B (494.4 GB)`
    let first_tok = trimmed.split_whitespace().next()?;
    if let Ok(val) = first_tok.replace(',', "").parse::<u64>()
        && trimmed.contains(" B")
    {
        return Some(val);
    }
    // Fallback: parse `(123.4 GB)` or `123456`
    if let Ok(val) = first_tok.parse::<u64>() {
        return Some(val);
    }
    None
}

#[derive(Default)]
struct ParsedVolume {
    mount_point: Option<String>,
    consumed_bytes: u64,
    snapshot_bytes: u64,
    purgeable_bytes: u64,
}

#[derive(Default)]
struct ParsedContainer {
    capacity_bytes: u64,
    free_bytes: u64,
    in_use_by_volumes: u64,
    volumes: Vec<ParsedVolume>,
}

fn match_mount_score(vol_mount: &str, target_mount: &str) -> Option<usize> {
    let norm_vol = vol_mount.trim_end_matches('/');
    let norm_vol = if norm_vol.is_empty() { "/" } else { norm_vol };
    let norm_target = target_mount.trim_end_matches('/');
    let norm_target = if norm_target.is_empty() {
        "/"
    } else {
        norm_target
    };
    if norm_vol == norm_target {
        Some(norm_vol.len() + 10_000)
    } else if norm_vol == "/" {
        Some(1)
    } else if norm_target.starts_with(norm_vol)
        && norm_target.as_bytes().get(norm_vol.len()) == Some(&b'/')
    {
        Some(norm_vol.len())
    } else {
        None
    }
}

/// Parses `diskutil apfs list` text output into [`ApfsContainerAccounting`].
///
/// When `target_mount` is `Some`, selects the APFS container and volume best matching that mount
/// point (e.g. `"/System/Volumes/Data"` or `"/"`).
#[must_use]
pub fn parse_diskutil_apfs_list(
    raw: &str,
    target_mount: Option<&str>,
) -> Option<ApfsContainerAccounting> {
    let mut containers: Vec<ParsedContainer> = Vec::new();
    let mut cur_container: Option<ParsedContainer> = None;
    let mut cur_volume: Option<ParsedVolume> = None;

    for raw_line in raw.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches(['|', '+', '-', '>', '<'])
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Container ") {
            if let Some(mut c) = cur_container.take() {
                if let Some(v) = cur_volume.take() {
                    c.volumes.push(v);
                }
                containers.push(c);
            }
            cur_container = Some(ParsedContainer::default());
            continue;
        }
        if line.starts_with("Volume ") {
            if let Some(c) = cur_container.as_mut()
                && let Some(v) = cur_volume.take()
            {
                c.volumes.push(v);
            }
            cur_volume = Some(ParsedVolume::default());
            continue;
        }

        let Some(c) = cur_container.as_mut() else {
            continue;
        };

        if let Some(v) = cur_volume.as_mut() {
            if let Some(rhs) = line.strip_prefix("Mount Point:") {
                let mp = rhs.trim();
                if !mp.is_empty() && mp != "Not Mounted" {
                    v.mount_point = Some(mp.to_string());
                }
            } else if line.starts_with("Capacity Consumed:")
                && let Some(bytes) = parse_bytes_after_colon(line)
            {
                v.consumed_bytes = bytes;
            } else if line.starts_with("Snapshot Size:")
                && let Some(bytes) = parse_bytes_after_colon(line)
            {
                v.snapshot_bytes = v.snapshot_bytes.saturating_add(bytes);
            } else if line.contains("Purgeable")
                && let Some(bytes) = parse_bytes_after_colon(line)
            {
                v.purgeable_bytes = v.purgeable_bytes.saturating_add(bytes);
            }
        } else if line.starts_with("Size (Capacity Ceiling):")
            && let Some(bytes) = parse_bytes_after_colon(line)
        {
            c.capacity_bytes = bytes;
        } else if line.starts_with("Capacity In Use By Volumes:")
            && let Some(bytes) = parse_bytes_after_colon(line)
        {
            c.in_use_by_volumes = bytes;
        } else if (line.starts_with("Capacity Not Allocated:")
            || line.starts_with("Capacity Free:"))
            && let Some(bytes) = parse_bytes_after_colon(line)
        {
            c.free_bytes = bytes;
        }
    }

    if let Some(mut c) = cur_container.take() {
        if let Some(v) = cur_volume.take() {
            c.volumes.push(v);
        }
        containers.push(c);
    }

    if containers.is_empty() {
        return None;
    }

    let mut chosen_c_idx = 0usize;
    let mut chosen_v_idx: Option<usize> = None;
    let mut best_score = 0usize;

    if let Some(target) = target_mount {
        for (ci, c) in containers.iter().enumerate() {
            for (vi, v) in c.volumes.iter().enumerate() {
                if let Some(mp) = v.mount_point.as_deref()
                    && let Some(score) = match_mount_score(mp, target)
                    && score > best_score
                {
                    best_score = score;
                    chosen_c_idx = ci;
                    chosen_v_idx = Some(vi);
                }
            }
        }
    }

    let container = &containers[chosen_c_idx];
    if container.capacity_bytes == 0 && container.volumes.is_empty() {
        return None;
    }

    let target_idx = chosen_v_idx.or_else(|| (!container.volumes.is_empty()).then_some(0));
    let target_volume_used_bytes = target_idx
        .map(|vi| container.volumes[vi].consumed_bytes)
        .unwrap_or(container.in_use_by_volumes);

    let sum_other_vols: u64 = container
        .volumes
        .iter()
        .enumerate()
        .filter(|(vi, _)| Some(*vi) != target_idx)
        .map(|(_, v)| v.consumed_bytes)
        .fold(0u64, u64::saturating_add);

    let other_volumes_bytes = if sum_other_vols > 0 {
        sum_other_vols
    } else {
        container
            .in_use_by_volumes
            .saturating_sub(target_volume_used_bytes)
    };

    let purgeable_bytes: u64 = container
        .volumes
        .iter()
        .map(|v| v.purgeable_bytes)
        .fold(0u64, u64::saturating_add);
    let local_snapshots_bytes: u64 = container
        .volumes
        .iter()
        .map(|v| v.snapshot_bytes)
        .fold(0u64, u64::saturating_add);

    let container_free_bytes = if container.free_bytes > 0 {
        container.free_bytes
    } else {
        container
            .capacity_bytes
            .saturating_sub(container.in_use_by_volumes)
    };

    Some(ApfsContainerAccounting {
        container_capacity_bytes: container.capacity_bytes,
        container_free_bytes,
        target_volume_used_bytes,
        other_volumes_bytes,
        purgeable_bytes,
        local_snapshots_bytes,
    })
}

/// Parses a `df -Pk` line (or `df -Pk` stdout containing a header and data row) into
/// `(filesystem, total_bytes, used_bytes, available_bytes, mount_point)`.
#[must_use]
pub fn parse_df_pk_line(raw: &str) -> Option<(String, u64, u64, u64, PathBuf)> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Filesystem ") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 6 {
            continue;
        }
        // Locate the `<N>%` Capacity column so spaces in filesystem or mount point still parse.
        let Some(pct_idx) = tokens.iter().rposition(|tok| {
            tok.ends_with('%')
                && tok.len() >= 2
                && tok[..tok.len() - 1].chars().all(|c| c.is_ascii_digit())
        }) else {
            continue;
        };
        if pct_idx < 4 || pct_idx + 1 >= tokens.len() {
            continue;
        }
        let Ok(total_kb) = tokens[pct_idx - 3].parse::<u64>() else {
            continue;
        };
        let Ok(used_kb) = tokens[pct_idx - 2].parse::<u64>() else {
            continue;
        };
        let Ok(avail_kb) = tokens[pct_idx - 1].parse::<u64>() else {
            continue;
        };
        let filesystem = tokens[..pct_idx - 3].join(" ");
        let mount_point = PathBuf::from(tokens[pct_idx + 1..].join(" "));
        return Some((
            filesystem,
            total_kb.saturating_mul(1024),
            used_kb.saturating_mul(1024),
            avail_kb.saturating_mul(1024),
            mount_point,
        ));
    }
    None
}

#[cfg(unix)]
fn probe_unix_df_pk(root: &Path) -> Option<(String, u64, u64, u64, PathBuf)> {
    use std::ffi::OsStr;
    let args = [OsStr::new("-Pk"), root.as_os_str()];
    let out = broomie_platform::run_command_bounded_os(
        "df",
        &args,
        &[],
        VOLUME_PROBE_TIMEOUT,
        VOLUME_PROBE_MAX_BYTES,
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_df_pk_line(&text)
}

#[cfg(target_os = "windows")]
fn probe_windows_volume_space(root: &Path) -> Option<(String, u64, u64, u64, PathBuf)> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut wide: Vec<u16> = root.as_os_str().to_string_lossy().encode_utf16().collect();
    wide.push(0);
    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and the three output pointers point to valid
    // stack storage for `GetDiskFreeSpaceExW`.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &raw mut free_avail,
            &raw mut total_bytes,
            &raw mut total_free,
        )
    };
    if ok == 0 || total_bytes == 0 {
        return None;
    }
    let used_bytes = total_bytes.saturating_sub(total_free);
    let mount_point = root.components().take(2).collect::<PathBuf>();
    Some((
        "NTFS".to_string(),
        total_bytes,
        used_bytes,
        free_avail,
        if mount_point.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            mount_point
        },
    ))
}

/// Inspects volume-level storage accounting for `root` using bounded OS probes and reconciles it
/// against `scanned_bytes` and `cloud_apparent_bytes`.
#[must_use]
pub fn inspect_volume_space_breakdown(
    root: &Path,
    scanned_bytes: u64,
    cloud_apparent_bytes: u64,
) -> VolumeSpaceBreakdown {
    let mut mount_point = root.to_path_buf();
    let mut filesystem = String::new();
    let mut total_bytes = 0u64;
    let mut used_bytes = 0u64;
    let mut available_bytes = 0u64;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut purgeable_bytes = 0u64;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut apfs_local_snapshots_bytes = 0u64;
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut apfs_snapshots = Vec::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut container_other_volumes_bytes = 0u64;
    let mut notes = Vec::new();

    #[cfg(unix)]
    if let Some((fs, total, used, avail, mp)) = probe_unix_df_pk(root) {
        filesystem = fs;
        total_bytes = total;
        used_bytes = used;
        available_bytes = avail;
        mount_point = mp;
    }

    #[cfg(target_os = "windows")]
    if let Some((fs, total, used, avail, mp)) = probe_windows_volume_space(root) {
        filesystem = fs;
        total_bytes = total;
        used_bytes = used;
        available_bytes = avail;
        mount_point = mp;
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::OsStr;
        let (tm_out, apfs_out) = std::thread::scope(|scope| {
            let tm_handle = scope.spawn(|| {
                broomie_platform::run_command_bounded_os(
                    "tmutil",
                    &[OsStr::new("listlocalsnapshots"), mount_point.as_os_str()],
                    &[],
                    VOLUME_PROBE_TIMEOUT,
                    VOLUME_PROBE_MAX_BYTES,
                )
            });
            let apfs_out = broomie_platform::run_command_bounded(
                "diskutil",
                &["apfs", "list"],
                &[],
                VOLUME_PROBE_TIMEOUT,
                VOLUME_PROBE_MAX_BYTES,
            );
            (tm_handle.join().ok().and_then(Result::ok), apfs_out.ok())
        });

        if let Some(out) = tm_out
            && out.status.success()
        {
            apfs_snapshots = parse_tmutil_local_snapshots(&String::from_utf8_lossy(&out.stdout));
        }

        if let Some(out) = apfs_out
            && out.status.success()
            && let Some(acct) = parse_diskutil_apfs_list(
                &String::from_utf8_lossy(&out.stdout),
                mount_point.to_str(),
            )
        {
            purgeable_bytes = acct.purgeable_bytes;
            apfs_local_snapshots_bytes = acct.local_snapshots_bytes;
            container_other_volumes_bytes = acct.other_volumes_bytes;
            if total_bytes == 0 {
                total_bytes = acct.container_capacity_bytes;
                available_bytes = acct.container_free_bytes;
                used_bytes = acct.target_volume_used_bytes;
            }
        }

        if !apfs_snapshots.is_empty() && apfs_local_snapshots_bytes == 0 {
            notes.push(format!(
                "{} APFS local snapshot(s) present; snapshot byte usage is reclaimed dynamically by macOS.",
                apfs_snapshots.len()
            ));
        }
    }

    #[cfg(target_os = "linux")]
    let btrfs_audit = {
        let audit = crate::btrfs::probe_btrfs_volume_audit(Some(&mount_point));
        if let Some(ref a) = audit {
            if let Some(ref meta) = a.metadata {
                let dup_info = if meta.is_dup {
                    format!(
                        " ({} physical: {} used / {} total)",
                        meta.profile_label,
                        crate::btrfs::format_btrfs_binary_bytes(meta.disk_used),
                        crate::btrfs::format_btrfs_binary_bytes(meta.disk_total),
                    )
                } else {
                    String::new()
                };
                notes.push(format!(
                    "Btrfs metadata: {} used / {} allocated ({:.1}%){dup_info}.",
                    crate::btrfs::format_btrfs_binary_bytes(meta.bytes_used),
                    crate::btrfs::format_btrfs_binary_bytes(meta.total_bytes),
                    meta.usage_percent(),
                ));
                if meta.is_bloated() {
                    notes.push(format!(
                        "Sparse Btrfs metadata chunks detected ({} logical / {} physical slack); run `sudo btrfs balance start -musage=50 {}` from Optimize to reclaim.",
                        crate::btrfs::format_btrfs_binary_bytes(meta.sparse_bytes),
                        crate::btrfs::format_btrfs_binary_bytes(meta.physical_sparse_bytes),
                        meta.mount_point.display(),
                    ));
                }
            }
            if !a.snapper_configs.is_empty() {
                let names: Vec<&str> = a.snapper_configs.iter().map(|c| c.name.as_str()).collect();
                if a.root_required_for_snapshots {
                    notes.push(format!(
                        "Snapper config(s) [{}] found; root elevation required to enumerate snapshots (`sudo snapper -c {} list`).",
                        names.join(", "),
                        names[0]
                    ));
                } else if let Some(cnt) = a.accessible_snapshot_count {
                    notes.push(format!(
                        "Snapper config(s) [{}]: {cnt} snapshot(s) detected.",
                        names.join(", ")
                    ));
                }
            }
        }
        audit
    };
    #[cfg(not(target_os = "linux"))]
    let btrfs_audit = None;

    if cloud_apparent_bytes > 0 {
        notes.push(format!(
            "Cloud-only placeholders represent {cloud_apparent_bytes} apparent bytes with 0 local disk allocation."
        ));
    }

    let accounted = scanned_bytes
        .saturating_add(purgeable_bytes)
        .saturating_add(apfs_local_snapshots_bytes)
        .saturating_add(container_other_volumes_bytes);
    let unreadable_or_hidden_bytes = used_bytes.saturating_sub(accounted);

    if unreadable_or_hidden_bytes > 0 {
        notes.push(
            "Remaining used space includes system-protected directories, APFS/filesystem metadata, or volumes outside the scanned root."
                .to_string(),
        );
    }

    VolumeSpaceBreakdown {
        mount_point,
        filesystem,
        total_bytes,
        used_bytes,
        available_bytes,
        scanned_bytes,
        purgeable_bytes,
        apfs_local_snapshots_bytes,
        apfs_snapshots,
        container_other_volumes_bytes,
        unreadable_or_hidden_bytes,
        cloud_placeholder_apparent_bytes: cloud_apparent_bytes,
        notes,
        btrfs_audit,
    }
}

/// An item staged in the space-lens [`CollectorBasket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasketItem {
    /// Path to the staged file or directory.
    pub path: PathBuf,
    /// Estimated size in bytes.
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Visual category derived from the path.
    pub category: FileVisualCategory,
}

/// Result of attempting to add a path to a [`CollectorBasket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BasketAddOutcome {
    /// Entry was added with no ancestor/descendant overlap.
    Added,
    /// Exact same path is already in the basket.
    AlreadyPresent,
    /// An ancestor directory is already in the basket, so the child is redundant.
    AlreadyCoveredByAncestor,
    /// Directory entry was added and replaced `usize` redundant descendant entries.
    ReplacedChildren(usize),
}

/// Deduplicating staging basket for files and directories selected during space-lens exploration.
///
/// Guarantees no ancestor/descendant overlap: adding a child of a staged directory is a no-op
/// (`AlreadyCoveredByAncestor`), while adding a parent directory evicts any staged descendants
/// (`ReplacedChildren(count)`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorBasket {
    items: Vec<BasketItem>,
}

impl CollectorBasket {
    /// Creates an empty [`CollectorBasket`].
    #[must_use]
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    /// Stages `path` in the basket while enforcing ancestor/descendant deduplication.
    pub fn add(
        &mut self,
        path: impl AsRef<Path>,
        size_bytes: u64,
        is_dir: bool,
    ) -> BasketAddOutcome {
        let path = path.as_ref().to_path_buf();

        if self.items.iter().any(|item| item.path == path) {
            return BasketAddOutcome::AlreadyPresent;
        }

        if self
            .items
            .iter()
            .any(|item| item.is_dir && path != item.path && path.starts_with(&item.path))
        {
            return BasketAddOutcome::AlreadyCoveredByAncestor;
        }

        let mut replaced = 0usize;
        if is_dir {
            let before = self.items.len();
            self.items
                .retain(|item| !(item.path != path && item.path.starts_with(&path)));
            replaced = before.saturating_sub(self.items.len());
        }

        let category = classify_file_visual_category(&path);
        self.items.push(BasketItem {
            path,
            size_bytes,
            is_dir,
            category,
        });

        if replaced > 0 {
            BasketAddOutcome::ReplacedChildren(replaced)
        } else {
            BasketAddOutcome::Added
        }
    }

    /// Removes `path` from the basket, returning `true` if it was present.
    pub fn remove(&mut self, path: impl AsRef<Path>) -> bool {
        let target = path.as_ref();
        let before = self.items.len();
        self.items.retain(|item| item.path != target);
        self.items.len() != before
    }

    /// Removes all staged items from the basket.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Returns a slice of all staged [`BasketItem`] entries.
    #[must_use]
    pub fn items(&self) -> &[BasketItem] {
        &self.items
    }

    /// Returns the number of staged items.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if the basket contains no items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns the sum of `size_bytes` across all staged items.
    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.items
            .iter()
            .map(|item| item.size_bytes)
            .fold(0u64, u64::saturating_add)
    }
}
