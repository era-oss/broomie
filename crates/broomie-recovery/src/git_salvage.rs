//! Pure-Rust strictly read-only (`O_RDONLY`) Git Object & Packfile forensic salvage engine.
//!
//! Carves and reconstructs loose zlib Git objects (`commit`, `tree`, `blob`, `tag`) and `.pack`
//! v2/v3 streams (including `OFS_DELTA` and `REF_DELTA` delta resolution) from deleted repos,
//! corrupted `.git` directories, or raw disk images/unallocated extents onto a separate
//! destination volume (`SameDrive` hard-blocked, `portable_name` sanitization, atomic `0o600`
//! no-clobber writes).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use serde::{Deserialize, Serialize};

use crate::drives::check_destination;
use crate::io_engine::{ReadAt, SourceFile};
use crate::model::{ConflictPolicy, DestinationCheck, RecoveryError};
use crate::safety::{
    canonicalize_safe_restore_prefix, create_dir_all_nofollow, portable_name,
    validate_safe_restore_target, write_atomic_noclobber,
};

const MAX_GIT_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const MAX_PACK_OBJECTS: usize = 200_000;
const MAX_SCAN_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TREE_DEPTH: usize = 32;
const SCAN_WINDOW_BYTES: usize = 4 * 1024 * 1024;

/// Git object kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GitObjectKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl GitObjectKind {
    /// Canonical Git header type string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }
}

/// Source where a Git object was recovered from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GitSalvageOrigin {
    LooseZlib,
    PackfileV2,
    PackfileV3,
}

/// Metadata summary of a salvaged Git object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SalvagedGitObject {
    /// Canonical 40-char lowercase SHA-1 object ID.
    pub sha1: String,
    /// Object kind (`commit`, `tree`, `blob`, `tag`).
    pub kind: GitObjectKind,
    /// Uncompressed payload byte length.
    pub size_bytes: usize,
    /// Byte offset in the source where the object/pack was found.
    pub source_offset: u64,
    /// Whether carved from a loose zlib stream or a packfile.
    pub origin: GitSalvageOrigin,
    /// Optional commit/tag summary line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Summary report returned by [`salvage_git_from_path`] / [`salvage_git_from_reader`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSalvageReport {
    /// Inspected source path.
    pub source_path: PathBuf,
    /// Destination directory (when exported).
    pub output_dir: Option<PathBuf>,
    /// Total loose objects carved.
    pub loose_objects: usize,
    /// Total packfile streams parsed.
    pub packfiles_parsed: usize,
    /// Total objects unpacked from `.pack` streams.
    pub pack_objects: usize,
    /// Total unique objects salvaged.
    pub total_unique_objects: usize,
    /// Number of commits found.
    pub commits_found: usize,
    /// Number of trees found.
    pub trees_found: usize,
    /// Number of blobs found.
    pub blobs_found: usize,
    /// Number of tags found.
    pub tags_found: usize,
    /// Number of working-tree files reconstructed from commits/trees.
    pub reconstructed_files: usize,
    /// Exported object summaries.
    pub objects: Vec<SalvagedGitObject>,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
}

/// Options for [`salvage_git_from_path`].
#[derive(Debug, Clone)]
pub struct GitSalvageOptions {
    /// Conflict policy when writing salvaged objects/files.
    pub conflict_policy: ConflictPolicy,
    /// Allow writing when destination drive provenance is `Unknown`.
    pub allow_unknown_destination: bool,
    /// Preview only without writing files to disk.
    pub dry_run: bool,
    /// Maximum bytes to scan on a single raw image/device (default 512 MiB).
    pub max_scan_bytes: u64,
    /// Additional forbidden destination prefixes.
    pub forbidden_prefixes: Vec<PathBuf>,
}

impl Default for GitSalvageOptions {
    fn default() -> Self {
        Self {
            conflict_policy: ConflictPolicy::Rename,
            allow_unknown_destination: false,
            dry_run: false,
            max_scan_bytes: MAX_SCAN_BYTES,
            forbidden_prefixes: Vec::new(),
        }
    }
}

struct RecoveredObjectData {
    meta: SalvagedGitObject,
    payload: Vec<u8>,
}

/// Salvages loose Git objects and `.pack` streams from `source_path` (either a directory like a
/// deleted/damaged `.git` repo, or a raw disk image / virtual disk) strictly read-only (`O_RDONLY`)
/// and writes recovered objects + reconstructed commit trees into `dest_dir` on a separate volume.
pub fn salvage_git_from_path(
    source_path: &Path,
    dest_dir: &Path,
    options: &GitSalvageOptions,
) -> Result<GitSalvageReport, RecoveryError> {
    validate_safe_restore_target(dest_dir, &options.forbidden_prefixes)?;

    match check_destination(source_path, dest_dir) {
        DestinationCheck::Separate => {}
        DestinationCheck::SameDrive { reason } => {
            return Err(RecoveryError::SameDriveDestination {
                source_path: source_path.to_path_buf(),
                dest: dest_dir.to_path_buf(),
                reason,
            });
        }
        DestinationCheck::Unknown { reason } => {
            if !options.allow_unknown_destination {
                return Err(RecoveryError::UnknownDestination {
                    source_path: source_path.to_path_buf(),
                    dest: dest_dir.to_path_buf(),
                    reason,
                });
            }
        }
    }

    let mut store = SalvageStore::default();
    let meta = std::fs::metadata(source_path)?;
    if meta.is_dir() {
        walk_dir_readonly(source_path, &mut store, 0)?;
    } else {
        let sf = SourceFile::open(source_path)?;
        scan_reader_into_store(&sf, options.max_scan_bytes, &mut store)?;
    }

    finalize_and_export(source_path, Some(dest_dir), options, store)
}

/// Pure-Rust read-only Git object & packfile salvage directly from any [`ReadAt`] source.
pub fn salvage_git_from_reader(
    reader: &dyn ReadAt,
    source_label: &Path,
    max_scan_bytes: u64,
) -> Result<GitSalvageReport, RecoveryError> {
    let mut store = SalvageStore::default();
    scan_reader_into_store(reader, max_scan_bytes, &mut store)?;
    finalize_and_export(
        source_label,
        None,
        &GitSalvageOptions {
            dry_run: true,
            ..GitSalvageOptions::default()
        },
        store,
    )
}

#[derive(Default)]
struct SalvageStore {
    objects: BTreeMap<String, RecoveredObjectData>,
    loose_objects: usize,
    packfiles_parsed: usize,
    pack_objects: usize,
    warnings: Vec<String>,
}

impl SalvageStore {
    fn insert(
        &mut self,
        kind: GitObjectKind,
        payload: Vec<u8>,
        offset: u64,
        origin: GitSalvageOrigin,
    ) {
        let sha1 = git_object_sha1_hex(kind, &payload);
        let summary = match kind {
            GitObjectKind::Commit | GitObjectKind::Tag => extract_commit_summary(&payload),
            _ => None,
        };
        if self.objects.contains_key(&sha1) {
            return;
        }
        match origin {
            GitSalvageOrigin::LooseZlib => self.loose_objects += 1,
            GitSalvageOrigin::PackfileV2 | GitSalvageOrigin::PackfileV3 => self.pack_objects += 1,
        }
        let size_bytes = payload.len();
        self.objects.insert(
            sha1.clone(),
            RecoveredObjectData {
                meta: SalvagedGitObject {
                    sha1,
                    kind,
                    size_bytes,
                    source_offset: offset,
                    origin,
                    summary,
                },
                payload,
            },
        );
    }
}

fn walk_dir_readonly(
    dir: &Path,
    store: &mut SalvageStore,
    depth: usize,
) -> Result<(), RecoveryError> {
    if depth > 16 {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            walk_dir_readonly(&p, store, depth + 1)?;
        } else if md.is_file()
            && md.len() > 0
            && md.len() <= MAX_SCAN_BYTES
            && let Ok(sf) = SourceFile::open_raw(&p)
            && let Err(err) = scan_reader_into_store(&sf, md.len(), store)
        {
            store
                .warnings
                .push(format!("Skipped {}: {err}", p.display()));
        }
    }
    Ok(())
}

fn scan_reader_into_store(
    reader: &dyn ReadAt,
    max_scan_bytes: u64,
    store: &mut SalvageStore,
) -> Result<(), RecoveryError> {
    let total = reader.len()?.min(max_scan_bytes);
    if total < 8 {
        return Ok(());
    }

    let mut offset = 0u64;
    let overlap = 4096usize;
    let mut buf = vec![0u8; SCAN_WINDOW_BYTES];

    while offset < total {
        let step = usize::try_from((total - offset).min(SCAN_WINDOW_BYTES as u64))
            .unwrap_or(SCAN_WINDOW_BYTES);
        let got = reader.read_exact_or_eof(offset, &mut buf[..step])?;
        if got == 0 {
            break;
        }
        let slice = &buf[..got];

        // 1. Scan for `PACK` v2/v3 headers
        let mut search_pos = 0usize;
        while let Some(rel) = find_subslice(&slice[search_pos..], b"PACK") {
            let idx = search_pos + rel;
            if idx + 12 <= got {
                let ver = u32::from_be_bytes([
                    slice[idx + 4],
                    slice[idx + 5],
                    slice[idx + 6],
                    slice[idx + 7],
                ]);
                let obj_cnt = u32::from_be_bytes([
                    slice[idx + 8],
                    slice[idx + 9],
                    slice[idx + 10],
                    slice[idx + 11],
                ]) as usize;
                if (ver == 2 || ver == 3) && obj_cnt > 0 && obj_cnt <= MAX_PACK_OBJECTS {
                    let abs_pack = offset + idx as u64;
                    if let Ok(consumed) = parse_packfile_at(reader, abs_pack, ver, obj_cnt, store)
                        && consumed > 12
                    {
                        search_pos = idx + consumed.min(got - idx);
                        continue;
                    }
                }
            }
            search_pos = idx + 4;
        }

        // 2. Scan for loose zlib-compressed Git objects (`0x78 0x01|0x5E|0x9C|0xDA`)
        let mut zpos = 0usize;
        while let Some(rel) = memchr::memchr(0x78, &slice[zpos..]) {
            let idx = zpos + rel;
            if idx + 4 < got && matches!(slice[idx + 1], 0x01 | 0x5E | 0x9C | 0xDA) {
                let abs_off = offset + idx as u64;
                if let Some((kind, payload, comp_used)) =
                    try_inflate_loose_git_object(&slice[idx..])
                {
                    store.insert(kind, payload, abs_off, GitSalvageOrigin::LooseZlib);
                    zpos = idx + comp_used.max(2).min(got - idx);
                    continue;
                }
            }
            zpos = idx + 1;
        }

        if offset + got as u64 >= total {
            break;
        }
        let advance = got.saturating_sub(overlap).max(1);
        offset = offset.saturating_add(advance as u64);
    }

    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut start = 0usize;
    while let Some(rel) = memchr::memchr(first, &haystack[start..]) {
        let pos = start + rel;
        if pos + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn try_inflate_loose_git_object(src: &[u8]) -> Option<(GitObjectKind, Vec<u8>, usize)> {
    // First probe the first 64 decompressed bytes to check the Git header cheaply.
    let mut probe_dec = Decompress::new(true);
    let mut probe_out = [0u8; 64];
    let status = probe_dec
        .decompress(src, &mut probe_out, FlushDecompress::None)
        .ok()?;
    let n_out = probe_dec.total_out() as usize;
    if n_out < 7 {
        return None;
    }
    let nul = probe_out[..n_out].iter().position(|&b| b == 0)?;
    let header_str = std::str::from_utf8(&probe_out[..nul]).ok()?;
    let (kind_str, size_str) = header_str.split_once(' ')?;
    let kind = match kind_str {
        "commit" => GitObjectKind::Commit,
        "tree" => GitObjectKind::Tree,
        "blob" => GitObjectKind::Blob,
        "tag" => GitObjectKind::Tag,
        _ => return None,
    };
    let declared_size: usize = size_str.parse().ok()?;
    if declared_size > MAX_GIT_OBJECT_BYTES {
        return None;
    }

    let total_expected = nul + 1 + declared_size;
    if status == Status::StreamEnd && n_out == total_expected {
        return Some((
            kind,
            probe_out[nul + 1..total_expected].to_vec(),
            probe_dec.total_in() as usize,
        ));
    }

    // Inflate the full object with strict size cap.
    let (full, used_in) = inflate_zlib_exact(src, total_expected)?;
    if full.len() != total_expected {
        return None;
    }
    Some((kind, full[nul + 1..].to_vec(), used_in))
}

fn inflate_zlib_exact(src: &[u8], expected_out: usize) -> Option<(Vec<u8>, usize)> {
    if expected_out > MAX_GIT_OBJECT_BYTES {
        return None;
    }
    let mut dec = Decompress::new(true);
    let mut out = vec![0u8; expected_out.max(1)];
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    loop {
        if out_pos == out.len() {
            if out.len() >= MAX_GIT_OBJECT_BYTES + 64 {
                return None;
            }
            out.resize((out.len() * 2).min(MAX_GIT_OBJECT_BYTES + 64), 0);
        }
        let before_in = dec.total_in();
        let before_out = dec.total_out();
        let st = dec
            .decompress(&src[in_pos..], &mut out[out_pos..], FlushDecompress::None)
            .ok()?;
        in_pos += (dec.total_in() - before_in) as usize;
        out_pos += (dec.total_out() - before_out) as usize;
        match st {
            Status::StreamEnd => {
                out.truncate(out_pos);
                return Some((out, in_pos));
            }
            Status::Ok => {
                if dec.total_in() == before_in && dec.total_out() == before_out {
                    return None;
                }
            }
            Status::BufError => return None,
        }
    }
}

fn parse_packfile_at(
    reader: &dyn ReadAt,
    pack_offset: u64,
    version: u32,
    obj_count: usize,
    store: &mut SalvageStore,
) -> Result<usize, RecoveryError> {
    let total_len = reader.len()?;
    let max_pack_read =
        usize::try_from((total_len.saturating_sub(pack_offset)).min(64 * 1024 * 1024)).unwrap_or(0);
    if max_pack_read < 16 {
        return Ok(0);
    }
    let mut data = vec![0u8; max_pack_read];
    let got = reader.read_exact_or_eof(pack_offset, &mut data)?;
    data.truncate(got);

    let origin = if version == 3 {
        GitSalvageOrigin::PackfileV3
    } else {
        GitSalvageOrigin::PackfileV2
    };

    let mut pos = 12usize;
    let mut by_offset: HashMap<usize, (GitObjectKind, Vec<u8>)> = HashMap::new();
    let mut by_sha1: HashMap<[u8; 20], (GitObjectKind, Vec<u8>)> = HashMap::new();
    let mut pending_ref_deltas: Vec<(usize, [u8; 20], Vec<u8>)> = Vec::new();
    let mut decoded_any = 0usize;

    for _ in 0..obj_count {
        if pos >= data.len() {
            break;
        }
        let entry_start = pos;
        let first = data[pos];
        pos += 1;
        let obj_type = (first >> 4) & 0x07;
        let mut size = usize::from(first & 0x0F);
        let mut shift = 4u32;
        let mut cont = (first & 0x80) != 0;
        while cont {
            if pos >= data.len() || shift >= 28 {
                return Ok(pos);
            }
            let b = data[pos];
            pos += 1;
            size |= usize::from(b & 0x7F) << shift;
            shift += 7;
            cont = (b & 0x80) != 0;
        }
        if size > MAX_GIT_OBJECT_BYTES {
            break;
        }

        match obj_type {
            1..=4 => {
                let kind = match obj_type {
                    1 => GitObjectKind::Commit,
                    2 => GitObjectKind::Tree,
                    3 => GitObjectKind::Blob,
                    _ => GitObjectKind::Tag,
                };
                let Some((payload, used)) = inflate_zlib_exact(&data[pos..], size) else {
                    break;
                };
                pos += used;
                let sha_raw = git_object_sha1_raw(kind, &payload);
                by_offset.insert(entry_start, (kind, payload.clone()));
                by_sha1.insert(sha_raw, (kind, payload.clone()));
                store.insert(kind, payload, pack_offset + entry_start as u64, origin);
                decoded_any += 1;
            }
            6 => {
                // OFS_DELTA: negative offset varint
                if pos >= data.len() {
                    break;
                }
                let mut b = data[pos];
                pos += 1;
                let mut neg_off = usize::from(b & 0x7F);
                while (b & 0x80) != 0 {
                    if pos >= data.len() {
                        return Ok(pos);
                    }
                    b = data[pos];
                    pos += 1;
                    neg_off = ((neg_off + 1) << 7) | usize::from(b & 0x7F);
                }
                let Some((delta, used)) = inflate_zlib_exact(&data[pos..], size) else {
                    break;
                };
                pos += used;
                if let Some(base_off) = entry_start.checked_sub(neg_off)
                    && let Some((base_kind, base_bytes)) = by_offset.get(&base_off).cloned()
                    && let Some(resolved) = apply_git_delta(&base_bytes, &delta)
                {
                    let sha_raw = git_object_sha1_raw(base_kind, &resolved);
                    by_offset.insert(entry_start, (base_kind, resolved.clone()));
                    by_sha1.insert(sha_raw, (base_kind, resolved.clone()));
                    store.insert(
                        base_kind,
                        resolved,
                        pack_offset + entry_start as u64,
                        origin,
                    );
                    decoded_any += 1;
                }
            }
            7 => {
                // REF_DELTA: 20-byte base SHA-1
                if pos + 20 > data.len() {
                    break;
                }
                let mut base_sha = [0u8; 20];
                base_sha.copy_from_slice(&data[pos..pos + 20]);
                pos += 20;
                let Some((delta, used)) = inflate_zlib_exact(&data[pos..], size) else {
                    break;
                };
                pos += used;
                if let Some((base_kind, base_bytes)) = by_sha1.get(&base_sha).cloned() {
                    if let Some(resolved) = apply_git_delta(&base_bytes, &delta) {
                        let sha_raw = git_object_sha1_raw(base_kind, &resolved);
                        by_offset.insert(entry_start, (base_kind, resolved.clone()));
                        by_sha1.insert(sha_raw, (base_kind, resolved.clone()));
                        store.insert(
                            base_kind,
                            resolved,
                            pack_offset + entry_start as u64,
                            origin,
                        );
                        decoded_any += 1;
                    }
                } else {
                    pending_ref_deltas.push((entry_start, base_sha, delta));
                }
            }
            _ => break,
        }
    }

    // Resolve any out-of-order REF_DELTA objects.
    for _pass in 0..4 {
        if pending_ref_deltas.is_empty() {
            break;
        }
        let mut still_pending = Vec::new();
        for (entry_start, base_sha, delta) in pending_ref_deltas {
            if let Some((base_kind, base_bytes)) = by_sha1.get(&base_sha).cloned() {
                if let Some(resolved) = apply_git_delta(&base_bytes, &delta) {
                    let sha_raw = git_object_sha1_raw(base_kind, &resolved);
                    by_sha1.insert(sha_raw, (base_kind, resolved.clone()));
                    store.insert(
                        base_kind,
                        resolved,
                        pack_offset + entry_start as u64,
                        origin,
                    );
                    decoded_any += 1;
                }
            } else {
                still_pending.push((entry_start, base_sha, delta));
            }
        }
        pending_ref_deltas = still_pending;
    }

    if decoded_any > 0 {
        store.packfiles_parsed += 1;
    }
    Ok(pos)
}

fn read_delta_varint(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        val |= usize::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= 28 {
            return None;
        }
    }
}

/// Applies a Git packfile delta instruction stream to `base`.
fn apply_git_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let src_len = read_delta_varint(delta, &mut pos)?;
    let dst_len = read_delta_varint(delta, &mut pos)?;
    if src_len != base.len() || dst_len > MAX_GIT_OBJECT_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(dst_len.min(64 * 1024));
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if (cmd & 0x80) != 0 {
            let mut cp_off = 0usize;
            let mut cp_size = 0usize;
            if (cmd & 0x01) != 0 {
                cp_off |= usize::from(*delta.get(pos)?);
                pos += 1;
            }
            if (cmd & 0x02) != 0 {
                cp_off |= usize::from(*delta.get(pos)?) << 8;
                pos += 1;
            }
            if (cmd & 0x04) != 0 {
                cp_off |= usize::from(*delta.get(pos)?) << 16;
                pos += 1;
            }
            if (cmd & 0x08) != 0 {
                cp_off |= usize::from(*delta.get(pos)?) << 24;
                pos += 1;
            }
            if (cmd & 0x10) != 0 {
                cp_size |= usize::from(*delta.get(pos)?);
                pos += 1;
            }
            if (cmd & 0x20) != 0 {
                cp_size |= usize::from(*delta.get(pos)?) << 8;
                pos += 1;
            }
            if (cmd & 0x40) != 0 {
                cp_size |= usize::from(*delta.get(pos)?) << 16;
                pos += 1;
            }
            if cp_size == 0 {
                cp_size = 0x10000;
            }
            let end = cp_off.checked_add(cp_size)?;
            if end > base.len() || out.len().checked_add(cp_size)? > dst_len {
                return None;
            }
            out.extend_from_slice(&base[cp_off..end]);
        } else if cmd > 0 {
            let lit_len = usize::from(cmd);
            let end = pos.checked_add(lit_len)?;
            if end > delta.len() || out.len().checked_add(lit_len)? > dst_len {
                return None;
            }
            out.extend_from_slice(&delta[pos..end]);
            pos = end;
        } else {
            return None;
        }
    }
    if out.len() != dst_len {
        return None;
    }
    Some(out)
}

fn finalize_and_export(
    source_path: &Path,
    dest_dir: Option<&Path>,
    options: &GitSalvageOptions,
    store: SalvageStore,
) -> Result<GitSalvageReport, RecoveryError> {
    let mut commits_found = 0usize;
    let mut trees_found = 0usize;
    let mut blobs_found = 0usize;
    let mut tags_found = 0usize;
    let mut objects_meta = Vec::with_capacity(store.objects.len());

    for obj in store.objects.values() {
        match obj.meta.kind {
            GitObjectKind::Commit => commits_found += 1,
            GitObjectKind::Tree => trees_found += 1,
            GitObjectKind::Blob => blobs_found += 1,
            GitObjectKind::Tag => tags_found += 1,
        }
        objects_meta.push(obj.meta.clone());
    }

    let safe_dest = if let Some(out_root) = dest_dir
        && !options.dry_run
    {
        let canonical = canonicalize_safe_restore_prefix(out_root)?;
        Some(validate_safe_restore_target(
            &canonical,
            &options.forbidden_prefixes,
        )?)
    } else {
        None
    };

    let mut reconstructed_files = 0usize;
    if let Some(out_root) = safe_dest.as_deref() {
        create_dir_all_nofollow(out_root)?;
        let objects_dir = out_root.join("objects");
        create_dir_all_nofollow(&objects_dir)?;

        // 1. Write canonical loose zlib Git objects into `objects/<xx>/<38-hex>`.
        for (sha, rec) in &store.objects {
            if sha.len() != 40 {
                continue;
            }
            let fanout = objects_dir.join(&sha[..2]);
            create_dir_all_nofollow(&fanout)?;
            let leaf = &sha[2..];
            let obj_path = fanout.join(leaf);
            if matches!(options.conflict_policy, ConflictPolicy::Skip)
                && std::fs::symlink_metadata(&obj_path).is_ok()
            {
                continue;
            }
            let mut raw = Vec::with_capacity(rec.payload.len() + 32);
            write!(
                &mut raw,
                "{} {}\0",
                rec.meta.kind.as_str(),
                rec.payload.len()
            )?;
            raw.extend_from_slice(&rec.payload);
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&raw)?;
            let zbytes = enc.finish()?;
            let _ = write_atomic_noclobber(&fanout, leaf, |f| {
                f.write_all(&zbytes)?;
                Ok(())
            })?;
        }

        // 2. Reconstruct readable working trees for every recovered commit.
        let recon_root = out_root.join("reconstructed");
        for (sha, rec) in &store.objects {
            if rec.meta.kind != GitObjectKind::Commit {
                continue;
            }
            if let Some(tree_sha) = extract_commit_tree_sha(&rec.payload) {
                let commit_dir = recon_root.join(&sha[..sha.len().min(12)]);
                let mut visited_trees = HashSet::new();
                reconstruct_tree_into(
                    &store.objects,
                    &tree_sha,
                    &commit_dir,
                    0,
                    &mut visited_trees,
                    options,
                    &mut reconstructed_files,
                )?;
            }
        }
    }

    let report = GitSalvageReport {
        source_path: source_path.to_path_buf(),
        output_dir: dest_dir.map(Path::to_path_buf),
        loose_objects: store.loose_objects,
        packfiles_parsed: store.packfiles_parsed,
        pack_objects: store.pack_objects,
        total_unique_objects: objects_meta.len(),
        commits_found,
        trees_found,
        blobs_found,
        tags_found,
        reconstructed_files,
        objects: objects_meta,
        warnings: store.warnings,
    };

    if let Some(out_root) = safe_dest.as_deref() {
        let json = serde_json::to_vec_pretty(&report)?;
        let report_path = out_root.join("git_salvage_report.json");
        if !(matches!(options.conflict_policy, ConflictPolicy::Skip)
            && std::fs::symlink_metadata(&report_path).is_ok())
        {
            let _ = write_atomic_noclobber(out_root, "git_salvage_report.json", |f| {
                f.write_all(&json)?;
                Ok(())
            })?;
        }
    }

    Ok(report)
}

fn reconstruct_tree_into(
    objects: &BTreeMap<String, RecoveredObjectData>,
    tree_sha: &str,
    dir: &Path,
    depth: usize,
    visited: &mut HashSet<String>,
    options: &GitSalvageOptions,
    count: &mut usize,
) -> Result<(), RecoveryError> {
    if depth > MAX_TREE_DEPTH || !visited.insert(tree_sha.to_string()) {
        return Ok(());
    }
    let Some(tree_obj) = objects.get(tree_sha) else {
        return Ok(());
    };
    if tree_obj.meta.kind != GitObjectKind::Tree {
        return Ok(());
    }
    create_dir_all_nofollow(dir)?;
    for (mode, name, child_sha) in parse_git_tree_entries(&tree_obj.payload) {
        let safe_name = portable_name(&name);
        let child_path = dir.join(&safe_name);
        if mode == "40000" || mode == "040000" {
            reconstruct_tree_into(
                objects,
                &child_sha,
                &child_path,
                depth + 1,
                visited,
                options,
                count,
            )?;
        } else if let Some(blob) = objects.get(&child_sha)
            && blob.meta.kind == GitObjectKind::Blob
            && !(matches!(options.conflict_policy, ConflictPolicy::Skip)
                && std::fs::symlink_metadata(&child_path).is_ok())
        {
            let _ = write_atomic_noclobber(dir, &safe_name, |f| {
                f.write_all(&blob.payload)?;
                Ok(())
            })?;
            *count += 1;
        }
    }
    Ok(())
}

fn extract_commit_tree_sha(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("tree ") {
            let trimmed = rest.trim();
            if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(trimmed.to_ascii_lowercase());
            }
        }
        if line.is_empty() {
            break;
        }
    }
    None
}

fn extract_commit_summary(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    let mut after_blank = false;
    for line in text.lines() {
        if after_blank {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.chars().take(120).collect());
            }
        } else if line.is_empty() {
            after_blank = true;
        }
    }
    None
}

fn parse_git_tree_entries(payload: &[u8]) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some(sp) = payload[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let mode = String::from_utf8_lossy(&payload[pos..pos + sp]).into_owned();
        pos += sp + 1;
        let Some(nul) = payload[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&payload[pos..pos + nul]).into_owned();
        pos += nul + 1;
        if pos + 20 > payload.len() {
            break;
        }
        let sha_hex = to_hex_lower(&payload[pos..pos + 20]);
        pos += 20;
        out.push((mode, name, sha_hex));
    }
    out
}

// ===========================================================================
// Pure-Rust FIPS 180-4 SHA-1 (zero external crates)
// ===========================================================================

fn git_object_sha1_raw(kind: GitObjectKind, payload: &[u8]) -> [u8; 20] {
    let header = format!("{} {}\0", kind.as_str(), payload.len());
    sha1_digest(&[header.as_bytes(), payload])
}

fn git_object_sha1_hex(kind: GitObjectKind, payload: &[u8]) -> String {
    to_hex_lower(&git_object_sha1_raw(kind, payload))
}

fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn sha1_digest(chunks: &[&[u8]]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let total_len: u64 = chunks.iter().map(|c| c.len() as u64).sum();
    let mut block = [0u8; 64];
    let mut block_len = 0usize;

    let process_block = |blk: &[u8; 64], h: &mut [u32; 5]| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    };

    let mut state = [h0, h1, h2, h3, h4];
    for &chunk in chunks {
        let mut idx = 0usize;
        while idx < chunk.len() {
            let take = (64 - block_len).min(chunk.len() - idx);
            block[block_len..block_len + take].copy_from_slice(&chunk[idx..idx + take]);
            block_len += take;
            idx += take;
            if block_len == 64 {
                process_block(&block, &mut state);
                block_len = 0;
            }
        }
    }

    block[block_len] = 0x80;
    block_len += 1;
    if block_len > 56 {
        block[block_len..64].fill(0);
        process_block(&block, &mut state);
        block_len = 0;
    }
    block[block_len..56].fill(0);
    block[56..64].copy_from_slice(&total_len.wrapping_mul(8).to_be_bytes());
    process_block(&block, &mut state);

    h0 = state[0];
    h1 = state[1];
    h2 = state[2];
    h3 = state[3];
    h4 = state[4];

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;
    use tempfile::TempDir;

    fn make_loose_zlib(kind: GitObjectKind, payload: &[u8]) -> (Vec<u8>, [u8; 20], String) {
        let sha_raw = git_object_sha1_raw(kind, payload);
        let sha_hex = to_hex_lower(&sha_raw);
        let mut raw = Vec::new();
        raw.extend_from_slice(format!("{} {}\0", kind.as_str(), payload.len()).as_bytes());
        raw.extend_from_slice(payload);
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw).expect("zlib write");
        let z = enc.finish().unwrap_or_default();
        (z, sha_raw, sha_hex)
    }

    fn encode_pack_entry_header(obj_type: u8, mut size: usize, out: &mut Vec<u8>) {
        let mut byte = (obj_type << 4) | ((size & 0x0F) as u8);
        size >>= 4;
        while size > 0 {
            out.push(byte | 0x80);
            byte = (size & 0x7F) as u8;
            size >>= 7;
        }
        out.push(byte);
    }

    #[test]
    fn sha1_matches_rfc3174_vector() {
        assert_eq!(
            to_hex_lower(&sha1_digest(&[b"abc"])),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn git_salvage_carves_loose_objects_and_packfile_with_ofs_delta()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Loose blob + tree + commit embedded in raw unallocated disk bytes
        let blob1_data = b"fn main() { println!(\"salvaged!\"); }\n";
        let (blob1_z, blob1_sha, _) = make_loose_zlib(GitObjectKind::Blob, blob1_data);

        let mut tree_payload = Vec::new();
        tree_payload.extend_from_slice(b"100644 main.rs\0");
        tree_payload.extend_from_slice(&blob1_sha);
        let (tree_z, _, tree_hex) = make_loose_zlib(GitObjectKind::Tree, &tree_payload);

        let commit_payload = format!(
            "tree {tree_hex}\nauthor Dev <dev@example.com> 1700000000 +0000\ncommitter Dev <dev@example.com> 1700000000 +0000\n\nRecover deleted repo commit\n"
        );
        let (commit_z, _, commit_hex) =
            make_loose_zlib(GitObjectKind::Commit, commit_payload.as_bytes());

        // 2. Packfile v2 with a base blob + OFS_DELTA blob
        let base_blob = b"hello world from packfile base!";
        let mut pack = Vec::new();
        pack.extend_from_slice(b"PACK");
        pack.extend_from_slice(&2u32.to_be_bytes());
        pack.extend_from_slice(&2u32.to_be_bytes()); // 2 objects

        let base_entry_pos = pack.len();
        encode_pack_entry_header(3, base_blob.len(), &mut pack);
        let mut z1 = ZlibEncoder::new(Vec::new(), Compression::default());
        z1.write_all(base_blob)?;
        pack.extend_from_slice(&z1.finish()?);

        // OFS_DELTA: copy first 12 bytes ("hello world ") + insert "delta!"
        let delta_entry_pos = pack.len();
        let neg_off = delta_entry_pos - base_entry_pos;
        let mut delta = vec![
            base_blob.len() as u8, // src len
            18u8,                  // dst len = 12 + 6
            0x80 | 0x10,           // copy off=0, size=12
            12u8,
            6u8, // literal 6 bytes
        ];
        delta.extend_from_slice(b"delta!");
        encode_pack_entry_header(6, delta.len(), &mut pack);
        pack.push(neg_off as u8);
        let mut z2 = ZlibEncoder::new(Vec::new(), Compression::default());
        z2.write_all(&delta)?;
        pack.extend_from_slice(&z2.finish()?);

        // Assemble synthetic raw disk image with zero padding between artifacts
        let mut disk = vec![0u8; 4096];
        disk[512..512 + blob1_z.len()].copy_from_slice(&blob1_z);
        disk[1024..1024 + tree_z.len()].copy_from_slice(&tree_z);
        disk[1536..1536 + commit_z.len()].copy_from_slice(&commit_z);
        disk[2048..2048 + pack.len()].copy_from_slice(&pack);

        let report = salvage_git_from_reader(
            &MemorySource::new(disk.clone()),
            Path::new("virtual://deleted_repo.img"),
            1024 * 1024,
        )?;
        assert_eq!(report.packfiles_parsed, 1);
        assert_eq!(report.commits_found, 1);
        assert_eq!(report.trees_found, 1);
        assert!(report.blobs_found >= 3); // loose blob + pack base + pack delta!
        assert!(report.objects.iter().any(|o| {
            o.sha1 == commit_hex && o.summary.as_deref() == Some("Recover deleted repo commit")
        }));

        // Verify export reconstructs working tree cleanly to destination dir
        let out_dir = TempDir::new()?;
        let mut store = SalvageStore::default();
        scan_reader_into_store(&MemorySource::new(disk), 1024 * 1024, &mut store)?;
        let exp = finalize_and_export(
            Path::new("virtual://deleted_repo.img"),
            Some(out_dir.path()),
            &GitSalvageOptions {
                allow_unknown_destination: true,
                ..GitSalvageOptions::default()
            },
            store,
        )?;
        assert_eq!(exp.reconstructed_files, 1);
        let recon_file = out_dir
            .path()
            .join("reconstructed")
            .join(&commit_hex[..12])
            .join("main.rs");
        assert_eq!(std::fs::read(recon_file)?, blob1_data);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn git_salvage_handles_symlinked_os_prefix_and_rejects_forbidden_symlink_target()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let blob_data = b"symlink-safe salvage\n";
        let (blob_z, blob_sha, _) = make_loose_zlib(GitObjectKind::Blob, blob_data);
        let mut tree_payload = Vec::new();
        tree_payload.extend_from_slice(b"100644 hello.txt\0");
        tree_payload.extend_from_slice(&blob_sha);
        let (tree_z, _, tree_hex) = make_loose_zlib(GitObjectKind::Tree, &tree_payload);
        let commit_payload = format!(
            "tree {tree_hex}\nauthor Dev <dev@example.com> 1700000000 +0000\ncommitter Dev <dev@example.com> 1700000000 +0000\n\nSymlink prefix test\n"
        );
        let (commit_z, _, commit_hex) =
            make_loose_zlib(GitObjectKind::Commit, commit_payload.as_bytes());

        let mut disk = vec![0u8; 4096];
        disk[256..256 + blob_z.len()].copy_from_slice(&blob_z);
        disk[768..768 + tree_z.len()].copy_from_slice(&tree_z);
        disk[1280..1280 + commit_z.len()].copy_from_slice(&commit_z);

        let root = TempDir::new()?;
        let real_base = root.path().join("private_var");
        std::fs::create_dir(&real_base)?;
        let alias = root.path().join("var_alias");
        symlink(&real_base, &alias)?;

        // Simulates macOS `/var/folders/...` where `/var -> /private/var` with a new tail dir.
        let nested_out = alias.join("folders").join("out");
        let mut store = SalvageStore::default();
        scan_reader_into_store(&MemorySource::new(disk.clone()), 1024 * 1024, &mut store)?;
        let exp = finalize_and_export(
            Path::new("virtual://symlink_prefix.img"),
            Some(&nested_out),
            &GitSalvageOptions {
                allow_unknown_destination: true,
                ..GitSalvageOptions::default()
            },
            store,
        )?;
        assert_eq!(exp.reconstructed_files, 1);
        assert_eq!(
            std::fs::read(
                nested_out
                    .join("reconstructed")
                    .join(&commit_hex[..12])
                    .join("hello.txt")
            )?,
            blob_data
        );

        // Symlink resolving into a forbidden prefix must still be rejected fail-closed.
        let forbidden_real = root.path().join("forbidden_real");
        std::fs::create_dir(&forbidden_real)?;
        let forbidden_alias = root.path().join("forbidden_alias");
        symlink(&forbidden_real, &forbidden_alias)?;
        let mut store2 = SalvageStore::default();
        scan_reader_into_store(&MemorySource::new(disk), 1024 * 1024, &mut store2)?;
        let err = finalize_and_export(
            Path::new("virtual://symlink_forbidden.img"),
            Some(&forbidden_alias.join("sub")),
            &GitSalvageOptions {
                allow_unknown_destination: true,
                forbidden_prefixes: vec![std::fs::canonicalize(&forbidden_real)?],
                ..GitSalvageOptions::default()
            },
            store2,
        )
        .expect_err("symlink pointing into forbidden prefix must fail closed");
        assert!(matches!(err, RecoveryError::UnsafeTargetPath { .. }));
        Ok(())
    }
}
