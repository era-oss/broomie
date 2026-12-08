use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use broomie_platform::zstd_frame::{compress_zstd_frame, decompress_zstd_frame};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::disk_tree::{DiskTreeNode, node_name};
use crate::error::AnalyzerError;

const MAX_NCDU_IMPORT_BYTES: usize = 64 * 1024 * 1024;
/// Maximum allowed directory nesting depth for `ncdu` JSON and binary snapshots.
pub const MAX_NCDU_DEPTH: usize = 120;
/// Maximum allowed node count for `ncdu` JSON and binary snapshots.
pub const MAX_NCDU_NODES: usize = 500_000;
/// Maximum uncompressed byte budget for any single `broomie-snap` (`NCDU2ZST`) Zstd block (2 MiB).
pub const MAX_BLOCK_UNCOMPRESSED_BYTES: usize = 2 * 1024 * 1024;

/// Magic header for Broomie-native Zstd block-indexed out-of-core snapshots (`broomie-snap` v1).
///
/// Note: This is Broomie's own seekable Zstd block format and is distinct from upstream
/// `ncdu 2.6+ -O` (`\xbfncduEX1` CBOR) exports. Use [`export_ncdu_json`] / [`import_ncdu_json`]
/// for cross-tool `ncdu` JSON interchange.
pub const BROOMIE_SNAP_MAGIC: &[u8; 8] = b"NCDU2ZST";
/// Upstream `ncdu 2.6+ -O` binary export signature (`\xbfncduEX1` CBOR+Zstd).
pub const NCDU_26_EX1_MAGIC: &[u8; 8] = b"\xbfncduEX1";

const NCDU_BIN_MAGIC: &[u8; 8] = BROOMIE_SNAP_MAGIC;
const NCDU_BIN_FOOTER_MAGIC: &[u8; 4] = b"NC2F";
const NCDU_BIN_VERSION: u16 = 1;
const NCDU_BIN_HEADER_LEN: u64 = 16;
const NCDU_BIN_TRAILER_LEN: u64 = 20;
const NCDU_MIN_BLOCK_BYTES: usize = 64 * 1024;
const NCDU_TARGET_BLOCK_BYTES: usize = 1024 * 1024;
const MAX_NCDU_BLOCKS: usize = 16_384;
const MAX_NCDU_FOOTER_BYTES: usize = 16 * 1024 * 1024;

/// Errors specific to `ncdu` 1.x/2.x JSON snapshot export and import.
#[derive(Debug, Error)]
pub enum NcduExportError {
    /// Underlying I/O error while reading or writing snapshot JSON.
    #[error("I/O error during ncdu snapshot operation: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization error.
    #[error("JSON error during ncdu snapshot operation: {0}")]
    Json(#[from] serde_json::Error),
    /// Input does not conform to the `ncdu` JSON array format.
    #[error("invalid ncdu snapshot format: {0}")]
    InvalidFormat(String),
    /// Directory nesting exceeded the safety bound.
    #[error("ncdu snapshot exceeded maximum nesting depth ({0})")]
    DepthLimitExceeded(usize),
    /// Input byte length or total node count exceeded safety bounds.
    #[error("ncdu snapshot exceeded maximum size or node limit ({0})")]
    SizeLimitExceeded(usize),
}

impl From<NcduExportError> for AnalyzerError {
    fn from(err: NcduExportError) -> Self {
        match err {
            NcduExportError::Io(io_err) => Self::Io(io_err),
            other => Self::ParseError(other.to_string()),
        }
    }
}

/// Byte change entry for a single normalized path between two disk snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskPathDelta {
    /// Normalized relative path from the snapshot root using `/` separators.
    pub relative_path: String,
    /// Full path in the `after` snapshot (or `before` snapshot if removed).
    pub path: PathBuf,
    /// Allocated bytes in the `before` snapshot (`0` if newly added).
    pub before_bytes: u64,
    /// Allocated bytes in the `after` snapshot (`0` if removed).
    pub after_bytes: u64,
    /// Signed allocated byte delta (`after_bytes as i128 - before_bytes as i128`).
    #[serde(with = "crate::serde_i128_compat")]
    pub delta_bytes: i128,
    /// Whether this path represents a directory.
    pub is_dir: bool,
}

/// Temporal disk usage diff between two [`DiskTreeNode`] snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotDiff {
    /// Total allocated bytes at `before` root.
    pub before_total_bytes: u64,
    /// Total allocated bytes at `after` root.
    pub after_total_bytes: u64,
    /// Net allocated byte delta (`after_total_bytes as i128 - before_total_bytes as i128`).
    #[serde(with = "crate::serde_i128_compat")]
    pub net_delta_bytes: i128,
    /// Top paths that increased in size, sorted by `delta_bytes` descending.
    pub top_grew: Vec<DiskPathDelta>,
    /// Top paths that decreased in size, sorted by `delta_bytes` ascending (largest reduction first).
    pub top_shrunk: Vec<DiskPathDelta>,
    /// Newly added paths absent in `before`, sorted by `after_bytes` descending.
    pub added_paths: Vec<DiskPathDelta>,
    /// Removed paths absent in `after`, sorted by `before_bytes` descending.
    pub removed_paths: Vec<DiskPathDelta>,
}

fn write_ncdu_entry_object(
    node: &DiskTreeNode,
    name: &str,
    asize: u64,
    dsize: u64,
    writer: &mut dyn Write,
) -> Result<(), NcduExportError> {
    writer.write_all(b"{\"name\":")?;
    serde_json::to_writer(&mut *writer, name)?;
    write!(writer, ",\"asize\":{asize},\"dsize\":{dsize}")?;
    if let Some(ts) = node.modified_at {
        let secs = ts.timestamp();
        write!(writer, ",\"mtime\":{secs}")?;
    }
    writer.write_all(b"}")?;
    Ok(())
}

fn export_ncdu_node(
    node: &DiskTreeNode,
    is_root: bool,
    depth: usize,
    writer: &mut dyn Write,
) -> Result<(), NcduExportError> {
    if depth > MAX_NCDU_DEPTH {
        return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH));
    }

    let entry_name = if is_root {
        let root_str = node.path.to_string_lossy();
        if root_str.is_empty() {
            node.name.clone()
        } else {
            root_str.into_owned()
        }
    } else {
        node.name.clone()
    };

    if !node.is_dir {
        write_ncdu_entry_object(
            node,
            &entry_name,
            node.apparent_bytes,
            node.size_bytes,
            writer,
        )?;
        return Ok(());
    }

    // Preserve any rolled-up bytes from depth-truncated subtrees on the directory object itself
    // while keeping `asize: 0, dsize: 0` when all children are explicitly present.
    let children_apparent: u64 = node
        .children
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.apparent_bytes));
    let children_size: u64 = node
        .children
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));
    let own_apparent = node.apparent_bytes.saturating_sub(children_apparent);
    let own_size = node.size_bytes.saturating_sub(children_size);

    writer.write_all(b"[")?;
    write_ncdu_entry_object(node, &entry_name, own_apparent, own_size, writer)?;
    for child in &node.children {
        writer.write_all(b",")?;
        export_ncdu_node(child, false, depth + 1, writer)?;
    }
    writer.write_all(b"]")?;
    Ok(())
}

/// Exports `root` to `writer` in standard `ncdu` 1.x/2.x JSON format:
/// `[1, 0, {"progname": "broomie", "progver": ..., "timestamp": ...}, <tree>]`.
pub fn export_ncdu_json(root: &DiskTreeNode, writer: &mut dyn Write) -> Result<(), AnalyzerError> {
    let mut header_meta = Map::new();
    header_meta.insert("progname".to_string(), Value::String("broomie".to_string()));
    header_meta.insert(
        "progver".to_string(),
        Value::String(env!("CARGO_PKG_VERSION").to_string()),
    );
    header_meta.insert("timestamp".to_string(), Value::from(Utc::now().timestamp()));

    writer.write_all(b"[1,0,")?;
    serde_json::to_writer(&mut *writer, &Value::Object(header_meta))
        .map_err(NcduExportError::from)?;
    writer.write_all(b",")?;
    export_ncdu_node(root, true, 0, writer)?;
    writer.write_all(b"]")?;
    writer.flush()?;
    Ok(())
}

fn validate_ncdu_child_name(name: &str) -> Result<(), NcduExportError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
    {
        return Err(NcduExportError::InvalidFormat(format!(
            "unsafe or invalid child entry name '{name}'"
        )));
    }
    Ok(())
}

fn parse_mtime(obj: &Map<String, Value>) -> Option<DateTime<Utc>> {
    obj.get("mtime")
        .and_then(Value::as_i64)
        .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0))
}

fn parse_ncdu_entry(
    val: &Value,
    parent_path: Option<&PathBuf>,
    is_root: bool,
    depth: usize,
    node_count: &mut usize,
) -> Result<DiskTreeNode, NcduExportError> {
    if depth > MAX_NCDU_DEPTH {
        return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH));
    }
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_NCDU_NODES {
        return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_NODES));
    }

    match val {
        Value::Object(obj) => {
            let raw_name = obj.get("name").and_then(Value::as_str).ok_or_else(|| {
                NcduExportError::InvalidFormat("entry missing string 'name'".to_string())
            })?;
            if raw_name.contains('\0') || raw_name.is_empty() {
                return Err(NcduExportError::InvalidFormat(
                    "entry name cannot be empty or contain NUL".to_string(),
                ));
            }
            if !is_root {
                validate_ncdu_child_name(raw_name)?;
            }

            let asize = obj.get("asize").and_then(Value::as_u64);
            let dsize = obj.get("dsize").and_then(Value::as_u64);
            let apparent_bytes = asize.or(dsize).unwrap_or(0);
            let size_bytes = dsize.or(asize).unwrap_or(0);

            let path = match parent_path {
                Some(parent) => parent.join(raw_name),
                None => PathBuf::from(raw_name),
            };
            let name = if is_root {
                node_name(&path)
            } else {
                raw_name.to_string()
            };

            Ok(DiskTreeNode {
                name,
                path,
                size_bytes,
                apparent_bytes,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: parse_mtime(obj),
                children: Vec::new(),
            })
        }
        Value::Array(arr) => {
            let dir_obj = arr.first().and_then(Value::as_object).ok_or_else(|| {
                NcduExportError::InvalidFormat(
                    "directory array must start with a metadata object".to_string(),
                )
            })?;
            let raw_name = dir_obj.get("name").and_then(Value::as_str).ok_or_else(|| {
                NcduExportError::InvalidFormat("directory entry missing string 'name'".to_string())
            })?;
            if raw_name.contains('\0') || raw_name.is_empty() {
                return Err(NcduExportError::InvalidFormat(
                    "directory name cannot be empty or contain NUL".to_string(),
                ));
            }
            if !is_root {
                validate_ncdu_child_name(raw_name)?;
            }

            let path = match parent_path {
                Some(parent) => parent.join(raw_name),
                None => PathBuf::from(raw_name),
            };
            let name = if is_root {
                node_name(&path)
            } else {
                raw_name.to_string()
            };

            let mut size_bytes = dir_obj.get("dsize").and_then(Value::as_u64).unwrap_or(0);
            let mut apparent_bytes = dir_obj.get("asize").and_then(Value::as_u64).unwrap_or(0);
            let mut file_count: u64 = 0;
            let mut dir_count: u64 = 0;
            let mut children = Vec::with_capacity(arr.len().saturating_sub(1));

            for child_val in &arr[1..] {
                let child = parse_ncdu_entry(child_val, Some(&path), false, depth + 1, node_count)?;
                size_bytes = size_bytes.saturating_add(child.size_bytes);
                apparent_bytes = apparent_bytes.saturating_add(child.apparent_bytes);
                file_count = file_count.saturating_add(child.file_count);
                dir_count = dir_count
                    .saturating_add(child.dir_count)
                    .saturating_add(u64::from(child.is_dir));
                children.push(child);
            }

            children.sort_by(|a, b| {
                b.size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| a.name.cmp(&b.name))
            });

            Ok(DiskTreeNode {
                name,
                path,
                size_bytes,
                apparent_bytes,
                file_count,
                dir_count,
                is_dir: true,
                modified_at: parse_mtime(dir_obj),
                children,
            })
        }
        _ => Err(NcduExportError::InvalidFormat(
            "expected ncdu object or directory array entry".to_string(),
        )),
    }
}

/// Imports an `ncdu` 1.x/2.x JSON snapshot from `reader` into a [`DiskTreeNode`], enforcing
/// strict byte, node-count, nesting-depth, and path-traversal bounds.
pub fn import_ncdu_json(reader: &mut dyn Read) -> Result<DiskTreeNode, AnalyzerError> {
    let mut buf = Vec::new();
    reader
        .take((MAX_NCDU_IMPORT_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_NCDU_IMPORT_BYTES {
        return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_IMPORT_BYTES).into());
    }

    let root_val: Value = serde_json::from_slice(&buf).map_err(NcduExportError::from)?;
    let arr = root_val.as_array().ok_or_else(|| {
        NcduExportError::InvalidFormat("ncdu JSON root must be a 4-element array".to_string())
    })?;
    if arr.len() != 4 {
        return Err(NcduExportError::InvalidFormat(format!(
            "expected 4 top-level ncdu elements, found {}",
            arr.len()
        ))
        .into());
    }

    let major = arr[0].as_u64().ok_or_else(|| {
        NcduExportError::InvalidFormat("ncdu major version must be an integer".to_string())
    })?;
    if major != 1 {
        return Err(NcduExportError::InvalidFormat(format!(
            "unsupported ncdu major format version {major}"
        ))
        .into());
    }
    if arr[1].as_u64().is_none() {
        return Err(NcduExportError::InvalidFormat(
            "ncdu minor version must be an integer".to_string(),
        )
        .into());
    }
    if !arr[2].is_object() {
        return Err(NcduExportError::InvalidFormat(
            "ncdu metadata header (index 2) must be an object".to_string(),
        )
        .into());
    }

    let mut node_count = 0usize;
    let tree = parse_ncdu_entry(&arr[3], None, true, 0, &mut node_count)?;
    Ok(tree)
}

fn flatten_snapshot_children<'a>(
    root: &'a DiskTreeNode,
    out: &mut HashMap<String, &'a DiskTreeNode>,
) {
    let mut stack: Vec<(String, &'a DiskTreeNode)> = root
        .children
        .iter()
        .map(|c| (normalize_rel_segment(&c.name), c))
        .collect();

    while let Some((rel, node)) = stack.pop() {
        if rel.is_empty() {
            continue;
        }
        out.entry(rel.clone()).or_insert(node);
        for child in &node.children {
            let seg = normalize_rel_segment(&child.name);
            if seg.is_empty() {
                continue;
            }
            let child_rel = format!("{rel}/{seg}");
            stack.push((child_rel, child));
        }
    }
}

fn normalize_rel_segment(seg: &str) -> String {
    seg.trim_matches(['/', '\\']).replace('\\', "/")
}

/// Computes a temporal [`DiskSnapshotDiff`] comparing `before` and `after` disk trees,
/// normalizing child paths relative to their respective roots and truncating each list to
/// `max_entries`.
pub fn diff_disk_snapshots(
    before: &DiskTreeNode,
    after: &DiskTreeNode,
    max_entries: usize,
) -> DiskSnapshotDiff {
    let mut before_map: HashMap<String, &DiskTreeNode> = HashMap::new();
    let mut after_map: HashMap<String, &DiskTreeNode> = HashMap::new();
    flatten_snapshot_children(before, &mut before_map);
    flatten_snapshot_children(after, &mut after_map);

    let all_keys: BTreeSet<&str> = before_map
        .keys()
        .chain(after_map.keys())
        .map(String::as_str)
        .collect();

    let mut top_grew = Vec::new();
    let mut top_shrunk = Vec::new();
    let mut added_paths = Vec::new();
    let mut removed_paths = Vec::new();

    for rel in all_keys {
        let b_opt = before_map.get(rel).copied();
        let a_opt = after_map.get(rel).copied();

        let before_bytes = b_opt.map_or(0, |n| n.size_bytes);
        let after_bytes = a_opt.map_or(0, |n| n.size_bytes);
        let delta_bytes = i128::from(after_bytes) - i128::from(before_bytes);
        let is_dir = a_opt.or(b_opt).is_some_and(|n| n.is_dir);
        let path = a_opt
            .or(b_opt)
            .map(|n| n.path.clone())
            .unwrap_or_else(|| PathBuf::from(rel));

        let delta = DiskPathDelta {
            relative_path: rel.to_string(),
            path,
            before_bytes,
            after_bytes,
            delta_bytes,
            is_dir,
        };

        if b_opt.is_none() {
            added_paths.push(delta.clone());
        } else if a_opt.is_none() {
            removed_paths.push(delta.clone());
        }

        if delta_bytes > 0 {
            top_grew.push(delta);
        } else if delta_bytes < 0 {
            top_shrunk.push(delta);
        }
    }

    top_grew.sort_by(|a, b| {
        b.delta_bytes
            .cmp(&a.delta_bytes)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    top_shrunk.sort_by(|a, b| {
        a.delta_bytes
            .cmp(&b.delta_bytes)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    added_paths.sort_by(|a, b| {
        b.after_bytes
            .cmp(&a.after_bytes)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    removed_paths.sort_by(|a, b| {
        b.before_bytes
            .cmp(&a.before_bytes)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });

    top_grew.truncate(max_entries);
    top_shrunk.truncate(max_entries);
    added_paths.truncate(max_entries);
    removed_paths.truncate(max_entries);

    DiskSnapshotDiff {
        before_total_bytes: before.size_bytes,
        after_total_bytes: after.size_bytes,
        net_delta_bytes: i128::from(after.size_bytes) - i128::from(before.size_bytes),
        top_grew,
        top_shrunk,
        added_paths,
        removed_paths,
    }
}

// ---------------------------------------------------------------------------
// Broomie-Native (`broomie-snap` / `NCDU2ZST`) Zstd Block-Indexed Snapshots
// ---------------------------------------------------------------------------

/// Identified binary disk snapshot container format from its 8-byte header magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinarySnapshotFormat {
    /// Broomie-native Zstd block-indexed out-of-core snapshot (`NCDU2ZST` / `broomie-snap` v1).
    BroomieSnapV1,
    /// Upstream `ncdu 2.6+ -O` CBOR+Zstd binary export (`\xbfncduEX1`), not wire-compatible with `NCDU2ZST`.
    Ncdu26Export1,
    /// Unrecognized binary snapshot header.
    Unknown,
}

/// Detects the binary snapshot format from a file header slice (at least 8 bytes).
#[must_use]
pub fn detect_binary_snapshot_format(header: &[u8]) -> BinarySnapshotFormat {
    if header.len() >= 8 {
        if &header[0..8] == BROOMIE_SNAP_MAGIC {
            return BinarySnapshotFormat::BroomieSnapV1;
        }
        if &header[0..8] == NCDU_26_EX1_MAGIC {
            return BinarySnapshotFormat::Ncdu26Export1;
        }
    }
    BinarySnapshotFormat::Unknown
}

/// Seekable reference to a directory inside a `broomie-snap` (`NCDU2ZST`) Zstd block-indexed snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NcduDirRef {
    /// Index of the first compressed block containing this directory's children.
    pub block_index: u32,
    /// Sequential directory identifier within the snapshot.
    pub dir_id: u64,
}

/// Top-level summary loaded directly from the snapshot footer without reading any child blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NcduSnapshotSummary {
    /// Root directory display name.
    pub root_name: String,
    /// Root directory path.
    pub root_path: PathBuf,
    /// Total allocated size in bytes at the root.
    pub size_bytes: u64,
    /// Total apparent size in bytes at the root.
    pub apparent_bytes: u64,
    /// Total regular file count.
    pub file_count: u64,
    /// Total subdirectory count.
    pub dir_count: u64,
    /// Root modification timestamp if recorded.
    pub modified_at: Option<DateTime<Utc>>,
    /// Directory reference for the root directory.
    pub root_dir_ref: NcduDirRef,
    /// Total compressed data blocks in the snapshot.
    pub block_count: u32,
    /// Total nodes in the snapshot.
    pub total_nodes: u64,
}

/// Child entry returned by [`OutOfCoreSnapshotReader::read_dir_children`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NcduChildEntry {
    /// Child basename (validated against path traversal).
    pub name: String,
    /// Full child path relative to the queried parent.
    pub path: PathBuf,
    /// Physical allocated bytes.
    pub size_bytes: u64,
    /// Apparent size in bytes.
    pub apparent_bytes: u64,
    /// Recursive file count.
    pub file_count: u64,
    /// Recursive subdirectory count.
    pub dir_count: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Last modification timestamp if available.
    pub modified_at: Option<DateTime<Utc>>,
    /// Seekable reference when `is_dir == true`.
    pub dir_ref: Option<NcduDirRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct BlockIndexEntry {
    offset: u64,
    compressed_len: u32,
    uncompressed_len: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NcduBinaryFooter {
    root_name: String,
    root_path: PathBuf,
    size_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    modified_at_secs: Option<i64>,
    total_nodes: u64,
    blocks: Vec<BlockIndexEntry>,
    /// Indexed by `dir_id`: list of block indices holding chunks for that directory.
    dir_blocks: Vec<Vec<u32>>,
    /// Indexed by `dir_id`: `(parent_dir_id, dir_name)` for full-path reconstruction in out-of-core reads.
    #[serde(default)]
    dir_parents: Vec<(u64, String)>,
}

#[derive(Debug, Clone)]
struct EncodedChild<'a> {
    node: &'a DiskTreeNode,
    child_dir_id: u64,
}

fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u64_le(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_i64_le(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_str_u32(buf: &mut Vec<u8>, s: &str) -> Result<(), NcduExportError> {
    let len = u32::try_from(s.len()).map_err(|_| NcduExportError::SizeLimitExceeded(s.len()))?;
    push_u32_le(buf, len);
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_u32_cursor(data: &[u8], pos: &mut usize) -> Result<u32, NcduExportError> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| NcduExportError::InvalidFormat("binary offset overflow".to_string()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| NcduExportError::InvalidFormat("unexpected EOF in block".to_string()))?;
    *pos = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_cursor(data: &[u8], pos: &mut usize) -> Result<u64, NcduExportError> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| NcduExportError::InvalidFormat("binary offset overflow".to_string()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| NcduExportError::InvalidFormat("unexpected EOF in block".to_string()))?;
    *pos = end;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_i64_cursor(data: &[u8], pos: &mut usize) -> Result<i64, NcduExportError> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| NcduExportError::InvalidFormat("binary offset overflow".to_string()))?;
    let slice = data
        .get(*pos..end)
        .ok_or_else(|| NcduExportError::InvalidFormat("unexpected EOF in block".to_string()))?;
    *pos = end;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_u8_cursor(data: &[u8], pos: &mut usize) -> Result<u8, NcduExportError> {
    let b = *data
        .get(*pos)
        .ok_or_else(|| NcduExportError::InvalidFormat("unexpected EOF in block".to_string()))?;
    *pos += 1;
    Ok(b)
}

fn read_str_u32_cursor(data: &[u8], pos: &mut usize) -> Result<String, NcduExportError> {
    let len = read_u32_cursor(data, pos)? as usize;
    if len > MAX_BLOCK_UNCOMPRESSED_BYTES {
        return Err(NcduExportError::SizeLimitExceeded(len));
    }
    let end = pos
        .checked_add(len)
        .ok_or_else(|| NcduExportError::InvalidFormat("string length overflow".to_string()))?;
    let bytes = data
        .get(*pos..end)
        .ok_or_else(|| NcduExportError::InvalidFormat("truncated string in block".to_string()))?;
    *pos = end;
    let s = std::str::from_utf8(bytes)
        .map_err(|_| NcduExportError::InvalidFormat("non-UTF8 child name".to_string()))?;
    Ok(s.to_string())
}

fn encode_single_child_record(
    buf: &mut Vec<u8>,
    child: &EncodedChild<'_>,
) -> Result<(), NcduExportError> {
    let name = if child.node.name.is_empty() {
        node_name(&child.node.path)
    } else {
        child.node.name.clone()
    };
    validate_ncdu_child_name(&name)?;
    push_str_u32(buf, &name)?;
    push_u64_le(buf, child.node.size_bytes);
    push_u64_le(buf, child.node.apparent_bytes);
    push_u64_le(buf, child.node.file_count);
    push_u64_le(buf, child.node.dir_count);
    buf.push(u8::from(child.node.is_dir));
    if let Some(ts) = child.node.modified_at {
        buf.push(1);
        push_i64_le(buf, ts.timestamp());
    } else {
        buf.push(0);
        push_i64_le(buf, 0);
    }
    push_u64_le(buf, child.child_dir_id);
    Ok(())
}

#[derive(Clone)]
struct DecodedChildRecord {
    name: String,
    size_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    is_dir: bool,
    modified_at: Option<DateTime<Utc>>,
    child_dir_id: u64,
}

fn decode_dir_chunks_from_block(
    block_bytes: &[u8],
    target_dir_id: Option<u64>,
) -> Result<Vec<(u64, Vec<DecodedChildRecord>)>, NcduExportError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < block_bytes.len() {
        let dir_id = read_u64_cursor(block_bytes, &mut pos)?;
        let child_count = read_u32_cursor(block_bytes, &mut pos)? as usize;
        if child_count > MAX_NCDU_NODES {
            return Err(NcduExportError::SizeLimitExceeded(child_count));
        }
        let keep = target_dir_id.is_none_or(|t| t == dir_id);
        let mut records = if keep {
            Vec::with_capacity(child_count.min(4096))
        } else {
            Vec::new()
        };
        for _ in 0..child_count {
            let name = read_str_u32_cursor(block_bytes, &mut pos)?;
            validate_ncdu_child_name(&name)?;
            let size_bytes = read_u64_cursor(block_bytes, &mut pos)?;
            let apparent_bytes = read_u64_cursor(block_bytes, &mut pos)?;
            let file_count = read_u64_cursor(block_bytes, &mut pos)?;
            let dir_count = read_u64_cursor(block_bytes, &mut pos)?;
            let is_dir_flag = read_u8_cursor(block_bytes, &mut pos)?;
            let has_mtime = read_u8_cursor(block_bytes, &mut pos)?;
            let mtime_secs = read_i64_cursor(block_bytes, &mut pos)?;
            let child_dir_id = read_u64_cursor(block_bytes, &mut pos)?;
            if keep {
                let modified_at = if has_mtime != 0 {
                    DateTime::<Utc>::from_timestamp(mtime_secs, 0)
                } else {
                    None
                };
                records.push(DecodedChildRecord {
                    name,
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir: is_dir_flag != 0,
                    modified_at,
                    child_dir_id,
                });
            }
        }
        if keep {
            out.push((dir_id, records));
        }
    }
    Ok(out)
}

/// Exports `root` to `writer` as a Broomie-native Zstd block-indexed out-of-core binary snapshot
/// (`broomie-snap` / `NCDU2ZST` v1).
///
/// Packs directory records into adaptive `64 KiB – 2 MiB` Zstd-compressed blocks with a seekable
/// footer block index, enforcing [`MAX_NCDU_DEPTH`] and [`MAX_NCDU_NODES`]. This format is
/// Broomie-native (not `ncdu 2.6+ -O` `\xbfncduEX1` CBOR); use [`export_ncdu_json`] for `ncdu`
/// cross-tool interchange.
pub fn export_ncdu_binary(
    root: &DiskTreeNode,
    writer: &mut dyn Write,
) -> Result<(), AnalyzerError> {
    if !root.is_dir {
        return Err(NcduExportError::InvalidFormat(
            "binary ncdu snapshot root must be a directory".to_string(),
        )
        .into());
    }

    // BFS pass: assign sequential dir_ids and validate depth + node bounds.
    struct DirWorkItem<'a> {
        dir_id: u64,
        children: Vec<EncodedChild<'a>>,
    }

    let root_name = if root.name.is_empty() {
        node_name(&root.path)
    } else {
        root.name.clone()
    };

    let mut dir_items: Vec<DirWorkItem<'_>> = Vec::new();
    let mut dir_parents: Vec<(u64, String)> = Vec::new();
    let mut queue: std::collections::VecDeque<(u64, &DiskTreeNode, usize)> =
        std::collections::VecDeque::new();
    let mut next_dir_id: u64 = 1;
    let mut total_nodes: u64 = 1;

    dir_parents.push((0, root_name.clone()));
    queue.push_back((0, root, 0));
    while let Some((dir_id, node, depth)) = queue.pop_front() {
        if depth > MAX_NCDU_DEPTH {
            return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH).into());
        }
        let mut encoded_children = Vec::with_capacity(node.children.len());
        for child in &node.children {
            if depth + 1 > MAX_NCDU_DEPTH {
                return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH).into());
            }
            total_nodes = total_nodes.saturating_add(1);
            if total_nodes as usize > MAX_NCDU_NODES {
                return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_NODES).into());
            }
            let child_dir_id = if child.is_dir {
                let id = next_dir_id;
                next_dir_id = next_dir_id.saturating_add(1);
                let cname = if child.name.is_empty() {
                    node_name(&child.path)
                } else {
                    child.name.clone()
                };
                validate_ncdu_child_name(&cname)?;
                dir_parents.push((dir_id, cname));
                queue.push_back((id, child, depth + 1));
                id
            } else {
                0
            };
            encoded_children.push(EncodedChild {
                node: child,
                child_dir_id,
            });
        }
        dir_items.push(DirWorkItem {
            dir_id,
            children: encoded_children,
        });
    }

    // Write 16-byte header.
    let mut header = [0u8; 16];
    header[0..8].copy_from_slice(NCDU_BIN_MAGIC);
    header[8..10].copy_from_slice(&NCDU_BIN_VERSION.to_le_bytes());
    writer.write_all(&header)?;

    let mut cursor_offset: u64 = NCDU_BIN_HEADER_LEN;
    let mut blocks: Vec<BlockIndexEntry> = Vec::new();
    let mut dir_blocks: Vec<Vec<u32>> = vec![Vec::new(); dir_items.len()];

    let mut raw_block = Vec::with_capacity(NCDU_TARGET_BLOCK_BYTES);

    let flush_block = |raw: &mut Vec<u8>,
                       writer: &mut dyn Write,
                       cursor_offset: &mut u64,
                       blocks: &mut Vec<BlockIndexEntry>|
     -> Result<u32, AnalyzerError> {
        if blocks.len() >= MAX_NCDU_BLOCKS {
            return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_BLOCKS).into());
        }
        let block_idx = u32::try_from(blocks.len())
            .map_err(|_| NcduExportError::SizeLimitExceeded(blocks.len()))?;
        let uncompressed_len =
            u32::try_from(raw.len()).map_err(|_| NcduExportError::SizeLimitExceeded(raw.len()))?;
        let compressed = compress_zstd_frame(raw);
        let compressed_len = u32::try_from(compressed.len())
            .map_err(|_| NcduExportError::SizeLimitExceeded(compressed.len()))?;
        writer.write_all(&compressed)?;
        blocks.push(BlockIndexEntry {
            offset: *cursor_offset,
            compressed_len,
            uncompressed_len,
        });
        *cursor_offset = cursor_offset
            .checked_add(u64::from(compressed_len))
            .ok_or_else(|| {
                AnalyzerError::ParseError("binary snapshot offset overflow".to_string())
            })?;
        raw.clear();
        Ok(block_idx)
    };

    for item in &dir_items {
        let mut child_idx = 0usize;
        // Always emit at least one header chunk even for an empty directory so `read_dir_children`
        // finds an authoritative record (0 children).
        loop {
            if !raw_block.is_empty()
                && raw_block.len().saturating_add(12) > MAX_BLOCK_UNCOMPRESSED_BYTES
            {
                flush_block(&mut raw_block, writer, &mut cursor_offset, &mut blocks)?;
            }
            let chunk_start = raw_block.len();
            push_u64_le(&mut raw_block, item.dir_id);
            let count_pos = raw_block.len();
            push_u32_le(&mut raw_block, 0);
            let mut written_in_chunk = 0u32;

            while child_idx < item.children.len() {
                let mut child_tmp = Vec::with_capacity(128);
                encode_single_child_record(&mut child_tmp, &item.children[child_idx])?;
                let projected = raw_block.len().saturating_add(child_tmp.len());
                if projected > MAX_BLOCK_UNCOMPRESSED_BYTES
                    || (projected > NCDU_TARGET_BLOCK_BYTES
                        && raw_block.len() >= NCDU_MIN_BLOCK_BYTES)
                {
                    break;
                }
                raw_block.extend_from_slice(&child_tmp);
                written_in_chunk = written_in_chunk.saturating_add(1);
                child_idx += 1;
            }

            raw_block[count_pos..count_pos + 4].copy_from_slice(&written_in_chunk.to_le_bytes());

            // If we hit a single huge child > MAX_BLOCK_UNCOMPRESSED_BYTES on an empty chunk, reject.
            if written_in_chunk == 0 && child_idx < item.children.len() {
                // Current block already had prior directories >= NCDU_MIN_BLOCK_BYTES; flush and retry.
                raw_block.truncate(chunk_start);
                if raw_block.is_empty() {
                    return Err(
                        NcduExportError::SizeLimitExceeded(MAX_BLOCK_UNCOMPRESSED_BYTES).into(),
                    );
                }
                let idx = flush_block(&mut raw_block, writer, &mut cursor_offset, &mut blocks)?;
                // Previous directories already recorded their block index when finalized; retry this dir.
                let _ = idx;
                continue;
            }

            // Record which block will receive this chunk (`blocks.len()` is the pending block index).
            let pending_block_idx = u32::try_from(blocks.len())
                .map_err(|_| NcduExportError::SizeLimitExceeded(blocks.len()))?;
            if let Some(slot) = dir_blocks.get_mut(item.dir_id as usize) {
                slot.push(pending_block_idx);
            }

            if raw_block.len() >= NCDU_TARGET_BLOCK_BYTES {
                flush_block(&mut raw_block, writer, &mut cursor_offset, &mut blocks)?;
            }

            if child_idx >= item.children.len() {
                break;
            }
        }
    }

    if !raw_block.is_empty() {
        flush_block(&mut raw_block, writer, &mut cursor_offset, &mut blocks)?;
    }

    let footer = NcduBinaryFooter {
        root_name,
        root_path: root.path.clone(),
        size_bytes: root.size_bytes,
        apparent_bytes: root.apparent_bytes,
        file_count: root.file_count,
        dir_count: root.dir_count,
        modified_at_secs: root.modified_at.map(|ts| ts.timestamp()),
        total_nodes,
        blocks,
        dir_blocks,
        dir_parents,
    };
    let footer_json = serde_json::to_vec(&footer).map_err(NcduExportError::from)?;
    let footer_compressed = compress_zstd_frame(&footer_json);
    if footer_compressed.len() > MAX_NCDU_FOOTER_BYTES {
        return Err(NcduExportError::SizeLimitExceeded(footer_compressed.len()).into());
    }

    let footer_offset = cursor_offset;
    let footer_len = footer_compressed.len() as u64;
    writer.write_all(&footer_compressed)?;

    let mut trailer = [0u8; 20];
    trailer[0..8].copy_from_slice(&footer_offset.to_le_bytes());
    trailer[8..16].copy_from_slice(&footer_len.to_le_bytes());
    trailer[16..20].copy_from_slice(NCDU_BIN_FOOTER_MAGIC);
    writer.write_all(&trailer)?;
    writer.flush()?;
    Ok(())
}

/// Out-of-core reader for Broomie-native (`broomie-snap` / `NCDU2ZST` v1) Zstd block-indexed snapshots.
///
/// Only reads the footer on [`OutOfCoreSnapshotReader::open`] and decompresses individual
/// directory blocks on demand during [`OutOfCoreSnapshotReader::read_dir_children`].
pub struct OutOfCoreSnapshotReader<R: Read + Seek> {
    reader: R,
    summary: NcduSnapshotSummary,
    footer: NcduBinaryFooter,
    dir_paths: HashMap<u64, PathBuf>,
}

impl<R: Read + Seek> OutOfCoreSnapshotReader<R> {
    /// Opens a Broomie-native (`broomie-snap` / `NCDU2ZST`) binary snapshot, validating header magic,
    /// trailer bounds, and footer.
    pub fn open(mut reader: R) -> Result<Self, AnalyzerError> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        let min_file_len = NCDU_BIN_HEADER_LEN + NCDU_BIN_TRAILER_LEN;
        if file_len < min_file_len {
            return Err(NcduExportError::InvalidFormat(
                "file too small to be a valid broomie-snap binary snapshot".to_string(),
            )
            .into());
        }

        reader.seek(SeekFrom::Start(0))?;
        let mut header = [0u8; 16];
        reader.read_exact(&mut header)?;
        match detect_binary_snapshot_format(&header) {
            BinarySnapshotFormat::BroomieSnapV1 => {}
            BinarySnapshotFormat::Ncdu26Export1 => {
                return Err(NcduExportError::InvalidFormat(
                    "upstream ncdu 2.6+ -O (\\xbfncduEX1 CBOR) format is not wire-compatible with Broomie-native Zstd snapshots (NCDU2ZST / broomie-snap); export via `ncdu -o` JSON for import"
                        .to_string(),
                )
                .into());
            }
            BinarySnapshotFormat::Unknown => {
                return Err(NcduExportError::InvalidFormat(
                    "invalid broomie-snap binary snapshot magic (expected NCDU2ZST)".to_string(),
                )
                .into());
            }
        }
        let version = u16::from_le_bytes([header[8], header[9]]);
        if version != NCDU_BIN_VERSION {
            return Err(NcduExportError::InvalidFormat(format!(
                "unsupported ncdu binary snapshot version {version}"
            ))
            .into());
        }

        let trailer_offset = file_len.checked_sub(NCDU_BIN_TRAILER_LEN).ok_or_else(|| {
            NcduExportError::InvalidFormat("trailer offset underflow".to_string())
        })?;
        reader.seek(SeekFrom::Start(trailer_offset))?;
        let mut trailer = [0u8; 20];
        reader.read_exact(&mut trailer)?;
        if &trailer[16..20] != NCDU_BIN_FOOTER_MAGIC {
            return Err(NcduExportError::InvalidFormat(
                "invalid ncdu binary footer trailer magic".to_string(),
            )
            .into());
        }

        let footer_offset = u64::from_le_bytes(trailer[0..8].try_into().unwrap_or([0; 8]));
        let footer_len = u64::from_le_bytes(trailer[8..16].try_into().unwrap_or([0; 8]));
        if footer_offset < NCDU_BIN_HEADER_LEN
            || footer_len == 0
            || footer_len > MAX_NCDU_FOOTER_BYTES as u64
            || footer_offset.checked_add(footer_len) != Some(trailer_offset)
        {
            return Err(NcduExportError::InvalidFormat(
                "invalid or out-of-bounds ncdu binary footer offsets".to_string(),
            )
            .into());
        }

        reader.seek(SeekFrom::Start(footer_offset))?;
        let mut footer_compressed = vec![0u8; footer_len as usize];
        reader.read_exact(&mut footer_compressed)?;
        let footer_raw = decompress_zstd_frame(&footer_compressed, MAX_NCDU_FOOTER_BYTES)
            .map_err(|e| NcduExportError::InvalidFormat(e.to_string()))?;
        let footer: NcduBinaryFooter =
            serde_json::from_slice(&footer_raw).map_err(NcduExportError::from)?;

        if footer.blocks.len() > MAX_NCDU_BLOCKS {
            return Err(NcduExportError::SizeLimitExceeded(footer.blocks.len()).into());
        }
        if footer.total_nodes as usize > MAX_NCDU_NODES {
            return Err(NcduExportError::SizeLimitExceeded(footer.total_nodes as usize).into());
        }
        if footer.dir_blocks.is_empty() || footer.dir_blocks.len() > MAX_NCDU_NODES {
            return Err(NcduExportError::InvalidFormat(
                "invalid directory index table in footer".to_string(),
            )
            .into());
        }

        for blk in &footer.blocks {
            if blk.offset < NCDU_BIN_HEADER_LEN
                || blk.uncompressed_len as usize > MAX_BLOCK_UNCOMPRESSED_BYTES
            {
                return Err(
                    NcduExportError::SizeLimitExceeded(blk.uncompressed_len as usize).into(),
                );
            }
            let Some(end) = blk.offset.checked_add(u64::from(blk.compressed_len)) else {
                return Err(NcduExportError::InvalidFormat(
                    "block offset arithmetic overflow".to_string(),
                )
                .into());
            };
            if end > footer_offset {
                return Err(NcduExportError::InvalidFormat(
                    "block extends past footer offset".to_string(),
                )
                .into());
            }
        }

        for blk_list in &footer.dir_blocks {
            for &b_idx in blk_list {
                if (b_idx as usize) >= footer.blocks.len() {
                    return Err(NcduExportError::InvalidFormat(format!(
                        "directory references out-of-range block {b_idx}"
                    ))
                    .into());
                }
            }
        }

        let root_block_index = footer.dir_blocks[0].first().copied().unwrap_or(0);
        let summary = NcduSnapshotSummary {
            root_name: footer.root_name.clone(),
            root_path: footer.root_path.clone(),
            size_bytes: footer.size_bytes,
            apparent_bytes: footer.apparent_bytes,
            file_count: footer.file_count,
            dir_count: footer.dir_count,
            modified_at: footer
                .modified_at_secs
                .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0)),
            root_dir_ref: NcduDirRef {
                block_index: root_block_index,
                dir_id: 0,
            },
            block_count: footer.blocks.len() as u32,
            total_nodes: footer.total_nodes,
        };

        let mut dir_paths = HashMap::new();
        dir_paths.insert(0, summary.root_path.clone());

        Ok(Self {
            reader,
            summary,
            footer,
            dir_paths,
        })
    }

    fn resolve_dir_path(&mut self, dir_id: u64) -> Result<PathBuf, AnalyzerError> {
        if let Some(existing) = self.dir_paths.get(&dir_id) {
            return Ok(existing.clone());
        }
        if self.footer.dir_parents.is_empty() {
            return Ok(PathBuf::new());
        }
        let mut chain: Vec<String> = Vec::new();
        let mut visited: HashSet<u64> = HashSet::new();
        let mut cur = dir_id;
        while cur != 0 {
            if chain.len() >= MAX_NCDU_DEPTH {
                return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH).into());
            }
            if !visited.insert(cur) {
                return Err(NcduExportError::InvalidFormat(format!(
                    "cycle in dir_parents at dir_id {cur}"
                ))
                .into());
            }
            let Some(&(parent_id, ref name)) = self.footer.dir_parents.get(cur as usize) else {
                return Ok(PathBuf::new());
            };
            validate_ncdu_child_name(name)?;
            chain.push(name.clone());
            cur = parent_id;
        }
        let mut resolved = self.summary.root_path.clone();
        for seg in chain.into_iter().rev() {
            resolved.push(seg);
        }
        self.dir_paths.insert(dir_id, resolved.clone());
        Ok(resolved)
    }

    /// Returns the snapshot root summary read from the footer.
    #[must_use]
    pub fn root_summary(&self) -> &NcduSnapshotSummary {
        &self.summary
    }

    fn read_and_decompress_block(&mut self, block_index: u32) -> Result<Vec<u8>, AnalyzerError> {
        let blk = self
            .footer
            .blocks
            .get(block_index as usize)
            .ok_or_else(|| {
                NcduExportError::InvalidFormat(format!("block index {block_index} out of bounds"))
            })?;
        self.reader.seek(SeekFrom::Start(blk.offset))?;
        let mut comp = vec![0u8; blk.compressed_len as usize];
        self.reader.read_exact(&mut comp)?;
        let raw = decompress_zstd_frame(&comp, MAX_BLOCK_UNCOMPRESSED_BYTES)
            .map_err(|e| NcduExportError::InvalidFormat(e.to_string()))?;
        if raw.len() > MAX_BLOCK_UNCOMPRESSED_BYTES {
            return Err(NcduExportError::SizeLimitExceeded(raw.len()).into());
        }
        Ok(raw)
    }

    /// Reads and decodes the direct children of `dir_ref` from the compressed block index,
    /// enforcing [`MAX_BLOCK_UNCOMPRESSED_BYTES`] and [`validate_ncdu_child_name`].
    pub fn read_dir_children(
        &mut self,
        dir_ref: NcduDirRef,
    ) -> Result<Vec<NcduChildEntry>, AnalyzerError> {
        let dir_idx = usize::try_from(dir_ref.dir_id)
            .map_err(|_| NcduExportError::InvalidFormat("dir_id overflow".to_string()))?;
        let block_indices = self
            .footer
            .dir_blocks
            .get(dir_idx)
            .ok_or_else(|| {
                NcduExportError::InvalidFormat(format!("unknown dir_id {}", dir_ref.dir_id))
            })?
            .clone();

        if !block_indices.is_empty() && !block_indices.contains(&dir_ref.block_index) {
            return Err(NcduExportError::InvalidFormat(format!(
                "dir_ref block_index {} does not match dir_id {}",
                dir_ref.block_index, dir_ref.dir_id
            ))
            .into());
        }

        let parent_path = self.resolve_dir_path(dir_ref.dir_id)?;

        let mut children = Vec::new();
        for b_idx in block_indices {
            let block_bytes = self.read_and_decompress_block(b_idx)?;
            for (_did, chunk) in decode_dir_chunks_from_block(&block_bytes, Some(dir_ref.dir_id))? {
                for rec in chunk {
                    let dir_ref_opt = if rec.is_dir {
                        let c_idx = usize::try_from(rec.child_dir_id).map_err(|_| {
                            NcduExportError::InvalidFormat("child dir_id overflow".to_string())
                        })?;
                        let c_blocks = self.footer.dir_blocks.get(c_idx).ok_or_else(|| {
                            NcduExportError::InvalidFormat(format!(
                                "child dir_id {} out of range",
                                rec.child_dir_id
                            ))
                        })?;
                        Some(NcduDirRef {
                            block_index: c_blocks.first().copied().unwrap_or(0),
                            dir_id: rec.child_dir_id,
                        })
                    } else {
                        None
                    };
                    let path = if parent_path.as_os_str().is_empty() {
                        PathBuf::from(&rec.name)
                    } else {
                        parent_path.join(&rec.name)
                    };
                    if rec.is_dir {
                        self.dir_paths.insert(rec.child_dir_id, path.clone());
                    }
                    children.push(NcduChildEntry {
                        name: rec.name,
                        path,
                        size_bytes: rec.size_bytes,
                        apparent_bytes: rec.apparent_bytes,
                        file_count: rec.file_count,
                        dir_count: rec.dir_count,
                        is_dir: rec.is_dir,
                        modified_at: rec.modified_at,
                        dir_ref: dir_ref_opt,
                    });
                }
            }
        }
        Ok(children)
    }
}

/// Imports a Broomie-native (`broomie-snap` / `NCDU2ZST` v1) Zstd block-indexed binary snapshot
/// into a full [`DiskTreeNode`] tree, enforcing [`MAX_NCDU_DEPTH`], [`MAX_NCDU_NODES`],
/// [`MAX_BLOCK_UNCOMPRESSED_BYTES`], checked footer bounds, cycle detection, and path-traversal rejection.
pub fn import_ncdu_binary<R: Read + Seek + ?Sized>(
    reader: &mut R,
) -> Result<DiskTreeNode, AnalyzerError> {
    let mut ooc = OutOfCoreSnapshotReader::open(reader)?;
    let num_dirs = ooc.footer.dir_blocks.len();
    let mut dir_children: Vec<Vec<DecodedChildRecord>> = vec![Vec::new(); num_dirs];
    let mut decoded_nodes: usize = 1;

    for b_idx in 0..ooc.footer.blocks.len() {
        let block_bytes = ooc.read_and_decompress_block(b_idx as u32)?;
        for (dir_id, records) in decode_dir_chunks_from_block(&block_bytes, None)? {
            decoded_nodes = decoded_nodes.saturating_add(records.len());
            if decoded_nodes > MAX_NCDU_NODES {
                return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_NODES).into());
            }
            let slot = dir_children.get_mut(dir_id as usize).ok_or_else(|| {
                NcduExportError::InvalidFormat(format!("block contains unknown dir_id {dir_id}"))
            })?;
            slot.extend(records);
        }
    }

    let mut total_nodes: usize = 1;
    let mut visited_dirs: HashSet<u64> = HashSet::new();
    visited_dirs.insert(0);

    enum BuildFrame {
        Enter {
            dir_id: u64,
            name: String,
            path: PathBuf,
            size_bytes: u64,
            apparent_bytes: u64,
            file_count: u64,
            dir_count: u64,
            modified_at: Option<DateTime<Utc>>,
            depth: usize,
        },
        Exit {
            name: String,
            path: PathBuf,
            size_bytes: u64,
            apparent_bytes: u64,
            file_count: u64,
            dir_count: u64,
            modified_at: Option<DateTime<Utc>>,
            child_count: usize,
        },
    }

    let mut stack = vec![BuildFrame::Enter {
        dir_id: 0,
        name: ooc.summary.root_name.clone(),
        path: ooc.summary.root_path.clone(),
        size_bytes: ooc.summary.size_bytes,
        apparent_bytes: ooc.summary.apparent_bytes,
        file_count: ooc.summary.file_count,
        dir_count: ooc.summary.dir_count,
        modified_at: ooc.summary.modified_at,
        depth: 0,
    }];
    let mut built: Vec<DiskTreeNode> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            BuildFrame::Enter {
                dir_id,
                name,
                path,
                size_bytes,
                apparent_bytes,
                file_count,
                dir_count,
                modified_at,
                depth,
            } => {
                if depth > MAX_NCDU_DEPTH {
                    return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH).into());
                }
                let raw_children =
                    std::mem::take(dir_children.get_mut(dir_id as usize).ok_or_else(|| {
                        NcduExportError::InvalidFormat(format!("missing dir_id {dir_id}"))
                    })?);
                let child_count = raw_children.len();
                stack.push(BuildFrame::Exit {
                    name,
                    path: path.clone(),
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    modified_at,
                    child_count,
                });

                for rec in raw_children.into_iter().rev() {
                    if depth + 1 > MAX_NCDU_DEPTH {
                        return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH).into());
                    }
                    total_nodes = total_nodes.saturating_add(1);
                    if total_nodes > MAX_NCDU_NODES {
                        return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_NODES).into());
                    }
                    let child_path = path.join(&rec.name);
                    if rec.is_dir {
                        if !visited_dirs.insert(rec.child_dir_id) {
                            return Err(NcduExportError::InvalidFormat(format!(
                                "cycle detected at dir_id {}",
                                rec.child_dir_id
                            ))
                            .into());
                        }
                        if (rec.child_dir_id as usize) >= num_dirs {
                            return Err(NcduExportError::InvalidFormat(format!(
                                "child dir_id {} out of range",
                                rec.child_dir_id
                            ))
                            .into());
                        }
                        stack.push(BuildFrame::Enter {
                            dir_id: rec.child_dir_id,
                            name: rec.name,
                            path: child_path,
                            size_bytes: rec.size_bytes,
                            apparent_bytes: rec.apparent_bytes,
                            file_count: rec.file_count,
                            dir_count: rec.dir_count,
                            modified_at: rec.modified_at,
                            depth: depth + 1,
                        });
                    } else {
                        // Leaf files are pushed directly when popped in Exit order? Wait:
                        // pushing a file as a trivial Enter/Exit or wrapping leaf keeps order exact.
                        stack.push(BuildFrame::Exit {
                            name: rec.name,
                            path: child_path,
                            size_bytes: rec.size_bytes,
                            apparent_bytes: rec.apparent_bytes,
                            file_count: rec.file_count,
                            dir_count: rec.dir_count,
                            modified_at: rec.modified_at,
                            child_count: usize::MAX,
                        });
                    }
                }
            }
            BuildFrame::Exit {
                name,
                path,
                size_bytes,
                apparent_bytes,
                file_count,
                dir_count,
                modified_at,
                child_count,
            } => {
                if child_count == usize::MAX {
                    built.push(DiskTreeNode {
                        name,
                        path,
                        size_bytes,
                        apparent_bytes,
                        file_count,
                        dir_count,
                        is_dir: false,
                        modified_at,
                        children: Vec::new(),
                    });
                } else {
                    let split_idx = built.len().saturating_sub(child_count);
                    let mut children = built.split_off(split_idx);
                    children.sort_by(|a, b| {
                        b.size_bytes
                            .cmp(&a.size_bytes)
                            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                    built.push(DiskTreeNode {
                        name,
                        path,
                        size_bytes,
                        apparent_bytes,
                        file_count,
                        dir_count,
                        is_dir: true,
                        modified_at,
                        children,
                    });
                }
            }
        }
    }

    built
        .pop()
        .ok_or_else(|| NcduExportError::InvalidFormat("empty snapshot tree".to_string()).into())
}

/// Exports `root` as a Broomie-native Zstd snapshot (`broomie-snap` / `NCDU2ZST` v1).
///
/// Alias for [`export_ncdu_binary`].
pub fn export_broomie_snapshot(
    root: &DiskTreeNode,
    writer: &mut dyn Write,
) -> Result<(), AnalyzerError> {
    export_ncdu_binary(root, writer)
}

/// Imports a Broomie-native Zstd snapshot (`broomie-snap` / `NCDU2ZST` v1) into a [`DiskTreeNode`].
///
/// Alias for [`import_ncdu_binary`].
pub fn import_broomie_snapshot<R: Read + Seek + ?Sized>(
    reader: &mut R,
) -> Result<DiskTreeNode, AnalyzerError> {
    import_ncdu_binary(reader)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chrono::TimeZone;

    use super::*;

    fn sample_tree() -> DiskTreeNode {
        let ts = Utc.with_ymd_and_hms(2025, 6, 1, 12, 0, 0).unwrap();
        let file_a = DiskTreeNode {
            name: "video.mp4".to_string(),
            path: PathBuf::from("/scan/media/video.mp4"),
            size_bytes: 4096,
            apparent_bytes: 8192,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: Some(ts),
            children: Vec::new(),
        };
        let file_b = DiskTreeNode {
            name: "notes.txt".to_string(),
            path: PathBuf::from("/scan/notes.txt"),
            size_bytes: 512,
            apparent_bytes: 512,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        };
        let media = DiskTreeNode {
            name: "media".to_string(),
            path: PathBuf::from("/scan/media"),
            size_bytes: 4096,
            apparent_bytes: 8192,
            file_count: 1,
            dir_count: 0,
            is_dir: true,
            modified_at: Some(ts),
            children: vec![file_a],
        };
        DiskTreeNode {
            name: "scan".to_string(),
            path: PathBuf::from("/scan"),
            size_bytes: 4608,
            apparent_bytes: 8704,
            file_count: 2,
            dir_count: 1,
            is_dir: true,
            modified_at: Some(ts),
            children: vec![media, file_b],
        }
    }

    #[test]
    fn ncdu_binary_roundtrip_and_out_of_core_reader_work() {
        let tree = sample_tree();
        let mut buf = Vec::new();
        export_ncdu_binary(&tree, &mut buf).expect("export_ncdu_binary");
        assert_eq!(&buf[0..8], NCDU_BIN_MAGIC);

        let mut cursor = Cursor::new(&buf);
        let mut reader = OutOfCoreSnapshotReader::open(&mut cursor).expect("open ooc");
        assert_eq!(reader.root_summary().size_bytes, 4608);
        assert_eq!(reader.root_summary().total_nodes, 4);

        let root_children = reader
            .read_dir_children(reader.root_summary().root_dir_ref)
            .expect("read root children");
        assert_eq!(root_children.len(), 2);
        let media_entry = root_children
            .iter()
            .find(|c| c.name == "media")
            .expect("media entry");
        let media_children = reader
            .read_dir_children(media_entry.dir_ref.expect("media dir_ref"))
            .expect("read media children");
        assert_eq!(media_children.len(), 1);
        assert_eq!(media_children[0].name, "video.mp4");
        assert_eq!(media_children[0].size_bytes, 4096);

        let mut imp_cursor = Cursor::new(&buf);
        let imported = import_ncdu_binary(&mut imp_cursor).expect("import_ncdu_binary");
        assert_eq!(imported.size_bytes, tree.size_bytes);
        assert_eq!(imported.apparent_bytes, tree.apparent_bytes);
        assert_eq!(imported.children.len(), 2);
        assert_eq!(imported.children[0].children[0].name, "video.mp4");
    }

    #[test]
    fn ncdu_binary_rejects_corrupt_footer_and_path_traversal() {
        let tree = sample_tree();
        let mut buf = Vec::new();
        export_ncdu_binary(&tree, &mut buf).expect("export");

        // Corrupt trailer offset to overflow/OOB.
        let mut bad_oob = buf.clone();
        let t_off = bad_oob.len() - 20;
        bad_oob[t_off..t_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(OutOfCoreSnapshotReader::open(Cursor::new(bad_oob)).is_err());

        // Craft a binary snapshot containing a `../evil` child name in the compressed block.
        let mut bad_block = Vec::new();
        push_u64_le(&mut bad_block, 0);
        push_u32_le(&mut bad_block, 1);
        push_str_u32(&mut bad_block, "../evil").unwrap();
        push_u64_le(&mut bad_block, 100);
        push_u64_le(&mut bad_block, 100);
        push_u64_le(&mut bad_block, 1);
        push_u64_le(&mut bad_block, 0);
        bad_block.push(0);
        bad_block.push(0);
        push_i64_le(&mut bad_block, 0);
        push_u64_le(&mut bad_block, 0);
        let comp_block = compress_zstd_frame(&bad_block);

        let mut crafted = Vec::new();
        let mut hdr = [0u8; 16];
        hdr[0..8].copy_from_slice(NCDU_BIN_MAGIC);
        hdr[8..10].copy_from_slice(&NCDU_BIN_VERSION.to_le_bytes());
        crafted.extend_from_slice(&hdr);
        let blk_off = crafted.len() as u64;
        crafted.extend_from_slice(&comp_block);
        let footer = NcduBinaryFooter {
            root_name: "scan".to_string(),
            root_path: PathBuf::from("/scan"),
            size_bytes: 100,
            apparent_bytes: 100,
            file_count: 1,
            dir_count: 0,
            modified_at_secs: None,
            total_nodes: 2,
            blocks: vec![BlockIndexEntry {
                offset: blk_off,
                compressed_len: comp_block.len() as u32,
                uncompressed_len: bad_block.len() as u32,
            }],
            dir_blocks: vec![vec![0]],
            dir_parents: Vec::new(),
        };
        let footer_comp = compress_zstd_frame(&serde_json::to_vec(&footer).unwrap());
        let f_off = crafted.len() as u64;
        let f_len = footer_comp.len() as u64;
        crafted.extend_from_slice(&footer_comp);
        let mut trailer = [0u8; 20];
        trailer[0..8].copy_from_slice(&f_off.to_le_bytes());
        trailer[8..16].copy_from_slice(&f_len.to_le_bytes());
        trailer[16..20].copy_from_slice(NCDU_BIN_FOOTER_MAGIC);
        crafted.extend_from_slice(&trailer);

        let mut c = Cursor::new(&crafted);
        assert!(import_ncdu_binary(&mut c).is_err());
    }

    #[test]
    fn detects_broomie_snap_vs_ncdu26_ex1_and_rejects_ex1_explicitly() {
        let tree = sample_tree();
        let mut buf = Vec::new();
        export_broomie_snapshot(&tree, &mut buf).expect("export_broomie_snapshot");
        assert_eq!(
            detect_binary_snapshot_format(&buf),
            BinarySnapshotFormat::BroomieSnapV1
        );
        let imported = import_broomie_snapshot(&mut Cursor::new(&buf)).expect("import alias");
        assert_eq!(imported.size_bytes, tree.size_bytes);

        let mut fake_ex1 = vec![0u8; 64];
        fake_ex1[0..8].copy_from_slice(NCDU_26_EX1_MAGIC);
        assert_eq!(
            detect_binary_snapshot_format(&fake_ex1),
            BinarySnapshotFormat::Ncdu26Export1
        );
        let err = OutOfCoreSnapshotReader::open(Cursor::new(&fake_ex1))
            .err()
            .expect("must reject upstream ncduEX1 CBOR stream")
            .to_string();
        assert!(
            err.contains("ncduEX1") && err.contains("broomie-snap"),
            "unexpected error diagnostic: {err}"
        );
    }
}
