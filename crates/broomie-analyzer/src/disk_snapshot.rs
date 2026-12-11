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
    /// Upstream `ncdu 2.6+ -O` CBOR+Zstd binary export (`\xbfncduEX1`), supported by [`import_ncdu_binary`] and [`import_ncdu26_cbor`].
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

/// Imports a Broomie-native (`broomie-snap` / `NCDU2ZST` v1) OR upstream `ncdu 2.6+ -O`
/// (`\xbfncduEX1` CBOR+Zstd) binary snapshot into a full [`DiskTreeNode`] tree, enforcing
/// [`MAX_NCDU_DEPTH`], [`MAX_NCDU_NODES`], [`MAX_BLOCK_UNCOMPRESSED_BYTES`], checked block/footer
/// bounds, cycle detection, and path-traversal rejection.
pub fn import_ncdu_binary<R: Read + Seek + ?Sized>(
    reader: &mut R,
) -> Result<DiskTreeNode, AnalyzerError> {
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    if reader.read_exact(&mut magic).is_ok()
        && detect_binary_snapshot_format(&magic) == BinarySnapshotFormat::Ncdu26Export1
    {
        reader.seek(SeekFrom::Start(0))?;
        return import_ncdu26_cbor(reader);
    }
    reader.seek(SeekFrom::Start(0))?;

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

// ---------------------------------------------------------------------------
// Minimal Bounds-Checked Pure-Rust RFC 8949 CBOR Reader & ncdu 2.6+ (`ncduEX1`)
// ---------------------------------------------------------------------------

/// Maximum CBOR container/tag nesting depth before rejecting malformed input.
pub const MAX_CBOR_DEPTH: usize = 64;
const MAX_CBOR_ITEMS: usize = 2_000_000;
const MAX_CBOR_STRING_BYTES: usize = 16 * 1024 * 1024;
const MAX_NCDU_EX1_BLOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_NCDU_EX1_TOTAL_UNCOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Decoded RFC 8949 CBOR value (covering major types 0–7).
#[derive(Debug, Clone, PartialEq)]
pub enum CborValue {
    /// Major type 0: unsigned integer (`0..=u64::MAX`).
    Unsigned(u64),
    /// Major type 1: negative integer (`-1 - n`).
    Negative(i128),
    /// Major type 2: byte string.
    Bytes(Vec<u8>),
    /// Major type 3: UTF-8 text string.
    Text(String),
    /// Major type 4: array of CBOR values.
    Array(Vec<CborValue>),
    /// Major type 5: ordered key/value map pairs.
    Map(Vec<(CborValue, CborValue)>),
    /// Major type 6: semantic tag wrapping a CBOR value.
    Tag(u64, Box<CborValue>),
    /// Major type 7 (`20` / `21`): boolean.
    Bool(bool),
    /// Major type 7 (`22`): null.
    Null,
    /// Major type 7 (`23`): undefined.
    Undefined,
    /// Major type 7 (`24` or `0..=19`): simple value.
    Simple(u8),
    /// Major type 7 (`25` / `26` / `27`): IEEE 754 float16/float32/float64 promoted to `f64`.
    Float(f64),
}

impl CborValue {
    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Unsigned(u) => Some(*u),
            Self::Negative(n) => u64::try_from(*n).ok(),
            Self::Tag(_, inner) => inner.as_u64(),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Unsigned(u) => i64::try_from(*u).ok(),
            Self::Negative(n) => i64::try_from(*n).ok(),
            Self::Tag(_, inner) => inner.as_i64(),
            _ => None,
        }
    }

    fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Unsigned(u) => Some(i128::from(*u)),
            Self::Negative(n) => Some(*n),
            Self::Tag(_, inner) => inner.as_i128(),
            _ => None,
        }
    }

    fn as_utf8_name(&self) -> Result<String, NcduExportError> {
        match self {
            Self::Text(s) => Ok(s.clone()),
            Self::Bytes(b) => std::str::from_utf8(b)
                .map(str::to_string)
                .map_err(|_| NcduExportError::InvalidFormat("non-UTF8 CBOR name".to_string())),
            Self::Tag(_, inner) => inner.as_utf8_name(),
            _ => Err(NcduExportError::InvalidFormat(
                "CBOR entry name must be a byte or text string".to_string(),
            )),
        }
    }
}

fn cbor_read_bytes<'a>(
    input: &'a [u8],
    pos: &mut usize,
    len: usize,
) -> Result<&'a [u8], NcduExportError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| NcduExportError::InvalidFormat("CBOR offset overflow".to_string()))?;
    let slice = input
        .get(*pos..end)
        .ok_or_else(|| NcduExportError::InvalidFormat("truncated CBOR payload".to_string()))?;
    *pos = end;
    Ok(slice)
}

fn cbor_read_uint_arg(
    input: &[u8],
    pos: &mut usize,
    ai: u8,
) -> Result<Option<u64>, NcduExportError> {
    match ai {
        0..=23 => Ok(Some(u64::from(ai))),
        24 => {
            let b = cbor_read_bytes(input, pos, 1)?;
            Ok(Some(u64::from(b[0])))
        }
        25 => {
            let b = cbor_read_bytes(input, pos, 2)?;
            Ok(Some(u64::from(u16::from_be_bytes([b[0], b[1]]))))
        }
        26 => {
            let b = cbor_read_bytes(input, pos, 4)?;
            Ok(Some(u64::from(u32::from_be_bytes([
                b[0], b[1], b[2], b[3],
            ]))))
        }
        27 => {
            let b = cbor_read_bytes(input, pos, 8)?;
            Ok(Some(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])))
        }
        31 => Ok(None),
        28..=30 => Err(NcduExportError::InvalidFormat(format!(
            "reserved CBOR additional info {ai}"
        ))),
        _ => Err(NcduExportError::InvalidFormat(
            "invalid CBOR additional info".to_string(),
        )),
    }
}

fn decode_ieee754_f16(bits: u16) -> f64 {
    let sign = u32::from((bits >> 15) & 1);
    let exp = u32::from((bits >> 10) & 0x1f);
    let mant = u32::from(bits & 0x03ff);
    let f32_bits = if exp == 0 {
        if mant == 0 {
            sign << 31
        } else {
            // Subnormal f16 -> normalized f32
            let mut m = mant;
            let mut e: i32 = 127 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03ff;
            (sign << 31) | ((e as u32) << 23) | (m << 13)
        }
    } else if exp == 0x1f {
        (sign << 31) | 0x7f80_0000 | (mant << 13)
    } else {
        (sign << 31) | ((exp + (127 - 15)) << 23) | (mant << 13)
    };
    f64::from(f32::from_bits(f32_bits))
}

fn decode_cbor_recursive(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    item_budget: &mut usize,
) -> Result<CborValue, NcduExportError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(NcduExportError::DepthLimitExceeded(MAX_CBOR_DEPTH));
    }
    *item_budget = item_budget.saturating_add(1);
    if *item_budget > MAX_CBOR_ITEMS {
        return Err(NcduExportError::SizeLimitExceeded(MAX_CBOR_ITEMS));
    }

    let initial = cbor_read_bytes(input, pos, 1)?[0];
    let major = initial >> 5;
    let ai = initial & 0x1f;

    match major {
        0 => {
            let v = cbor_read_uint_arg(input, pos, ai)?.ok_or_else(|| {
                NcduExportError::InvalidFormat("indefinite unsigned integer in CBOR".to_string())
            })?;
            Ok(CborValue::Unsigned(v))
        }
        1 => {
            let v = cbor_read_uint_arg(input, pos, ai)?.ok_or_else(|| {
                NcduExportError::InvalidFormat("indefinite negative integer in CBOR".to_string())
            })?;
            Ok(CborValue::Negative(-1_i128 - i128::from(v)))
        }
        2 => {
            if let Some(raw_len) = cbor_read_uint_arg(input, pos, ai)? {
                let len = usize::try_from(raw_len)
                    .map_err(|_| NcduExportError::SizeLimitExceeded(MAX_CBOR_STRING_BYTES))?;
                let remaining = input.len().saturating_sub(*pos);
                if len > MAX_CBOR_STRING_BYTES || len > remaining {
                    return Err(NcduExportError::SizeLimitExceeded(len));
                }
                let slice = cbor_read_bytes(input, pos, len)?;
                Ok(CborValue::Bytes(slice.to_vec()))
            } else {
                let mut buf = Vec::new();
                loop {
                    let peek = *input.get(*pos).ok_or_else(|| {
                        NcduExportError::InvalidFormat(
                            "unterminated indefinite CBOR byte string".to_string(),
                        )
                    })?;
                    if peek == 0xff {
                        *pos += 1;
                        break;
                    }
                    if (peek >> 5) != 2 || (peek & 0x1f) == 31 {
                        return Err(NcduExportError::InvalidFormat(
                            "invalid chunk inside indefinite CBOR byte string".to_string(),
                        ));
                    }
                    let chunk = decode_cbor_recursive(input, pos, depth + 1, item_budget)?;
                    if let CborValue::Bytes(b) = chunk {
                        if buf.len().saturating_add(b.len()) > MAX_CBOR_STRING_BYTES {
                            return Err(NcduExportError::SizeLimitExceeded(MAX_CBOR_STRING_BYTES));
                        }
                        buf.extend_from_slice(&b);
                    }
                }
                Ok(CborValue::Bytes(buf))
            }
        }
        3 => {
            if let Some(raw_len) = cbor_read_uint_arg(input, pos, ai)? {
                let len = usize::try_from(raw_len)
                    .map_err(|_| NcduExportError::SizeLimitExceeded(MAX_CBOR_STRING_BYTES))?;
                let remaining = input.len().saturating_sub(*pos);
                if len > MAX_CBOR_STRING_BYTES || len > remaining {
                    return Err(NcduExportError::SizeLimitExceeded(len));
                }
                let slice = cbor_read_bytes(input, pos, len)?;
                let text = std::str::from_utf8(slice).map_err(|_| {
                    NcduExportError::InvalidFormat("invalid UTF-8 in CBOR text string".to_string())
                })?;
                Ok(CborValue::Text(text.to_string()))
            } else {
                let mut buf = String::new();
                loop {
                    let peek = *input.get(*pos).ok_or_else(|| {
                        NcduExportError::InvalidFormat(
                            "unterminated indefinite CBOR text string".to_string(),
                        )
                    })?;
                    if peek == 0xff {
                        *pos += 1;
                        break;
                    }
                    if (peek >> 5) != 3 || (peek & 0x1f) == 31 {
                        return Err(NcduExportError::InvalidFormat(
                            "invalid chunk inside indefinite CBOR text string".to_string(),
                        ));
                    }
                    let chunk = decode_cbor_recursive(input, pos, depth + 1, item_budget)?;
                    if let CborValue::Text(s) = chunk {
                        if buf.len().saturating_add(s.len()) > MAX_CBOR_STRING_BYTES {
                            return Err(NcduExportError::SizeLimitExceeded(MAX_CBOR_STRING_BYTES));
                        }
                        buf.push_str(&s);
                    }
                }
                Ok(CborValue::Text(buf))
            }
        }
        4 => {
            if let Some(raw_len) = cbor_read_uint_arg(input, pos, ai)? {
                let len = usize::try_from(raw_len)
                    .map_err(|_| NcduExportError::SizeLimitExceeded(MAX_CBOR_ITEMS))?;
                let remaining = input.len().saturating_sub(*pos);
                if len > remaining || len > MAX_CBOR_ITEMS {
                    return Err(NcduExportError::SizeLimitExceeded(len));
                }
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(decode_cbor_recursive(input, pos, depth + 1, item_budget)?);
                }
                Ok(CborValue::Array(items))
            } else {
                let mut items = Vec::new();
                loop {
                    let peek = *input.get(*pos).ok_or_else(|| {
                        NcduExportError::InvalidFormat(
                            "unterminated indefinite CBOR array".to_string(),
                        )
                    })?;
                    if peek == 0xff {
                        *pos += 1;
                        break;
                    }
                    items.push(decode_cbor_recursive(input, pos, depth + 1, item_budget)?);
                }
                Ok(CborValue::Array(items))
            }
        }
        5 => {
            if let Some(raw_len) = cbor_read_uint_arg(input, pos, ai)? {
                let len = usize::try_from(raw_len)
                    .map_err(|_| NcduExportError::SizeLimitExceeded(MAX_CBOR_ITEMS))?;
                let remaining = input.len().saturating_sub(*pos);
                // Each map pair needs at least 2 bytes in CBOR.
                if len.saturating_mul(2) > remaining || len > MAX_CBOR_ITEMS {
                    return Err(NcduExportError::SizeLimitExceeded(len));
                }
                let mut pairs = Vec::with_capacity(len.min(64));
                for _ in 0..len {
                    let k = decode_cbor_recursive(input, pos, depth + 1, item_budget)?;
                    let v = decode_cbor_recursive(input, pos, depth + 1, item_budget)?;
                    pairs.push((k, v));
                }
                Ok(CborValue::Map(pairs))
            } else {
                let mut pairs = Vec::new();
                loop {
                    let peek = *input.get(*pos).ok_or_else(|| {
                        NcduExportError::InvalidFormat(
                            "unterminated indefinite CBOR map".to_string(),
                        )
                    })?;
                    if peek == 0xff {
                        *pos += 1;
                        break;
                    }
                    let k = decode_cbor_recursive(input, pos, depth + 1, item_budget)?;
                    let v = decode_cbor_recursive(input, pos, depth + 1, item_budget)?;
                    pairs.push((k, v));
                }
                Ok(CborValue::Map(pairs))
            }
        }
        6 => {
            let tag = cbor_read_uint_arg(input, pos, ai)?.ok_or_else(|| {
                NcduExportError::InvalidFormat("indefinite CBOR tag number".to_string())
            })?;
            let inner = decode_cbor_recursive(input, pos, depth + 1, item_budget)?;
            Ok(CborValue::Tag(tag, Box::new(inner)))
        }
        7 => match ai {
            0..=19 => Ok(CborValue::Simple(ai)),
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            23 => Ok(CborValue::Undefined),
            24 => {
                let s = cbor_read_bytes(input, pos, 1)?[0];
                if s < 32 {
                    return Err(NcduExportError::InvalidFormat(format!(
                        "invalid reserved CBOR simple value {s}"
                    )));
                }
                Ok(CborValue::Simple(s))
            }
            25 => {
                let b = cbor_read_bytes(input, pos, 2)?;
                Ok(CborValue::Float(decode_ieee754_f16(u16::from_be_bytes([
                    b[0], b[1],
                ]))))
            }
            26 => {
                let b = cbor_read_bytes(input, pos, 4)?;
                Ok(CborValue::Float(f64::from(f32::from_be_bytes([
                    b[0], b[1], b[2], b[3],
                ]))))
            }
            27 => {
                let b = cbor_read_bytes(input, pos, 8)?;
                Ok(CborValue::Float(f64::from_be_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ])))
            }
            31 => Err(NcduExportError::InvalidFormat(
                "unexpected CBOR break code (0xff)".to_string(),
            )),
            _ => Err(NcduExportError::InvalidFormat(format!(
                "invalid CBOR major-type-7 additional info {ai}"
            ))),
        },
        _ => Err(NcduExportError::InvalidFormat(
            "invalid CBOR major type".to_string(),
        )),
    }
}

/// Decodes a single bounds-checked RFC 8949 CBOR value from `input`, returning `(value, bytes_consumed)`.
pub fn decode_cbor_value(input: &[u8]) -> Result<(CborValue, usize), AnalyzerError> {
    let mut pos = 0usize;
    let mut budget = 0usize;
    let val = decode_cbor_recursive(input, &mut pos, 0, &mut budget)?;
    Ok((val, pos))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Ex1ItemLoc {
    block_idx: usize,
    offset: usize,
}

#[derive(Debug, Clone)]
enum Ex1ItemRef {
    Absolute(Ex1ItemLoc),
    Relative(usize),
}

#[derive(Debug, Clone)]
struct Ex1Item {
    item_type: i64,
    name: String,
    prev: Option<Ex1ItemRef>,
    sub: Option<Ex1ItemRef>,
    asize: Option<u64>,
    dsize: Option<u64>,
    cumasize: Option<u64>,
    cumdsize: Option<u64>,
    dev: Option<u64>,
    ino: Option<u64>,
    nlink: Option<u64>,
    mtime: Option<DateTime<Utc>>,
}

fn parse_ex1_item_ref(val: &CborValue) -> Result<Ex1ItemRef, NcduExportError> {
    match val {
        CborValue::Unsigned(u) => {
            let block_idx = usize::try_from(u >> 24).map_err(|_| {
                NcduExportError::InvalidFormat("itemref block overflow".to_string())
            })?;
            let offset = (u & 0x00ff_ffff) as usize;
            Ok(Ex1ItemRef::Absolute(Ex1ItemLoc { block_idx, offset }))
        }
        CborValue::Negative(n) => {
            let back = (-*n).try_into().map_err(|_| {
                NcduExportError::InvalidFormat("relative itemref offset overflow".to_string())
            })?;
            Ok(Ex1ItemRef::Relative(back))
        }
        _ => Err(NcduExportError::InvalidFormat(
            "ncduEX1 itemref must be an integer".to_string(),
        )),
    }
}

fn resolve_ex1_item_ref(
    cur: Ex1ItemLoc,
    r: &Ex1ItemRef,
    data_blocks: &[Vec<u8>],
) -> Result<Ex1ItemLoc, NcduExportError> {
    let loc = match *r {
        Ex1ItemRef::Absolute(loc) => loc,
        Ex1ItemRef::Relative(back) => {
            if back == 0 {
                return Err(NcduExportError::InvalidFormat(
                    "zero relative itemref self-loop".to_string(),
                ));
            }
            let offset = cur.offset.checked_sub(back).ok_or_else(|| {
                NcduExportError::InvalidFormat("relative itemref underflows block".to_string())
            })?;
            Ex1ItemLoc {
                block_idx: cur.block_idx,
                offset,
            }
        }
    };
    let blk = data_blocks.get(loc.block_idx).ok_or_else(|| {
        NcduExportError::InvalidFormat(format!("itemref block {} out of bounds", loc.block_idx))
    })?;
    if loc.offset >= blk.len() {
        return Err(NcduExportError::InvalidFormat(format!(
            "itemref offset {} out of bounds for block {} (len {})",
            loc.offset,
            loc.block_idx,
            blk.len()
        )));
    }
    Ok(loc)
}

fn decode_ex1_item_at(
    data_blocks: &[Vec<u8>],
    loc: Ex1ItemLoc,
) -> Result<Ex1Item, NcduExportError> {
    let block = data_blocks.get(loc.block_idx).ok_or_else(|| {
        NcduExportError::InvalidFormat(format!("block index {} out of bounds", loc.block_idx))
    })?;
    let slice = block.get(loc.offset..).ok_or_else(|| {
        NcduExportError::InvalidFormat(format!("item offset {} out of bounds", loc.offset))
    })?;
    let mut pos = 0usize;
    let mut budget = 0usize;
    let val = decode_cbor_recursive(slice, &mut pos, 0, &mut budget)?;
    let CborValue::Map(pairs) = val else {
        return Err(NcduExportError::InvalidFormat(
            "ncduEX1 item must be a CBOR map".to_string(),
        ));
    };

    let mut item_type: Option<i64> = None;
    let mut name: Option<String> = None;
    let mut prev: Option<Ex1ItemRef> = None;
    let mut sub: Option<Ex1ItemRef> = None;
    let mut asize: Option<u64> = None;
    let mut dsize: Option<u64> = None;
    let mut cumasize: Option<u64> = None;
    let mut cumdsize: Option<u64> = None;
    let mut dev: Option<u64> = None;
    let mut ino: Option<u64> = None;
    let mut nlink: Option<u64> = None;
    let mut mtime: Option<DateTime<Utc>> = None;

    for (k, v) in pairs {
        match &k {
            CborValue::Unsigned(0) | CborValue::Text(_)
                if matches!(&k, CborValue::Unsigned(0))
                    || matches!(&k, CborValue::Text(s) if s == "type") =>
            {
                item_type = v.as_i64();
            }
            CborValue::Unsigned(1) => name = Some(v.as_utf8_name()?),
            CborValue::Unsigned(2) => prev = Some(parse_ex1_item_ref(&v)?),
            CborValue::Unsigned(3) => asize = v.as_u64(),
            CborValue::Unsigned(4) => dsize = v.as_u64(),
            CborValue::Unsigned(5) => dev = v.as_u64(),
            CborValue::Unsigned(7) => cumasize = v.as_u64(),
            CborValue::Unsigned(8) => cumdsize = v.as_u64(),
            CborValue::Unsigned(12) => sub = Some(parse_ex1_item_ref(&v)?),
            CborValue::Unsigned(13) => ino = v.as_u64(),
            CborValue::Unsigned(14) => nlink = v.as_u64(),
            CborValue::Unsigned(18) => {
                mtime = v
                    .as_i128()
                    .and_then(|s| i64::try_from(s).ok())
                    .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0));
            }
            CborValue::Text(key) => match key.as_str() {
                "type" => item_type = v.as_i64(),
                "name" => name = Some(v.as_utf8_name()?),
                "prev" => prev = Some(parse_ex1_item_ref(&v)?),
                "asize" => asize = v.as_u64(),
                "dsize" => dsize = v.as_u64(),
                "dev" => dev = v.as_u64(),
                "cumasize" => cumasize = v.as_u64(),
                "cumdsize" => cumdsize = v.as_u64(),
                "sub" => sub = Some(parse_ex1_item_ref(&v)?),
                "ino" => ino = v.as_u64(),
                "nlink" => nlink = v.as_u64(),
                "mtime" => {
                    mtime = v
                        .as_i128()
                        .and_then(|s| i64::try_from(s).ok())
                        .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0));
                }
                _ => {}
            },
            _ => {}
        }
    }

    let name = name.ok_or_else(|| {
        NcduExportError::InvalidFormat("ncduEX1 item missing 'name' field".to_string())
    })?;
    if name.is_empty() || name.contains('\0') {
        return Err(NcduExportError::InvalidFormat(
            "ncduEX1 item name cannot be empty or contain NUL".to_string(),
        ));
    }

    let item_type = item_type.unwrap_or_else(|| if sub.is_some() { 0 } else { 1 });
    Ok(Ex1Item {
        item_type,
        name,
        prev,
        sub,
        asize,
        dsize,
        cumasize,
        cumdsize,
        dev,
        ino,
        nlink,
        mtime,
    })
}

/// Imports an upstream `ncdu 2.6+ -O` binary export (`\xbfncduEX1` CBOR+Zstd) into a [`DiskTreeNode`].
///
/// Enforces [`MAX_NCDU_IMPORT_BYTES`], [`MAX_NCDU_DEPTH`], [`MAX_NCDU_NODES`], [`MAX_CBOR_DEPTH`],
/// Zstd frame decompression bounds, `TypeLen` header/footer consistency, cycle detection across
/// `prev`/`sub` item references, hardlink deduplication, and path-traversal validation.
pub fn import_ncdu26_cbor<R: Read + ?Sized>(reader: &mut R) -> Result<DiskTreeNode, AnalyzerError> {
    let mut raw = Vec::new();
    reader
        .take((MAX_NCDU_IMPORT_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_NCDU_IMPORT_BYTES {
        return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_IMPORT_BYTES).into());
    }
    if raw.len() < 8 || &raw[0..8] != NCDU_26_EX1_MAGIC {
        return Err(NcduExportError::InvalidFormat(
            "invalid ncduEX1 binary export magic header".to_string(),
        )
        .into());
    }

    let mut pos = 8usize;
    let mut data_blocks: Vec<Vec<u8>> = Vec::new();
    let mut data_block_spans: Vec<(u64, u32)> = Vec::new();
    let mut total_uncompressed: usize = 0;
    let mut index_root_ref: Option<Ex1ItemLoc> = None;

    while pos < raw.len() {
        let hdr_bytes: [u8; 4] = raw
            .get(pos..pos + 4)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                NcduExportError::InvalidFormat("truncated ncduEX1 block header".to_string())
            })?;
        let type_len = u32::from_be_bytes(hdr_bytes);
        let block_type = type_len >> 28;
        let block_len = (type_len & 0x0fff_ffff) as usize;

        if !(8..=MAX_NCDU_EX1_BLOCK_BYTES).contains(&block_len) {
            return Err(NcduExportError::InvalidFormat(format!(
                "invalid ncduEX1 block length {block_len}"
            ))
            .into());
        }
        let block_end = pos
            .checked_add(block_len)
            .ok_or_else(|| NcduExportError::InvalidFormat("block offset overflow".to_string()))?;
        if block_end > raw.len() {
            return Err(NcduExportError::InvalidFormat(
                "truncated ncduEX1 block payload".to_string(),
            )
            .into());
        }
        let ftr_bytes: [u8; 4] = raw[block_end - 4..block_end]
            .try_into()
            .map_err(|_| NcduExportError::InvalidFormat("missing block footer".to_string()))?;
        let footer_type_len = u32::from_be_bytes(ftr_bytes);
        if footer_type_len != type_len {
            return Err(NcduExportError::InvalidFormat(
                "ncduEX1 block header/footer TypeLen mismatch".to_string(),
            )
            .into());
        }

        let payload = &raw[pos + 4..block_end - 4];
        match block_type {
            0 => {
                if data_blocks.len() >= MAX_NCDU_BLOCKS {
                    return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_BLOCKS).into());
                }
                let decompressed = decompress_zstd_frame(payload, MAX_NCDU_EX1_BLOCK_BYTES)
                    .map_err(|e| NcduExportError::InvalidFormat(e.to_string()))?;
                total_uncompressed = total_uncompressed.saturating_add(decompressed.len());
                if total_uncompressed > MAX_NCDU_EX1_TOTAL_UNCOMPRESSED_BYTES {
                    return Err(NcduExportError::SizeLimitExceeded(
                        MAX_NCDU_EX1_TOTAL_UNCOMPRESSED_BYTES,
                    )
                    .into());
                }
                data_block_spans.push((pos as u64, block_len as u32));
                data_blocks.push(decompressed);
            }
            1 => {
                if block_end != raw.len() {
                    return Err(NcduExportError::InvalidFormat(
                        "ncduEX1 index block must be the final block".to_string(),
                    )
                    .into());
                }
                if payload.len() < 8 || payload.len() % 8 != 0 {
                    return Err(NcduExportError::InvalidFormat(
                        "invalid ncduEX1 index block payload size".to_string(),
                    )
                    .into());
                }
                let num_ptrs = (payload.len() / 8) - 1;
                if num_ptrs != data_block_spans.len() {
                    return Err(NcduExportError::InvalidFormat(format!(
                        "ncduEX1 index pointer count {num_ptrs} does not match {} data blocks",
                        data_block_spans.len()
                    ))
                    .into());
                }
                for (i, &(expected_off, expected_len)) in data_block_spans.iter().enumerate() {
                    let ptr_slice: [u8; 8] =
                        payload[i * 8..(i + 1) * 8].try_into().map_err(|_| {
                            NcduExportError::InvalidFormat("index pointer slice error".to_string())
                        })?;
                    let ptr = u64::from_be_bytes(ptr_slice);
                    let off = ptr >> 24;
                    let len = (ptr & 0x00ff_ffff) as u32;
                    if off != expected_off || len != expected_len {
                        return Err(NcduExportError::InvalidFormat(format!(
                            "ncduEX1 index block pointer {i} mismatch"
                        ))
                        .into());
                    }
                }
                let root_slice: [u8; 8] = payload[payload.len() - 8..]
                    .try_into()
                    .map_err(|_| NcduExportError::InvalidFormat("missing root ref".to_string()))?;
                let root_u64 = u64::from_be_bytes(root_slice);
                let blk_idx = usize::try_from(root_u64 >> 24).map_err(|_| {
                    NcduExportError::InvalidFormat("root block index overflow".to_string())
                })?;
                let item_off = (root_u64 & 0x00ff_ffff) as usize;
                let blk = data_blocks.get(blk_idx).ok_or_else(|| {
                    NcduExportError::InvalidFormat("root block index out of bounds".to_string())
                })?;
                if item_off >= blk.len() {
                    return Err(NcduExportError::InvalidFormat(
                        "root item offset out of bounds".to_string(),
                    )
                    .into());
                }
                index_root_ref = Some(Ex1ItemLoc {
                    block_idx: blk_idx,
                    offset: item_off,
                });
            }
            other => {
                return Err(NcduExportError::InvalidFormat(format!(
                    "unsupported ncduEX1 block type {other}"
                ))
                .into());
            }
        }
        pos = block_end;
    }

    let root_loc = index_root_ref
        .ok_or_else(|| NcduExportError::InvalidFormat("missing ncduEX1 index block".to_string()))?;

    let mut visited_items: HashSet<Ex1ItemLoc> = HashSet::new();
    let mut seen_hardlink_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut total_nodes: usize = 0;

    enum Ex1BuildFrame {
        Enter {
            loc: Ex1ItemLoc,
            parent_path: Option<PathBuf>,
            is_root: bool,
            depth: usize,
        },
        ExitDir {
            name: String,
            path: PathBuf,
            own_size_bytes: u64,
            own_apparent_bytes: u64,
            cumasize: Option<u64>,
            cumdsize: Option<u64>,
            modified_at: Option<DateTime<Utc>>,
            child_count: usize,
        },
    }

    let mut stack = vec![Ex1BuildFrame::Enter {
        loc: root_loc,
        parent_path: None,
        is_root: true,
        depth: 0,
    }];
    let mut built: Vec<(DiskTreeNode, bool)> = Vec::new(); // (node, count_dsize_in_parent)

    while let Some(frame) = stack.pop() {
        match frame {
            Ex1BuildFrame::Enter {
                loc,
                parent_path,
                is_root,
                depth,
            } => {
                if depth > MAX_NCDU_DEPTH {
                    return Err(NcduExportError::DepthLimitExceeded(MAX_NCDU_DEPTH).into());
                }
                if !visited_items.insert(loc) {
                    return Err(NcduExportError::InvalidFormat(format!(
                        "ncduEX1 cycle detected at block {} offset {}",
                        loc.block_idx, loc.offset
                    ))
                    .into());
                }
                total_nodes = total_nodes.saturating_add(1);
                if total_nodes > MAX_NCDU_NODES {
                    return Err(NcduExportError::SizeLimitExceeded(MAX_NCDU_NODES).into());
                }

                let item = decode_ex1_item_at(&data_blocks, loc)?;
                if !is_root {
                    validate_ncdu_child_name(&item.name)?;
                }

                let path = match &parent_path {
                    Some(parent) => parent.join(&item.name),
                    None => PathBuf::from(&item.name),
                };
                let name = if is_root {
                    node_name(&path)
                } else {
                    item.name.clone()
                };

                if item.item_type == 0 {
                    // Collect children by walking `sub` -> `prev` linked list, detecting cycles.
                    let mut child_locs: Vec<Ex1ItemLoc> = Vec::new();
                    let mut seen_siblings: HashSet<Ex1ItemLoc> = HashSet::new();
                    if let Some(sub_ref) = &item.sub {
                        let mut cur_loc = resolve_ex1_item_ref(loc, sub_ref, &data_blocks)?;
                        loop {
                            if child_locs.len() >= MAX_NCDU_NODES {
                                return Err(
                                    NcduExportError::SizeLimitExceeded(MAX_NCDU_NODES).into()
                                );
                            }
                            if !seen_siblings.insert(cur_loc) {
                                return Err(NcduExportError::InvalidFormat(
                                    "ncduEX1 sibling prev cycle detected".to_string(),
                                )
                                .into());
                            }
                            let child_item = decode_ex1_item_at(&data_blocks, cur_loc)?;
                            child_locs.push(cur_loc);
                            if let Some(prev_ref) = &child_item.prev {
                                cur_loc = resolve_ex1_item_ref(cur_loc, prev_ref, &data_blocks)?;
                            } else {
                                break;
                            }
                        }
                    }
                    // `sub` points to the LAST child; walking `prev` gave reverse order.
                    // Reversing restores original forward order, and pushing in reverse pops forward!
                    let child_count = child_locs.len();
                    stack.push(Ex1BuildFrame::ExitDir {
                        name,
                        path: path.clone(),
                        own_size_bytes: item.dsize.unwrap_or(0),
                        own_apparent_bytes: item.asize.unwrap_or(0),
                        cumasize: item.cumasize,
                        cumdsize: item.cumdsize,
                        modified_at: item.mtime,
                        child_count,
                    });
                    for child_loc in child_locs {
                        stack.push(Ex1BuildFrame::Enter {
                            loc: child_loc,
                            parent_path: Some(path.clone()),
                            is_root: false,
                            depth: depth + 1,
                        });
                    }
                } else {
                    let apparent_bytes = item.asize.or(item.dsize).unwrap_or(0);
                    let size_bytes = item.dsize.or(item.asize).unwrap_or(0);
                    let is_hardlink_dup = (item.item_type == 3
                        || item.nlink.is_some_and(|n| n > 1))
                        && item.ino.is_some_and(|ino| {
                            !seen_hardlink_inodes.insert((item.dev.unwrap_or(0), ino))
                        });
                    let count_dsize_in_parent = !is_hardlink_dup;
                    built.push((
                        DiskTreeNode {
                            name,
                            path,
                            size_bytes,
                            apparent_bytes,
                            file_count: u64::from(item.item_type >= 0),
                            dir_count: 0,
                            is_dir: false,
                            modified_at: item.mtime,
                            children: Vec::new(),
                        },
                        count_dsize_in_parent,
                    ));
                }
            }
            Ex1BuildFrame::ExitDir {
                name,
                path,
                own_size_bytes,
                own_apparent_bytes,
                cumasize,
                cumdsize,
                modified_at,
                child_count,
            } => {
                let split_idx = built.len().saturating_sub(child_count);
                let raw_children = built.split_off(split_idx);
                let mut sum_size = own_size_bytes;
                let mut sum_apparent = own_apparent_bytes;
                let mut file_count = 0u64;
                let mut dir_count = 0u64;
                let mut children = Vec::with_capacity(raw_children.len());

                for (child, count_dsize) in raw_children {
                    if count_dsize {
                        sum_size = sum_size.saturating_add(child.size_bytes);
                    }
                    sum_apparent = sum_apparent.saturating_add(child.apparent_bytes);
                    file_count = file_count.saturating_add(child.file_count);
                    dir_count = dir_count
                        .saturating_add(child.dir_count)
                        .saturating_add(u64::from(child.is_dir));
                    children.push(child);
                }

                children.sort_by(|a, b| {
                    b.size_bytes
                        .cmp(&a.size_bytes)
                        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                        .then_with(|| a.name.cmp(&b.name))
                });

                let size_bytes = cumdsize.unwrap_or(sum_size);
                let apparent_bytes = cumasize.unwrap_or(sum_apparent);

                built.push((
                    DiskTreeNode {
                        name,
                        path,
                        size_bytes,
                        apparent_bytes,
                        file_count,
                        dir_count,
                        is_dir: true,
                        modified_at,
                        children,
                    },
                    true,
                ));
            }
        }
    }

    built.pop().map(|(node, _)| node).ok_or_else(|| {
        NcduExportError::InvalidFormat("empty ncduEX1 snapshot tree".to_string()).into()
    })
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

    fn cbor_uint(buf: &mut Vec<u8>, major: u8, val: u64) {
        let prefix = major << 5;
        if val <= 23 {
            buf.push(prefix | (val as u8));
        } else if val <= u64::from(u8::MAX) {
            buf.push(prefix | 24);
            buf.push(val as u8);
        } else if val <= u64::from(u16::MAX) {
            buf.push(prefix | 25);
            buf.extend_from_slice(&(val as u16).to_be_bytes());
        } else if val <= u64::from(u32::MAX) {
            buf.push(prefix | 26);
            buf.extend_from_slice(&(val as u32).to_be_bytes());
        } else {
            buf.push(prefix | 27);
            buf.extend_from_slice(&val.to_be_bytes());
        }
    }

    fn cbor_i64(buf: &mut Vec<u8>, v: i64) {
        if v >= 0 {
            cbor_uint(buf, 0, v as u64);
        } else {
            cbor_uint(buf, 1, (-1_i128 - i128::from(v)) as u64);
        }
    }

    fn cbor_bytes(buf: &mut Vec<u8>, b: &[u8]) {
        cbor_uint(buf, 2, b.len() as u64);
        buf.extend_from_slice(b);
    }

    fn cbor_text(buf: &mut Vec<u8>, s: &str) {
        cbor_uint(buf, 3, s.len() as u64);
        buf.extend_from_slice(s.as_bytes());
    }

    fn cbor_map_len(buf: &mut Vec<u8>, pairs: usize) {
        cbor_uint(buf, 5, pairs as u64);
    }

    fn pack_ncdu_ex1_blocks(blocks: &[Vec<u8>], root_block: usize, root_offset: usize) -> Vec<u8> {
        let mut out = Vec::from(*NCDU_26_EX1_MAGIC);
        let mut spans: Vec<(u64, u32)> = Vec::new();
        for blk in blocks {
            let file_off = out.len() as u64;
            let comp = compress_zstd_frame(blk);
            let total_len = (comp.len() + 8) as u32;
            let type_len = total_len; // block_type 0
            out.extend_from_slice(&type_len.to_be_bytes());
            out.extend_from_slice(&comp);
            out.extend_from_slice(&type_len.to_be_bytes());
            spans.push((file_off, total_len));
        }
        let mut idx_payload = Vec::new();
        for (off, len) in spans {
            let ptr = (off << 24) | u64::from(len);
            idx_payload.extend_from_slice(&ptr.to_be_bytes());
        }
        let root_ref = ((root_block as u64) << 24) | ((root_offset as u64) & 0x00ff_ffff);
        idx_payload.extend_from_slice(&root_ref.to_be_bytes());
        let idx_total_len = (idx_payload.len() + 8) as u32;
        let idx_type_len = (1u32 << 28) | idx_total_len;
        out.extend_from_slice(&idx_type_len.to_be_bytes());
        out.extend_from_slice(&idx_payload);
        out.extend_from_slice(&idx_type_len.to_be_bytes());
        out
    }

    #[test]
    fn cbor_reader_decodes_major_types_0_through_7_and_rejects_malformed_inputs() {
        // Major 0..7 samples:
        let (u, n) = decode_cbor_value(&[0x19, 0x01, 0x00]).expect("u16");
        assert_eq!(u, CborValue::Unsigned(256));
        assert_eq!(n, 3);

        let (neg, _) = decode_cbor_value(&[0x38, 99]).expect("neg");
        assert_eq!(neg, CborValue::Negative(-100));

        // Indefinite byte string: 0x5f [0x42, b'a', b'b'] [0x41, b'c'] 0xff
        let (bstr, _) =
            decode_cbor_value(&[0x5f, 0x42, b'a', b'b', 0x41, b'c', 0xff]).expect("indef bstr");
        assert_eq!(bstr, CborValue::Bytes(b"abc".to_vec()));

        // Indefinite text string
        let (tstr, _) = decode_cbor_value(&[0x7f, 0x62, b'h', b'i', 0xff]).expect("indef tstr");
        assert_eq!(tstr, CborValue::Text("hi".to_string()));

        // Indefinite array with tag + bool + null + float16 (0x3c00 = 1.0)
        let (arr, _) = decode_cbor_value(&[0x9f, 0xc1, 0x05, 0xf5, 0xf6, 0xf9, 0x3c, 0x00, 0xff])
            .expect("indef arr");
        assert_eq!(
            arr,
            CborValue::Array(vec![
                CborValue::Tag(1, Box::new(CborValue::Unsigned(5))),
                CborValue::Bool(true),
                CborValue::Null,
                CborValue::Float(1.0),
            ])
        );

        // Indefinite map
        let (mp, _) = decode_cbor_value(&[0xbf, 0x61, b'a', 0x01, 0xff]).expect("indef map");
        assert_eq!(
            mp,
            CborValue::Map(vec![(
                CborValue::Text("a".to_string()),
                CborValue::Unsigned(1)
            )])
        );

        // Reject truncated, stray break, OOM length claim, and excessive nesting depth
        assert!(decode_cbor_value(&[]).is_err());
        assert!(decode_cbor_value(&[0xff]).is_err());
        assert!(decode_cbor_value(&[0x5a, 0x7f, 0xff, 0xff, 0xff, 0x00]).is_err());
        assert!(decode_cbor_value(&[0x9a, 0x7f, 0xff, 0xff, 0xff, 0x00]).is_err());
        let deeply_nested = vec![0x81; MAX_CBOR_DEPTH + 4];
        assert!(decode_cbor_value(&deeply_nested).is_err());
    }

    #[test]
    fn ncdu26_cbor_imports_files_dirs_hardlinks_sizes_and_mtime_across_blocks() {
        // Block 0: two files (alpha.bin + hardlink beta.bin sharing inode 42) inside subdir `sub`,
        // using negative relative `prev` itemref from beta -> alpha.
        let mut blk0 = Vec::new();
        let alpha_off = blk0.len();
        cbor_map_len(&mut blk0, 7);
        cbor_i64(&mut blk0, 0);
        cbor_i64(&mut blk0, 1); // regular file
        cbor_i64(&mut blk0, 1);
        cbor_bytes(&mut blk0, b"alpha.bin");
        cbor_i64(&mut blk0, 3);
        cbor_uint(&mut blk0, 0, 8192); // asize
        cbor_i64(&mut blk0, 4);
        cbor_uint(&mut blk0, 0, 4096); // dsize
        cbor_i64(&mut blk0, 13);
        cbor_uint(&mut blk0, 0, 42); // ino
        cbor_i64(&mut blk0, 14);
        cbor_uint(&mut blk0, 0, 2); // nlink
        cbor_i64(&mut blk0, 18);
        cbor_uint(&mut blk0, 0, 1_700_000_000); // mtime

        let beta_off = blk0.len();
        cbor_map_len(&mut blk0, 8);
        cbor_i64(&mut blk0, 0);
        cbor_i64(&mut blk0, 3); // hardlink item
        cbor_i64(&mut blk0, 1);
        cbor_bytes(&mut blk0, b"beta.bin");
        cbor_i64(&mut blk0, 2);
        cbor_i64(&mut blk0, -((beta_off - alpha_off) as i64)); // relative prev -> alpha
        cbor_i64(&mut blk0, 3);
        cbor_uint(&mut blk0, 0, 8192);
        cbor_i64(&mut blk0, 4);
        cbor_uint(&mut blk0, 0, 4096);
        cbor_i64(&mut blk0, 13);
        cbor_uint(&mut blk0, 0, 42); // same inode 42
        cbor_i64(&mut blk0, 14);
        cbor_uint(&mut blk0, 0, 2);
        cbor_i64(&mut blk0, 18);
        cbor_uint(&mut blk0, 0, 1_700_000_100);

        // Block 1: `readme.md` file + `sub` directory (pointing across block to blk0:beta_off) + root `/srv`
        let mut blk1 = Vec::new();
        let readme_off = blk1.len();
        cbor_map_len(&mut blk1, 5);
        cbor_i64(&mut blk1, 0);
        cbor_i64(&mut blk1, 1);
        cbor_i64(&mut blk1, 1);
        cbor_text(&mut blk1, "readme.md");
        cbor_i64(&mut blk1, 3);
        cbor_uint(&mut blk1, 0, 512);
        cbor_i64(&mut blk1, 4);
        cbor_uint(&mut blk1, 0, 512);
        cbor_i64(&mut blk1, 18);
        cbor_uint(&mut blk1, 0, 1_700_000_200);

        let sub_off = blk1.len();
        cbor_map_len(&mut blk1, 4);
        cbor_i64(&mut blk1, 0);
        cbor_i64(&mut blk1, 0); // dir
        cbor_i64(&mut blk1, 1);
        cbor_bytes(&mut blk1, b"sub");
        cbor_i64(&mut blk1, 2);
        cbor_i64(&mut blk1, -((sub_off - readme_off) as i64)); // prev -> readme.md
        cbor_i64(&mut blk1, 12);
        cbor_uint(&mut blk1, 0, beta_off as u64); // absolute block 0 + beta_off

        let root_off = blk1.len();
        cbor_map_len(&mut blk1, 4);
        cbor_i64(&mut blk1, 0);
        cbor_i64(&mut blk1, 0); // dir
        cbor_i64(&mut blk1, 1);
        cbor_bytes(&mut blk1, b"/srv");
        cbor_i64(&mut blk1, 12);
        cbor_uint(&mut blk1, 0, (1u64 << 24) | (sub_off as u64)); // absolute block 1 + sub_off
        cbor_i64(&mut blk1, 18);
        cbor_uint(&mut blk1, 0, 1_700_000_300);

        let archive = pack_ncdu_ex1_blocks(&[blk0, blk1], 1, root_off);
        assert_eq!(
            detect_binary_snapshot_format(&archive),
            BinarySnapshotFormat::Ncdu26Export1
        );

        let tree = import_ncdu_binary(&mut Cursor::new(&archive)).expect("import ncdu26_cbor");
        assert_eq!(tree.path, PathBuf::from("/srv"));
        assert!(tree.is_dir);
        // Hardlink inode 42 counted once for dsize: 4096 + 512 = 4608!
        assert_eq!(tree.size_bytes, 4608);
        // Apparent sizes summed across all entries: 8192 + 8192 + 512 = 16896
        assert_eq!(tree.apparent_bytes, 16896);
        assert_eq!(tree.file_count, 3);
        assert_eq!(tree.dir_count, 1);
        assert_eq!(
            tree.modified_at,
            DateTime::<Utc>::from_timestamp(1_700_000_300, 0)
        );
        assert_eq!(tree.children.len(), 2);
        let sub = tree.children.iter().find(|c| c.name == "sub").expect("sub");
        assert_eq!(sub.size_bytes, 4096);
        assert_eq!(sub.apparent_bytes, 16384);
        assert_eq!(sub.children.len(), 2);
        let alpha = sub
            .children
            .iter()
            .find(|c| c.name == "alpha.bin")
            .expect("alpha");
        assert_eq!(
            alpha.modified_at,
            DateTime::<Utc>::from_timestamp(1_700_000_000, 0)
        );
    }

    #[test]
    fn ncdu26_cbor_rejects_truncated_cyclic_and_path_traversal_inputs_without_panic() {
        // 1. Truncated ncduEX1 stream
        let mut trunc = Vec::from(*NCDU_26_EX1_MAGIC);
        trunc.extend_from_slice(&[0x00, 0x00, 0x00, 0x20]);
        assert!(import_ncdu_binary(&mut Cursor::new(&trunc)).is_err());

        // 2. Cyclic prev itemref
        let mut cyc_blk = Vec::new();
        cbor_map_len(&mut cyc_blk, 3);
        cbor_i64(&mut cyc_blk, 0);
        cbor_i64(&mut cyc_blk, 1);
        cbor_i64(&mut cyc_blk, 1);
        cbor_bytes(&mut cyc_blk, b"bad");
        cbor_i64(&mut cyc_blk, 2);
        cbor_uint(&mut cyc_blk, 0, 0); // self-loop to offset 0!
        let root_off = cyc_blk.len();
        cbor_map_len(&mut cyc_blk, 3);
        cbor_i64(&mut cyc_blk, 0);
        cbor_i64(&mut cyc_blk, 0);
        cbor_i64(&mut cyc_blk, 1);
        cbor_bytes(&mut cyc_blk, b"/scan");
        cbor_i64(&mut cyc_blk, 12);
        cbor_uint(&mut cyc_blk, 0, 0);
        let cyc_archive = pack_ncdu_ex1_blocks(&[cyc_blk], 0, root_off);
        assert!(import_ncdu_binary(&mut Cursor::new(&cyc_archive)).is_err());

        // 3. Path traversal child name (`../evil`)
        let mut trav_blk = Vec::new();
        cbor_map_len(&mut trav_blk, 2);
        cbor_i64(&mut trav_blk, 0);
        cbor_i64(&mut trav_blk, 1);
        cbor_i64(&mut trav_blk, 1);
        cbor_bytes(&mut trav_blk, b"../evil");
        let trav_root_off = trav_blk.len();
        cbor_map_len(&mut trav_blk, 3);
        cbor_i64(&mut trav_blk, 0);
        cbor_i64(&mut trav_blk, 0);
        cbor_i64(&mut trav_blk, 1);
        cbor_bytes(&mut trav_blk, b"/scan");
        cbor_i64(&mut trav_blk, 12);
        cbor_uint(&mut trav_blk, 0, 0);
        let trav_archive = pack_ncdu_ex1_blocks(&[trav_blk], 0, trav_root_off);
        assert!(import_ncdu_binary(&mut Cursor::new(&trav_archive)).is_err());

        // 4. Deeply nested CBOR inside ncduEX1 block (> MAX_CBOR_DEPTH)
        let mut deep_blk = vec![0x81; MAX_CBOR_DEPTH + 10];
        deep_blk.push(0x00);
        let deep_archive = pack_ncdu_ex1_blocks(&[deep_blk], 0, 0);
        assert!(import_ncdu_binary(&mut Cursor::new(&deep_archive)).is_err());
    }
}
