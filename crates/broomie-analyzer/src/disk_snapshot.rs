use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::disk_tree::{DiskTreeNode, node_name};
use crate::error::AnalyzerError;

const MAX_NCDU_IMPORT_BYTES: usize = 64 * 1024 * 1024;
const MAX_NCDU_DEPTH: usize = 120;
const MAX_NCDU_NODES: usize = 500_000;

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
