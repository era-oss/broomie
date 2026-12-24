//! Pure-Rust strictly read-only (`O_RDONLY`) SQLite forensic salvage engine.
//!
//! Recovers tables and rows from corrupt or deleted SQLite 3 databases without ever opening the
//! source via `rusqlite` or mutating/checkpointing `-wal` / `-shm` sidecar files:
//! - Parses B-tree interior (`0x05`) and leaf (`0x0D`) table pages (including overflow chains)
//! - Walks freelist trunk/leaf pages and leaf-page freeblocks for deleted rows
//! - Parses companion `-wal` frames and inspects `-shm` metadata strictly `O_RDONLY`
//! - Emits recovered tables/rows to a new `.sqlite` binary database or `.sql` dump on a separate
//!   volume (`SameDrive` hard-blocked, atomic `0o600` no-clobber writes)

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::drives::check_destination;
use crate::io_engine::{MemorySource, ReadAt, SourceFile};
use crate::model::{ConflictPolicy, DestinationCheck, RecoveryError};
use crate::safety::{validate_safe_restore_target, write_atomic_noclobber};

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377F_0682;
const WAL_MAGIC_BE: u32 = 0x377F_0683;
const MAX_SALVAGE_PAGES: u32 = 2_000_000;
const MAX_OVERFLOW_HOPS: usize = 4096;
const MAX_ROWS_PER_TABLE: usize = 500_000;
const OUT_PAGE_SIZE: usize = 4096;
/// Sequential WAL read chunk target (2 MiB, aligned down to a multiple of frame stride).
const WAL_READ_BUF_BYTES: usize = 2 * 1024 * 1024;
/// Strict RAM budget for the latest WAL page overlay map (64 MiB).
const MAX_WAL_LATEST_BYTES: usize = 64 * 1024 * 1024;
/// Strict RAM budget for superseded historical WAL frames (32 MiB).
const MAX_WAL_HISTORY_BYTES: usize = 32 * 1024 * 1024;

/// Output container format for salvaged SQLite records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqliteSalvageOutputFormat {
    /// Emit a valid SQLite 3 binary database file (`.sqlite`).
    Sqlite,
    /// Emit a UTF-8 SQL transaction script (`.sql`).
    Sql,
}

/// Origin of a salvaged SQLite row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SqliteRowSource {
    /// Row read from a live table B-tree leaf page.
    LiveBtree,
    /// Row read from a companion `-wal` frame (uncheckpointed or historical).
    WalFrame,
    /// Deleted row salvaged from a freelist trunk/leaf page.
    Freelist,
    /// Deleted row carved from an unallocated freeblock inside a leaf page.
    UnallocatedFreeblock,
    /// Row salvaged from an orphaned/unreferenced B-tree leaf page (corrupt interior/schema).
    OrphanPage,
}

/// Decoded SQLite column value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqliteValue {
    Null,
    Integer(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl fmt::Display for SqliteValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Integer(i) => write!(f, "{i}"),
            Self::Float(v) => write!(f, "{v}"),
            Self::Text(s) => f.write_str(s),
            Self::Blob(b) => write!(f, "BLOB({} B)", b.len()),
        }
    }
}

/// A single salvaged row from a SQLite table or orphan page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SalvagedSqliteRow {
    /// SQLite rowid.
    pub rowid: i64,
    /// Decoded column values.
    pub values: Vec<SqliteValue>,
    /// Where the row was recovered from.
    pub source: SqliteRowSource,
    /// 1-based page number where this row resided.
    pub page_number: u32,
}

/// A salvaged SQLite table with schema and recovered rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SalvagedSqliteTable {
    /// Table name.
    pub name: String,
    /// Original `CREATE TABLE` DDL if recovered from `sqlite_schema`.
    pub create_sql: Option<String>,
    /// Original root page number (0 for synthetic orphan tables).
    pub root_page: u32,
    /// Recovered rows.
    pub rows: Vec<SalvagedSqliteRow>,
}

/// High-level summary of a SQLite forensic salvage run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqliteSalvageReport {
    /// Inspected source path (or virtual label).
    pub source_path: PathBuf,
    /// Destination path written (if emitted to disk).
    pub output_path: Option<PathBuf>,
    /// Output format used.
    pub output_format: Option<SqliteSalvageOutputFormat>,
    /// Detected or probed database page size.
    pub page_size: u32,
    /// Total database pages inspected.
    pub total_pages: u32,
    /// `true` if the primary 100-byte SQLite header was valid.
    pub header_valid: bool,
    /// Number of companion `-wal` frames parsed strictly read-only.
    pub wal_frames_parsed: usize,
    /// Optional `-shm` WAL-index `mxFrame` value observed read-only.
    pub shm_mx_frame: Option<u32>,
    /// Number of freelist pages inspected.
    pub freelist_pages_scanned: usize,
    /// Number of rows recovered from live B-tree pages.
    pub live_rows: usize,
    /// Number of rows recovered from `-wal` frames.
    pub wal_rows: usize,
    /// Number of deleted rows recovered from freelist pages or freeblocks.
    pub freelist_rows: usize,
    /// Number of rows recovered from orphaned B-tree leaf pages.
    pub orphan_rows: usize,
    /// Recovered tables (each with schema + rows).
    pub tables: Vec<SalvagedSqliteTable>,
    /// Non-fatal warnings encountered during salvage.
    pub warnings: Vec<String>,
}

/// Compact read-only preview summary returned for `preview.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlitePreviewSummary {
    pub page_size: u32,
    pub page_count: u32,
    pub encoding: &'static str,
    pub tables: Vec<(String, Option<String>, Vec<String>)>,
}

/// Options for [`salvage_sqlite_to_path`].
#[derive(Debug, Clone)]
pub struct SqliteSalvageOptions {
    /// Output format (`Sqlite` or `Sql`; auto-inferred from output path extension when `None`).
    pub format: Option<SqliteSalvageOutputFormat>,
    /// Conflict policy when output file already exists.
    pub conflict_policy: ConflictPolicy,
    /// Allow writing when destination drive provenance is `Unknown`.
    pub allow_unknown_destination: bool,
    /// Preview only without writing output file.
    pub dry_run: bool,
    /// Additional forbidden destination prefixes.
    pub forbidden_prefixes: Vec<PathBuf>,
}

impl Default for SqliteSalvageOptions {
    fn default() -> Self {
        Self {
            format: None,
            conflict_policy: ConflictPolicy::Rename,
            allow_unknown_destination: false,
            dry_run: false,
            forbidden_prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl TextEncoding {
    const fn label(self) -> &'static str {
        match self {
            Self::Utf8 => "UTF-8",
            Self::Utf16Le => "UTF-16le",
            Self::Utf16Be => "UTF-16be",
        }
    }
}

struct ParsedHeader {
    page_size: u32,
    page_count: u32,
    freelist_trunk: u32,
    encoding: TextEncoding,
    header_valid: bool,
}

/// Salvages a SQLite database at `source_path` (plus any companion `-wal` / `-shm` sidecars)
/// strictly read-only (`O_RDONLY`) and emits a clean `.sqlite` or `.sql` file to `out_path` on a
/// separate physical volume (`SameDrive` hard-blocked).
pub fn salvage_sqlite_to_path(
    source_path: &Path,
    out_path: &Path,
    options: &SqliteSalvageOptions,
) -> Result<SqliteSalvageReport, RecoveryError> {
    let out_parent = out_path.parent().unwrap_or_else(|| Path::new("."));
    validate_safe_restore_target(out_path, &options.forbidden_prefixes)?;

    match check_destination(source_path, out_parent) {
        DestinationCheck::Separate => {}
        DestinationCheck::SameDrive { reason } => {
            return Err(RecoveryError::SameDriveDestination {
                source_path: source_path.to_path_buf(),
                dest: out_path.to_path_buf(),
                reason,
            });
        }
        DestinationCheck::Unknown { reason } => {
            if !options.allow_unknown_destination {
                return Err(RecoveryError::UnknownDestination {
                    source_path: source_path.to_path_buf(),
                    dest: out_path.to_path_buf(),
                    reason,
                });
            }
        }
    }

    let db_reader = SourceFile::open_raw(source_path)?;

    // Discover companion `-wal` and `-shm` strictly read-only (NEVER checkpoint!).
    let mut wal_os = source_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    let wal_reader = if wal_path.is_file() {
        SourceFile::open_raw(&wal_path).ok()
    } else {
        None
    };

    let mut shm_os = source_path.as_os_str().to_os_string();
    shm_os.push("-shm");
    let shm_path = PathBuf::from(shm_os);
    let shm_mx_frame = if shm_path.is_file() {
        read_shm_mx_frame_readonly(&shm_path)
    } else {
        None
    };

    let mut report = salvage_sqlite_readers(
        &db_reader,
        wal_reader.as_ref().map(|r| r as &dyn ReadAt),
        source_path,
    )?;
    report.shm_mx_frame = shm_mx_frame;

    let fmt = options.format.unwrap_or_else(|| {
        if out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("sql"))
        {
            SqliteSalvageOutputFormat::Sql
        } else {
            SqliteSalvageOutputFormat::Sqlite
        }
    });
    report.output_format = Some(fmt);

    if options.dry_run {
        report.output_path = Some(out_path.to_path_buf());
        return Ok(report);
    }

    let bytes = match fmt {
        SqliteSalvageOutputFormat::Sql => render_salvage_sql(&report).into_bytes(),
        SqliteSalvageOutputFormat::Sqlite => build_salvaged_sqlite_bytes(&report)?,
    };

    if matches!(options.conflict_policy, ConflictPolicy::Skip)
        && std::fs::symlink_metadata(out_path).is_ok()
    {
        report.output_path = Some(out_path.to_path_buf());
        return Ok(report);
    }
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("salvaged.sqlite");
    let written = write_atomic_noclobber(out_parent, file_name, |f| {
        use std::io::Write;
        f.write_all(&bytes)?;
        Ok(())
    })?;
    report.output_path = Some(written);
    Ok(report)
}

/// Pure-Rust read-only forensic salvage over arbitrary [`ReadAt`] handles (main DB + optional WAL).
pub fn salvage_sqlite_readers(
    db_reader: &dyn ReadAt,
    wal_reader: Option<&dyn ReadAt>,
    source_label: &Path,
) -> Result<SqliteSalvageReport, RecoveryError> {
    let db_len = db_reader.len()?;
    if db_len < 512 {
        return Err(RecoveryError::InvalidFormat(
            "source is too small to contain SQLite pages".to_string(),
        ));
    }

    let mut warnings = Vec::new();
    let header = parse_or_probe_header(db_reader, db_len, &mut warnings)?;
    let page_size = header.page_size;
    let total_pages = header.page_count.min(MAX_SALVAGE_PAGES);

    // Parse companion `-wal` frames strictly read-only.
    let mut wal_latest: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut wal_history: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut wal_frames_parsed = 0usize;
    if let Some(wal) = wal_reader {
        parse_wal_frames(
            wal,
            page_size,
            &mut wal_latest,
            &mut wal_history,
            &mut wal_frames_parsed,
            &mut warnings,
        );
    }

    let effective_pages = total_pages.max(
        wal_latest
            .keys()
            .copied()
            .max()
            .unwrap_or(0)
            .min(MAX_SALVAGE_PAGES),
    );

    let ctx = PageStore {
        db: db_reader,
        wal_latest: &wal_latest,
        page_size: page_size as usize,
        total_pages: effective_pages,
        encoding: header.encoding,
    };

    // 1. Parse `sqlite_schema` (root page 1) to discover declared tables and root pages.
    let mut schema_tables: Vec<(String, u32, Option<String>)> = Vec::new();
    let mut visited_pages: HashSet<u32> = HashSet::new();
    let mut schema_rows = Vec::new();
    collect_table_btree_rows(&ctx, 1, &mut visited_pages, &mut schema_rows, 10_000);
    for row in &schema_rows {
        if row.values.len() >= 5
            && let SqliteValue::Text(ref typ) = row.values[0]
            && typ == "table"
            && let SqliteValue::Text(ref name) = row.values[1]
            && let SqliteValue::Integer(root_i) = row.values[3]
            && let Ok(root_p) = u32::try_from(root_i)
            && root_p >= 2
        {
            let sql = match &row.values[4] {
                SqliteValue::Text(s) => Some(s.clone()),
                _ => None,
            };
            schema_tables.push((name.clone(), root_p, sql));
        }
    }

    let mut tables: Vec<SalvagedSqliteTable> = Vec::new();
    let mut live_rows = 0usize;
    let mut wal_rows = 0usize;
    let mut freelist_rows = 0usize;
    let mut orphan_rows = 0usize;
    let mut seen_row_keys: HashSet<(u32, i64, usize)> = HashSet::new();

    // 2. Traverse each declared table's B-tree + scan leaf freeblocks for deleted rows.
    for (name, root_page, create_sql) in &schema_tables {
        let mut table_pages = HashSet::new();
        let mut rows = Vec::new();
        collect_table_btree_rows(
            &ctx,
            *root_page,
            &mut table_pages,
            &mut rows,
            MAX_ROWS_PER_TABLE,
        );
        for &pg in &table_pages {
            visited_pages.insert(pg);
            if let Some(page_bytes) = ctx.read_page(pg) {
                let hdr_off = if pg == 1 { 100 } else { 0 };
                let fb_rows = salvage_leaf_freeblocks(&ctx, pg, &page_bytes, hdr_off);
                for r in fb_rows {
                    freelist_rows += 1;
                    rows.push(r);
                }
            }
        }
        for r in &rows {
            seen_row_keys.insert((r.page_number, r.rowid, r.values.len()));
            match r.source {
                SqliteRowSource::LiveBtree => live_rows += 1,
                SqliteRowSource::WalFrame => wal_rows += 1,
                SqliteRowSource::Freelist | SqliteRowSource::UnallocatedFreeblock => {}
                SqliteRowSource::OrphanPage => orphan_rows += 1,
            }
        }
        tables.push(SalvagedSqliteTable {
            name: name.clone(),
            create_sql: create_sql.clone(),
            root_page: *root_page,
            rows,
        });
    }

    // 3. Walk freelist trunk/leaf chain for deleted pages containing salvageable table rows.
    let freelist_pages = collect_freelist_pages(&ctx, header.freelist_trunk);
    let freelist_pages_scanned = freelist_pages.len();
    let mut freelist_salvaged: Vec<SalvagedSqliteRow> = Vec::new();
    for pg in &freelist_pages {
        visited_pages.insert(*pg);
        if let Some(bytes) = ctx.read_page(*pg) {
            let mut parsed = parse_leaf_table_page(&ctx, *pg, &bytes, 0, SqliteRowSource::Freelist);
            if parsed.is_empty() {
                parsed = carve_unstructured_records_from_page(
                    &ctx,
                    *pg,
                    &bytes,
                    SqliteRowSource::Freelist,
                );
            }
            for r in parsed {
                freelist_rows += 1;
                freelist_salvaged.push(r);
            }
        }
    }

    // 4. Inspect historical (superseded) WAL frames for previously overwritten/deleted rows.
    let mut wal_hist_rows: Vec<SalvagedSqliteRow> = Vec::new();
    for (pg, bytes) in &wal_history {
        let hdr_off = if *pg == 1 { 100 } else { 0 };
        for r in parse_leaf_table_page(&ctx, *pg, bytes, hdr_off, SqliteRowSource::WalFrame) {
            if seen_row_keys.insert((*pg, r.rowid, r.values.len())) {
                wal_rows += 1;
                wal_hist_rows.push(r);
            }
        }
    }

    // 5. Scan remaining unvisited pages for orphaned B-tree leaf table pages (corrupt interior/schema).
    let mut orphan_by_arity: BTreeMap<usize, Vec<SalvagedSqliteRow>> = BTreeMap::new();
    for pg in 2..=effective_pages {
        if visited_pages.contains(&pg) {
            continue;
        }
        let Some(bytes) = ctx.read_page(pg) else {
            continue;
        };
        if bytes.first().copied() == Some(0x0D) {
            let src = if wal_latest.contains_key(&pg) {
                SqliteRowSource::WalFrame
            } else {
                SqliteRowSource::OrphanPage
            };
            let rows = parse_leaf_table_page(&ctx, pg, &bytes, 0, src);
            for r in rows {
                if !r.values.is_empty() {
                    if src == SqliteRowSource::WalFrame {
                        wal_rows += 1;
                    } else {
                        orphan_rows += 1;
                    }
                    orphan_by_arity.entry(r.values.len()).or_default().push(r);
                }
            }
        }
    }

    if !freelist_salvaged.is_empty() {
        tables.push(SalvagedSqliteTable {
            name: "salvaged_freelist".to_string(),
            create_sql: None,
            root_page: 0,
            rows: freelist_salvaged,
        });
    }
    if !wal_hist_rows.is_empty() {
        tables.push(SalvagedSqliteTable {
            name: "salvaged_wal_history".to_string(),
            create_sql: None,
            root_page: 0,
            rows: wal_hist_rows,
        });
    }
    for (arity, rows) in orphan_by_arity {
        tables.push(SalvagedSqliteTable {
            name: format!("salvaged_orphan_{arity}cols"),
            create_sql: None,
            root_page: 0,
            rows,
        });
    }

    Ok(SqliteSalvageReport {
        source_path: source_label.to_path_buf(),
        output_path: None,
        output_format: None,
        page_size,
        total_pages: effective_pages,
        header_valid: header.header_valid,
        wal_frames_parsed,
        shm_mx_frame: None,
        freelist_pages_scanned,
        live_rows,
        wal_rows,
        freelist_rows,
        orphan_rows,
        tables,
        warnings,
    })
}

/// Fast bounded read-only SQLite preview helper used by `preview.rs` (zero `rusqlite`, zero writes).
pub fn preview_sqlite_reader(
    reader: &dyn ReadAt,
    max_tables: usize,
    max_rows_per_table: usize,
) -> Option<SqlitePreviewSummary> {
    let len = reader.len().ok()?;
    if len < 512 {
        return None;
    }
    let mut hdr = [0u8; 100];
    if reader.read_exact_or_eof(0, &mut hdr).ok()? < 100 || &hdr[..16] != SQLITE_HEADER_MAGIC {
        return None;
    }
    let raw_ps = u16::from_be_bytes([hdr[16], hdr[17]]);
    let page_size = if raw_ps == 1 {
        65536u32
    } else {
        u32::from(raw_ps)
    };
    if page_size < 512 || !page_size.is_power_of_two() || page_size > 65536 {
        return None;
    }
    let declared_pages = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
    let computed_pages = u32::try_from(len / u64::from(page_size))
        .unwrap_or(1)
        .max(1);
    let page_count = if declared_pages > 0 {
        declared_pages.min(computed_pages)
    } else {
        computed_pages
    };
    let encoding = match u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]) {
        2 => TextEncoding::Utf16Le,
        3 => TextEncoding::Utf16Be,
        _ => TextEncoding::Utf8,
    };

    let empty_wal = HashMap::new();
    let ctx = PageStore {
        db: reader,
        wal_latest: &empty_wal,
        page_size: page_size as usize,
        total_pages: page_count.min(4096),
        encoding,
    };

    let mut visited = HashSet::new();
    let mut schema_rows = Vec::new();
    collect_table_btree_rows(&ctx, 1, &mut visited, &mut schema_rows, 256);
    if schema_rows.is_empty() {
        return None;
    }

    let mut out_tables = Vec::new();
    for row in schema_rows {
        if out_tables.len() >= max_tables {
            break;
        }
        if row.values.len() >= 5
            && let SqliteValue::Text(ref typ) = row.values[0]
            && typ == "table"
            && let SqliteValue::Text(ref name) = row.values[1]
            && let SqliteValue::Integer(root_i) = row.values[3]
            && let Ok(root_p) = u32::try_from(root_i)
            && root_p >= 2
        {
            let sql = match &row.values[4] {
                SqliteValue::Text(s) => Some(s.clone()),
                _ => None,
            };
            let mut t_vis = HashSet::new();
            let mut t_rows = Vec::new();
            collect_table_btree_rows(&ctx, root_p, &mut t_vis, &mut t_rows, max_rows_per_table);
            let sample_lines = t_rows
                .into_iter()
                .take(max_rows_per_table)
                .map(|r| {
                    let cols: Vec<String> = r.values.iter().map(ToString::to_string).collect();
                    format!("rowid={}: {}", r.rowid, cols.join(" | "))
                })
                .collect();
            out_tables.push((name.clone(), sql, sample_lines));
        }
    }

    if out_tables.is_empty() {
        return None;
    }
    Some(SqlitePreviewSummary {
        page_size,
        page_count,
        encoding: encoding.label(),
        tables: out_tables,
    })
}

/// Convenience wrapper for previewing an in-memory SQLite byte slice.
pub fn preview_sqlite_bytes(
    bytes: &[u8],
    max_tables: usize,
    max_rows_per_table: usize,
) -> Option<SqlitePreviewSummary> {
    let mem = MemorySource::new(bytes.to_vec());
    preview_sqlite_reader(&mem, max_tables, max_rows_per_table)
}

// ===========================================================================
// Internal SQLite Page Store & B-Tree Parser
// ===========================================================================

struct PageStore<'a> {
    db: &'a dyn ReadAt,
    wal_latest: &'a HashMap<u32, Vec<u8>>,
    page_size: usize,
    total_pages: u32,
    encoding: TextEncoding,
}

impl PageStore<'_> {
    fn read_page(&self, page_no: u32) -> Option<Cow<'_, [u8]>> {
        if page_no == 0 || page_no > self.total_pages {
            return None;
        }
        if let Some(wal_page) = self.wal_latest.get(&page_no) {
            return Some(Cow::Borrowed(wal_page.as_slice()));
        }
        let off = u64::from(page_no - 1).checked_mul(self.page_size as u64)?;
        let mut buf = vec![0u8; self.page_size];
        let got = self.db.read_exact_or_eof(off, &mut buf).ok()?;
        if got == 0 {
            return None;
        }
        Some(Cow::Owned(buf))
    }

    fn is_wal_page(&self, page_no: u32) -> bool {
        self.wal_latest.contains_key(&page_no)
    }
}

fn parse_or_probe_header(
    reader: &dyn ReadAt,
    db_len: u64,
    warnings: &mut Vec<String>,
) -> Result<ParsedHeader, RecoveryError> {
    let mut hdr = [0u8; 100];
    let n = reader.read_exact_or_eof(0, &mut hdr)?;
    if n >= 100 && &hdr[..16] == SQLITE_HEADER_MAGIC {
        let raw_ps = u16::from_be_bytes([hdr[16], hdr[17]]);
        let page_size = if raw_ps == 1 {
            65536u32
        } else {
            u32::from(raw_ps)
        };
        if page_size >= 512 && page_size.is_power_of_two() && page_size <= 65536 {
            let declared_pages = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
            let freelist_trunk = u32::from_be_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]);
            let enc = match u32::from_be_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]) {
                2 => TextEncoding::Utf16Le,
                3 => TextEncoding::Utf16Be,
                _ => TextEncoding::Utf8,
            };
            let file_pages = u32::try_from(db_len.div_ceil(u64::from(page_size))).unwrap_or(1);
            let page_count = if declared_pages > 0 {
                declared_pages.max(file_pages)
            } else {
                file_pages
            };
            return Ok(ParsedHeader {
                page_size,
                page_count: page_count.max(1),
                freelist_trunk,
                encoding: enc,
                header_valid: true,
            });
        }
    }

    // Header damaged/zeroed: probe standard page sizes for valid B-tree leaf pages (0x0D).
    warnings.push(
        "SQLite primary header is missing or corrupted; probing page size heuristically."
            .to_string(),
    );
    let mut best_ps = 4096u32;
    let mut best_hits = 0usize;
    for &ps in &[4096u32, 1024, 8192, 16384, 512, 32768, 65536] {
        let max_p = (db_len / u64::from(ps)).min(64) as usize;
        let mut hits = 0usize;
        let mut b = [0u8; 8];
        for p in 1..max_p {
            let off = (p as u64) * u64::from(ps);
            if reader.read_exact_or_eof(off, &mut b).unwrap_or(0) == 8 && b[0] == 0x0D {
                let cells = u16::from_be_bytes([b[3], b[4]]);
                let cstart = u16::from_be_bytes([b[5], b[6]]);
                if cells > 0 && u32::from(cstart) <= ps {
                    hits += 1;
                }
            }
        }
        if hits > best_hits {
            best_hits = hits;
            best_ps = ps;
        }
    }
    let page_count = u32::try_from(db_len.div_ceil(u64::from(best_ps))).unwrap_or(1);
    Ok(ParsedHeader {
        page_size: best_ps,
        page_count: page_count.max(1),
        freelist_trunk: 0,
        encoding: TextEncoding::Utf8,
        header_valid: false,
    })
}

fn parse_wal_frames(
    wal: &dyn ReadAt,
    expected_page_size: u32,
    latest: &mut HashMap<u32, Vec<u8>>,
    history: &mut Vec<(u32, Vec<u8>)>,
    frames_parsed: &mut usize,
    warnings: &mut Vec<String>,
) {
    let Ok(wal_len) = wal.len() else {
        return;
    };
    if wal_len < 32 {
        return;
    }
    let mut hdr = [0u8; 32];
    if wal.read_exact_or_eof(0, &mut hdr).unwrap_or(0) < 32 {
        return;
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != WAL_MAGIC_LE && magic != WAL_MAGIC_BE {
        warnings.push("Companion -wal file has unrecognized magic; ignored.".to_string());
        return;
    }
    let wal_ps = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if wal_ps != expected_page_size || !(512..=65536).contains(&wal_ps) {
        warnings.push(format!(
            "Companion -wal page size ({wal_ps}) does not match DB page size ({expected_page_size})."
        ));
        return;
    }
    let salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);

    let frame_stride = 24usize.saturating_add(wal_ps as usize);
    let page_len = wal_ps as usize;
    let frames_per_chunk = (WAL_READ_BUF_BYTES / frame_stride).max(1);
    let chunk_cap = frames_per_chunk.saturating_mul(frame_stride);
    let mut read_buf = vec![0u8; chunk_cap];
    let mut latest_bytes = 0usize;
    let mut history_bytes = 0usize;
    let mut latest_capped_warned = false;
    let mut history_capped_warned = false;

    let mut pos = 32u64;
    let mut count = 0usize;
    let mut stop = false;
    while !stop && pos.saturating_add(frame_stride as u64) <= wal_len && count < 200_000 {
        let remaining_frames = 200_000usize.saturating_sub(count);
        let available_frames =
            usize::try_from((wal_len - pos) / frame_stride as u64).unwrap_or(frames_per_chunk);
        let batch_frames = available_frames.min(frames_per_chunk).min(remaining_frames);
        if batch_frames == 0 {
            break;
        }
        let to_read = batch_frames.saturating_mul(frame_stride);
        let got = wal
            .read_exact_or_eof(pos, &mut read_buf[..to_read])
            .unwrap_or(0);
        let full_frames = got / frame_stride;
        if full_frames == 0 {
            break;
        }

        for f_idx in 0..full_frames {
            let f_off = f_idx * frame_stride;
            let fhdr = &read_buf[f_off..f_off + 24];
            let pgno = u32::from_be_bytes([fhdr[0], fhdr[1], fhdr[2], fhdr[3]]);
            let fs1 = u32::from_be_bytes([fhdr[8], fhdr[9], fhdr[10], fhdr[11]]);
            let fs2 = u32::from_be_bytes([fhdr[12], fhdr[13], fhdr[14], fhdr[15]]);
            if pgno == 0 || fs1 != salt1 || fs2 != salt2 {
                stop = true;
                break;
            }
            let page_slice = &read_buf[f_off + 24..f_off + frame_stride];
            if let Some(existing) = latest.get_mut(&pgno) {
                if history_bytes.saturating_add(page_len) <= MAX_WAL_HISTORY_BYTES {
                    let prev = std::mem::replace(existing, page_slice.to_vec());
                    history_bytes = history_bytes.saturating_add(prev.len());
                    history.push((pgno, prev));
                } else {
                    existing.copy_from_slice(page_slice);
                    if !history_capped_warned {
                        history_capped_warned = true;
                        warnings.push(
                            "Companion -wal history exceeded 32 MiB budget; older superseded frames omitted."
                                .to_string(),
                        );
                    }
                }
            } else if latest_bytes.saturating_add(page_len) <= MAX_WAL_LATEST_BYTES {
                latest.insert(pgno, page_slice.to_vec());
                latest_bytes = latest_bytes.saturating_add(page_len);
            } else if !latest_capped_warned {
                latest_capped_warned = true;
                warnings.push(
                    "Companion -wal latest overlay exceeded 64 MiB budget; remaining new pages skipped."
                        .to_string(),
                );
            }
            count += 1;
        }
        pos = pos.saturating_add((full_frames * frame_stride) as u64);
    }
    *frames_parsed = count;
}

fn read_shm_mx_frame_readonly(shm_path: &Path) -> Option<u32> {
    let sf = SourceFile::open_raw(shm_path).ok()?;
    let mut hdr = [0u8; 48];
    if sf.read_exact_or_eof(0, &mut hdr).ok()? < 24 {
        return None;
    }
    // WAL-index header: `mxFrame` sits at offset 16 (host-endian u32 in SQLite WAL-index).
    Some(u32::from_ne_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]))
}

fn collect_freelist_pages(ctx: &PageStore<'_>, first_trunk: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut seen_trunks = HashSet::new();
    let mut trunk = first_trunk;
    while trunk >= 2 && trunk <= ctx.total_pages && seen_trunks.insert(trunk) && out.len() < 100_000
    {
        let Some(page) = ctx.read_page(trunk) else {
            break;
        };
        if page.len() < 8 {
            break;
        }
        let next_trunk = u32::from_be_bytes([page[0], page[1], page[2], page[3]]);
        let leaf_cnt = u32::from_be_bytes([page[4], page[5], page[6], page[7]]) as usize;
        let max_leaves = (page.len() - 8) / 4;
        for i in 0..leaf_cnt.min(max_leaves) {
            let off = 8 + i * 4;
            let leaf_pg =
                u32::from_be_bytes([page[off], page[off + 1], page[off + 2], page[off + 3]]);
            if leaf_pg >= 2 && leaf_pg <= ctx.total_pages {
                out.push(leaf_pg);
            }
        }
        trunk = next_trunk;
    }
    out
}

fn collect_table_btree_rows(
    ctx: &PageStore<'_>,
    root_page: u32,
    visited: &mut HashSet<u32>,
    out_rows: &mut Vec<SalvagedSqliteRow>,
    max_rows: usize,
) {
    let mut stack = vec![root_page];
    while let Some(pg) = stack.pop() {
        if out_rows.len() >= max_rows || !visited.insert(pg) {
            continue;
        }
        let Some(page) = ctx.read_page(pg) else {
            continue;
        };
        let hdr_off = if pg == 1 { 100 } else { 0 };
        if hdr_off + 8 > page.len() {
            continue;
        }
        let ptype = page[hdr_off];
        match ptype {
            0x0D => {
                let src = if ctx.is_wal_page(pg) {
                    SqliteRowSource::WalFrame
                } else {
                    SqliteRowSource::LiveBtree
                };
                let rows = parse_leaf_table_page(ctx, pg, &page, hdr_off, src);
                for r in rows {
                    if out_rows.len() >= max_rows {
                        break;
                    }
                    out_rows.push(r);
                }
            }
            0x05 => {
                if hdr_off + 12 > page.len() {
                    continue;
                }
                let cell_count =
                    usize::from(u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]));
                let rightmost = u32::from_be_bytes([
                    page[hdr_off + 8],
                    page[hdr_off + 9],
                    page[hdr_off + 10],
                    page[hdr_off + 11],
                ]);
                let ptr_base = hdr_off + 12;
                let mut children = Vec::with_capacity(cell_count + 1);
                for i in 0..cell_count {
                    let po = ptr_base + i * 2;
                    if po + 2 > page.len() {
                        break;
                    }
                    let cell_off = usize::from(u16::from_be_bytes([page[po], page[po + 1]]));
                    if cell_off + 4 <= page.len() {
                        let left_child = u32::from_be_bytes([
                            page[cell_off],
                            page[cell_off + 1],
                            page[cell_off + 2],
                            page[cell_off + 3],
                        ]);
                        if left_child >= 2 {
                            children.push(left_child);
                        }
                    }
                }
                if rightmost >= 2 {
                    children.push(rightmost);
                }
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
            _ => {}
        }
    }
}

fn parse_leaf_table_page(
    ctx: &PageStore<'_>,
    page_no: u32,
    page: &[u8],
    hdr_off: usize,
    source: SqliteRowSource,
) -> Vec<SalvagedSqliteRow> {
    let mut rows = Vec::new();
    if hdr_off + 8 > page.len() || page[hdr_off] != 0x0D {
        return rows;
    }
    let cell_count = usize::from(u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]));
    let ptr_base = hdr_off + 8;
    for i in 0..cell_count {
        let po = ptr_base + i * 2;
        if po + 2 > page.len() {
            break;
        }
        let cell_off = usize::from(u16::from_be_bytes([page[po], page[po + 1]]));
        if cell_off < hdr_off + 8 || cell_off >= page.len() {
            continue;
        }
        if let Some(row) = decode_leaf_table_cell(ctx, page_no, page, cell_off, source) {
            rows.push(row);
        }
    }
    rows
}

fn salvage_leaf_freeblocks(
    ctx: &PageStore<'_>,
    page_no: u32,
    page: &[u8],
    hdr_off: usize,
) -> Vec<SalvagedSqliteRow> {
    let mut rows = Vec::new();
    if hdr_off + 8 > page.len() || page[hdr_off] != 0x0D {
        return rows;
    }
    let mut fb = usize::from(u16::from_be_bytes([page[hdr_off + 1], page[hdr_off + 2]]));
    let mut visited = HashSet::new();
    while fb >= hdr_off + 8 && fb + 4 <= page.len() && visited.insert(fb) {
        let next_fb = usize::from(u16::from_be_bytes([page[fb], page[fb + 1]]));
        let fb_size = usize::from(u16::from_be_bytes([page[fb + 2], page[fb + 3]]));
        if fb_size >= 6 && fb + fb_size <= page.len() {
            // SQLite overwrites only the first 4 bytes of a deleted cell with (next_fb, fb_size).
            // Try decoding a record header starting after byte 4 (or scanning within the freeblock).
            let slice = &page[fb + 4..fb + fb_size];
            if let Some(values) = try_decode_deleted_record_in_slice(slice, ctx.encoding) {
                rows.push(SalvagedSqliteRow {
                    rowid: 0,
                    values,
                    source: SqliteRowSource::UnallocatedFreeblock,
                    page_number: page_no,
                });
            }
        }
        if next_fb <= fb {
            break;
        }
        fb = next_fb;
    }
    rows
}

fn carve_unstructured_records_from_page(
    ctx: &PageStore<'_>,
    page_no: u32,
    page: &[u8],
    source: SqliteRowSource,
) -> Vec<SalvagedSqliteRow> {
    let mut rows = Vec::new();
    // If a freelist page previously held a leaf table B-tree, SQLite overwrote bytes 0..4
    // (or left cell content intact near the bottom of the page). Scan valid cell layouts.
    let mut pos = 8usize;
    while pos + 4 < page.len() && rows.len() < 128 {
        if let Some((payload_len, n1)) = decode_varint(&page[pos..])
            && payload_len >= 3
            && payload_len <= page.len() as u64
            && let Some((rowid_u, n2)) = decode_varint(&page[pos + n1..])
        {
            let rec_start = pos + n1 + n2;
            let rec_len = payload_len as usize;
            if rec_start + rec_len <= page.len()
                && let Some(values) =
                    decode_record(&page[rec_start..rec_start + rec_len], ctx.encoding)
                && !values.is_empty()
                && values.iter().any(|v| !matches!(v, SqliteValue::Null))
            {
                rows.push(SalvagedSqliteRow {
                    rowid: rowid_u as i64,
                    values,
                    source,
                    page_number: page_no,
                });
                pos = rec_start + rec_len;
                continue;
            }
        }
        pos += 1;
    }
    rows
}

fn try_decode_deleted_record_in_slice(
    slice: &[u8],
    encoding: TextEncoding,
) -> Option<Vec<SqliteValue>> {
    for start in 0..slice.len().min(8) {
        if let Some(vals) = decode_record(&slice[start..], encoding)
            && !vals.is_empty()
            && vals
                .iter()
                .any(|v| matches!(v, SqliteValue::Text(s) if !s.is_empty()))
        {
            return Some(vals);
        }
    }
    None
}

fn decode_leaf_table_cell(
    ctx: &PageStore<'_>,
    page_no: u32,
    page: &[u8],
    cell_off: usize,
    source: SqliteRowSource,
) -> Option<SalvagedSqliteRow> {
    let (payload_len_u64, n1) = decode_varint(&page[cell_off..])?;
    let (rowid_u64, n2) = decode_varint(&page[cell_off + n1..])?;
    let payload_len = usize::try_from(payload_len_u64).ok()?;
    if payload_len == 0 || payload_len > 32 * 1024 * 1024 {
        return None;
    }
    let payload_start = cell_off + n1 + n2;
    let usable = ctx.page_size;
    let max_local = usable.saturating_sub(35);
    let min_local = ((usable.saturating_sub(12)) * 32 / 255).saturating_sub(23);

    let payload = if payload_len <= max_local {
        let end = payload_start.checked_add(payload_len)?;
        if end > page.len() {
            return None;
        }
        page[payload_start..end].to_vec()
    } else {
        let k = min_local + ((payload_len - min_local) % usable.saturating_sub(4));
        let local = if k <= max_local { k } else { min_local };
        let ovf_ptr_off = payload_start.checked_add(local)?;
        if ovf_ptr_off + 4 > page.len() {
            return None;
        }
        let mut buf = Vec::with_capacity(payload_len.min(64 * 1024));
        buf.extend_from_slice(&page[payload_start..ovf_ptr_off]);
        let mut next_pg = u32::from_be_bytes([
            page[ovf_ptr_off],
            page[ovf_ptr_off + 1],
            page[ovf_ptr_off + 2],
            page[ovf_ptr_off + 3],
        ]);
        let mut hops = 0usize;
        let mut seen = HashSet::new();
        while buf.len() < payload_len
            && next_pg >= 2
            && hops < MAX_OVERFLOW_HOPS
            && seen.insert(next_pg)
        {
            hops += 1;
            let ovf_page = ctx.read_page(next_pg)?;
            if ovf_page.len() <= 4 {
                break;
            }
            let take = (payload_len - buf.len()).min(ovf_page.len() - 4);
            buf.extend_from_slice(&ovf_page[4..4 + take]);
            next_pg = u32::from_be_bytes([ovf_page[0], ovf_page[1], ovf_page[2], ovf_page[3]]);
        }
        buf
    };

    let values = decode_record(&payload, ctx.encoding)?;
    Some(SalvagedSqliteRow {
        rowid: rowid_u64 as i64,
        values,
        source,
        page_number: page_no,
    })
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &b) in buf.iter().take(9).enumerate() {
        if i == 8 {
            v = (v << 8) | u64::from(b);
            return Some((v, 9));
        }
        v = (v << 7) | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 9];
    if v & (0xFF00_0000_0000_0000) != 0 {
        tmp[8] = (v & 0xFF) as u8;
        v >>= 8;
        for i in (0..8).rev() {
            tmp[i] = ((v & 0x7F) as u8) | 0x80;
            v >>= 7;
        }
        out.extend_from_slice(&tmp);
        return;
    }
    let mut n = 0usize;
    loop {
        tmp[n] = (v & 0x7F) as u8;
        v >>= 7;
        n += 1;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        let mut b = tmp[i];
        if i > 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

fn decode_record(payload: &[u8], encoding: TextEncoding) -> Option<Vec<SqliteValue>> {
    let (hdr_len_u64, mut hdr_pos) = decode_varint(payload)?;
    let hdr_len = usize::try_from(hdr_len_u64).ok()?;
    if hdr_len < hdr_pos || hdr_len > payload.len() {
        return None;
    }
    let mut serials = Vec::new();
    while hdr_pos < hdr_len {
        let (st, n) = decode_varint(&payload[hdr_pos..hdr_len])?;
        hdr_pos += n;
        serials.push(st);
        if serials.len() > 2048 {
            return None;
        }
    }
    if hdr_pos != hdr_len {
        return None;
    }

    let mut body_pos = hdr_len;
    let mut values = Vec::with_capacity(serials.len());
    for st in serials {
        let val = match st {
            0 => SqliteValue::Null,
            1 => {
                let b = *payload.get(body_pos)?;
                body_pos += 1;
                SqliteValue::Integer(i64::from(b as i8))
            }
            2 => {
                let s = payload.get(body_pos..body_pos + 2)?;
                body_pos += 2;
                SqliteValue::Integer(i64::from(i16::from_be_bytes([s[0], s[1]])))
            }
            3 => {
                let s = payload.get(body_pos..body_pos + 3)?;
                body_pos += 3;
                let sign = if (s[0] & 0x80) != 0 { 0xFF } else { 0x00 };
                SqliteValue::Integer(i64::from(i32::from_be_bytes([sign, s[0], s[1], s[2]])))
            }
            4 => {
                let s = payload.get(body_pos..body_pos + 4)?;
                body_pos += 4;
                SqliteValue::Integer(i64::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]])))
            }
            5 => {
                let s = payload.get(body_pos..body_pos + 6)?;
                body_pos += 6;
                let sign = if (s[0] & 0x80) != 0 { 0xFF } else { 0x00 };
                SqliteValue::Integer(i64::from_be_bytes([
                    sign, sign, s[0], s[1], s[2], s[3], s[4], s[5],
                ]))
            }
            6 => {
                let s = payload.get(body_pos..body_pos + 8)?;
                body_pos += 8;
                SqliteValue::Integer(i64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            7 => {
                let s = payload.get(body_pos..body_pos + 8)?;
                body_pos += 8;
                SqliteValue::Float(f64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            8 => SqliteValue::Integer(0),
            9 => SqliteValue::Integer(1),
            10 | 11 => return None,
            n if n >= 12 && n % 2 == 0 => {
                let len = usize::try_from((n - 12) / 2).ok()?;
                let end = body_pos.checked_add(len)?;
                let slice = payload.get(body_pos..end)?;
                body_pos = end;
                SqliteValue::Blob(slice.to_vec())
            }
            n => {
                let len = usize::try_from((n - 13) / 2).ok()?;
                let end = body_pos.checked_add(len)?;
                let slice = payload.get(body_pos..end)?;
                body_pos = end;
                SqliteValue::Text(decode_sqlite_text(slice, encoding))
            }
        };
        values.push(val);
    }
    Some(values)
}

fn decode_sqlite_text(raw: &[u8], encoding: TextEncoding) -> String {
    match encoding {
        TextEncoding::Utf8 => String::from_utf8_lossy(raw).into_owned(),
        TextEncoding::Utf16Le => {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        TextEncoding::Utf16Be => {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
    }
}

// ===========================================================================
// Output Emitters: `.sql` script and pure-Rust valid `.sqlite` 3 binary DB
// ===========================================================================

fn quote_sql_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn format_sql_value(val: &SqliteValue) -> String {
    match val {
        SqliteValue::Null => "NULL".to_string(),
        SqliteValue::Integer(i) => i.to_string(),
        SqliteValue::Float(f) => {
            if f.is_finite() {
                format!("{f}")
            } else {
                "NULL".to_string()
            }
        }
        SqliteValue::Text(s) => format!("'{}'", s.replace('\'', "''")),
        SqliteValue::Blob(b) => {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            let mut s = String::with_capacity(3 + b.len() * 2);
            s.push_str("X'");
            for &byte in b {
                s.push(HEX[(byte >> 4) as usize] as char);
                s.push(HEX[(byte & 0x0F) as usize] as char);
            }
            s.push('\'');
            s
        }
    }
}

fn synthesize_create_table_sql(table: &SalvagedSqliteTable) -> String {
    if let Some(ref ddl) = table.create_sql
        && !ddl.trim().is_empty()
    {
        return ddl.trim().trim_end_matches(';').to_string();
    }
    let max_cols = table
        .rows
        .iter()
        .map(|r| r.values.len())
        .max()
        .unwrap_or(1)
        .max(1);
    let cols: Vec<String> = (1..=max_cols).map(|i| format!("col_{i}")).collect();
    format!(
        "CREATE TABLE {} ({})",
        quote_sql_ident(&table.name),
        cols.join(", ")
    )
}

/// Renders a salvaged report as a deterministic UTF-8 SQL script.
#[must_use]
pub fn render_salvage_sql(report: &SqliteSalvageReport) -> String {
    let mut out = String::new();
    out.push_str("-- Broomie O_RDONLY SQLite Forensic Salvage\n");
    out.push_str("PRAGMA foreign_keys=OFF;\nBEGIN TRANSACTION;\n");
    for tbl in &report.tables {
        let ddl = synthesize_create_table_sql(tbl);
        out.push_str(&ddl);
        out.push_str(";\n");
        let tbl_ident = quote_sql_ident(&tbl.name);
        for row in &tbl.rows {
            if row.values.is_empty() {
                continue;
            }
            let vals: Vec<String> = row.values.iter().map(format_sql_value).collect();
            out.push_str(&format!(
                "INSERT INTO {tbl_ident} VALUES ({});\n",
                vals.join(", ")
            ));
        }
    }
    out.push_str("COMMIT;\n");
    out
}

fn encode_record(values: &[SqliteValue]) -> Vec<u8> {
    let mut hdr_body = Vec::new();
    let mut body = Vec::new();
    for val in values {
        match val {
            SqliteValue::Null => encode_varint(0, &mut hdr_body),
            SqliteValue::Integer(0) => encode_varint(8, &mut hdr_body),
            SqliteValue::Integer(1) => encode_varint(9, &mut hdr_body),
            SqliteValue::Integer(i) => {
                if let Ok(v) = i8::try_from(*i) {
                    encode_varint(1, &mut hdr_body);
                    body.push(v as u8);
                } else if let Ok(v) = i16::try_from(*i) {
                    encode_varint(2, &mut hdr_body);
                    body.extend_from_slice(&v.to_be_bytes());
                } else if let Ok(v) = i32::try_from(*i) {
                    encode_varint(4, &mut hdr_body);
                    body.extend_from_slice(&v.to_be_bytes());
                } else {
                    encode_varint(6, &mut hdr_body);
                    body.extend_from_slice(&i.to_be_bytes());
                }
            }
            SqliteValue::Float(f) => {
                encode_varint(7, &mut hdr_body);
                body.extend_from_slice(&f.to_be_bytes());
            }
            SqliteValue::Text(s) => {
                let bytes = s.as_bytes();
                encode_varint((bytes.len() as u64) * 2 + 13, &mut hdr_body);
                body.extend_from_slice(bytes);
            }
            SqliteValue::Blob(b) => {
                encode_varint((b.len() as u64) * 2 + 12, &mut hdr_body);
                body.extend_from_slice(b);
            }
        }
    }
    // Compute total header size including its own varint length.
    let mut len_est = 1usize;
    let mut hdr_len_varint = Vec::new();
    loop {
        hdr_len_varint.clear();
        encode_varint((hdr_body.len() + len_est) as u64, &mut hdr_len_varint);
        if hdr_len_varint.len() == len_est {
            break;
        }
        len_est = hdr_len_varint.len();
    }
    let mut out = Vec::with_capacity(hdr_len_varint.len() + hdr_body.len() + body.len());
    out.extend_from_slice(&hdr_len_varint);
    out.extend_from_slice(&hdr_body);
    out.extend_from_slice(&body);
    out
}

/// Builds a spec-compliant SQLite 3 binary database file (`.sqlite`) in pure Rust.
pub fn build_salvaged_sqlite_bytes(report: &SqliteSalvageReport) -> Result<Vec<u8>, RecoveryError> {
    let mut pages: Vec<Vec<u8>> = vec![vec![0u8; OUT_PAGE_SIZE]]; // page 1 reserved for header + sqlite_schema
    let mut schema_entries: Vec<(i64, Vec<SqliteValue>)> = Vec::new();

    for (idx, tbl) in report.tables.iter().enumerate() {
        let mut cells: Vec<(i64, Vec<u8>)> = Vec::with_capacity(tbl.rows.len());
        let mut next_rowid = 1i64;
        let mut used_rowids = HashSet::new();
        for r in &tbl.rows {
            let rid = if r.rowid > 0 && used_rowids.insert(r.rowid) {
                r.rowid
            } else {
                while !used_rowids.insert(next_rowid) {
                    next_rowid = next_rowid.saturating_add(1);
                }
                let id = next_rowid;
                next_rowid = next_rowid.saturating_add(1);
                id
            };
            cells.push((rid, encode_record(&r.values)));
        }
        cells.sort_by_key(|(rid, _)| *rid);
        let root_page = write_table_btree(&mut pages, &cells)?;
        let ddl = synthesize_create_table_sql(tbl);
        schema_entries.push((
            (idx as i64) + 1,
            vec![
                SqliteValue::Text("table".to_string()),
                SqliteValue::Text(tbl.name.clone()),
                SqliteValue::Text(tbl.name.clone()),
                SqliteValue::Integer(i64::from(root_page)),
                SqliteValue::Text(ddl),
            ],
        ));
    }

    // Write `sqlite_schema` into page 1 (starting at byte offset 100).
    let schema_cells: Vec<(i64, Vec<u8>)> = schema_entries
        .into_iter()
        .map(|(rid, vals)| (rid, encode_record(&vals)))
        .collect();
    write_schema_on_page1(&mut pages, &schema_cells)?;

    // Populate the 100-byte SQLite 3 database header on page 1.
    let page_count = u32::try_from(pages.len()).unwrap_or(1);
    let p1 = &mut pages[0];
    p1[0..16].copy_from_slice(SQLITE_HEADER_MAGIC);
    p1[16..18].copy_from_slice(&(OUT_PAGE_SIZE as u16).to_be_bytes());
    p1[18] = 1; // write version (legacy)
    p1[19] = 1; // read version (legacy)
    p1[20] = 0; // reserved space
    p1[21] = 64; // max embedded payload fraction
    p1[22] = 32; // min embedded payload fraction
    p1[23] = 32; // leaf payload fraction
    p1[24..28].copy_from_slice(&1u32.to_be_bytes()); // file change counter
    p1[28..32].copy_from_slice(&page_count.to_be_bytes());
    p1[40..44].copy_from_slice(&1u32.to_be_bytes()); // schema cookie
    p1[44..48].copy_from_slice(&4u32.to_be_bytes()); // schema format 4
    p1[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8 encoding
    p1[92..96].copy_from_slice(&1u32.to_be_bytes()); // version-valid-for
    p1[96..100].copy_from_slice(&3_045_000u32.to_be_bytes()); // sqlite version

    let mut out = Vec::with_capacity(pages.len() * OUT_PAGE_SIZE);
    for p in pages {
        out.extend_from_slice(&p);
    }
    Ok(out)
}

fn build_leaf_cell_bytes(pages: &mut Vec<Vec<u8>>, rowid: i64, payload: &[u8]) -> Vec<u8> {
    let max_local = OUT_PAGE_SIZE - 35;
    let min_local = ((OUT_PAGE_SIZE - 12) * 32 / 255) - 23;
    let mut cell = Vec::new();
    encode_varint(payload.len() as u64, &mut cell);
    encode_varint(rowid as u64, &mut cell);

    if payload.len() <= max_local {
        cell.extend_from_slice(payload);
    } else {
        let k = min_local + ((payload.len() - min_local) % (OUT_PAGE_SIZE - 4));
        let local = if k <= max_local { k } else { min_local };
        cell.extend_from_slice(&payload[..local]);
        let mut rem = &payload[local..];
        let mut prev_ovf_idx: Option<usize> = None;
        let mut first_ovf_pg = 0u32;
        while !rem.is_empty() {
            let pg_no = (pages.len() + 1) as u32;
            let mut ovf = vec![0u8; OUT_PAGE_SIZE];
            let take = rem.len().min(OUT_PAGE_SIZE - 4);
            ovf[4..4 + take].copy_from_slice(&rem[..take]);
            rem = &rem[take..];
            if first_ovf_pg == 0 {
                first_ovf_pg = pg_no;
            }
            if let Some(prev_idx) = prev_ovf_idx {
                pages[prev_idx][0..4].copy_from_slice(&pg_no.to_be_bytes());
            }
            prev_ovf_idx = Some(pages.len());
            pages.push(ovf);
        }
        cell.extend_from_slice(&first_ovf_pg.to_be_bytes());
    }
    cell
}

fn pack_leaf_page(hdr_off: usize, cells: &[Vec<u8>]) -> Vec<u8> {
    let mut page = vec![0u8; OUT_PAGE_SIZE];
    page[hdr_off] = 0x0D;
    page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());
    let mut content_pos = OUT_PAGE_SIZE;
    let ptr_base = hdr_off + 8;
    for (i, c) in cells.iter().enumerate() {
        content_pos -= c.len();
        page[content_pos..content_pos + c.len()].copy_from_slice(c);
        let po = ptr_base + i * 2;
        page[po..po + 2].copy_from_slice(&(content_pos as u16).to_be_bytes());
    }
    let cstart_u16 = if content_pos == OUT_PAGE_SIZE {
        0u16
    } else {
        content_pos as u16
    };
    page[hdr_off + 5..hdr_off + 7].copy_from_slice(&cstart_u16.to_be_bytes());
    page
}

fn write_table_btree(
    pages: &mut Vec<Vec<u8>>,
    rows: &[(i64, Vec<u8>)],
) -> Result<u32, RecoveryError> {
    if rows.is_empty() {
        let pg_no = (pages.len() + 1) as u32;
        pages.push(pack_leaf_page(0, &[]));
        return Ok(pg_no);
    }

    // Partition encoded cells across 1 or more leaf pages.
    let mut leaf_pages: Vec<(u32, i64)> = Vec::new(); // (page_no, max_rowid)
    let mut cur_cells: Vec<Vec<u8>> = Vec::new();
    let mut cur_used = 8usize;
    let mut cur_max_rid = rows[0].0;

    for (rid, payload) in rows {
        let cell = build_leaf_cell_bytes(pages, *rid, payload);
        let need = cell.len() + 2;
        if !cur_cells.is_empty() && cur_used + need > OUT_PAGE_SIZE {
            let pg_no = (pages.len() + 1) as u32;
            pages.push(pack_leaf_page(0, &cur_cells));
            leaf_pages.push((pg_no, cur_max_rid));
            cur_cells.clear();
            cur_used = 8;
        }
        cur_used += need;
        cur_max_rid = *rid;
        cur_cells.push(cell);
    }
    if !cur_cells.is_empty() {
        let pg_no = (pages.len() + 1) as u32;
        pages.push(pack_leaf_page(0, &cur_cells));
        leaf_pages.push((pg_no, cur_max_rid));
    }

    build_interior_levels(pages, leaf_pages)
}

fn build_interior_levels(
    pages: &mut Vec<Vec<u8>>,
    mut level: Vec<(u32, i64)>,
) -> Result<u32, RecoveryError> {
    while level.len() > 1 {
        let mut next_level = Vec::new();
        let mut idx = 0usize;
        while idx < level.len() {
            let mut int_cells: Vec<Vec<u8>> = Vec::new();
            let mut used = 12usize;
            let mut last_pg = level[idx].0;
            let mut last_key = level[idx].1;
            idx += 1;

            while idx < level.len() {
                let mut cell = Vec::with_capacity(13);
                cell.extend_from_slice(&last_pg.to_be_bytes());
                encode_varint(last_key as u64, &mut cell);
                if used + cell.len() + 2 > OUT_PAGE_SIZE {
                    break;
                }
                used += cell.len() + 2;
                int_cells.push(cell);
                last_pg = level[idx].0;
                last_key = level[idx].1;
                idx += 1;
            }

            let mut page = vec![0u8; OUT_PAGE_SIZE];
            page[0] = 0x05;
            page[3..5].copy_from_slice(&(int_cells.len() as u16).to_be_bytes());
            page[8..12].copy_from_slice(&last_pg.to_be_bytes());
            let mut content_pos = OUT_PAGE_SIZE;
            for (i, c) in int_cells.iter().enumerate() {
                content_pos -= c.len();
                page[content_pos..content_pos + c.len()].copy_from_slice(c);
                let po = 12 + i * 2;
                page[po..po + 2].copy_from_slice(&(content_pos as u16).to_be_bytes());
            }
            let cstart_u16 = if content_pos == OUT_PAGE_SIZE {
                0u16
            } else {
                content_pos as u16
            };
            page[5..7].copy_from_slice(&cstart_u16.to_be_bytes());
            let pg_no = (pages.len() + 1) as u32;
            pages.push(page);
            next_level.push((pg_no, last_key));
        }
        level = next_level;
    }
    Ok(level[0].0)
}

fn write_schema_on_page1(
    pages: &mut Vec<Vec<u8>>,
    schema_rows: &[(i64, Vec<u8>)],
) -> Result<(), RecoveryError> {
    let mut cells = Vec::with_capacity(schema_rows.len());
    let mut used = 100 + 8;
    for (rid, payload) in schema_rows {
        let c = build_leaf_cell_bytes(pages, *rid, payload);
        if used + c.len() + 2 <= OUT_PAGE_SIZE {
            used += c.len() + 2;
            cells.push(c);
        }
    }
    pages[0] = pack_leaf_page(100, &cells);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_db_with_freelist_and_wal() -> (Vec<u8>, Vec<u8>) {
        // Build a valid base DB with table `notes(id, body)` and 2 live rows.
        let base_report = SqliteSalvageReport {
            source_path: PathBuf::from("synthetic.sqlite"),
            output_path: None,
            output_format: None,
            page_size: 4096,
            total_pages: 2,
            header_valid: true,
            wal_frames_parsed: 0,
            shm_mx_frame: None,
            freelist_pages_scanned: 0,
            live_rows: 2,
            wal_rows: 0,
            freelist_rows: 0,
            orphan_rows: 0,
            tables: vec![SalvagedSqliteTable {
                name: "notes".to_string(),
                create_sql: Some("CREATE TABLE notes (id INTEGER, body TEXT)".to_string()),
                root_page: 2,
                rows: vec![
                    SalvagedSqliteRow {
                        rowid: 1,
                        values: vec![
                            SqliteValue::Integer(1),
                            SqliteValue::Text("alpha-live".to_string()),
                        ],
                        source: SqliteRowSource::LiveBtree,
                        page_number: 2,
                    },
                    SalvagedSqliteRow {
                        rowid: 2,
                        values: vec![
                            SqliteValue::Integer(2),
                            SqliteValue::Text("beta-live".to_string()),
                        ],
                        source: SqliteRowSource::LiveBtree,
                        page_number: 2,
                    },
                ],
            }],
            warnings: Vec::new(),
        };
        let mut db = build_salvaged_sqlite_bytes(&base_report).unwrap_or_default();

        // Append page 3 = freelist trunk pointing to page 4 = freelist leaf holding a deleted row.
        let mut trunk = vec![0u8; 4096];
        trunk[0..4].copy_from_slice(&0u32.to_be_bytes()); // next trunk = 0
        trunk[4..8].copy_from_slice(&1u32.to_be_bytes()); // 1 leaf page
        trunk[8..12].copy_from_slice(&4u32.to_be_bytes()); // leaf page 4

        let mut deleted_cell = Vec::new();
        let deleted_rec = encode_record(&[
            SqliteValue::Integer(99),
            SqliteValue::Text("deleted-freelist-secret".to_string()),
        ]);
        encode_varint(deleted_rec.len() as u64, &mut deleted_cell);
        encode_varint(99, &mut deleted_cell);
        deleted_cell.extend_from_slice(&deleted_rec);
        let free_leaf = pack_leaf_page(0, &[deleted_cell]);

        db.extend_from_slice(&trunk);
        db.extend_from_slice(&free_leaf);
        // Update header page_count = 4, freelist_trunk = 3, freelist_count = 2.
        db[28..32].copy_from_slice(&4u32.to_be_bytes());
        db[32..36].copy_from_slice(&3u32.to_be_bytes());
        db[36..40].copy_from_slice(&2u32.to_be_bytes());

        // Build a companion `-wal` frame updating page 2 with a 3rd uncheckpointed row!
        let mut wal_cells = Vec::new();
        for (rid, txt) in [
            (1i64, "alpha-live"),
            (2, "beta-live"),
            (3, "gamma-uncheckpointed-wal"),
        ] {
            let rec = encode_record(&[
                SqliteValue::Integer(rid),
                SqliteValue::Text(txt.to_string()),
            ]);
            let mut cell = Vec::new();
            encode_varint(rec.len() as u64, &mut cell);
            encode_varint(rid as u64, &mut cell);
            cell.extend_from_slice(&rec);
            wal_cells.push(cell);
        }
        let wal_page2 = pack_leaf_page(0, &wal_cells);

        let mut wal = vec![0u8; 32 + 24 + 4096];
        wal[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
        wal[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
        wal[8..12].copy_from_slice(&4096u32.to_be_bytes());
        wal[16..20].copy_from_slice(&0x1122_3344u32.to_be_bytes()); // salt1
        wal[20..24].copy_from_slice(&0x5566_7788u32.to_be_bytes()); // salt2
        // Frame 1 header (pgno=2, db_size=4, matching salts)
        wal[32..36].copy_from_slice(&2u32.to_be_bytes());
        wal[36..40].copy_from_slice(&4u32.to_be_bytes());
        wal[40..44].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        wal[44..48].copy_from_slice(&0x5566_7788u32.to_be_bytes());
        wal[56..56 + 4096].copy_from_slice(&wal_page2);

        (db, wal)
    }

    #[test]
    fn sqlite_salvage_recovers_live_wal_freelist_and_corrupt_header()
    -> Result<(), Box<dyn std::error::Error>> {
        let (db, wal) = build_synthetic_db_with_freelist_and_wal();
        let db_src = MemorySource::new(db.clone());
        let wal_src = MemorySource::new(wal);

        let rep = salvage_sqlite_readers(&db_src, Some(&wal_src), Path::new("virtual://test.db"))?;
        assert!(rep.header_valid);
        assert_eq!(rep.wal_frames_parsed, 1);
        assert_eq!(rep.freelist_pages_scanned, 1);
        assert!(rep.wal_rows >= 3);
        assert!(rep.freelist_rows >= 1);

        let notes = rep
            .tables
            .iter()
            .find(|t| t.name == "notes")
            .ok_or("missing notes table")?;
        assert!(notes.rows.iter().any(|r| {
            r.values
                .contains(&SqliteValue::Text("gamma-uncheckpointed-wal".to_string()))
        }));
        let fl = rep
            .tables
            .iter()
            .find(|t| t.name == "salvaged_freelist")
            .ok_or("missing freelist table")?;
        assert!(fl.rows.iter().any(|r| {
            r.values
                .contains(&SqliteValue::Text("deleted-freelist-secret".to_string()))
        }));

        // Round-trip emitted `.sqlite` bytes and `.sql` dump
        let emitted_sqlite = build_salvaged_sqlite_bytes(&rep)?;
        let preview = preview_sqlite_bytes(&emitted_sqlite, 10, 5).ok_or("preview emitted db")?;
        assert!(preview.tables.iter().any(|(name, _, _)| name == "notes"));
        let sql = render_salvage_sql(&rep);
        assert!(sql.contains("gamma-uncheckpointed-wal"));
        assert!(sql.contains("deleted-freelist-secret"));

        // Corrupt primary header + page 1 schema (zero out first 4096 bytes) -> orphan leaf pages still recovered!
        let mut corrupt_db = db;
        corrupt_db[..4096].fill(0);
        let corrupt_rep = salvage_sqlite_readers(
            &MemorySource::new(corrupt_db),
            None,
            Path::new("virtual://corrupt.db"),
        )?;
        assert!(!corrupt_rep.header_valid);
        assert!(corrupt_rep.orphan_rows >= 2);
        Ok(())
    }

    #[test]
    fn mr2_parse_wal_frames_batches_reads_and_replaces_latest_in_place() {
        let ps = 512u32;
        let stride = 24 + ps as usize;
        let num_frames = 12usize;
        let mut wal = vec![0u8; 32 + num_frames * stride];
        wal[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
        wal[8..12].copy_from_slice(&ps.to_be_bytes());
        wal[16..20].copy_from_slice(&0xAAu32.to_be_bytes());
        wal[20..24].copy_from_slice(&0xBBu32.to_be_bytes());
        for i in 0..num_frames {
            let base = 32 + i * stride;
            let pgno = if i % 2 == 0 { 2u32 } else { 3u32 };
            wal[base..base + 4].copy_from_slice(&pgno.to_be_bytes());
            wal[base + 8..base + 12].copy_from_slice(&0xAAu32.to_be_bytes());
            wal[base + 12..base + 16].copy_from_slice(&0xBBu32.to_be_bytes());
            wal[base + 24] = i as u8;
        }
        let mut latest = HashMap::new();
        let mut history = Vec::new();
        let mut parsed = 0usize;
        let mut warnings = Vec::new();
        parse_wal_frames(
            &MemorySource::new(wal),
            ps,
            &mut latest,
            &mut history,
            &mut parsed,
            &mut warnings,
        );
        assert_eq!(parsed, num_frames);
        assert_eq!(latest.len(), 2);
        assert_eq!(history.len(), num_frames - 2);
        assert_eq!(latest.get(&2).and_then(|v| v.first().copied()), Some(10));
        assert_eq!(latest.get(&3).and_then(|v| v.first().copied()), Some(11));
        assert!(warnings.is_empty());
    }
}
