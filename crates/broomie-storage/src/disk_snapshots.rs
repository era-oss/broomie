use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::{is_missing_column_error, is_missing_table_error};

const MAX_SNAPSHOT_DECOMPRESS_BYTES: usize = 256 * 1024 * 1024;
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Payload compression encoding used when persisting `disk_snapshots` rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskSnapshotEncoding {
    /// Legacy zlib-compressed JSON blob (`payload_encoding = "zlib"`).
    Zlib,
    /// Gzip-compressed JSON blob (`payload_encoding = "gzip"`).
    Gzip,
    /// RFC 8878 Zstd-compressed JSON blob (`payload_encoding = "zstd"`).
    Zstd,
}

impl DiskSnapshotEncoding {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Zlib => "zlib",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }
}

const UPSERT_DISK_SNAPSHOT_SQL: &str = "INSERT INTO disk_snapshots (
        id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count,
        payload_json, payload_encoding, payload_blob
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', ?8, ?9)
    ON CONFLICT(id) DO UPDATE SET
        root_path        = excluded.root_path,
        label            = excluded.label,
        captured_at_ms   = excluded.captured_at_ms,
        total_bytes      = excluded.total_bytes,
        file_count       = excluded.file_count,
        dir_count        = excluded.dir_count,
        payload_json     = excluded.payload_json,
        payload_encoding = excluded.payload_encoding,
        payload_blob     = excluded.payload_blob";

/// Full persisted disk tree snapshot including compact JSON tree payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotRecord {
    /// Unique snapshot identifier (primary key).
    pub id: String,
    /// Root filesystem path that was scanned.
    pub root_path: String,
    /// Optional user-assigned label for the snapshot.
    pub label: Option<String>,
    /// Capture timestamp in Unix epoch milliseconds.
    pub captured_at_ms: i64,
    /// Total allocated bytes captured in the snapshot.
    pub total_bytes: u64,
    /// Total regular/non-directory file count in the snapshot.
    pub file_count: u64,
    /// Total directory count in the snapshot.
    pub dir_count: u64,
    /// Compact JSON serialization of the `DiskTreeNode` tree.
    pub payload_json: String,
}

/// Lightweight metadata summary for a persisted disk tree snapshot (omits `payload_json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotSummary {
    /// Unique snapshot identifier (primary key).
    pub id: String,
    /// Root filesystem path that was scanned.
    pub root_path: String,
    /// Optional user-assigned label for the snapshot.
    pub label: Option<String>,
    /// Capture timestamp in Unix epoch milliseconds.
    pub captured_at_ms: i64,
    /// Total allocated bytes captured in the snapshot.
    pub total_bytes: u64,
    /// Total regular/non-directory file count in the snapshot.
    pub file_count: u64,
    /// Total directory count in the snapshot.
    pub dir_count: u64,
}

fn compress_payload_zlib(payload_json: &str) -> Result<Vec<u8>, StorageError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(payload_json.as_bytes())?;
    Ok(encoder.finish()?)
}

fn compress_payload_gzip(payload_json: &str) -> Result<Vec<u8>, StorageError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(payload_json.as_bytes())?;
    Ok(encoder.finish()?)
}

fn compress_payload_zstd(payload_json: &str) -> Vec<u8> {
    broomie_platform::zstd_frame::compress_zstd_frame(payload_json.as_bytes())
}

fn decode_zstd_payload_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<String, StorageError> {
    let decompressed = broomie_platform::zstd_frame::decompress_zstd_frame(compressed, max_bytes)
        .map_err(|err| {
        StorageError::DataCorruption(format!(
            "failed to decompress zstd disk snapshot payload: {err}"
        ))
    })?;
    String::from_utf8(decompressed).map_err(|err| {
        StorageError::DataCorruption(format!(
            "zstd disk snapshot payload is not valid UTF-8: {err}"
        ))
    })
}

fn decode_payload(
    encoding: &str,
    payload_json: String,
    payload_blob: Option<Vec<u8>>,
) -> Result<String, StorageError> {
    match encoding {
        "json" => {
            if payload_json.is_empty()
                && let Some(ref compressed) = payload_blob
                && !compressed.is_empty()
            {
                if compressed.starts_with(&GZIP_MAGIC) {
                    return decode_gzip_payload_bounded(compressed, MAX_SNAPSHOT_DECOMPRESS_BYTES);
                }
                if compressed.starts_with(&ZSTD_MAGIC) {
                    return decode_zstd_payload_bounded(compressed, MAX_SNAPSHOT_DECOMPRESS_BYTES);
                }
                return decode_zlib_payload_bounded(compressed, MAX_SNAPSHOT_DECOMPRESS_BYTES);
            }
            Ok(payload_json)
        }
        "zlib" => {
            let compressed = payload_blob.ok_or_else(|| {
                StorageError::DataCorruption(
                    "missing payload_blob for zlib-encoded disk snapshot".to_string(),
                )
            })?;
            decode_zlib_payload_bounded(&compressed, MAX_SNAPSHOT_DECOMPRESS_BYTES)
        }
        "gzip" => {
            let compressed = payload_blob.ok_or_else(|| {
                StorageError::DataCorruption(
                    "missing payload_blob for gzip-encoded disk snapshot".to_string(),
                )
            })?;
            decode_gzip_payload_bounded(&compressed, MAX_SNAPSHOT_DECOMPRESS_BYTES)
        }
        "zstd" => {
            let compressed = payload_blob.ok_or_else(|| {
                StorageError::DataCorruption(
                    "missing payload_blob for zstd-encoded disk snapshot".to_string(),
                )
            })?;
            decode_zstd_payload_bounded(&compressed, MAX_SNAPSHOT_DECOMPRESS_BYTES)
        }
        other => Err(StorageError::DataCorruption(format!(
            "unsupported disk snapshot payload_encoding '{other}'"
        ))),
    }
}

pub(crate) fn encode_disk_snapshot_blob(
    payload_json: &str,
    encoding: DiskSnapshotEncoding,
) -> Result<Vec<u8>, StorageError> {
    match encoding {
        DiskSnapshotEncoding::Zlib => compress_payload_zlib(payload_json),
        DiskSnapshotEncoding::Gzip => compress_payload_gzip(payload_json),
        DiskSnapshotEncoding::Zstd => Ok(compress_payload_zstd(payload_json)),
    }
}

pub(crate) fn insert_disk_snapshot_encoded(
    conn: &Connection,
    rec: &DiskSnapshotRecord,
    encoding: DiskSnapshotEncoding,
    compressed_blob: &[u8],
) -> Result<(), StorageError> {
    let total_bytes_i64 = i64::try_from(rec.total_bytes).unwrap_or(i64::MAX);
    let file_count_i64 = i64::try_from(rec.file_count).unwrap_or(i64::MAX);
    let dir_count_i64 = i64::try_from(rec.dir_count).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(UPSERT_DISK_SNAPSHOT_SQL)?;
    stmt.execute(params![
        rec.id,
        rec.root_path,
        rec.label,
        rec.captured_at_ms,
        total_bytes_i64,
        file_count_i64,
        dir_count_i64,
        encoding.as_str(),
        compressed_blob,
    ])?;
    Ok(())
}

pub(crate) fn list_disk_snapshots(
    conn: &Connection,
    root_path: Option<&str>,
    limit: usize,
) -> Result<Vec<DiskSnapshotSummary>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let mut out = Vec::new();
    match root_path {
        Some(root) => {
            let mut stmt = match conn.prepare_cached(
                "SELECT id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count
                 FROM disk_snapshots
                 WHERE root_path = ?1
                 ORDER BY captured_at_ms DESC, id DESC
                 LIMIT ?2",
            ) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![root, limit_i64], map_summary_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        None => {
            let mut stmt = match conn.prepare_cached(
                "SELECT id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count
                 FROM disk_snapshots
                 ORDER BY captured_at_ms DESC, id DESC
                 LIMIT ?1",
            ) {
                Ok(stmt) => stmt,
                Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
                Err(err) => return Err(StorageError::Sqlite(err)),
            };
            let rows = stmt.query_map(params![limit_i64], map_summary_row)?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    Ok(out)
}

pub(crate) struct RawDiskSnapshotRow {
    record: DiskSnapshotRecord,
    payload_json: String,
    encoding: String,
    blob: Option<Vec<u8>>,
}

impl RawDiskSnapshotRow {
    pub(crate) fn decode(self) -> Result<DiskSnapshotRecord, StorageError> {
        let mut rec = self.record;
        rec.payload_json = decode_payload(&self.encoding, self.payload_json, self.blob)?;
        Ok(rec)
    }
}

pub(crate) fn load_disk_snapshot_raw(
    conn: &Connection,
    id: &str,
) -> Result<Option<RawDiskSnapshotRow>, StorageError> {
    match conn.prepare_cached(
        "SELECT id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count,
                payload_json, payload_encoding, payload_blob
         FROM disk_snapshots
         WHERE id = ?1",
    ) {
        Ok(mut stmt) => {
            let raw = stmt
                .query_row(params![id], |row| {
                    let total_bytes_i64: i64 = row.get(4)?;
                    let file_count_i64: i64 = row.get(5)?;
                    let dir_count_i64: i64 = row.get(6)?;
                    let payload_json: String = row.get(7)?;
                    let payload_encoding: String = row.get(8)?;
                    let payload_blob: Option<Vec<u8>> = row.get(9)?;
                    Ok(RawDiskSnapshotRow {
                        record: DiskSnapshotRecord {
                            id: row.get(0)?,
                            root_path: row.get(1)?,
                            label: row.get(2)?,
                            captured_at_ms: row.get(3)?,
                            total_bytes: u64::try_from(total_bytes_i64).unwrap_or(0),
                            file_count: u64::try_from(file_count_i64).unwrap_or(0),
                            dir_count: u64::try_from(dir_count_i64).unwrap_or(0),
                            payload_json: String::new(),
                        },
                        payload_json,
                        encoding: payload_encoding,
                        blob: payload_blob,
                    })
                })
                .optional()?;
            Ok(raw)
        }
        Err(err) if is_missing_table_error(&err) => Ok(None),
        Err(err) if is_missing_column_error(&err) => {
            // Legacy V5-V8 read-only DBs lack `payload_encoding` / `payload_blob`.
            let mut stmt = match conn.prepare_cached(
                "SELECT id, root_path, label, captured_at_ms, total_bytes, file_count, dir_count, payload_json
                 FROM disk_snapshots
                 WHERE id = ?1",
            ) {
                Ok(stmt) => stmt,
                Err(e) if is_missing_table_error(&e) => return Ok(None),
                Err(e) => return Err(StorageError::Sqlite(e)),
            };
            let record = stmt
                .query_row(params![id], |row| {
                    let total_bytes_i64: i64 = row.get(4)?;
                    let file_count_i64: i64 = row.get(5)?;
                    let dir_count_i64: i64 = row.get(6)?;
                    Ok(RawDiskSnapshotRow {
                        record: DiskSnapshotRecord {
                            id: row.get(0)?,
                            root_path: row.get(1)?,
                            label: row.get(2)?,
                            captured_at_ms: row.get(3)?,
                            total_bytes: u64::try_from(total_bytes_i64).unwrap_or(0),
                            file_count: u64::try_from(file_count_i64).unwrap_or(0),
                            dir_count: u64::try_from(dir_count_i64).unwrap_or(0),
                            payload_json: String::new(),
                        },
                        payload_json: row.get(7)?,
                        encoding: "json".to_string(),
                        blob: None,
                    })
                })
                .optional()?;
            Ok(record)
        }
        Err(err) => Err(StorageError::Sqlite(err)),
    }
}

pub(crate) fn delete_disk_snapshot(conn: &Connection, id: &str) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare_cached("DELETE FROM disk_snapshots WHERE id = ?1")?;
    let deleted = stmt.execute(params![id])?;
    Ok(deleted > 0)
}

pub(crate) fn prune_disk_snapshots_older_than(
    conn: &Connection,
    cutoff_ms: i64,
) -> Result<usize, StorageError> {
    let mut stmt = match conn.prepare_cached("DELETE FROM disk_snapshots WHERE captured_at_ms < ?1")
    {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn decode_flate2_bounded<R: Read>(
    decoder: R,
    codec: &str,
    max_bytes: usize,
) -> Result<String, StorageError> {
    let cap = (max_bytes as u64).saturating_add(1);
    let mut bounded = decoder.take(cap);
    let mut buf = Vec::new();
    bounded.read_to_end(&mut buf).map_err(|err| {
        StorageError::DataCorruption(format!(
            "failed to decompress {codec} disk snapshot payload: {err}"
        ))
    })?;
    if buf.len() > max_bytes {
        return Err(StorageError::DataCorruption(format!(
            "{codec} disk snapshot payload exceeded {max_bytes}-byte limit"
        )));
    }
    String::from_utf8(buf).map_err(|err| {
        StorageError::DataCorruption(format!(
            "{codec} disk snapshot payload is not valid UTF-8: {err}"
        ))
    })
}

fn decode_zlib_payload_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<String, StorageError> {
    decode_flate2_bounded(ZlibDecoder::new(compressed), "zlib", max_bytes)
}

fn decode_gzip_payload_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<String, StorageError> {
    decode_flate2_bounded(GzDecoder::new(compressed), "gzip", max_bytes)
}

fn map_summary_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DiskSnapshotSummary> {
    let total_bytes_i64: i64 = row.get(4)?;
    let file_count_i64: i64 = row.get(5)?;
    let dir_count_i64: i64 = row.get(6)?;
    Ok(DiskSnapshotSummary {
        id: row.get(0)?,
        root_path: row.get(1)?,
        label: row.get(2)?,
        captured_at_ms: row.get(3)?,
        total_bytes: u64::try_from(total_bytes_i64).unwrap_or(0),
        file_count: u64::try_from(file_count_i64).unwrap_or(0),
        dir_count: u64::try_from(dir_count_i64).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_zlib_payload_enforces_decompression_cap() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![b'a'; 8192]).expect("write raw");
        let compressed = encoder.finish().expect("finish zlib");
        assert!(compressed.len() < 128, "payload should compress tightly");

        // Exact boundary succeeds.
        let ok = decode_zlib_payload_bounded(&compressed, 8192).expect("exact cap allowed");
        assert_eq!(ok.len(), 8192);

        // One byte over cap fails without allocating beyond cap + 1.
        let err = decode_zlib_payload_bounded(&compressed, 8191)
            .expect_err("zlib bomb exceeding cap must fail closed");
        assert!(matches!(err, StorageError::DataCorruption(_)));
    }

    #[test]
    fn decode_gzip_payload_enforces_decompression_cap_and_rejects_invalid_utf8() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![b'z'; 8192]).expect("write raw");
        let compressed = encoder.finish().expect("finish gzip");
        assert!(compressed.starts_with(&GZIP_MAGIC));

        let ok = decode_gzip_payload_bounded(&compressed, 8192).expect("exact cap allowed");
        assert_eq!(ok.len(), 8192);

        let err = decode_gzip_payload_bounded(&compressed, 8191)
            .expect_err("gzip bomb exceeding cap must fail closed");
        assert!(matches!(err, StorageError::DataCorruption(_)));

        let mut bad_utf8 = GzEncoder::new(Vec::new(), Compression::default());
        bad_utf8
            .write_all(&[0xff, 0xfe, 0xfd])
            .expect("write bytes");
        let bad_blob = bad_utf8.finish().expect("finish");
        let utf8_err = decode_payload("gzip", String::new(), Some(bad_blob))
            .expect_err("invalid UTF-8 must return DataCorruption");
        assert!(matches!(utf8_err, StorageError::DataCorruption(_)));
    }

    #[test]
    fn decode_zlib_payload_rejects_invalid_utf8() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&[0xff, 0xfe, 0xfd]).expect("write bytes");
        let compressed = encoder.finish().expect("finish");

        let err = decode_payload("zlib", String::new(), Some(compressed))
            .expect_err("invalid UTF-8 must return DataCorruption");
        assert!(matches!(err, StorageError::DataCorruption(_)));
    }

    #[test]
    fn encoded_roundtrip_separates_compression_from_sqlite_io() {
        let db = crate::StorageDb::open_in_memory().expect("open db");
        let rec = DiskSnapshotRecord {
            id: "snap-sc4".to_string(),
            root_path: "/tmp".to_string(),
            label: Some("sc4".to_string()),
            captured_at_ms: 1_700_000_000_000,
            total_bytes: 1024,
            file_count: 2,
            dir_count: 1,
            payload_json: r#"{"name":"root","size":1024}"#.to_string(),
        };
        db.insert_disk_snapshot_with_encoding(&rec, DiskSnapshotEncoding::Zstd)
            .expect("insert encoded");
        let loaded = db
            .load_disk_snapshot("snap-sc4")
            .expect("load")
            .expect("present");
        assert_eq!(loaded, rec);
    }
}
