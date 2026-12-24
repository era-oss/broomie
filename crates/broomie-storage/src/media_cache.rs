use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, Statement, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::{is_missing_column_error, is_missing_table_error};

const UPSERT_MEDIA_HASH_SQL: &str = "INSERT INTO media_hashes (
        path, mtime_secs, size_bytes, kind, dhash, audio_key,
        width, height, bitrate, duration_ms, updated_at_ms, is_lossless,
        exif_taken_at_ms, exif_checked
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
    ON CONFLICT(path) DO UPDATE SET
        mtime_secs       = excluded.mtime_secs,
        size_bytes       = excluded.size_bytes,
        kind             = excluded.kind,
        dhash            = excluded.dhash,
        audio_key        = excluded.audio_key,
        width            = excluded.width,
        height           = excluded.height,
        bitrate          = excluded.bitrate,
        duration_ms      = excluded.duration_ms,
        updated_at_ms    = excluded.updated_at_ms,
        is_lossless      = excluded.is_lossless,
        exif_taken_at_ms = excluded.exif_taken_at_ms,
        exif_checked     = excluded.exif_checked";

/// Cached perceptual hash or audio fingerprint metadata for a media file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaHashRecord {
    /// File path (primary key).
    pub path: String,
    /// File modification time in whole seconds since Unix epoch.
    pub mtime_secs: i64,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Media kind tag (e.g. `"image"` or `"audio"`).
    pub kind: String,
    /// 64-bit perceptual difference hash for images.
    pub dhash: Option<u64>,
    /// Normalized audio tag/fingerprint key.
    pub audio_key: Option<String>,
    /// Image width in pixels.
    pub width: Option<u32>,
    /// Image height in pixels.
    pub height: Option<u32>,
    /// Audio bitrate.
    pub bitrate: Option<u32>,
    /// Media duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// UTC timestamp when this cache entry was last updated.
    pub updated_at: DateTime<Utc>,
    /// Whether this media item uses a lossless format/codec.
    #[serde(default)]
    pub is_lossless: bool,
    /// Cached EXIF capture timestamp in Unix epoch milliseconds, if present.
    #[serde(default)]
    pub exif_taken_at_ms: Option<i64>,
    /// Whether EXIF capture metadata has already been inspected for this file state.
    #[serde(default)]
    pub exif_checked: bool,
}

pub(crate) fn select_media_hash(
    conn: &Connection,
    path: &str,
    mtime_secs: i64,
    size_bytes: u64,
) -> Result<Option<MediaHashRecord>, StorageError> {
    let size_i64 = i64::try_from(size_bytes).unwrap_or(i64::MAX);
    let (mut stmt, has_lossless_col, has_exif_cols) = match conn.prepare_cached(
        "SELECT path, mtime_secs, size_bytes, kind, dhash, audio_key,
                width, height, bitrate, duration_ms, updated_at_ms, is_lossless,
                exif_taken_at_ms, exif_checked
         FROM media_hashes
         WHERE path = ?1 AND mtime_secs = ?2 AND size_bytes = ?3",
    ) {
        Ok(stmt) => (stmt, true, true),
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) if is_missing_column_error(&err) => match conn.prepare_cached(
            "SELECT path, mtime_secs, size_bytes, kind, dhash, audio_key,
                    width, height, bitrate, duration_ms, updated_at_ms, is_lossless
             FROM media_hashes
             WHERE path = ?1 AND mtime_secs = ?2 AND size_bytes = ?3",
        ) {
            Ok(stmt) => (stmt, true, false),
            Err(e) if is_missing_table_error(&e) => return Ok(None),
            Err(e) if is_missing_column_error(&e) => {
                let legacy = match conn.prepare_cached(
                    "SELECT path, mtime_secs, size_bytes, kind, dhash, audio_key,
                            width, height, bitrate, duration_ms, updated_at_ms
                     FROM media_hashes
                     WHERE path = ?1 AND mtime_secs = ?2 AND size_bytes = ?3",
                ) {
                    Ok(stmt) => stmt,
                    Err(e2) if is_missing_table_error(&e2) => return Ok(None),
                    Err(e2) => return Err(StorageError::Sqlite(e2)),
                };
                (legacy, false, false)
            }
            Err(e) => return Err(StorageError::Sqlite(e)),
        },
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let record = stmt
        .query_row(params![path, mtime_secs, size_i64], |row| {
            let path: String = row.get(0)?;
            let mtime_secs: i64 = row.get(1)?;
            let size_i64: i64 = row.get(2)?;
            let kind: String = row.get(3)?;
            let dhash_i64: Option<i64> = row.get(4)?;
            let audio_key: Option<String> = row.get(5)?;
            let width_i64: Option<i64> = row.get(6)?;
            let height_i64: Option<i64> = row.get(7)?;
            let bitrate_i64: Option<i64> = row.get(8)?;
            let duration_i64: Option<i64> = row.get(9)?;
            let updated_at_ms: i64 = row.get(10)?;
            let is_lossless = if has_lossless_col {
                row.get::<_, i64>(11)? != 0
            } else {
                false
            };
            let (exif_taken_at_ms, exif_checked) = if has_exif_cols {
                (row.get::<_, Option<i64>>(12)?, row.get::<_, i64>(13)? != 0)
            } else {
                (None, false)
            };

            Ok(MediaHashRecord {
                path,
                mtime_secs,
                size_bytes: u64::try_from(size_i64).unwrap_or(0),
                kind,
                dhash: dhash_i64.map(i64::cast_unsigned),
                audio_key,
                width: width_i64.and_then(|v| u32::try_from(v).ok()),
                height: height_i64.and_then(|v| u32::try_from(v).ok()),
                bitrate: bitrate_i64.and_then(|v| u32::try_from(v).ok()),
                duration_ms: duration_i64.and_then(|v| u64::try_from(v).ok()),
                updated_at: DateTime::from_timestamp_millis(updated_at_ms)
                    .unwrap_or(DateTime::UNIX_EPOCH),
                is_lossless,
                exif_taken_at_ms,
                exif_checked,
            })
        })
        .optional()?;

    Ok(record)
}

pub(crate) fn upsert_media_hash(
    conn: &Connection,
    record: &MediaHashRecord,
) -> Result<(), StorageError> {
    let mut stmt = conn.prepare_cached(UPSERT_MEDIA_HASH_SQL)?;
    execute_upsert(&mut stmt, record)
}

pub(crate) fn upsert_media_hashes_batch(
    conn: &mut Connection,
    records: &[MediaHashRecord],
) -> Result<(), StorageError> {
    if records.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        let mut stmt = tx.prepare_cached(UPSERT_MEDIA_HASH_SQL)?;
        for record in records {
            execute_upsert(&mut stmt, record)?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn delete_media_hashes_older_than(
    conn: &Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let cutoff_ms = cutoff.timestamp_millis();
    let mut stmt = match conn.prepare_cached("DELETE FROM media_hashes WHERE updated_at_ms < ?1") {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn execute_upsert(stmt: &mut Statement<'_>, record: &MediaHashRecord) -> Result<(), StorageError> {
    let size_i64 = i64::try_from(record.size_bytes).unwrap_or(i64::MAX);
    let dhash_i64 = record.dhash.map(u64::cast_signed);
    let width_i64 = record.width.map(i64::from);
    let height_i64 = record.height.map(i64::from);
    let bitrate_i64 = record.bitrate.map(i64::from);
    let duration_i64 = record
        .duration_ms
        .map(|v| i64::try_from(v).unwrap_or(i64::MAX));
    let updated_at_ms = record.updated_at.timestamp_millis();
    let is_lossless_i64 = i64::from(record.is_lossless);
    let exif_checked_i64 = i64::from(record.exif_checked);

    stmt.execute(params![
        record.path,
        record.mtime_secs,
        size_i64,
        record.kind,
        dhash_i64,
        record.audio_key,
        width_i64,
        height_i64,
        bitrate_i64,
        duration_i64,
        updated_at_ms,
        is_lossless_i64,
        record.exif_taken_at_ms,
        exif_checked_i64,
    ])?;
    Ok(())
}
