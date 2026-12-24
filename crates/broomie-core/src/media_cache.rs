use std::path::Path;
use std::sync::Arc;

use broomie_analyzer::{CachedMediaHash, MediaHashCache, MediaKind};
use broomie_storage::{MediaHashRecord, StorageDb};
use chrono::{DateTime, Utc};

/// SQLite-backed [`MediaHashCache`] adapter backed by [`StorageDb`].
///
/// When `read_only` is `true`, [`MediaHashCache::put_batch`] is a strict no-op and never
/// writes to or creates any database files.
#[derive(Clone)]
pub struct StorageMediaHashCache {
    db: Option<Arc<StorageDb>>,
    read_only: bool,
}

impl StorageMediaHashCache {
    /// Creates a new [`StorageMediaHashCache`] wrapping an optional [`StorageDb`] handle.
    pub fn new(db: Option<Arc<StorageDb>>, read_only: bool) -> Self {
        Self { db, read_only }
    }

    /// Returns `true` if cache writes are disabled.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
}

impl MediaHashCache for StorageMediaHashCache {
    fn get(&self, path: &Path, mtime_secs: i64, size_bytes: u64) -> Option<CachedMediaHash> {
        let db = self.db.as_deref()?;
        let path_str = path.to_str()?;
        match db.get_media_hash(path_str, mtime_secs, size_bytes) {
            Ok(Some(rec)) => record_to_cached(rec),
            Ok(None) => None,
            Err(err) => {
                tracing::debug!(error = %err, path = %path.display(), "failed to read media hash cache");
                None
            }
        }
    }

    fn put_batch(&self, records: &[CachedMediaHash]) {
        if self.read_only || records.is_empty() {
            return;
        }
        let Some(db) = self.db.as_deref() else {
            return;
        };

        let now = Utc::now();
        let storage_records: Vec<MediaHashRecord> = records
            .iter()
            .filter_map(|rec| {
                let path = rec.path.to_str()?.to_string();
                Some(MediaHashRecord {
                    path,
                    mtime_secs: rec.mtime_secs,
                    size_bytes: rec.size_bytes,
                    kind: media_kind_to_str(rec.kind).to_string(),
                    dhash: rec.dhash,
                    audio_key: rec.audio_key.clone(),
                    width: rec.width,
                    height: rec.height,
                    bitrate: rec.bitrate,
                    duration_ms: rec.duration_ms,
                    updated_at: now,
                    is_lossless: rec.is_lossless,
                    exif_taken_at_ms: rec.exif_taken_at.map(|dt| dt.timestamp_millis()),
                    exif_checked: rec.exif_checked,
                })
            })
            .collect();

        if !storage_records.is_empty()
            && let Err(err) = db.upsert_media_hashes_batch(&storage_records)
        {
            tracing::debug!(error = %err, count = storage_records.len(), "failed to persist media hash cache batch");
        }
    }
}

fn media_kind_to_str(kind: MediaKind) -> &'static str {
    match kind {
        MediaKind::Image => "image",
        MediaKind::Audio => "audio",
        MediaKind::Video => "video",
    }
}

fn media_kind_from_str(raw: &str) -> Option<MediaKind> {
    match raw {
        "image" => Some(MediaKind::Image),
        "audio" => Some(MediaKind::Audio),
        "video" => Some(MediaKind::Video),
        _ => None,
    }
}

fn record_to_cached(rec: MediaHashRecord) -> Option<CachedMediaHash> {
    let kind = media_kind_from_str(rec.kind.as_str())?;
    Some(CachedMediaHash {
        path: rec.path.into(),
        mtime_secs: rec.mtime_secs,
        size_bytes: rec.size_bytes,
        kind,
        dhash: rec.dhash,
        audio_key: rec.audio_key,
        width: rec.width,
        height: rec.height,
        bitrate: rec.bitrate,
        duration_ms: rec.duration_ms,
        is_lossless: rec.is_lossless,
        exif_taken_at: rec
            .exif_taken_at_ms
            .and_then(DateTime::from_timestamp_millis),
        exif_checked: rec.exif_checked,
    })
}
