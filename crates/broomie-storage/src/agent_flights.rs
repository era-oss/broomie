use std::io::{Read, Write};

use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use rusqlite::{Connection, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::{is_missing_column_error, is_missing_table_error};

/// Maximum persisted size (bytes of compact JSON) of `agent_flight_sessions.checkpoint_json`.
///
/// Larger checkpoint arrays are truncated to their newest entries (mirroring the flight vault's
/// oldest-first eviction) so the stored value is always a valid JSON array.
pub const MAX_FLIGHT_CHECKPOINT_JSON_BYTES: usize = 256 * 1024;
/// Maximum persisted size (bytes of compact JSON) of `agent_flight_sessions.timeline_json`.
///
/// Larger timelines are truncated to their newest events so the stored value is always a valid
/// JSON array.
pub const MAX_FLIGHT_TIMELINE_JSON_BYTES: usize = 256 * 1024;
/// Payloads at or below this size are stored as plain JSON text; larger ones are zlib-compressed.
const FLIGHT_JSON_COMPRESS_MIN_BYTES: usize = 512;
/// Upper bound when inflating a compressed checkpoint/timeline payload (zip-bomb guard).
const MAX_FLIGHT_JSON_DECOMPRESS_BYTES: usize = 8 * 1024 * 1024;

const ENCODING_JSON: &str = "json";
const ENCODING_ZLIB: &str = "zlib";
const ENCODING_GZIP: &str = "gzip";

const UPSERT_AGENT_FLIGHT_SESSION_SQL: &str = "INSERT INTO agent_flight_sessions (
        session_id, pid, harness_id, autonomy_flags_json, cwd,
        started_at_ms, ended_at_ms, status, checkpoint_json,
        total_tokens, estimated_usd, disk_written_bytes,
        outbound_sockets, files_mutated, timeline_json,
        checkpoint_encoding, checkpoint_blob, timeline_encoding, timeline_blob
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
    ON CONFLICT(session_id) DO UPDATE SET
        pid                 = excluded.pid,
        harness_id          = excluded.harness_id,
        autonomy_flags_json = excluded.autonomy_flags_json,
        cwd                 = excluded.cwd,
        started_at_ms       = excluded.started_at_ms,
        ended_at_ms         = excluded.ended_at_ms,
        status              = excluded.status,
        checkpoint_json     = excluded.checkpoint_json,
        total_tokens        = excluded.total_tokens,
        estimated_usd       = excluded.estimated_usd,
        disk_written_bytes  = excluded.disk_written_bytes,
        outbound_sockets    = excluded.outbound_sockets,
        files_mutated       = excluded.files_mutated,
        timeline_json       = excluded.timeline_json,
        checkpoint_encoding = excluded.checkpoint_encoding,
        checkpoint_blob     = excluded.checkpoint_blob,
        timeline_encoding   = excluded.timeline_encoding,
        timeline_blob       = excluded.timeline_blob";

const AGENT_FLIGHT_SESSION_COLUMNS: &str = "session_id, pid, harness_id, autonomy_flags_json, cwd,
    started_at_ms, ended_at_ms, status, checkpoint_json,
    total_tokens, estimated_usd, disk_written_bytes,
    outbound_sockets, files_mutated, timeline_json,
    checkpoint_encoding, checkpoint_blob, timeline_encoding, timeline_blob";

/// Pre-v14 column list used when a legacy read-only DB lacks the encoding/blob columns.
const LEGACY_AGENT_FLIGHT_SESSION_COLUMNS: &str = "session_id, pid, harness_id,
    autonomy_flags_json, cwd, started_at_ms, ended_at_ms, status, checkpoint_json,
    total_tokens, estimated_usd, disk_written_bytes,
    outbound_sockets, files_mutated, timeline_json,
    'json', NULL, 'json', NULL";

/// Persisted flight recorder session and blast-radius checkpoint metadata for an AI coding agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentFlightSessionRecord {
    /// Unique flight session identifier (primary key).
    pub session_id: String,
    /// OS process ID of the agent root process.
    pub pid: u32,
    /// Agent harness identifier (e.g. `"claude"`, `"codex"`).
    pub harness_id: String,
    /// JSON array of detected high-autonomy CLI flags.
    pub autonomy_flags_json: String,
    /// Canonical working directory captured for CoW checkpointing.
    pub cwd: Option<String>,
    /// UTC timestamp when the flight session started.
    pub started_at: DateTime<Utc>,
    /// UTC timestamp when the flight session ended, if finished/rewound.
    pub ended_at: Option<DateTime<Utc>>,
    /// Session status (e.g. `"active"`, `"checkpointed"`, `"rewound"`, `"closed"`).
    pub status: String,
    /// JSON array of protected CoW checkpoint entries inside `flight_vault`.
    ///
    /// Persisted capped at [`MAX_FLIGHT_CHECKPOINT_JSON_BYTES`] and zlib-compressed on disk.
    pub checkpoint_json: String,
    /// Cumulative tokens burned during the flight session.
    pub total_tokens: u64,
    /// Estimated USD cost accrued during the flight session.
    pub estimated_usd: f64,
    /// Total bytes written to disk attributed to the session.
    pub disk_written_bytes: u64,
    /// Number of outbound network sockets observed for the session subtree.
    pub outbound_sockets: u64,
    /// Number of files mutated by the session.
    pub files_mutated: u64,
    /// JSON array of correlated blast-radius timeline events.
    ///
    /// Persisted capped at [`MAX_FLIGHT_TIMELINE_JSON_BYTES`] and zlib-compressed on disk.
    pub timeline_json: String,
}

/// Caps a JSON array to at most `max_bytes` of compact JSON by keeping its newest (trailing)
/// elements, always returning valid JSON.
///
/// Payloads already within the cap are returned unchanged. Oversized payloads that are not a
/// JSON array (or not valid JSON) cannot be truncated element-wise and collapse to `"[]"`.
pub fn cap_json_array_keep_newest(json: &str, max_bytes: usize) -> String {
    if json.len() <= max_bytes {
        return json.to_string();
    }
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        tracing::warn!(
            len = json.len(),
            max_bytes,
            "oversized flight JSON payload is not an array; storing empty array"
        );
        return "[]".to_string();
    };
    // Walk from the newest element backwards, keeping as many as fit including `[`, `]` and commas.
    let mut kept: Vec<String> = Vec::new();
    let mut used = 2usize;
    for item in items.iter().rev() {
        let Ok(encoded) = serde_json::to_string(item) else {
            continue;
        };
        let sep = usize::from(!kept.is_empty());
        let next = used.saturating_add(encoded.len()).saturating_add(sep);
        if next > max_bytes {
            break;
        }
        used = next;
        kept.push(encoded);
    }
    kept.reverse();
    tracing::debug!(
        original_items = items.len(),
        kept_items = kept.len(),
        max_bytes,
        "truncated oversized flight JSON array to newest entries"
    );
    let mut out = String::with_capacity(used);
    out.push('[');
    out.push_str(&kept.join(","));
    out.push(']');
    out
}

/// Encoded on-disk representation of a capped JSON payload: `(text, encoding, blob)`.
type EncodedPayload = (String, &'static str, Option<Vec<u8>>);

fn encode_flight_payload(json: &str, max_bytes: usize) -> Result<EncodedPayload, StorageError> {
    let capped = cap_json_array_keep_newest(json, max_bytes);
    if capped.len() <= FLIGHT_JSON_COMPRESS_MIN_BYTES {
        return Ok((capped, ENCODING_JSON, None));
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(capped.as_bytes())?;
    Ok((String::new(), ENCODING_ZLIB, Some(encoder.finish()?)))
}

fn inflate_bounded<R: Read>(decoder: R, field: &str, codec: &str) -> Result<String, StorageError> {
    let cap = (MAX_FLIGHT_JSON_DECOMPRESS_BYTES as u64).saturating_add(1);
    let mut buf = Vec::new();
    decoder.take(cap).read_to_end(&mut buf).map_err(|err| {
        StorageError::DataCorruption(format!(
            "failed to decompress {codec} agent flight {field} payload: {err}"
        ))
    })?;
    if buf.len() > MAX_FLIGHT_JSON_DECOMPRESS_BYTES {
        return Err(StorageError::DataCorruption(format!(
            "{codec} agent flight {field} payload exceeded {MAX_FLIGHT_JSON_DECOMPRESS_BYTES}-byte limit"
        )));
    }
    String::from_utf8(buf).map_err(|err| {
        StorageError::DataCorruption(format!(
            "{codec} agent flight {field} payload is not valid UTF-8: {err}"
        ))
    })
}

fn decode_flight_payload(
    field: &str,
    encoding: &str,
    text: String,
    blob: Option<Vec<u8>>,
) -> Result<String, StorageError> {
    let require_blob = |blob: Option<Vec<u8>>| {
        blob.ok_or_else(|| {
            StorageError::DataCorruption(format!(
                "missing {field} blob for {encoding}-encoded agent flight session"
            ))
        })
    };
    match encoding {
        // Legacy (pre-v14) and small payloads are stored as plain JSON text.
        ENCODING_JSON | "" => Ok(text),
        ENCODING_ZLIB => {
            let compressed = require_blob(blob)?;
            inflate_bounded(
                ZlibDecoder::new(compressed.as_slice()),
                field,
                ENCODING_ZLIB,
            )
        }
        ENCODING_GZIP => {
            let compressed = require_blob(blob)?;
            inflate_bounded(GzDecoder::new(compressed.as_slice()), field, ENCODING_GZIP)
        }
        other => Err(StorageError::DataCorruption(format!(
            "unsupported agent flight {field} encoding '{other}'"
        ))),
    }
}

pub(crate) struct PreparedFlightPayloads {
    checkpoint_text: String,
    checkpoint_encoding: &'static str,
    checkpoint_blob: Option<Vec<u8>>,
    timeline_text: String,
    timeline_encoding: &'static str,
    timeline_blob: Option<Vec<u8>>,
}

pub(crate) fn prepare_flight_session_payloads(
    rec: &AgentFlightSessionRecord,
) -> Result<PreparedFlightPayloads, StorageError> {
    let (checkpoint_text, checkpoint_encoding, checkpoint_blob) =
        encode_flight_payload(&rec.checkpoint_json, MAX_FLIGHT_CHECKPOINT_JSON_BYTES)?;
    let (timeline_text, timeline_encoding, timeline_blob) =
        encode_flight_payload(&rec.timeline_json, MAX_FLIGHT_TIMELINE_JSON_BYTES)?;
    Ok(PreparedFlightPayloads {
        checkpoint_text,
        checkpoint_encoding,
        checkpoint_blob,
        timeline_text,
        timeline_encoding,
        timeline_blob,
    })
}

pub(crate) fn upsert_agent_flight_session_prepared(
    conn: &Connection,
    rec: &AgentFlightSessionRecord,
    payloads: &PreparedFlightPayloads,
) -> Result<(), StorageError> {
    let pid_i64 = i64::from(rec.pid);
    let started_at_ms = rec.started_at.timestamp_millis();
    let ended_at_ms = rec.ended_at.map(|ts| ts.timestamp_millis());
    let total_tokens_i64 = i64::try_from(rec.total_tokens).unwrap_or(i64::MAX);
    let disk_written_i64 = i64::try_from(rec.disk_written_bytes).unwrap_or(i64::MAX);
    let outbound_sockets_i64 = i64::try_from(rec.outbound_sockets).unwrap_or(i64::MAX);
    let files_mutated_i64 = i64::try_from(rec.files_mutated).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(UPSERT_AGENT_FLIGHT_SESSION_SQL)?;
    stmt.execute(params![
        rec.session_id,
        pid_i64,
        rec.harness_id,
        rec.autonomy_flags_json,
        rec.cwd,
        started_at_ms,
        ended_at_ms,
        rec.status,
        payloads.checkpoint_text,
        total_tokens_i64,
        rec.estimated_usd,
        disk_written_i64,
        outbound_sockets_i64,
        files_mutated_i64,
        payloads.timeline_text,
        payloads.checkpoint_encoding,
        payloads.checkpoint_blob,
        payloads.timeline_encoding,
        payloads.timeline_blob,
    ])?;
    Ok(())
}

/// Row as stored on disk, before transparent payload decoding.
pub(crate) struct RawFlightRow {
    record: AgentFlightSessionRecord,
    checkpoint_encoding: String,
    checkpoint_blob: Option<Vec<u8>>,
    timeline_encoding: String,
    timeline_blob: Option<Vec<u8>>,
}

impl RawFlightRow {
    pub(crate) fn decode(self) -> Result<AgentFlightSessionRecord, StorageError> {
        let mut record = self.record;
        record.checkpoint_json = decode_flight_payload(
            "checkpoint",
            &self.checkpoint_encoding,
            std::mem::take(&mut record.checkpoint_json),
            self.checkpoint_blob,
        )?;
        record.timeline_json = decode_flight_payload(
            "timeline",
            &self.timeline_encoding,
            std::mem::take(&mut record.timeline_json),
            self.timeline_blob,
        )?;
        Ok(record)
    }
}

/// Runs `query` with the v14 column list, falling back to the legacy (pre-v14) column list when a
/// read-only DB lacks the encoding/blob columns. Returns `Ok(None)` when the table is absent.
fn query_flight_rows<P: rusqlite::Params + Copy>(
    conn: &Connection,
    sql_template: &str,
    bind: P,
) -> Result<Option<Vec<RawFlightRow>>, StorageError> {
    for columns in [
        AGENT_FLIGHT_SESSION_COLUMNS,
        LEGACY_AGENT_FLIGHT_SESSION_COLUMNS,
    ] {
        let sql = sql_template.replace("{COLUMNS}", columns);
        let mut stmt = match conn.prepare_cached(&sql) {
            Ok(stmt) => stmt,
            Err(err) if is_missing_table_error(&err) => return Ok(None),
            Err(err) if is_missing_column_error(&err) => continue,
            Err(err) => return Err(StorageError::Sqlite(err)),
        };
        let rows = stmt.query_map(bind, map_agent_flight_session_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        return Ok(Some(out));
    }
    Ok(None)
}

pub(crate) fn select_agent_flight_session_raw(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<RawFlightRow>, StorageError> {
    let rows = query_flight_rows(
        conn,
        "SELECT {COLUMNS}
         FROM agent_flight_sessions
         WHERE session_id = ?1",
        params![session_id],
    )?;
    Ok(rows.and_then(|rows| rows.into_iter().next()))
}

pub(crate) fn list_agent_flight_sessions_raw(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<RawFlightRow>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = query_flight_rows(
        conn,
        "SELECT {COLUMNS}
         FROM agent_flight_sessions
         ORDER BY started_at_ms DESC, session_id DESC
         LIMIT ?1",
        params![limit_i64],
    )?;
    Ok(rows.unwrap_or_default())
}

pub(crate) fn update_agent_flight_status(
    conn: &Connection,
    session_id: &str,
    status: &str,
    ended_at: Option<DateTime<Utc>>,
) -> Result<bool, StorageError> {
    let ended_at_ms = ended_at.map(|ts| ts.timestamp_millis());
    let mut stmt = conn.prepare_cached(
        "UPDATE agent_flight_sessions
         SET status = ?2,
             ended_at_ms = COALESCE(?3, ended_at_ms)
         WHERE session_id = ?1",
    )?;
    let updated = stmt.execute(params![session_id, status, ended_at_ms])?;
    Ok(updated > 0)
}

pub(crate) fn prune_finished_flight_sessions_before(
    conn: &Connection,
    cutoff: DateTime<Utc>,
) -> Result<usize, StorageError> {
    let cutoff_ms = cutoff.timestamp_millis();
    let mut stmt = match conn.prepare_cached(
        "DELETE FROM agent_flight_sessions
         WHERE status IN ('rewound', 'closed')
           AND COALESCE(ended_at_ms, started_at_ms) < ?1",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(0),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let deleted = stmt.execute(params![cutoff_ms])?;
    Ok(deleted)
}

fn map_agent_flight_session_row(row: &Row<'_>) -> rusqlite::Result<RawFlightRow> {
    let session_id: String = row.get(0)?;
    let pid_i64: i64 = row.get(1)?;
    let harness_id: String = row.get(2)?;
    let autonomy_flags_json: String = row.get(3)?;
    let cwd: Option<String> = row.get(4)?;
    let started_at_ms: i64 = row.get(5)?;
    let ended_at_ms: Option<i64> = row.get(6)?;
    let status: String = row.get(7)?;
    let checkpoint_json: String = row.get(8)?;
    let total_tokens_i64: i64 = row.get(9)?;
    let estimated_usd: f64 = row.get(10)?;
    let disk_written_i64: i64 = row.get(11)?;
    let outbound_sockets_i64: i64 = row.get(12)?;
    let files_mutated_i64: i64 = row.get(13)?;
    let timeline_json: String = row.get(14)?;
    let checkpoint_encoding: String = row.get(15)?;
    let checkpoint_blob: Option<Vec<u8>> = row.get(16)?;
    let timeline_encoding: String = row.get(17)?;
    let timeline_blob: Option<Vec<u8>> = row.get(18)?;

    Ok(RawFlightRow {
        record: AgentFlightSessionRecord {
            session_id,
            pid: u32::try_from(pid_i64).unwrap_or(0),
            harness_id,
            autonomy_flags_json,
            cwd,
            started_at: DateTime::from_timestamp_millis(started_at_ms)
                .unwrap_or(DateTime::UNIX_EPOCH),
            ended_at: ended_at_ms
                .map(|ms| DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::UNIX_EPOCH)),
            status,
            checkpoint_json,
            total_tokens: u64::try_from(total_tokens_i64).unwrap_or(0),
            estimated_usd,
            disk_written_bytes: u64::try_from(disk_written_i64).unwrap_or(0),
            outbound_sockets: u64::try_from(outbound_sockets_i64).unwrap_or(0),
            files_mutated: u64::try_from(files_mutated_i64).unwrap_or(0),
            timeline_json,
        },
        checkpoint_encoding,
        checkpoint_blob,
        timeline_encoding,
        timeline_blob,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big_array(n: usize) -> String {
        let items: Vec<serde_json::Value> = (0..n)
            .map(
                |i| serde_json::json!({"seq": i, "path": format!("/tmp/workspace/file_{i:06}.rs")}),
            )
            .collect();
        serde_json::to_string(&items).expect("serialize")
    }

    #[test]
    fn cap_keeps_small_payload_unchanged() {
        let json = r#"[{"a":1}]"#;
        assert_eq!(cap_json_array_keep_newest(json, 1024), json);
        // Non-array payloads within the cap are never rewritten.
        assert_eq!(cap_json_array_keep_newest("{}", 1024), "{}");
    }

    #[test]
    fn cap_truncates_to_newest_valid_json_within_limit() {
        let json = big_array(5_000);
        let capped = cap_json_array_keep_newest(&json, 4096);
        assert!(capped.len() <= 4096, "len {}", capped.len());
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&capped).expect("valid json");
        assert!(!parsed.is_empty());
        assert_eq!(parsed.last().and_then(|v| v["seq"].as_u64()), Some(4_999));
        let seqs: Vec<u64> = parsed.iter().filter_map(|v| v["seq"].as_u64()).collect();
        assert!(seqs.windows(2).all(|w| w[1] == w[0] + 1), "order preserved");
    }

    #[test]
    fn cap_collapses_oversized_non_array_or_invalid_json() {
        let big_obj = format!(r#"{{"k":"{}"}}"#, "x".repeat(100));
        assert_eq!(cap_json_array_keep_newest(&big_obj, 32), "[]");
        assert_eq!(cap_json_array_keep_newest(&"[".repeat(64), 32), "[]");
        // A single element larger than the cap cannot be kept.
        let one_huge = format!(r#"["{}"]"#, "y".repeat(100));
        assert_eq!(cap_json_array_keep_newest(&one_huge, 32), "[]");
    }

    #[test]
    fn encode_decode_round_trips_plain_and_compressed() {
        let small = r#"[{"kind":"checkpoint"}]"#;
        let (text, enc, blob) = encode_flight_payload(small, 1024).expect("encode small");
        assert_eq!(
            (text.as_str(), enc, blob.is_none()),
            (small, ENCODING_JSON, true)
        );
        let decoded = decode_flight_payload("timeline", enc, text, blob).expect("decode small");
        assert_eq!(decoded, small);

        let large = big_array(200);
        let (text, enc, blob) = encode_flight_payload(&large, 1 << 20).expect("encode large");
        assert!(text.is_empty());
        assert_eq!(enc, ENCODING_ZLIB);
        let blob_len = blob.as_ref().map_or(0, Vec::len);
        assert!(
            blob_len > 0 && blob_len < large.len(),
            "compressed {blob_len}"
        );
        let decoded = decode_flight_payload("timeline", enc, text, blob).expect("decode large");
        assert_eq!(decoded, large);
    }

    #[test]
    fn decode_rejects_corrupt_missing_or_unknown_payloads() {
        let err = decode_flight_payload("checkpoint", ENCODING_ZLIB, String::new(), None);
        assert!(matches!(err, Err(StorageError::DataCorruption(_))));
        let err = decode_flight_payload(
            "checkpoint",
            ENCODING_ZLIB,
            String::new(),
            Some(vec![1, 2, 3, 4]),
        );
        assert!(matches!(err, Err(StorageError::DataCorruption(_))));
        let err = decode_flight_payload("checkpoint", "brotli", String::new(), Some(vec![1]));
        assert!(matches!(err, Err(StorageError::DataCorruption(_))));
    }
}
