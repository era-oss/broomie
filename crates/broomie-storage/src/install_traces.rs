use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

const UPSERT_INSTALL_TRACE_SQL: &str = "INSERT INTO install_traces (
        id, app_name, created_at, roots_json, added_paths_json, modified_paths_json, total_added_bytes
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
    ON CONFLICT(id) DO UPDATE SET
        app_name            = excluded.app_name,
        created_at          = excluded.created_at,
        roots_json          = excluded.roots_json,
        added_paths_json    = excluded.added_paths_json,
        modified_paths_json = excluded.modified_paths_json,
        total_added_bytes   = excluded.total_added_bytes";

const INSTALL_TRACE_COLUMNS: &str = "id, app_name, created_at, roots_json, added_paths_json, modified_paths_json, total_added_bytes";

/// Persisted snapshot of filesystem changes observed during an application install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallTraceRecord {
    /// Unique trace identifier (primary key).
    pub id: String,
    /// Human-readable application or installer name.
    pub app_name: String,
    /// UTC timestamp when the trace was recorded.
    pub created_at: DateTime<Utc>,
    /// Root directories included in the before/after diff.
    pub roots: Vec<String>,
    /// Newly created filesystem paths detected after installation.
    pub added_paths: Vec<String>,
    /// Existing filesystem paths modified during installation.
    pub modified_paths: Vec<String>,
    /// Total bytes added across `added_paths`.
    pub total_added_bytes: u64,
}

pub(crate) fn save_install_trace(
    conn: &Connection,
    rec: &InstallTraceRecord,
) -> Result<(), StorageError> {
    let created_at_str = format_utc_rfc3339(rec.created_at);
    let roots_json = encode_string_vec(&rec.roots);
    let added_paths_json = encode_string_vec(&rec.added_paths);
    let modified_paths_json = encode_string_vec(&rec.modified_paths);
    let total_added_i64 = i64::try_from(rec.total_added_bytes).unwrap_or(i64::MAX);

    let mut stmt = conn.prepare_cached(UPSERT_INSTALL_TRACE_SQL)?;
    stmt.execute(params![
        rec.id,
        rec.app_name,
        created_at_str,
        roots_json,
        added_paths_json,
        modified_paths_json,
        total_added_i64,
    ])?;
    Ok(())
}

pub(crate) fn list_install_traces(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<InstallTraceRecord>, StorageError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let sql = format!(
        "SELECT {INSTALL_TRACE_COLUMNS}
         FROM install_traces
         ORDER BY created_at DESC, id DESC
         LIMIT ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(Vec::new()),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let rows = stmt.query_map(params![limit_i64], read_raw_install_trace_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(parse_raw_install_trace(row?)?);
    }
    Ok(out)
}

pub(crate) fn get_install_trace(
    conn: &Connection,
    id: &str,
) -> Result<Option<InstallTraceRecord>, StorageError> {
    let sql = format!(
        "SELECT {INSTALL_TRACE_COLUMNS}
         FROM install_traces
         WHERE id = ?1"
    );
    let mut stmt = match conn.prepare_cached(&sql) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => return Ok(None),
        Err(err) => return Err(StorageError::Sqlite(err)),
    };
    let raw = stmt
        .query_row(params![id], read_raw_install_trace_row)
        .optional()?;
    raw.map(parse_raw_install_trace).transpose()
}

pub(crate) fn delete_install_trace(conn: &Connection, id: &str) -> Result<bool, StorageError> {
    let mut stmt = conn.prepare_cached("DELETE FROM install_traces WHERE id = ?1")?;
    let deleted = stmt.execute(params![id])?;
    Ok(deleted > 0)
}

struct RawInstallTrace {
    id: String,
    app_name: String,
    created_at: String,
    roots_json: String,
    added_paths_json: String,
    modified_paths_json: String,
    total_added_bytes: i64,
}

fn read_raw_install_trace_row(row: &Row<'_>) -> rusqlite::Result<RawInstallTrace> {
    Ok(RawInstallTrace {
        id: row.get(0)?,
        app_name: row.get(1)?,
        created_at: row.get(2)?,
        roots_json: row.get(3)?,
        added_paths_json: row.get(4)?,
        modified_paths_json: row.get(5)?,
        total_added_bytes: row.get(6)?,
    })
}

fn parse_raw_install_trace(raw: RawInstallTrace) -> Result<InstallTraceRecord, StorageError> {
    Ok(InstallTraceRecord {
        id: raw.id,
        app_name: raw.app_name,
        created_at: parse_utc_rfc3339(&raw.created_at)?,
        roots: decode_string_vec(&raw.roots_json)?,
        added_paths: decode_string_vec(&raw.added_paths_json)?,
        modified_paths: decode_string_vec(&raw.modified_paths_json)?,
        total_added_bytes: u64::try_from(raw.total_added_bytes).unwrap_or(0),
    })
}

/// Formats a UTC timestamp as fixed-width RFC 3339 so SQL `ORDER BY` matches chronological order.
pub(crate) fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn parse_utc_rfc3339(raw: &str) -> Result<DateTime<Utc>, StorageError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| {
            StorageError::DataCorruption(format!("invalid RFC 3339 timestamp '{raw}': {err}"))
        })
}

fn encode_string_vec(items: &[String]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut out = String::with_capacity(items.iter().map(|s| s.len() + 4).sum::<usize>() + 2);
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('"');
        for ch in item.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let b = c as u8;
                    out.push_str("\\u00");
                    out.push(HEX[usize::from(b >> 4)] as char);
                    out.push(HEX[usize::from(b & 0x0f)] as char);
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }
    out.push(']');
    out
}

fn decode_string_vec(input: &str) -> Result<Vec<String>, StorageError> {
    let mut cursor = JsonArrayParser::new(input);
    cursor.parse_string_array()
}

struct JsonArrayParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonArrayParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_string_array(&mut self) -> Result<Vec<String>, StorageError> {
        self.skip_ws();
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.skip_ws();
            if self.pos != self.bytes.len() {
                return Err(StorageError::DataCorruption(
                    "trailing characters after JSON array".to_string(),
                ));
            }
            return Ok(items);
        }

        loop {
            self.skip_ws();
            items.push(self.parse_string()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(StorageError::DataCorruption(
                        "expected ',' or ']' in JSON string array".to_string(),
                    ));
                }
            }
        }

        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(StorageError::DataCorruption(
                "trailing characters after JSON array".to_string(),
            ));
        }
        Ok(items)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), StorageError> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(StorageError::DataCorruption(format!(
                "expected '{}' at byte offset {}",
                expected as char, self.pos
            ))),
        }
    }

    fn parse_string(&mut self) -> Result<String, StorageError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.bytes.get(self.pos).copied().ok_or_else(|| {
                        StorageError::DataCorruption("unterminated JSON escape".to_string())
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(StorageError::DataCorruption(
                                        "unpaired high surrogate in JSON string".to_string(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(StorageError::DataCorruption(
                                        "invalid low surrogate in JSON string".to_string(),
                                    ));
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    StorageError::DataCorruption(
                                        "invalid Unicode scalar in JSON string".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    StorageError::DataCorruption(
                                        "unpaired surrogate in JSON string".to_string(),
                                    )
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(StorageError::DataCorruption(format!(
                                "invalid JSON escape '\\{}'",
                                other as char
                            )));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(StorageError::DataCorruption(
                        "unescaped control character in JSON string".to_string(),
                    ));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|err| {
                        StorageError::DataCorruption(format!("invalid UTF-8 in JSON: {err}"))
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        StorageError::DataCorruption("unexpected EOF in JSON string".to_string())
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(StorageError::DataCorruption(
            "unterminated JSON string".to_string(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, StorageError> {
        let slice = self.bytes.get(self.pos..self.pos + 4).ok_or_else(|| {
            StorageError::DataCorruption("truncated \\uXXXX escape in JSON".to_string())
        })?;
        let hex = std::str::from_utf8(slice).map_err(|_| {
            StorageError::DataCorruption("non-UTF-8 \\uXXXX escape in JSON".to_string())
        })?;
        let val = u16::from_str_radix(hex, 16)
            .map_err(|_| StorageError::DataCorruption(format!("invalid hex in \\u{hex} escape")))?;
        self.pos += 4;
        Ok(val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_string_vec_roundtrip_matches_serde_json() {
        let samples = vec![
            vec![],
            vec![
                "/Applications/Test App.app".to_string(),
                r#"C:\Program Files\Foo"Bar\baz"#.to_string(),
                "line1\nline2\t\"quoted\"\x08\x0c\r".to_string(),
                "/Users/tên/Dự_Án/🚀/file".to_string(),
            ],
        ];
        for sample in samples {
            let encoded = encode_string_vec(&sample);
            let via_serde: Vec<String> =
                serde_json::from_str(&encoded).expect("serde_json parses encoded output");
            assert_eq!(via_serde, sample);

            let serde_encoded = serde_json::to_string(&sample).expect("serde encode");
            let decoded = decode_string_vec(&serde_encoded).expect("decode serde output");
            assert_eq!(decoded, sample);
        }

        // Surrogate pair decoding (`\uD83D\uDE80` -> `🚀`).
        let rocket = decode_string_vec(r#"["\uD83D\uDE80"]"#).expect("decode surrogate pair");
        assert_eq!(rocket, vec!["🚀".to_string()]);
    }

    #[test]
    fn json_string_vec_rejects_malformed_inputs() {
        for bad in [
            "",
            "{}",
            r#"["unterminated"#,
            r#"["a",]"#,
            r#"["a"] trailing"#,
        ] {
            assert!(decode_string_vec(bad).is_err(), "must reject: {bad}");
        }
    }
}
