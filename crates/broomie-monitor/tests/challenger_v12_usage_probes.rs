#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, OpenOptions};
use std::io::Write;

use broomie_monitor::scan_agent_usage_at;
use broomie_platform::StandardPaths;
use broomie_storage::StorageDb;
use chrono::{Duration, TimeZone, Utc};
use tempfile::TempDir;

#[test]
fn challenger_ccusage_truncation_rotation_partial_and_corrupt_lines() {
    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let db = StorageDb::open(&paths.broomie_telemetry_db()).unwrap();

    let claude_dir = paths.home.join(".claude/projects/probe-repo");
    fs::create_dir_all(&claude_dir).unwrap();
    let log_path = claude_dir.join("sess-probe.jsonl");

    let now = Utc
        .with_ymd_and_hms(2026, 12, 6, 16, 0, 0)
        .single()
        .unwrap();
    let ts = (now - Duration::minutes(10)).to_rfc3339();

    let line1 = format!(
        "{{\"type\":\"assistant\",\"sessionId\":\"s1\",\"cwd\":\"/repo/a\",\"timestamp\":\"{ts}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":50,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":200}}}}}}\n"
    );
    let partial =
        "{\"type\":\"assistant\",\"sessionId\":\"s1\",\"message\":{\"model\":\"claude-sonnet-4-5\"";
    fs::write(&log_path, format!("{line1}{partial}")).unwrap();

    // 1. Cold scan consumes complete line1 (350 tok) and stops cleanly before partial trailing line.
    let r1 = scan_agent_usage_at(&paths, Some(&db), true, now).unwrap();
    assert_eq!(r1.totals.total_tokens, 350);

    // Unchanged partial trailing line: must NOT double count line1, must not crash.
    let r1_again = scan_agent_usage_at(&paths, Some(&db), true, now).unwrap();
    assert_eq!(r1_again.totals.total_tokens, 350);

    // 2. Append corrupt JSON line terminated with `\n`, then complete valid line2 -> corrupt line skipped, valid line2 counted.
    {
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        writeln!(f, ",\"broken_json\": [1, 2").unwrap();
        writeln!(f, "{{\"not_valid_json_at_all").unwrap();
        writeln!(
            f,
            "{{\"type\":\"assistant\",\"sessionId\":\"s1\",\"cwd\":\"/repo/a\",\"timestamp\":\"{ts}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":40,\"output_tokens\":10}}}}}}"
        )
        .unwrap();
    }
    let r2 = scan_agent_usage_at(&paths, Some(&db), true, now).unwrap();
    assert_eq!(r2.totals.total_tokens, 400);

    // 3. Truncation to shorter length resets byte_offset to 0 and re-aggregates cleanly.
    let shorter = format!(
        "{{\"type\":\"assistant\",\"sessionId\":\"s2\",\"cwd\":\"/repo/a\",\"timestamp\":\"{ts}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":12,\"output_tokens\":3}}}}}}\n"
    );
    assert!((shorter.len() as u64) < fs::metadata(&log_path).unwrap().len());
    fs::write(&log_path, &shorter).unwrap();
    let r3 = scan_agent_usage_at(&paths, Some(&db), true, now).unwrap();
    assert_eq!(r3.totals.total_tokens, 15);

    // 4. Rotation via rename + recreate (new inode) resets offset even when new file is LARGER than previous offset.
    let rotated_backup = claude_dir.join("sess-probe.jsonl.1.bak");
    fs::rename(&log_path, &rotated_backup).unwrap();
    let larger_rotated = format!("{shorter}{shorter}{shorter}{shorter}");
    fs::write(&log_path, &larger_rotated).unwrap();
    let r4 = scan_agent_usage_at(&paths, Some(&db), true, now).unwrap();
    assert_eq!(r4.totals.total_tokens, 60);

    // 5. Stat-only cache hit after persisted scan.
    let r5 = scan_agent_usage_at(&paths, Some(&db), false, now + Duration::seconds(5)).unwrap();
    assert_eq!(r5.files_cache_hit, 1);
    assert_eq!(r5.totals.total_tokens, 60);
}

#[test]
fn challenger_ccusage_5h_rolling_window_boundary_and_mcp_bloat_threshold() {
    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let db = StorageDb::open(&paths.broomie_telemetry_db()).unwrap();

    let claude_dir = paths.home.join(".claude/projects/window-probe");
    fs::create_dir_all(&claude_dir).unwrap();

    // Anchor on exact 15-minute boundary: 15:00:00Z -> window_start_secs = 10:00:00Z.
    let now = Utc
        .with_ymd_and_hms(2026, 12, 6, 15, 0, 0)
        .single()
        .unwrap();
    // 10:00:00Z -> bucket_start = 10:00:00Z (10:15:00 > 10:00:00 -> INCLUDED)
    let ts_inside_edge = (now - Duration::hours(5)).to_rfc3339();
    // 09:59:59Z -> bucket_start = 09:45:00Z (09:45:00 + 15m == 10:00:00 -> NOT > 10:00:00 -> EXCLUDED)
    let ts_outside_edge = (now - Duration::hours(5) - Duration::seconds(1)).to_rfc3339();

    // Session A: Turn 1 has 59_999 prompt context tokens -> must NOT trigger bloat alert.
    // Session B: Turn 1 has 60_000 cache_create_tokens -> MUST trigger bloat alert.
    let jsonl = format!(
        concat!(
            "{{\"type\":\"assistant\",\"sessionId\":\"sess-under\",\"timestamp\":\"{ts_outside}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":50000,\"output_tokens\":100,\"cache_creation_input_tokens\":9999,\"cache_read_input_tokens\":0}}}}}}\n",
            "{{\"type\":\"assistant\",\"sessionId\":\"sess-at\",\"timestamp\":\"{ts_inside}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":50,\"cache_creation_input_tokens\":60000,\"cache_read_input_tokens\":0}}}}}}\n"
        ),
        ts_outside = ts_outside_edge,
        ts_inside = ts_inside_edge,
    );
    fs::write(claude_dir.join("boundary.jsonl"), jsonl).unwrap();

    let report = scan_agent_usage_at(&paths, Some(&db), true, now).unwrap();
    assert_eq!(report.totals.total_tokens, 60_099 + 60_150);
    // Only the 10:00:00Z bucket is inside the 5h rolling window at 15:00:00Z.
    assert_eq!(report.rolling_window.window_tokens, 60_150);
    // Only `sess-at` (>= 60_000) triggers MCP bloat alert, not `sess-under` (59_999).
    assert_eq!(report.mcp_bloat_alerts.len(), 1);
    assert_eq!(report.mcp_bloat_alerts[0].session_id, "sess-at");

    // Advancing 15 minutes to 15:15:00Z rolls off the 10:00:00Z bucket via stat-only cache hit.
    let later = now + Duration::minutes(15);
    let shifted = scan_agent_usage_at(&paths, Some(&db), false, later).unwrap();
    assert_eq!(shifted.files_cache_hit, 1);
    assert_eq!(shifted.rolling_window.window_tokens, 0);
}
