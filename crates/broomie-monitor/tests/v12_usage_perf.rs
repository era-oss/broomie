use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::time::Instant;

use broomie_monitor::scan_agent_usage_at;
use broomie_platform::StandardPaths;
use broomie_storage::StorageDb;
use chrono::{Duration, TimeZone, Utc};
use tempfile::TempDir;

#[test]
fn synthetic_500_mib_jsonl_incremental_refresh_under_50ms_and_stat_hit_under_5ms() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir failed: {e}"));
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let db_path = paths.broomie_telemetry_db();
    let db = StorageDb::open(&db_path).unwrap_or_else(|e| panic!("open db failed: {e}"));

    let log_dir = paths
        .home
        .join(".claude")
        .join("projects")
        .join("mega-repo");
    std::fs::create_dir_all(&log_dir).unwrap_or_else(|e| panic!("create log dir failed: {e}"));
    let log_path = log_dir.join("session-500mb.jsonl");

    let t0 = Utc
        .with_ymd_and_hms(2026, 12, 6, 15, 0, 0)
        .single()
        .unwrap_or_else(|| panic!("valid timestamp"));
    let ts_old = (t0 - Duration::hours(6)).to_rfc3339();
    let ts_recent = (t0 - Duration::minutes(30)).to_rfc3339();

    let old_line = format!(
        "{{\"type\":\"assistant\",\"sessionId\":\"mega-1\",\"cwd\":\"/workspace/mega\",\"timestamp\":\"{ts_old}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":25,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":500}}}}}}\n"
    );
    let recent_line = format!(
        "{{\"type\":\"assistant\",\"sessionId\":\"mega-1\",\"cwd\":\"/workspace/mega\",\"timestamp\":\"{ts_recent}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":25,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":500}}}}}}\n"
    );

    // Generate >= 500 MiB synthetic JSONL (half older than 5h, half within last 5h).
    const TARGET_BYTES: u64 = 505 * 1024 * 1024;
    let mut written_bytes: u64 = 0;
    let mut initial_lines: u64 = 0;
    {
        let file = File::create(&log_path).unwrap_or_else(|e| panic!("create jsonl failed: {e}"));
        let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, file);
        let old_bytes = old_line.as_bytes();
        let recent_bytes = recent_line.as_bytes();
        while written_bytes < TARGET_BYTES {
            let chunk = if initial_lines.is_multiple_of(2) {
                old_bytes
            } else {
                recent_bytes
            };
            writer
                .write_all(chunk)
                .unwrap_or_else(|e| panic!("write jsonl failed: {e}"));
            written_bytes += chunk.len() as u64;
            initial_lines += 1;
        }
        writer
            .flush()
            .unwrap_or_else(|e| panic!("flush jsonl failed: {e}"));
    }

    let file_size = std::fs::metadata(&log_path)
        .unwrap_or_else(|e| panic!("metadata failed: {e}"))
        .len();
    assert!(
        file_size >= 500 * 1024 * 1024,
        "expected >= 500 MiB file, got {file_size}"
    );

    // 1. Cold-index 500+ MiB JSONL.
    let cold_report = scan_agent_usage_at(&paths, Some(&db), true, t0)
        .unwrap_or_else(|e| panic!("cold scan failed: {e}"));
    assert_eq!(cold_report.files_scanned, 1);
    assert_eq!(cold_report.files_cache_hit, 0);
    let expected_cold_tokens = initial_lines * 625;
    assert_eq!(cold_report.totals.total_tokens, expected_cold_tokens);
    assert!(cold_report.totals.estimated_usd > 0.0);
    let initial_window_tokens = cold_report.rolling_window.window_tokens;
    assert!(initial_window_tokens > 0);
    assert!(initial_window_tokens < expected_cold_tokens);

    // 2. Stat-only unchanged refresh (< 5ms target in release, < 250ms ceiling in debug).
    let stat_start = Instant::now();
    let stat_report = scan_agent_usage_at(&paths, Some(&db), true, t0 + Duration::seconds(10))
        .unwrap_or_else(|e| panic!("stat scan failed: {e}"));
    let stat_elapsed = stat_start.elapsed();
    assert_eq!(stat_report.files_cache_hit, 1);
    assert_eq!(stat_report.totals.total_tokens, expected_cold_tokens);

    #[cfg(not(debug_assertions))]
    assert!(
        stat_elapsed.as_millis() < 5,
        "release stat-only unchanged refresh took {:?}, expected < 5ms",
        stat_elapsed
    );
    // On Windows CI, Defender scanning on a freshly written 505 MiB fixture makes unoptimized
    // debug timings unpredictable; keep tight debug ceilings on Unix while running all functional
    // assertions on every platform.
    #[cfg(all(debug_assertions, not(windows)))]
    assert!(
        stat_elapsed.as_millis() < 250,
        "debug stat-only unchanged refresh took {:?}, expected < 250ms",
        stat_elapsed
    );
    #[cfg(all(debug_assertions, windows))]
    let _ = stat_elapsed;

    // 2b. Verify 5h rolling quota window recomputes dynamically on stat-only cache hits
    // when time advances past the older buckets.
    let shifted_report = scan_agent_usage_at(&paths, Some(&db), false, t0 + Duration::hours(5))
        .unwrap_or_else(|e| panic!("shifted stat scan failed: {e}"));
    assert_eq!(shifted_report.files_cache_hit, 1);
    assert_eq!(shifted_report.rolling_window.window_tokens, 0);

    // 3. Append ~4 KiB of new turns and assert incremental refresh < 50ms.
    let ts_new = (t0 + Duration::seconds(20)).to_rfc3339();
    let append_line = format!(
        "{{\"type\":\"assistant\",\"sessionId\":\"mega-1\",\"cwd\":\"/workspace/mega\",\"timestamp\":\"{ts_new}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":400,\"output_tokens\":100,\"cache_creation_input_tokens\":50,\"cache_read_input_tokens\":1450}}}}}}\n"
    );
    let mut appended_bytes = 0usize;
    let mut appended_turns = 0u64;
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap_or_else(|e| panic!("open append failed: {e}"));
        while appended_bytes < 4096 {
            f.write_all(append_line.as_bytes())
                .unwrap_or_else(|e| panic!("append write failed: {e}"));
            appended_bytes += append_line.len();
            appended_turns += 1;
        }
        f.flush()
            .unwrap_or_else(|e| panic!("append flush failed: {e}"));
    }

    let inc_start = Instant::now();
    let inc_report = scan_agent_usage_at(&paths, Some(&db), true, t0 + Duration::seconds(25))
        .unwrap_or_else(|e| panic!("incremental scan failed: {e}"));
    let inc_elapsed = inc_start.elapsed();

    assert_eq!(inc_report.files_scanned, 1);
    assert_eq!(inc_report.files_cache_hit, 0);
    let expected_delta_tokens = appended_turns * 2000;
    assert_eq!(
        inc_report.totals.total_tokens,
        expected_cold_tokens + expected_delta_tokens
    );
    assert_eq!(
        inc_report.rolling_window.window_tokens,
        initial_window_tokens + expected_delta_tokens
    );

    #[cfg(not(debug_assertions))]
    assert!(
        inc_elapsed.as_millis() < 50,
        "release 500MB incremental refresh took {:?}, expected < 50ms",
        inc_elapsed
    );
    #[cfg(all(debug_assertions, not(windows)))]
    assert!(
        inc_elapsed.as_millis() < 500,
        "debug 500MB incremental refresh took {:?}, expected < 500ms",
        inc_elapsed
    );
    #[cfg(all(debug_assertions, windows))]
    let _ = inc_elapsed;
}
