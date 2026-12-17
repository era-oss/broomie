use chrono::{DateTime, Duration, Utc};
use rusqlite::Connection;
use tempfile::TempDir;

use broomie_storage::{
    AppSleepStateRecord, LATEST_SCHEMA_VERSION, McpBaselineRecord, NetworkFlowRollupRecord,
    QuarantineEntryRecord, StorageDb, TriggerRuleRecord,
};

fn ok<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

fn some<T>(opt: Option<T>, ctx: &str) -> T {
    match opt {
        Some(val) => val,
        None => panic!("{ctx}: expected Some"),
    }
}

fn utc_ms(ts: DateTime<Utc>) -> DateTime<Utc> {
    some(
        DateTime::from_timestamp_millis(ts.timestamp_millis()),
        "valid timestamp millis",
    )
}

fn make_rollup(
    bucket_start_ms: i64,
    pid: u32,
    process_name: &str,
    remote_ip: &str,
    country_code: Option<&str>,
    asn: Option<u32>,
    rx_bytes: u64,
    tx_bytes: u64,
) -> NetworkFlowRollupRecord {
    NetworkFlowRollupRecord {
        id: 0,
        bucket_start_ms,
        bucket_secs: 60,
        pid,
        process_name: process_name.to_string(),
        app_group: format!("app.{process_name}"),
        remote_ip: remote_ip.to_string(),
        remote_port: 443,
        protocol: "tcp".to_string(),
        asn,
        asn_org: asn.map(|a| format!("AS{a} Example Net")),
        country_code: country_code.map(ToString::to_string),
        service_name: Some("https".to_string()),
        rx_bytes,
        tx_bytes,
    }
}

fn make_trigger(id: &str, name: &str, created_at_ms: i64) -> TriggerRuleRecord {
    TriggerRuleRecord {
        id: id.to_string(),
        name: name.to_string(),
        enabled: true,
        metric: "ram_percent".to_string(),
        comparator: "gte".to_string(),
        threshold_value: 85.5,
        sustained_secs: 60,
        action_kind: "os_notification".to_string(),
        action_target: Some("memory-pressure".to_string()),
        cooldown_secs: 300,
        last_triggered_ms: None,
        created_at_ms,
        updated_at_ms: created_at_ms,
    }
}

fn make_sleep_state(
    app_id: &str,
    state: &str,
    slept_at_ms: i64,
    woken_at_ms: Option<i64>,
) -> AppSleepStateRecord {
    AppSleepStateRecord {
        app_id: app_id.to_string(),
        display_name: format!("App {app_id}"),
        platform: "linux".to_string(),
        state: state.to_string(),
        suspended_pids_json: "[1001,1002]".to_string(),
        disabled_units_json: "[\"demo.service\"]".to_string(),
        estimated_ram_bytes: 512 * 1024 * 1024,
        slept_at_ms,
        woken_at_ms,
    }
}

fn make_quarantine_entry(
    id: &str,
    status: &str,
    quarantined_at_ms: i64,
    restored_at_ms: Option<i64>,
) -> QuarantineEntryRecord {
    QuarantineEntryRecord {
        id: id.to_string(),
        original_path: format!("/home/alice/Downloads/{id}.sh"),
        quarantine_path: format!("/home/alice/.local/share/broomie/quarantine/blobs/{id}.bqv"),
        blake3_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        size_bytes: 4096,
        unix_mode: 0o755,
        reason: "Suspicious curl-pipe-sh dropper".to_string(),
        rule_id: "pup.curl_pipe_sh".to_string(),
        severity: "high".to_string(),
        cipher_suite: "chacha20-poly1305".to_string(),
        nonce_hex: "00112233445566778899aabb".to_string(),
        quarantined_at_ms,
        restored_at_ms,
        status: status.to_string(),
    }
}

const BASELINE_SCHEMA_V10_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS audit_logs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id     TEXT NOT NULL,
    timestamp_ms   INTEGER NOT NULL,
    cleaner_id     TEXT NOT NULL,
    path           TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    deletion_mode  TEXT NOT NULL,
    risk_level     TEXT NOT NULL,
    outcome        TEXT NOT NULL,
    error_msg      TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (timestamp_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS dir_snapshots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL,
    captured_at_ms  INTEGER NOT NULL,
    dir_path        TEXT NOT NULL,
    category        TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL,
    file_count      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_path_ts ON dir_snapshots (dir_path, captured_at_ms);
CREATE INDEX IF NOT EXISTS idx_dir_snapshots_ts ON dir_snapshots (captured_at_ms);
CREATE TABLE IF NOT EXISTS process_write_samples (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at_ms       INTEGER NOT NULL,
    pid                  INTEGER NOT NULL,
    process_name         TEXT NOT NULL,
    app_group            TEXT NOT NULL,
    bytes_written_delta  INTEGER NOT NULL,
    rate_bytes_per_sec   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proc_writes_ts_group
    ON process_write_samples (captured_at_ms, app_group, process_name);
CREATE TABLE IF NOT EXISTS media_hashes (
    path          TEXT PRIMARY KEY,
    mtime_secs    INTEGER NOT NULL,
    size_bytes    INTEGER NOT NULL,
    kind          TEXT NOT NULL,
    dhash         INTEGER,
    audio_key     TEXT,
    width         INTEGER,
    height        INTEGER,
    bitrate       INTEGER,
    duration_ms   INTEGER,
    updated_at_ms INTEGER NOT NULL,
    is_lossless   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_media_hashes_updated_at ON media_hashes (updated_at_ms);
CREATE TABLE IF NOT EXISTS sentinel_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at_ms INTEGER NOT NULL,
    app_name       TEXT NOT NULL,
    trigger_path   TEXT NOT NULL,
    event_kind     TEXT NOT NULL,
    remnant_count  INTEGER NOT NULL,
    remnant_bytes  INTEGER NOT NULL,
    detail_json    TEXT NOT NULL,
    acknowledged   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sentinel_events_ts ON sentinel_events (captured_at_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS recovery_sessions (
    id                  TEXT PRIMARY KEY,
    source_path         TEXT NOT NULL,
    source_kind         TEXT NOT NULL,
    filesystem          TEXT NOT NULL,
    scan_mode           TEXT NOT NULL,
    tier_mask           INTEGER NOT NULL,
    total_bytes         INTEGER NOT NULL,
    scanned_bytes       INTEGER NOT NULL,
    status              TEXT NOT NULL,
    bad_ranges_json     TEXT NOT NULL DEFAULT '[]',
    candidate_count     INTEGER NOT NULL DEFAULT 0,
    created_at_ms       INTEGER NOT NULL,
    updated_at_ms       INTEGER NOT NULL,
    last_scanned_offset INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_recovery_sessions_updated
    ON recovery_sessions (updated_at_ms DESC, created_at_ms DESC, id DESC);
CREATE TABLE IF NOT EXISTS recovery_candidates (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       TEXT NOT NULL REFERENCES recovery_sessions(id) ON DELETE CASCADE,
    tier             INTEGER NOT NULL,
    offset           INTEGER NOT NULL,
    extents_json     TEXT NOT NULL,
    size_bytes       INTEGER NOT NULL,
    kind             TEXT NOT NULL,
    category         TEXT NOT NULL,
    original_name    TEXT,
    virtual_path     TEXT,
    validation_level TEXT NOT NULL,
    recoverability   TEXT NOT NULL,
    intact_pct       INTEGER,
    timestamps_json  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session ON recovery_candidates (session_id, id);
CREATE INDEX IF NOT EXISTS idx_recovery_candidates_session_cat
    ON recovery_candidates (session_id, category, recoverability);
CREATE VIRTUAL TABLE IF NOT EXISTS recovery_candidates_fts USING fts5(
    original_name, virtual_path,
    content='recovery_candidates', content_rowid='id',
    tokenize='trigram'
);
CREATE TRIGGER IF NOT EXISTS trg_recovery_candidates_ai
AFTER INSERT ON recovery_candidates BEGIN
    INSERT INTO recovery_candidates_fts(rowid, original_name, virtual_path)
    VALUES (new.id, new.original_name, new.virtual_path);
END;
CREATE TRIGGER IF NOT EXISTS trg_recovery_candidates_ad
AFTER DELETE ON recovery_candidates BEGIN
    INSERT INTO recovery_candidates_fts(recovery_candidates_fts, rowid, original_name, virtual_path)
    VALUES ('delete', old.id, old.original_name, old.virtual_path);
END;
CREATE TRIGGER IF NOT EXISTS trg_recovery_candidates_au
AFTER UPDATE ON recovery_candidates BEGIN
    INSERT INTO recovery_candidates_fts(recovery_candidates_fts, rowid, original_name, virtual_path)
    VALUES ('delete', old.id, old.original_name, old.virtual_path);
    INSERT INTO recovery_candidates_fts(rowid, original_name, virtual_path)
    VALUES (new.id, new.original_name, new.virtual_path);
END;
CREATE TABLE IF NOT EXISTS disk_snapshots (
    id               TEXT PRIMARY KEY,
    root_path        TEXT NOT NULL,
    label            TEXT,
    captured_at_ms   INTEGER NOT NULL,
    total_bytes      INTEGER NOT NULL,
    file_count       INTEGER NOT NULL,
    dir_count        INTEGER NOT NULL,
    payload_json     TEXT NOT NULL DEFAULT '',
    payload_encoding TEXT NOT NULL DEFAULT 'json',
    payload_blob     BLOB
);
CREATE INDEX IF NOT EXISTS idx_disk_snapshots_root_time
    ON disk_snapshots (root_path, captured_at_ms DESC);
CREATE TABLE IF NOT EXISTS smart_samples (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id             TEXT NOT NULL,
    model                 TEXT NOT NULL,
    protocol              TEXT NOT NULL,
    sampled_at_ms         INTEGER NOT NULL,
    grade                 TEXT NOT NULL,
    temperature_c         INTEGER,
    wear_percent          INTEGER,
    reallocated_sectors   INTEGER,
    pending_sectors       INTEGER,
    uncorrectable_sectors INTEGER,
    command_timeouts      INTEGER,
    reported_uncorrect    INTEGER,
    nvme_critical_warning INTEGER,
    nvme_available_spare  INTEGER,
    nvme_media_errors     INTEGER,
    reasons_json          TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_smart_samples_device_time
    ON smart_samples (device_id, sampled_at_ms DESC);
CREATE TABLE IF NOT EXISTS privacy_rollback_entries (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id        TEXT NOT NULL,
    target_key     TEXT NOT NULL,
    previous_value TEXT NOT NULL,
    applied_value  TEXT NOT NULL,
    applied_at_ms  INTEGER NOT NULL,
    reverted_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_privacy_rollback_rule_time
    ON privacy_rollback_entries (rule_id, applied_at_ms DESC);
CREATE TABLE IF NOT EXISTS install_traces (
    id                  TEXT PRIMARY KEY,
    app_name            TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    roots_json          TEXT NOT NULL,
    added_paths_json    TEXT NOT NULL,
    modified_paths_json TEXT NOT NULL,
    total_added_bytes   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_install_traces_created_at
    ON install_traces (created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS vault_entries (
    id             TEXT PRIMARY KEY,
    original_path  TEXT NOT NULL,
    vault_path     TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    blake3_hex     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    watched_root   TEXT NOT NULL,
    used_cow_clone INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_vault_entries_expires_at ON vault_entries (expires_at ASC);
CREATE INDEX IF NOT EXISTS idx_vault_entries_created_at ON vault_entries (created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS agent_usage_offsets (
    file_path       TEXT PRIMARY KEY,
    harness_id      TEXT NOT NULL,
    inode           INTEGER NOT NULL DEFAULT 0,
    byte_offset     INTEGER NOT NULL DEFAULT 0,
    mtime_ms        INTEGER NOT NULL DEFAULT 0,
    file_size_bytes INTEGER NOT NULL DEFAULT 0,
    aggregated_json TEXT NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_usage_offsets_harness
    ON agent_usage_offsets (harness_id, updated_at_ms DESC);
CREATE TABLE IF NOT EXISTS mcp_baselines (
    server_id          TEXT PRIMARY KEY,
    config_path        TEXT NOT NULL,
    server_name        TEXT NOT NULL,
    entrypoint_cmd     TEXT NOT NULL,
    entrypoint_blake3  TEXT NOT NULL,
    lockfile_blake3    TEXT,
    schema_blake3      TEXT NOT NULL,
    tools_count        INTEGER NOT NULL DEFAULT 0,
    resources_count    INTEGER NOT NULL DEFAULT 0,
    prompts_count      INTEGER NOT NULL DEFAULT 0,
    canonical_manifest TEXT NOT NULL,
    approved_at_ms     INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_baselines_path ON mcp_baselines (config_path, server_name);
CREATE TABLE IF NOT EXISTS agent_flight_sessions (
    session_id          TEXT PRIMARY KEY,
    pid                 INTEGER NOT NULL,
    harness_id          TEXT NOT NULL,
    autonomy_flags_json TEXT NOT NULL DEFAULT '[]',
    cwd                 TEXT,
    started_at_ms       INTEGER NOT NULL,
    ended_at_ms         INTEGER,
    status              TEXT NOT NULL,
    checkpoint_json     TEXT NOT NULL DEFAULT '[]',
    total_tokens        INTEGER NOT NULL DEFAULT 0,
    estimated_usd       REAL NOT NULL DEFAULT 0.0,
    disk_written_bytes  INTEGER NOT NULL DEFAULT 0,
    outbound_sockets    INTEGER NOT NULL DEFAULT 0,
    files_mutated       INTEGER NOT NULL DEFAULT 0,
    timeline_json       TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_agent_flight_sessions_started
    ON agent_flight_sessions (started_at_ms DESC, session_id DESC);
CREATE TABLE IF NOT EXISTS signed_cleanup_proposals (
    proposal_hash       TEXT PRIMARY KEY,
    uri                 TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    expires_at_ms       INTEGER NOT NULL,
    source_tool         TEXT NOT NULL,
    summary             TEXT NOT NULL,
    deletion_mode       TEXT NOT NULL,
    plan_json           TEXT NOT NULL,
    signature_mac_hex   TEXT NOT NULL,
    signature_kind      TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',
    acted_at_ms         INTEGER
);
CREATE INDEX IF NOT EXISTS idx_signed_proposals_created
    ON signed_cleanup_proposals (created_at_ms DESC, status);
"#;

#[test]
fn network_flow_rollups_batch_insert_and_query_filters() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    assert_eq!(LATEST_SCHEMA_VERSION, 14);

    assert_eq!(
        ok(db.insert_network_flow_rollups_batch(&[]), "empty batch"),
        0
    );

    let batch = vec![
        make_rollup(
            1_000,
            101,
            "firefox",
            "1.1.1.1",
            Some("US"),
            Some(13335),
            10_000,
            2_000,
        ),
        make_rollup(
            2_000,
            101,
            "Firefox",
            "8.8.8.8",
            Some("DE"),
            Some(15169),
            5_000,
            1_000,
        ),
        make_rollup(
            3_000,
            202,
            "curl",
            "93.184.216.34",
            Some("US"),
            Some(15133),
            20_000,
            500,
        ),
        make_rollup(4_000, 303, "sshd", "192.168.1.50", None, None, 1_500, 3_000),
    ];
    assert_eq!(
        ok(
            db.insert_network_flow_rollups_batch(&batch),
            "insert rollup batch"
        ),
        4
    );

    // Zero limit and inverted window return empty.
    assert!(
        ok(
            db.query_network_flow_rollups(0, 10_000, None, None, 0),
            "limit 0"
        )
        .is_empty()
    );
    assert!(
        ok(
            db.query_network_flow_rollups(5_000, 1_000, None, None, 10),
            "inverted range"
        )
        .is_empty()
    );

    // Inclusive range query ordered newest first.
    let all = ok(
        db.query_network_flow_rollups(1_000, 4_000, None, None, 10),
        "query all",
    );
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].bucket_start_ms, 4_000);
    assert_eq!(all[0].country_code, None);
    assert_eq!(all[3].bucket_start_ms, 1_000);
    assert!(all.iter().all(|r| r.id > 0));

    // Process filter is case-insensitive.
    let firefox_only = ok(
        db.query_network_flow_rollups(0, 10_000, Some("firefox"), None, 10),
        "filter process",
    );
    assert_eq!(firefox_only.len(), 2);
    assert_eq!(firefox_only[0].bucket_start_ms, 2_000);
    assert_eq!(firefox_only[1].bucket_start_ms, 1_000);

    // Country filter is case-insensitive and excludes NULL country rows.
    let us_only = ok(
        db.query_network_flow_rollups(0, 10_000, None, Some("us"), 10),
        "filter country",
    );
    assert_eq!(us_only.len(), 2);
    assert_eq!(us_only[0].process_name, "curl");
    assert_eq!(us_only[1].process_name, "firefox");

    // Combined process + country + limit.
    let firefox_us = ok(
        db.query_network_flow_rollups(0, 10_000, Some("firefox"), Some("US"), 1),
        "combined filter",
    );
    assert_eq!(firefox_us.len(), 1);
    assert_eq!(firefox_us[0].remote_ip, "1.1.1.1");
}

#[test]
fn trigger_rules_crud_and_mark_fired() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    assert!(ok(db.list_trigger_rules(), "empty trigger list").is_empty());

    let mut r1 = make_trigger("rule-ram", "High RAM", 1_000);
    let r2 = make_trigger("rule-cpu", "High CPU", 2_000);
    ok(db.upsert_trigger_rule(&r1), "insert r1");
    ok(db.upsert_trigger_rule(&r2), "insert r2");

    let listed = ok(db.list_trigger_rules(), "list 2 rules");
    assert_eq!(listed, vec![r1.clone(), r2.clone()]);

    // Conflict update modifies fields in place.
    r1.enabled = false;
    r1.threshold_value = 92.0;
    r1.updated_at_ms = 3_000;
    ok(db.upsert_trigger_rule(&r1), "update r1");

    // Mark fired updates last_triggered_ms and returns false when missing.
    assert!(ok(
        db.mark_trigger_rule_fired("rule-ram", 4_500),
        "mark fired"
    ));
    assert!(!ok(
        db.mark_trigger_rule_fired("missing-rule", 4_500),
        "mark missing"
    ));

    let after_fire = ok(db.list_trigger_rules(), "list after fire");
    assert!(!after_fire[0].enabled);
    assert_eq!(after_fire[0].threshold_value, 92.0);
    assert_eq!(after_fire[0].last_triggered_ms, Some(4_500));

    assert!(ok(db.delete_trigger_rule("rule-cpu"), "delete r2"));
    assert!(!ok(db.delete_trigger_rule("rule-cpu"), "delete r2 again"));
    assert_eq!(ok(db.list_trigger_rules(), "remaining").len(), 1);
}

#[test]
fn app_sleep_state_crud_and_lifecycle() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    assert!(ok(db.list_app_sleep_states(), "empty sleep list").is_empty());
    assert!(ok(db.get_app_sleep_state("firefox"), "missing sleep").is_none());

    let mut s1 = make_sleep_state("firefox", "sleeping", 1_000, None);
    let s2 = make_sleep_state("slack", "sleeping", 2_000, None);
    ok(db.upsert_app_sleep_state(&s1), "insert s1");
    ok(db.upsert_app_sleep_state(&s2), "insert s2");

    let fetched = some(
        ok(db.get_app_sleep_state("firefox"), "get s1"),
        "s1 present",
    );
    assert_eq!(fetched, s1);

    // Transition firefox to woken via upsert.
    s1.state = "woken".to_string();
    s1.woken_at_ms = Some(5_000);
    ok(db.upsert_app_sleep_state(&s1), "wake s1");

    let states = ok(db.list_app_sleep_states(), "list sleep states");
    assert_eq!(states.len(), 2);
    assert_eq!(states[0], s2);
    assert_eq!(states[1], s1);
}

#[test]
fn quarantine_entries_crud_filtering_and_status_updates() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    assert!(ok(db.list_quarantine_entries(None, 10), "empty list").is_empty());
    assert!(ok(db.get_quarantine_entry("missing"), "missing").is_none());

    let q1 = make_quarantine_entry("q-1", "quarantined", 1_000, None);
    let q2 = make_quarantine_entry("q-2", "quarantined", 3_000, None);
    let q3 = make_quarantine_entry("q-3", "restored", 2_000, Some(2_500));
    ok(db.upsert_quarantine_entry(&q1), "insert q1");
    ok(db.upsert_quarantine_entry(&q2), "insert q2");
    ok(db.upsert_quarantine_entry(&q3), "insert q3");

    assert_eq!(
        some(ok(db.get_quarantine_entry("q-1"), "get q1"), "q1 present"),
        q1
    );
    assert!(ok(db.list_quarantine_entries(None, 0), "limit 0").is_empty());

    let all = ok(db.list_quarantine_entries(None, 10), "list all");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].id, "q-2");
    assert_eq!(all[1].id, "q-3");
    assert_eq!(all[2].id, "q-1");

    let active_only = ok(
        db.list_quarantine_entries(Some("quarantined"), 10),
        "list quarantined",
    );
    assert_eq!(active_only.len(), 2);
    assert_eq!(active_only[0].id, "q-2");
    assert_eq!(active_only[1].id, "q-1");

    assert!(ok(
        db.mark_quarantine_status("q-1", "restored", Some(9_000)),
        "mark q1 restored"
    ));
    assert!(!ok(
        db.mark_quarantine_status("missing", "purged", Some(9_000)),
        "mark missing"
    ));

    let q1_after = some(
        ok(db.get_quarantine_entry("q-1"), "get q1 after"),
        "q1 exists",
    );
    assert_eq!(q1_after.status, "restored");
    assert_eq!(q1_after.restored_at_ms, Some(9_000));
}

#[test]
fn v11_retention_pruning_rules_protect_triggers_sleeping_apps_and_quarantined_files() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    let now = utc_ms(Utc::now());
    let old_ms = (now - Duration::days(45)).timestamp_millis();
    let expired_rollup_ms = (now - Duration::days(400)).timestamp_millis();
    let recent_ms = (now - Duration::days(2)).timestamp_millis();

    // 1. network_flow_rollups: >365d expired pruned, 2d row rolled up to 3600s and kept.
    ok(
        db.insert_network_flow_rollups_batch(&[
            make_rollup(
                expired_rollup_ms,
                10,
                "old_proc",
                "1.1.1.1",
                Some("US"),
                Some(13335),
                100,
                50,
            ),
            make_rollup(
                recent_ms,
                20,
                "new_proc",
                "8.8.8.8",
                Some("US"),
                Some(15169),
                200,
                100,
            ),
        ]),
        "seed rollups",
    );

    // 2. trigger_rules: NEVER auto-deleted regardless of age.
    ok(
        db.upsert_trigger_rule(&make_trigger("old-trigger", "Ancient Rule", old_ms)),
        "seed trigger",
    );

    // 3. app_sleep_state: 'sleeping' NEVER auto-deleted even if ancient; old 'woken' pruned.
    ok(
        db.upsert_app_sleep_state(&make_sleep_state("keep-sleeping", "sleeping", old_ms, None)),
        "seed sleeping app",
    );
    ok(
        db.upsert_app_sleep_state(&make_sleep_state(
            "prune-woken",
            "woken",
            old_ms,
            Some(old_ms),
        )),
        "seed old woken app",
    );
    ok(
        db.upsert_app_sleep_state(&make_sleep_state(
            "keep-woken-recent",
            "woken",
            old_ms,
            Some(recent_ms),
        )),
        "seed recent woken app",
    );

    // 4. quarantine_entries: 'quarantined' NEVER auto-deleted even if ancient; old 'restored' pruned.
    ok(
        db.upsert_quarantine_entry(&make_quarantine_entry(
            "keep-quarantined",
            "quarantined",
            old_ms,
            None,
        )),
        "seed quarantined entry",
    );
    ok(
        db.upsert_quarantine_entry(&make_quarantine_entry(
            "prune-restored",
            "restored",
            old_ms,
            Some(old_ms),
        )),
        "seed old restored entry",
    );
    ok(
        db.upsert_quarantine_entry(&make_quarantine_entry(
            "keep-restored-recent",
            "restored",
            old_ms,
            Some(recent_ms),
        )),
        "seed recent restored entry",
    );

    let pruned = ok(
        db.prune_retention_all(now - Duration::days(30)),
        "prune retention all",
    );
    // 1 old network rollup + 1 old woken app + 1 old restored quarantine = 3.
    assert_eq!(pruned, 3);

    let rollups_after = ok(
        db.query_network_flow_rollups(0, now.timestamp_millis(), None, None, 10),
        "rollups after prune",
    );
    assert_eq!(rollups_after.len(), 1);
    assert_eq!(rollups_after[0].process_name, "new_proc");

    let triggers_after = ok(db.list_trigger_rules(), "triggers after prune");
    assert_eq!(triggers_after.len(), 1);
    assert_eq!(triggers_after[0].id, "old-trigger");

    assert!(ok(db.get_app_sleep_state("keep-sleeping"), "sleeping kept").is_some());
    assert!(
        ok(
            db.get_app_sleep_state("keep-woken-recent"),
            "recent woken kept"
        )
        .is_some()
    );
    assert!(ok(db.get_app_sleep_state("prune-woken"), "old woken pruned").is_none());

    assert!(
        ok(
            db.get_quarantine_entry("keep-quarantined"),
            "quarantined kept"
        )
        .is_some()
    );
    assert!(
        ok(
            db.get_quarantine_entry("keep-restored-recent"),
            "recent restored kept"
        )
        .is_some()
    );
    assert!(
        ok(
            db.get_quarantine_entry("prune-restored"),
            "old restored pruned"
        )
        .is_none()
    );
}

#[test]
fn v10_to_v11_migration_preserves_data_and_ro_v10_degrades_gracefully() {
    let tmp = ok(TempDir::new(), "tempdir");
    let v10_path = tmp.path().join("legacy_v10.db");
    let now = utc_ms(Utc::now());
    let now_ms = now.timestamp_millis();

    {
        let conn = ok(Connection::open(&v10_path), "create raw v10");
        ok(conn.execute_batch(BASELINE_SCHEMA_V10_DDL), "v10 ddl");
        ok(
            conn.execute("INSERT INTO schema_migrations (version) VALUES (10)", []),
            "insert v10 mig",
        );
        ok(
            conn.pragma_update(None, "user_version", 10_i64),
            "set user_version=10",
        );
        ok(
            conn.execute(
                "INSERT INTO audit_logs (
                    session_id, timestamp_ms, cleaner_id, path, size_bytes,
                    deletion_mode, risk_level, outcome, error_msg
                 ) VALUES ('v10-s1', ?1, 'dev.cargo', '/tmp/v10', 4096, 'Trash', 'Safe', 'Trashed', NULL)",
                [now_ms],
            ),
            "seed v10 audit",
        );
        ok(
            conn.execute(
                "INSERT INTO mcp_baselines (
                    server_id, config_path, server_name, entrypoint_cmd,
                    entrypoint_blake3, lockfile_blake3, schema_blake3,
                    tools_count, resources_count, prompts_count,
                    canonical_manifest, approved_at_ms, updated_at_ms
                 ) VALUES ('v10-srv', '/home/u/.claude.json', 'fs', 'node srv.js',
                           'aaaa', NULL, 'bbbb', 3, 0, 0, '{}', ?1, ?1)",
                [now_ms],
            ),
            "seed v10 mcp baseline",
        );
    }

    // 1. V10 DB opened strictly read-only reads V10 rows and degrades V11 queries gracefully.
    let ro_v10 = some(
        ok(StorageDb::open_read_only(&v10_path), "open v10 ro"),
        "v10 exists",
    );
    assert_eq!(ok(ro_v10.list_audit_logs(10), "ro v10 audits").len(), 1);
    let baseline: McpBaselineRecord = some(
        ok(ro_v10.get_mcp_baseline("v10-srv"), "ro v10 baseline"),
        "v10 baseline exists",
    );
    assert_eq!(baseline.server_name, "fs");

    assert!(
        ok(
            ro_v10.query_network_flow_rollups(0, now_ms, None, None, 10),
            "ro v10 rollups fallback"
        )
        .is_empty()
    );
    assert!(ok(ro_v10.list_trigger_rules(), "ro v10 trigger rules fallback").is_empty());
    assert!(
        ok(
            ro_v10.list_app_sleep_states(),
            "ro v10 sleep states fallback"
        )
        .is_empty()
    );
    assert!(
        ok(
            ro_v10.get_app_sleep_state("firefox"),
            "ro v10 get sleep fallback"
        )
        .is_none()
    );
    assert!(
        ok(
            ro_v10.get_quarantine_entry("q1"),
            "ro v10 get quarantine fallback"
        )
        .is_none()
    );
    assert!(
        ok(
            ro_v10.list_quarantine_entries(None, 10),
            "ro v10 list quarantine fallback"
        )
        .is_empty()
    );
    drop(ro_v10);

    // 2. RW open upgrades V10 -> V11 cleanly and preserves all V10 rows.
    let rw = ok(StorageDb::open(&v10_path), "upgrade v10 -> v11");
    assert_eq!(ok(rw.list_audit_logs(10), "v10 audits preserved").len(), 1);
    assert!(ok(rw.get_mcp_baseline("v10-srv"), "v10 baseline preserved").is_some());

    // New V11 writes succeed immediately after upgrade.
    let rollup = make_rollup(
        now_ms,
        777,
        "cargo",
        "1.1.1.1",
        Some("US"),
        Some(13335),
        1024,
        512,
    );
    let trig = make_trigger("t-v11", "Disk Low", now_ms);
    let sleep = make_sleep_state("app-v11", "sleeping", now_ms, None);
    let quar = make_quarantine_entry("q-v11", "quarantined", now_ms, None);

    assert_eq!(
        ok(
            rw.insert_network_flow_rollups_batch(std::slice::from_ref(&rollup)),
            "write v11 rollup"
        ),
        1
    );
    ok(rw.upsert_trigger_rule(&trig), "write v11 trigger");
    ok(rw.upsert_app_sleep_state(&sleep), "write v11 sleep");
    ok(rw.upsert_quarantine_entry(&quar), "write v11 quarantine");
    drop(rw);

    // 3. Read-only V11 reads cleanly and rejects all V11 writes.
    let ro_v11 = some(
        ok(StorageDb::open_read_only(&v10_path), "open v11 ro"),
        "v11 exists",
    );
    assert_eq!(
        ok(
            ro_v11.query_network_flow_rollups(0, now_ms, None, None, 10),
            "ro v11 rollups"
        )
        .len(),
        1
    );
    assert_eq!(ok(ro_v11.list_trigger_rules(), "ro v11 triggers").len(), 1);
    assert_eq!(ok(ro_v11.list_app_sleep_states(), "ro v11 sleeps").len(), 1);
    assert_eq!(
        ok(
            ro_v11.list_quarantine_entries(None, 10),
            "ro v11 quarantine"
        )
        .len(),
        1
    );

    assert!(ro_v11.insert_network_flow_rollups_batch(&[rollup]).is_err());
    assert!(ro_v11.upsert_trigger_rule(&trig).is_err());
    assert!(ro_v11.delete_trigger_rule("t-v11").is_err());
    assert!(ro_v11.mark_trigger_rule_fired("t-v11", now_ms).is_err());
    assert!(ro_v11.upsert_app_sleep_state(&sleep).is_err());
    assert!(ro_v11.upsert_quarantine_entry(&quar).is_err());
    assert!(
        ro_v11
            .mark_quarantine_status("q-v11", "restored", Some(now_ms))
            .is_err()
    );
    drop(ro_v11);

    // 4. Verify schema metadata upgraded cleanly to LATEST_SCHEMA_VERSION.
    let raw = ok(Connection::open(&v10_path), "inspect upgraded metadata");
    let uv: i64 = ok(
        raw.query_row("PRAGMA user_version", [], |r| r.get(0)),
        "read user_version",
    );
    let max_mig: i64 = ok(
        raw.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        }),
        "read max migration",
    );
    assert_eq!(uv, LATEST_SCHEMA_VERSION);
    assert_eq!(max_mig, LATEST_SCHEMA_VERSION);
}
