use chrono::{DateTime, Duration, Utc};
use tempfile::TempDir;

use broomie_storage::{
    AuditRecord, CleanerReclaimedBucket, DailyReclaimedBucket, InstallTraceRecord,
    LATEST_SCHEMA_VERSION, SpaceReclaimedAnalytics, StorageDb, VaultEntryRecord,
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

fn make_trace(
    id: &str,
    app_name: &str,
    created_at: DateTime<Utc>,
    bytes: u64,
) -> InstallTraceRecord {
    InstallTraceRecord {
        id: id.to_string(),
        app_name: app_name.to_string(),
        created_at,
        roots: vec![
            "/Applications".to_string(),
            "/Users/alice/Library".to_string(),
        ],
        added_paths: vec![
            format!("/Applications/{app_name}.app"),
            format!("/Users/alice/Library/Caches/{id}"),
        ],
        modified_paths: vec!["/Users/alice/Library/Preferences/com.apple.dock.plist".to_string()],
        total_added_bytes: bytes,
    }
}

fn make_vault_entry(
    id: &str,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    used_cow_clone: bool,
) -> VaultEntryRecord {
    VaultEntryRecord {
        id: id.to_string(),
        original_path: format!("/Users/alice/Projects/{id}/cache.bin"),
        vault_path: format!("/Users/alice/.local/share/broomie/vault/{id}"),
        size_bytes: 65_536,
        blake3_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        created_at,
        expires_at,
        watched_root: "/Users/alice/Projects".to_string(),
        used_cow_clone,
    }
}

fn make_audit(
    cleaner_id: &str,
    timestamp: DateTime<Utc>,
    size_bytes: u64,
    deletion_mode: &str,
    outcome: &str,
) -> AuditRecord {
    AuditRecord {
        id: None,
        session_id: "sess-analytics".to_string(),
        timestamp,
        cleaner_id: cleaner_id.to_string(),
        path: format!("/tmp/{cleaner_id}/{size_bytes}"),
        size_bytes,
        deletion_mode: deletion_mode.to_string(),
        risk_level: "Safe".to_string(),
        outcome: outcome.to_string(),
        error_msg: None,
    }
}

#[test]
fn install_traces_crud_ordering_json_escaping_and_upsert() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    let t0 = utc_ms(Utc::now() - Duration::hours(3));
    let t1 = utc_ms(Utc::now() - Duration::hours(1));

    let mut tr1 = make_trace("trace-a", "Slack", t0, 12_345);
    tr1.added_paths = vec![
        "/Applications/Slack \"Preview\".app".to_string(),
        "/Users/tên/Dự_Án/line1\nline2\t\\slash".to_string(),
    ];
    let tr2 = make_trace("trace-b", "Docker", t1, 98_765_432);
    // Same timestamp as tr2: tie-break by id DESC puts "trace-c" before "trace-b".
    let tr3 = make_trace("trace-c", "Zed", t1, 4_096);

    ok(db.save_install_trace(&tr1), "save tr1");
    ok(db.save_install_trace(&tr2), "save tr2");
    ok(db.save_install_trace(&tr3), "save tr3");

    let fetched = some(ok(db.get_install_trace("trace-a"), "get tr1"), "tr1 exists");
    assert_eq!(fetched, tr1);
    assert!(ok(db.get_install_trace("missing-trace"), "get missing").is_none());

    // Upsert updates existing record by id.
    let mut tr1_updated = tr1.clone();
    tr1_updated.app_name = "Slack Desktop".to_string();
    tr1_updated.total_added_bytes = 55_555;
    tr1_updated.modified_paths.push("/etc/hosts".to_string());
    ok(db.save_install_trace(&tr1_updated), "upsert tr1");
    assert_eq!(
        some(
            ok(db.get_install_trace("trace-a"), "get updated tr1"),
            "present"
        ),
        tr1_updated
    );

    assert!(ok(db.list_install_traces(0), "limit 0").is_empty());
    let top2 = ok(db.list_install_traces(2), "list top 2");
    assert_eq!(top2.len(), 2);
    assert_eq!(top2[0].id, "trace-c");
    assert_eq!(top2[1].id, "trace-b");

    let all = ok(db.list_install_traces(10), "list all");
    assert_eq!(all.len(), 3);
    assert_eq!(all[2].id, "trace-a");

    assert!(ok(db.delete_install_trace("trace-b"), "delete tr2"));
    assert!(!ok(db.delete_install_trace("trace-b"), "delete tr2 again"));
    assert!(ok(db.get_install_trace("trace-b"), "get deleted").is_none());
}

#[test]
fn vault_entries_crud_ordering_and_expiration_pruning() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    let now = utc_ms(Utc::now());

    let expired_old = make_vault_entry(
        "v-expired-1",
        now - Duration::days(10),
        now - Duration::hours(2),
        true,
    );
    let expired_exact = make_vault_entry("v-expired-exact", now - Duration::days(5), now, false);
    let active_future = make_vault_entry(
        "v-active",
        now - Duration::hours(1),
        now + Duration::days(7),
        true,
    );

    ok(db.insert_vault_entry(&expired_old), "insert v1");
    ok(db.insert_vault_entry(&expired_exact), "insert v2");
    ok(db.insert_vault_entry(&active_future), "insert v3");

    // Upsert existing entry updates fields cleanly.
    let mut active_updated = active_future.clone();
    active_updated.size_bytes = 131_072;
    active_updated.used_cow_clone = false;
    ok(db.insert_vault_entry(&active_updated), "upsert v3");
    assert_eq!(
        some(ok(db.get_vault_entry("v-active"), "get v3"), "v3 exists"),
        active_updated
    );
    assert!(ok(db.get_vault_entry("missing"), "get missing").is_none());

    assert!(ok(db.list_vault_entries(0), "limit 0").is_empty());
    let listed = ok(db.list_vault_entries(10), "list vault entries");
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].id, "v-active");
    assert_eq!(listed[1].id, "v-expired-exact");
    assert_eq!(listed[2].id, "v-expired-1");

    // Vault total bytes and eviction candidate ordering (oldest first).
    assert_eq!(ok(db.sum_vault_bytes(), "sum vault bytes"), 262_144);
    let eviction_top2 = ok(db.list_vault_eviction_candidates(2), "eviction top 2");
    assert_eq!(eviction_top2.len(), 2);
    assert_eq!(eviction_top2[0].id, "v-expired-1");
    assert_eq!(eviction_top2[1].id, "v-expired-exact");
    assert!(ok(db.list_vault_eviction_candidates(0), "eviction limit 0").is_empty());

    // Prune expired entries (expires_at <= now) returns the 2 expired records and leaves active_updated.
    let pruned = ok(db.prune_expired_vault_entries(now), "prune expired");
    assert_eq!(pruned.len(), 2);
    assert_eq!(pruned[0].id, "v-expired-1");
    assert_eq!(pruned[1].id, "v-expired-exact");

    let remaining = ok(db.list_vault_entries(10), "remaining vault entries");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0], active_updated);

    // Pruning again when nothing is expired returns empty Vec.
    assert!(ok(db.prune_expired_vault_entries(now), "second prune").is_empty());

    assert!(ok(db.delete_vault_entry("v-active"), "delete active"));
    assert!(!ok(db.delete_vault_entry("v-active"), "delete missing"));
    assert_eq!(ok(db.sum_vault_bytes(), "sum empty vault bytes"), 0);
}

#[test]
fn reclaimed_space_analytics_filters_outcomes_dry_runs_and_window() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    let now = utc_ms(Utc::now());
    let day_0 = now;
    let day_2 = now - Duration::days(2);
    let old_40d = now - Duration::days(40);

    let entries = vec![
        // Included: Trashed, Deleted, Shredded inside 30-day window.
        make_audit("browser.chrome", day_2, 1_000, "Trash", "Trashed"),
        make_audit("browser.chrome", day_0, 2_500, "Permanent", "Deleted"),
        make_audit("privacy.secrets", day_0, 500, "Shred", "Shredded"),
        make_audit("dev.cargo", day_2, 10_000, "Trash", "Trashed"),
        // Excluded: DryRun outcome or DryRun mode, Skipped, Failed, and outside 30-day window.
        make_audit("browser.chrome", day_0, 999_999, "DryRun", "DryRun"),
        make_audit("browser.chrome", day_0, 888_888, "DryRun", "Trashed"),
        make_audit("dev.cargo", day_0, 777_777, "Trash", "Skipped"),
        make_audit("dev.cargo", day_0, 666_666, "Permanent", "Failed"),
        make_audit("old.cleaner", old_40d, 555_555, "Trash", "Trashed"),
    ];
    ok(db.record_audits_batch(&entries), "seed audits");

    let analytics: SpaceReclaimedAnalytics =
        ok(db.reclaimed_space_analytics(30), "compute 30d analytics");

    assert_eq!(analytics.days, 30);
    assert_eq!(analytics.total_bytes, 14_000);
    assert_eq!(analytics.total_items, 4);

    let d2_str = day_2.format("%Y-%m-%d").to_string();
    let d0_str = day_0.format("%Y-%m-%d").to_string();
    assert_eq!(
        analytics.daily,
        vec![
            DailyReclaimedBucket {
                date: d2_str,
                bytes: 11_000,
                item_count: 2,
            },
            DailyReclaimedBucket {
                date: d0_str,
                bytes: 3_000,
                item_count: 2,
            },
        ]
    );

    assert_eq!(
        analytics.by_cleaner,
        vec![
            CleanerReclaimedBucket {
                cleaner_id: "dev.cargo".to_string(),
                bytes: 10_000,
                item_count: 1,
            },
            CleanerReclaimedBucket {
                cleaner_id: "browser.chrome".to_string(),
                bytes: 3_500,
                item_count: 2,
            },
            CleanerReclaimedBucket {
                cleaner_id: "privacy.secrets".to_string(),
                bytes: 500,
                item_count: 1,
            },
        ]
    );

    // Non-positive window returns empty analytics.
    let zero_win = ok(db.reclaimed_space_analytics(0), "0d analytics");
    assert_eq!(zero_win.total_bytes, 0);
    assert_eq!(zero_win.total_items, 0);
    assert!(zero_win.daily.is_empty());
    assert!(zero_win.by_cleaner.is_empty());
}

#[test]
fn read_only_v7_reads_cleanly_and_blocks_all_f12_f18_writes() {
    let tmp = ok(TempDir::new(), "tempdir");
    let db_path = tmp.path().join("v7_ro.db");
    let now = utc_ms(Utc::now());

    let trace = make_trace("t1", "AppOne", now, 2048);
    let vault = make_vault_entry("v1", now, now + Duration::days(1), true);

    {
        let rw = ok(StorageDb::open(&db_path), "open rw");
        assert_eq!(LATEST_SCHEMA_VERSION, 11);
        ok(rw.save_install_trace(&trace), "seed trace");
        ok(rw.insert_vault_entry(&vault), "seed vault");
        ok(
            rw.record_audit(&make_audit("system.temp", now, 4096, "Trash", "Trashed")),
            "seed audit",
        );
    }

    let ro = some(
        ok(StorageDb::open_read_only(&db_path), "open ro"),
        "db exists",
    );
    assert_eq!(
        ok(ro.list_install_traces(10), "ro list traces"),
        vec![trace.clone()]
    );
    assert_eq!(
        ok(ro.get_install_trace("t1"), "ro get trace"),
        Some(trace.clone())
    );
    assert_eq!(
        ok(ro.list_vault_entries(10), "ro list vault"),
        vec![vault.clone()]
    );
    assert_eq!(
        ok(ro.get_vault_entry("v1"), "ro get vault"),
        Some(vault.clone())
    );
    let analytics = ok(ro.reclaimed_space_analytics(7), "ro analytics");
    assert_eq!(analytics.total_bytes, 4096);
    assert_eq!(analytics.total_items, 1);

    // Every mutating method must fail on read-only connections (even pruning 0 expired rows).
    assert!(ro.save_install_trace(&trace).is_err());
    assert!(ro.delete_install_trace("t1").is_err());
    assert!(ro.insert_vault_entry(&vault).is_err());
    assert!(ro.delete_vault_entry("v1").is_err());
    assert!(ro.prune_expired_vault_entries(now).is_err());
}
