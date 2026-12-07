use chrono::{DateTime, Duration, Utc};
use tempfile::TempDir;

use broomie_storage::{
    AgentFlightSessionRecord, AgentUsageOffsetRecord, LATEST_SCHEMA_VERSION, McpBaselineRecord,
    SignedCleanupProposalRecord, StorageDb,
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

fn make_usage_offset(
    file_path: &str,
    harness_id: &str,
    byte_offset: u64,
    updated_at: DateTime<Utc>,
) -> AgentUsageOffsetRecord {
    AgentUsageOffsetRecord {
        file_path: file_path.to_string(),
        harness_id: harness_id.to_string(),
        inode: 987_654_321,
        byte_offset,
        mtime_ms: updated_at.timestamp_millis(),
        file_size_bytes: byte_offset + 128,
        aggregated_json: format!(r#"{{"harness":"{harness_id}","tokens":1024}}"#),
        updated_at,
    }
}

fn make_mcp_baseline(
    server_id: &str,
    server_name: &str,
    approved_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
) -> McpBaselineRecord {
    McpBaselineRecord {
        server_id: server_id.to_string(),
        config_path: "/home/alice/.claude.json".to_string(),
        server_name: server_name.to_string(),
        entrypoint_cmd: format!("node /opt/mcp/{server_name}/index.js"),
        entrypoint_blake3: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .to_string(),
        lockfile_blake3: Some(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
        ),
        schema_blake3: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_string(),
        tools_count: 5,
        resources_count: 2,
        prompts_count: 1,
        canonical_manifest: r#"{"tools":[{"name":"read"}]}"#.to_string(),
        approved_at,
        updated_at,
    }
}

fn make_flight_session(
    session_id: &str,
    pid: u32,
    status: &str,
    started_at: DateTime<Utc>,
    ended_at: Option<DateTime<Utc>>,
) -> AgentFlightSessionRecord {
    AgentFlightSessionRecord {
        session_id: session_id.to_string(),
        pid,
        harness_id: "claude".to_string(),
        autonomy_flags_json: r#"["--dangerously-skip-permissions"]"#.to_string(),
        cwd: Some("/home/alice/repo".to_string()),
        started_at,
        ended_at,
        status: status.to_string(),
        checkpoint_json: r#"[{"path":"src/lib.rs"}]"#.to_string(),
        total_tokens: 42_000,
        estimated_usd: 1.375,
        disk_written_bytes: 1_048_576,
        outbound_sockets: 3,
        files_mutated: 7,
        timeline_json: r#"[{"kind":"checkpoint"}]"#.to_string(),
    }
}

fn make_proposal(
    proposal_hash: &str,
    created_at: DateTime<Utc>,
    status: &str,
    acted_at: Option<DateTime<Utc>>,
) -> SignedCleanupProposalRecord {
    SignedCleanupProposalRecord {
        proposal_hash: proposal_hash.to_string(),
        uri: format!("broomie://plan/{proposal_hash}"),
        created_at,
        expires_at: created_at + Duration::minutes(30),
        source_tool: "broomie_propose_cleanup_plan".to_string(),
        summary: "Clean stale target caches".to_string(),
        deletion_mode: "Trash".to_string(),
        plan_json: r#"{"items":[{"path":"/tmp/cache","bytes":4096}]}"#.to_string(),
        signature_mac_hex: "deadbeef".repeat(8),
        signature_kind: "blake3_keyed_device".to_string(),
        status: status.to_string(),
        acted_at,
    }
}

#[test]
fn agent_usage_offsets_batch_upsert_get_list_and_update() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    assert_eq!(LATEST_SCHEMA_VERSION, 11);

    // Empty batch is a safe no-op.
    ok(db.upsert_agent_usage_offsets_batch(&[]), "empty batch");
    assert!(ok(db.list_agent_usage_offsets(), "empty list").is_empty());
    assert!(ok(db.get_agent_usage_offset("/missing.jsonl"), "get missing").is_none());

    let t0 = utc_ms(Utc::now() - Duration::minutes(20));
    let t1 = utc_ms(Utc::now() - Duration::minutes(5));
    let t2 = utc_ms(Utc::now());

    let r1 = make_usage_offset("/home/a/.claude/projects/p1/s1.jsonl", "claude", 4096, t0);
    let r2 = make_usage_offset("/home/a/.codex/sessions/s2.jsonl", "codex", 16_384, t1);
    ok(
        db.upsert_agent_usage_offsets_batch(&[r1.clone(), r2.clone()]),
        "batch upsert 2",
    );

    assert_eq!(
        some(
            ok(
                db.get_agent_usage_offset("/home/a/.claude/projects/p1/s1.jsonl"),
                "get r1"
            ),
            "r1 present"
        ),
        r1
    );

    // Upsert conflict updates offset, file_size_bytes, aggregated_json, updated_at.
    let mut r1_updated = r1;
    r1_updated.byte_offset = 512_000_000;
    r1_updated.file_size_bytes = 512_000_000;
    r1_updated.aggregated_json = r#"{"harness":"claude","tokens":999999}"#.to_string();
    r1_updated.updated_at = t2;
    ok(
        db.upsert_agent_usage_offsets_batch(std::slice::from_ref(&r1_updated)),
        "upsert update r1",
    );

    let listed = ok(db.list_agent_usage_offsets(), "list offsets");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0], r1_updated);
    assert_eq!(listed[1], r2);
}

#[test]
fn mcp_baselines_crud_and_retention_immunity() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    let now = utc_ms(Utc::now());
    let ancient = now - Duration::days(3650);

    let b1 = make_mcp_baseline("srv-old", "filesystem", ancient, ancient);
    let mut b2 = make_mcp_baseline("srv-new", "github", now, now);
    b2.lockfile_blake3 = None;

    ok(db.upsert_mcp_baseline(&b1), "insert b1");
    ok(db.upsert_mcp_baseline(&b2), "insert b2");

    assert_eq!(
        some(ok(db.get_mcp_baseline("srv-old"), "get b1"), "b1 exists"),
        b1
    );
    assert!(ok(db.get_mcp_baseline("missing"), "get missing").is_none());

    // Update b1 in-place via upsert.
    let mut b1_updated = b1;
    b1_updated.tools_count = 6;
    b1_updated.schema_blake3 =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    ok(db.upsert_mcp_baseline(&b1_updated), "update b1");

    let all = ok(db.list_mcp_baselines(), "list baselines");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0], b1_updated);
    assert_eq!(all[1], b2);

    // Retention pruning with cutoff = future MUST NEVER expire pinned mcp_baselines.
    let pruned = ok(
        db.prune_retention_all(now + Duration::days(1)),
        "prune retention all",
    );
    assert_eq!(pruned, 0);
    assert_eq!(
        ok(db.list_mcp_baselines(), "baselines after prune").len(),
        2
    );

    assert!(ok(db.delete_mcp_baseline("srv-new"), "delete b2"));
    assert!(!ok(db.delete_mcp_baseline("srv-new"), "delete b2 again"));
    assert_eq!(ok(db.list_mcp_baselines(), "remaining").len(), 1);
}

#[test]
fn agent_flight_sessions_crud_status_update_and_retention_pruning() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    let now = utc_ms(Utc::now());
    let old = now - Duration::days(45);
    let recent = now - Duration::days(2);

    let f_active_old = make_flight_session("f-active-old", 101, "active", old, None);
    let f_ckpt_old = make_flight_session("f-ckpt-old", 102, "checkpointed", old, None);
    let f_rewound_old = make_flight_session("f-rewound-old", 103, "rewound", old, Some(old));
    let f_closed_old = make_flight_session("f-closed-old", 104, "closed", old, None);
    let f_rewound_recent =
        make_flight_session("f-rewound-recent", 105, "rewound", recent, Some(recent));

    for rec in [
        &f_active_old,
        &f_ckpt_old,
        &f_rewound_old,
        &f_closed_old,
        &f_rewound_recent,
    ] {
        ok(db.upsert_agent_flight_session(rec), "upsert flight");
    }

    assert!(ok(db.list_agent_flight_sessions(0), "limit 0").is_empty());
    let listed = ok(db.list_agent_flight_sessions(10), "list flights");
    assert_eq!(listed.len(), 5);
    assert_eq!(listed[0].session_id, "f-rewound-recent");

    let fetched = some(
        ok(db.get_agent_flight_session("f-active-old"), "get flight"),
        "flight exists",
    );
    assert_eq!(fetched, f_active_old);

    // Status update sets status + ended_at and returns false when session missing.
    assert!(ok(
        db.update_agent_flight_status("f-ckpt-old", "checkpointed", None),
        "update status without ended_at"
    ));
    assert!(!ok(
        db.update_agent_flight_status("no-such-session", "closed", Some(now)),
        "update missing flight"
    ));

    // Prune older than 30 days: deletes only old 'rewound' and 'closed' sessions.
    let pruned = ok(
        db.prune_retention_all(now - Duration::days(30)),
        "prune flights",
    );
    assert_eq!(pruned, 2);

    assert!(ok(db.get_agent_flight_session("f-rewound-old"), "rewound old").is_none());
    assert!(ok(db.get_agent_flight_session("f-closed-old"), "closed old").is_none());
    assert!(
        ok(
            db.get_agent_flight_session("f-active-old"),
            "active old kept"
        )
        .is_some()
    );
    assert!(ok(db.get_agent_flight_session("f-ckpt-old"), "ckpt old kept").is_some());
    assert!(
        ok(
            db.get_agent_flight_session("f-rewound-recent"),
            "rewound recent kept"
        )
        .is_some()
    );

    // Transition f-ckpt-old to rewound with ended_at = old and prune again.
    assert!(ok(
        db.update_agent_flight_status("f-ckpt-old", "rewound", Some(old)),
        "mark f-ckpt-old rewound"
    ));
    let rewound_ckpt = some(
        ok(db.get_agent_flight_session("f-ckpt-old"), "get updated"),
        "exists",
    );
    assert_eq!(rewound_ckpt.status, "rewound");
    assert_eq!(rewound_ckpt.ended_at, Some(old));

    let pruned2 = ok(
        db.prune_retention_all(now - Duration::days(30)),
        "prune second pass",
    );
    assert_eq!(pruned2, 1);
    assert!(
        ok(
            db.get_agent_flight_session("f-ckpt-old"),
            "pruned after rewind"
        )
        .is_none()
    );
}

#[test]
fn signed_cleanup_proposals_crud_status_and_retention_pruning() {
    let db = ok(StorageDb::open_in_memory(), "open in-memory db");
    let now = utc_ms(Utc::now());
    let old = now - Duration::days(45);
    let recent = now - Duration::days(2);

    let p_pending_old = make_proposal("hash-pending-old", old, "pending", None);
    let p_applied_old = make_proposal("hash-applied-old", old, "applied", Some(old));
    let p_rejected_old = make_proposal("hash-rejected-old", old, "rejected", Some(old));
    let p_applied_recent = make_proposal("hash-applied-recent", recent, "applied", Some(recent));

    for prop in [
        &p_pending_old,
        &p_applied_old,
        &p_rejected_old,
        &p_applied_recent,
    ] {
        ok(db.upsert_signed_cleanup_proposal(prop), "upsert proposal");
    }

    assert!(ok(db.list_signed_cleanup_proposals(0), "limit 0").is_empty());
    let listed = ok(db.list_signed_cleanup_proposals(10), "list proposals");
    assert_eq!(listed.len(), 4);
    assert_eq!(listed[0].proposal_hash, "hash-applied-recent");

    assert_eq!(
        some(
            ok(
                db.get_signed_cleanup_proposal("hash-pending-old"),
                "get pending"
            ),
            "pending exists"
        ),
        p_pending_old
    );
    assert!(
        ok(
            db.get_signed_cleanup_proposal("missing-hash"),
            "get missing"
        )
        .is_none()
    );

    // Prune older than 30 days: preserves pending (even if old) and recent non-pending;
    // removes old applied & old rejected proposals.
    let pruned = ok(
        db.prune_retention_all(now - Duration::days(30)),
        "prune proposals",
    );
    assert_eq!(pruned, 2);

    assert!(
        ok(
            db.get_signed_cleanup_proposal("hash-applied-old"),
            "old applied gone"
        )
        .is_none()
    );
    assert!(
        ok(
            db.get_signed_cleanup_proposal("hash-rejected-old"),
            "old rejected gone"
        )
        .is_none()
    );
    assert!(
        ok(
            db.get_signed_cleanup_proposal("hash-pending-old"),
            "old pending preserved"
        )
        .is_some()
    );
    assert!(
        ok(
            db.get_signed_cleanup_proposal("hash-applied-recent"),
            "recent applied preserved"
        )
        .is_some()
    );

    // Mark pending proposal as applied and verify it is then pruned on next pass.
    assert!(ok(
        db.mark_signed_cleanup_proposal_status("hash-pending-old", "applied", now),
        "mark pending applied"
    ));
    assert!(!ok(
        db.mark_signed_cleanup_proposal_status("missing-hash", "rejected", now),
        "mark missing"
    ));
    let updated_prop = some(
        ok(
            db.get_signed_cleanup_proposal("hash-pending-old"),
            "get marked proposal",
        ),
        "exists",
    );
    assert_eq!(updated_prop.status, "applied");
    assert_eq!(updated_prop.acted_at, Some(now));

    let pruned2 = ok(
        db.prune_retention_all(now - Duration::days(30)),
        "prune newly applied old proposal",
    );
    assert_eq!(pruned2, 1);
    assert!(
        ok(
            db.get_signed_cleanup_proposal("hash-pending-old"),
            "pruned after non-pending"
        )
        .is_none()
    );
}

#[test]
fn read_only_v10_reads_cleanly_and_blocks_all_v10_writes() {
    let tmp = ok(TempDir::new(), "tempdir");
    let db_path = tmp.path().join("v10_ro.db");
    let now = utc_ms(Utc::now());

    let usage = make_usage_offset("/tmp/s1.jsonl", "claude", 100, now);
    let baseline = make_mcp_baseline("srv-ro", "github", now, now);
    let flight = make_flight_session("flight-ro", 4242, "active", now, None);
    let proposal = make_proposal("prop-ro", now, "pending", None);

    {
        let rw = ok(StorageDb::open(&db_path), "open rw");
        ok(
            rw.upsert_agent_usage_offsets_batch(std::slice::from_ref(&usage)),
            "seed usage",
        );
        ok(rw.upsert_mcp_baseline(&baseline), "seed baseline");
        ok(rw.upsert_agent_flight_session(&flight), "seed flight");
        ok(
            rw.upsert_signed_cleanup_proposal(&proposal),
            "seed proposal",
        );
    }

    let ro = some(
        ok(StorageDb::open_read_only(&db_path), "open ro"),
        "db exists",
    );
    assert_eq!(
        ok(ro.get_agent_usage_offset("/tmp/s1.jsonl"), "ro get usage"),
        Some(usage.clone())
    );
    assert_eq!(ok(ro.list_agent_usage_offsets(), "ro list usage").len(), 1);
    assert_eq!(
        ok(ro.get_mcp_baseline("srv-ro"), "ro get baseline"),
        Some(baseline.clone())
    );
    assert_eq!(ok(ro.list_mcp_baselines(), "ro list baselines").len(), 1);
    assert_eq!(
        ok(ro.get_agent_flight_session("flight-ro"), "ro get flight"),
        Some(flight.clone())
    );
    assert_eq!(
        ok(ro.list_agent_flight_sessions(10), "ro list flights").len(),
        1
    );
    assert_eq!(
        ok(ro.get_signed_cleanup_proposal("prop-ro"), "ro get proposal"),
        Some(proposal.clone())
    );
    assert_eq!(
        ok(ro.list_signed_cleanup_proposals(10), "ro list proposals").len(),
        1
    );

    // Every V10 write method must fail on a read-only handle.
    assert!(ro.upsert_agent_usage_offsets_batch(&[usage]).is_err());
    assert!(ro.upsert_mcp_baseline(&baseline).is_err());
    assert!(ro.delete_mcp_baseline("srv-ro").is_err());
    assert!(ro.upsert_agent_flight_session(&flight).is_err());
    assert!(
        ro.update_agent_flight_status("flight-ro", "closed", Some(now))
            .is_err()
    );
    assert!(ro.upsert_signed_cleanup_proposal(&proposal).is_err());
    assert!(
        ro.mark_signed_cleanup_proposal_status("prop-ro", "applied", now)
            .is_err()
    );
}
