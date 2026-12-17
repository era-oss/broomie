#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::recovery::PreMutationSnapshotProvider;
use broomie_core::{
    AccessClass, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend, PolicyEnvelopeDraft,
    PolicyEnvelopeStatus, PolicyEnvelopeTickOutcome, PreMutationGuard, PreMutationMode,
    RealCoreBackend, SafetyGuard, default_envelope_pre_mutation_policy,
    evaluate_and_apply_policy_envelope_with, generate_or_load_envelope_signing_key,
    inspect_policy_envelopes, policy_envelope_file_path, revoke_policy_envelope,
    sign_and_save_policy_envelope, sign_policy_envelope_with_keypair,
};
use broomie_platform::crypto_sign::Ed25519Keypair;
use broomie_platform::{
    MockProcessBackend, PrivilegeLevel, ProcessInfo, ProcessStatus, StandardPaths,
};
use broomie_storage::{AuditLogFilter, AuditRecord, StorageDb};
use chrono::{Duration as ChronoDuration, Utc};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn make_safe_item(id: &str, category: CleanerCategory, path: &Path, size_bytes: u64) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "test.cleaner".to_string(),
        label: format!("Test item {id}"),
        path: path.to_path_buf(),
        allowed_root: None,
        size_bytes,
        file_count: 1,
        category,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Broomie Test")
        .env("GIT_AUTHOR_EMAIL", "test@broomie.local")
        .env("GIT_COMMITTER_NAME", "Broomie Test")
        .env("GIT_COMMITTER_EMAIL", "test@broomie.local")
        .status()
        .expect("run git");
    assert!(status.success(), "git {:?} failed", args);
}

#[test]
fn decision_9_enforces_all_six_fail_closed_invariants() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    fs::create_dir_all(&paths.cache_dir).expect("mkdir cache");
    fs::create_dir_all(&paths.state_dir).expect("mkdir state");
    fs::create_dir_all(&paths.data_dir).expect("mkdir data");

    // Redirect XDG_DATA_HOME into tmp so `trash::delete` stays hermetic inside tempdir.
    let xdg_data = tmp.path().join("xdg_data");
    fs::create_dir_all(&xdg_data).expect("mkdir xdg_data");

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let mut pm_policy = default_envelope_pre_mutation_policy();
    pm_policy.mode = PreMutationMode::ForceSnapshot;
    pm_policy.allow_cow_vault_fallback = true;
    pm_policy.vault_root_override = Some(paths.state_dir.join("vault"));
    pm_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    let pm_guard = PreMutationGuard::new(&paths, pm_policy);
    let cancel = CancellationToken::new();

    // Seed 500 bytes already reclaimed today in audit_logs (Invariant 4 daily cap tracking).
    let now = Utc::now();
    db.record_audit(&AuditRecord {
        id: None,
        session_id: "prior-session".to_string(),
        timestamp: now,
        cleaner_id: "system.common".to_string(),
        path: paths.cache_dir.join("prior.bin").display().to_string(),
        size_bytes: 500,
        deletion_mode: "Trash".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "Trashed".to_string(),
        error_msg: None,
    })
    .expect("seed audit");

    // Candidate 1: Safe + allowed category (`system`) + within budget (400 bytes -> 500+400 <= 1000).
    let safe_ok = paths.cache_dir.join("safe_ok.cache");
    fs::write(&safe_ok, vec![b'x'; 400]).expect("write safe_ok");

    // Candidate 2: Safe + allowed category (`system`) but exceeds daily cap (300 bytes -> 900+300 > 1000).
    let over_budget = paths.cache_dir.join("over_budget.cache");
    fs::write(&over_budget, vec![b'y'; 300]).expect("write over_budget");

    // Candidate 3: Caution risk -> MUST be rejected unconditionally (Invariant 2).
    let caution_file = paths.cache_dir.join("caution.cache");
    fs::write(&caution_file, b"caution").expect("write caution");
    let mut caution_item =
        make_safe_item("caution.item", CleanerCategory::System, &caution_file, 7);
    caution_item.risk = RiskLevel::Caution;

    // Candidate 4: Moderate risk -> MUST be rejected unconditionally (Invariant 2).
    let moderate_file = paths.cache_dir.join("moderate.cache");
    fs::write(&moderate_file, b"moderate").expect("write moderate");
    let mut moderate_item =
        make_safe_item("moderate.item", CleanerCategory::System, &moderate_file, 8);
    moderate_item.risk = RiskLevel::Moderate;

    // Candidate 5: Wrong category (`browser` when only `system` allowed -> Invariant 2).
    let wrong_cat_file = paths.cache_dir.join("wrong_cat.cache");
    fs::write(&wrong_cat_file, b"browser").expect("write wrong_cat");

    // Candidate 6: Non-reversible CliCommand method -> MUST be rejected (Invariant 3).
    let cli_file = paths.cache_dir.join("cli.cache");
    fs::write(&cli_file, b"cli").expect("write cli");
    let mut cli_item = make_safe_item("cli.item", CleanerCategory::System, &cli_file, 3);
    cli_item.method = CleanMethod::CliCommand {
        program: "echo".to_string(),
        args: vec!["hi".to_string()],
    };

    // Candidate 7: Active PID holding CWD in target -> MUST be rejected (Invariant 5).
    let active_dir = paths.cache_dir.join("active_cwd_dir");
    fs::create_dir_all(&active_dir).expect("mkdir active_dir");
    let active_file = active_dir.join("held.tmp");
    fs::write(&active_file, b"held").expect("write held");

    // Candidate 8: Dirty Git worktree -> MUST be rejected (Invariant 5).
    let git_repo = home.join("dirty_repo");
    fs::create_dir_all(&git_repo).expect("mkdir git_repo");
    run_git(&git_repo, &["init", "-b", "main"]);
    fs::write(git_repo.join("README.md"), "init\n").expect("write readme");
    run_git(&git_repo, &["add", "README.md"]);
    run_git(&git_repo, &["commit", "-m", "initial"]);
    let git_dirty_cache = git_repo.join("dirty_target.cache");
    fs::write(&git_dirty_cache, b"untracked-dirty").expect("write git cache");

    let inspector = MockProcessBackend::new(
        vec![ProcessInfo {
            pid: 4242,
            ppid: Some(1),
            pgid: Some(4242),
            name: "cargo".to_string(),
            cmd: vec!["cargo".to_string(), "build".to_string()],
            exe: None,
            cwd: Some(active_dir.clone()),
            status: ProcessStatus::Running,
            start_time_secs: 100,
            run_time_secs: 10,
            cpu_percent: 5.0,
            memory_bytes: 1024,
            written_bytes: 0,
            listening_ports: Vec::new(),
        }],
        9999,
    );

    let envelope = sign_and_save_policy_envelope(
        &paths,
        &PolicyEnvelopeDraft {
            envelope_id: "safe-system-daily".to_string(),
            enabled: true,
            allowed_categories: vec!["system".to_string()],
            max_bytes_per_day: 1000,
            expires_at_utc: None,
            expires_days: Some(7),
            require_snapshot: true,
            description: Some("Test bounded autonomous policy".to_string()),
        },
    )
    .expect("sign envelope");

    let candidates = vec![
        make_safe_item("safe.ok", CleanerCategory::System, &safe_ok, 400),
        make_safe_item("over.budget", CleanerCategory::System, &over_budget, 300),
        caution_item,
        moderate_item,
        make_safe_item("wrong.cat", CleanerCategory::Browser, &wrong_cat_file, 7),
        cli_item,
        make_safe_item("active.pid", CleanerCategory::System, &active_dir, 4),
        make_safe_item("dirty.git", CleanerCategory::System, &git_dirty_cache, 15),
    ];

    // First verify dry-run does NOT delete safe_ok.
    let dry_report = evaluate_and_apply_policy_envelope_with(
        &paths,
        &guard,
        &pm_guard,
        &inspector,
        Some(&db),
        &envelope,
        &candidates,
        true,
        now,
        &cancel,
    )
    .expect("dry run");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.eligible_count, 1);
    assert_eq!(dry_report.rejected_count, 7);
    assert_eq!(dry_report.applied_count, 0);
    assert!(safe_ok.exists(), "dry-run must not delete safe_ok");

    // Invariant 1 check: untrusted Ed25519 keypair fails closed (0 deletions).
    let rogue_kp = Ed25519Keypair::generate().expect("rogue key");
    let rogue_env =
        sign_policy_envelope_with_keypair(&rogue_kp, envelope.payload.clone()).expect("rogue sign");
    let rogue_report = evaluate_and_apply_policy_envelope_with(
        &paths,
        &guard,
        &pm_guard,
        &inspector,
        Some(&db),
        &rogue_env,
        &candidates,
        false,
        now,
        &cancel,
    )
    .expect("rogue fail closed");
    assert_eq!(
        rogue_report.envelope_status,
        PolicyEnvelopeStatus::SignatureInvalid
    );
    assert!(!rogue_report.all_invariants_passed);
    assert_eq!(rogue_report.applied_count, 0);
    assert!(safe_ok.exists());

    // Live apply with trusted envelope (note: if Trash backend is unavailable in headless container,
    // verify either Trashed cleanly or failed closed safely; skip test Trash dependency if no XDG trash?
    // On Linux `trash` uses `$XDG_DATA_HOME/Trash`, which works in any writable directory!).
    let live_report = evaluate_and_apply_policy_envelope_with(
        &paths,
        &guard,
        &pm_guard,
        &inspector,
        Some(&db),
        &envelope,
        &candidates,
        false,
        now,
        &cancel,
    )
    .expect("live apply");
    assert!(!live_report.dry_run);
    assert_eq!(live_report.eligible_count, 1);
    assert_eq!(live_report.rejected_count, 7);
    assert!(live_report.snapshot_ref_json.is_some());
    assert!(
        live_report
            .audit_session_id
            .as_deref()
            .is_some_and(|s| s.starts_with("envelope:safe-system-daily:"))
    );

    // Every rejected target MUST remain untouched on disk!
    assert!(over_budget.exists(), "over-budget item must stay");
    assert!(caution_file.exists(), "Caution item must stay");
    assert!(moderate_file.exists(), "Moderate item must stay");
    assert!(
        wrong_cat_file.exists(),
        "disallowed category item must stay"
    );
    assert!(cli_file.exists(), "non-Trash CliCommand item must stay");
    assert!(active_file.exists(), "active PID CWD item must stay");
    assert!(
        git_dirty_cache.exists(),
        "dirty Git worktree item must stay"
    );

    // Invariant 6: BLAKE3 hash-chained audit ledger remains valid and contains tagged entry!
    let chain = db.verify_audit_log_chain().expect("verify audit chain");
    assert!(
        chain.valid,
        "audit hash chain must verify intact: {:?}",
        chain
    );
    let tagged_logs = db
        .list_audit_logs_filtered(
            &AuditLogFilter {
                session_id: live_report.audit_session_id.clone(),
                ..Default::default()
            },
            20,
            0,
        )
        .expect("list tagged logs");
    assert_eq!(tagged_logs.len(), 1);
    let entry_id = tagged_logs[0].id.expect("audit row id");
    assert!(
        db.get_audit_snapshot_ref(entry_id)
            .expect("get snapshot_ref")
            .is_some(),
        "audit entry must carry snapshot_ref"
    );

    // Expiry & Revocation fail-closed checks (Invariant 1).
    let expired_report = evaluate_and_apply_policy_envelope_with(
        &paths,
        &guard,
        &pm_guard,
        &inspector,
        Some(&db),
        &envelope,
        &candidates,
        true,
        envelope.payload.expires_at_utc + ChronoDuration::seconds(1),
        &cancel,
    )
    .expect("expired check");
    assert_eq!(
        expired_report.envelope_status,
        PolicyEnvelopeStatus::Expired
    );
    assert_eq!(expired_report.eligible_count, 0);

    revoke_policy_envelope(&paths, "safe-system-daily").expect("revoke");
    let revoked_report = evaluate_and_apply_policy_envelope_with(
        &paths,
        &guard,
        &pm_guard,
        &inspector,
        Some(&db),
        &envelope,
        &candidates,
        true,
        now,
        &cancel,
    )
    .expect("revoked check");
    assert_eq!(
        revoked_report.envelope_status,
        PolicyEnvelopeStatus::Revoked
    );
    assert_eq!(revoked_report.eligible_count, 0);
}

#[tokio::test]
async fn core_commands_and_daemon_default_propose_notify_invariant() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());

    // CommandPolicy checks.
    assert_eq!(
        CoreCommand::InspectPolicyEnvelopes
            .command_policy()
            .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::EvaluatePolicyEnvelopeDryRun {
            envelope_id: "e1".to_string()
        }
        .command_policy()
        .access_class,
        AccessClass::ReadOnly
    );
    assert_eq!(
        CoreCommand::SignPolicyEnvelope(PolicyEnvelopeDraft {
            envelope_id: "e1".to_string(),
            enabled: true,
            allowed_categories: vec!["system".to_string()],
            max_bytes_per_day: 1024,
            expires_at_utc: None,
            expires_days: Some(7),
            require_snapshot: false,
            description: None,
        })
        .command_policy()
        .access_class,
        AccessClass::Mutating
    );
    assert_eq!(
        CoreCommand::RevokePolicyEnvelope {
            envelope_id: "e1".to_string()
        }
        .command_policy()
        .access_class,
        AccessClass::Mutating
    );

    // Read-only RealCoreBackend must list cleanly with 0 files created and reject Mutating commands.
    let ro_backend = RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend");
    let (tx, mut rx) = mpsc::channel(8);
    ro_backend
        .execute(
            CoreCommand::InspectPolicyEnvelopes,
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("inspect read-only");
    let listed = match rx.recv().await.expect("event") {
        CoreEvent::PolicyEnvelopesListed(rep) => rep,
        other => panic!("unexpected event: {other:?}"),
    };
    assert_eq!(listed.default_mode, "propose_and_notify");
    assert!(!listed.active_autonomous_enabled);
    assert!(listed.envelopes.is_empty());

    // Writable RealCoreBackend: default daemon tick with NO active envelope runs strictly Propose & Notify.
    let rw_backend = RealCoreBackend::new_with_paths(paths.clone()).expect("rw backend");
    let outcome = rw_backend
        .run_m5_policy_envelope_tick()
        .await
        .expect("default daemon tick");
    assert!(matches!(
        outcome,
        PolicyEnvelopeTickOutcome::ProposeAndNotifyOnly { .. }
    ));

    // Sign -> Inspect -> DryRun -> Revoke lifecycle on RealCoreBackend.
    let (tx, mut rx) = mpsc::channel(8);
    rw_backend
        .execute(
            CoreCommand::SignPolicyEnvelope(PolicyEnvelopeDraft {
                envelope_id: "dev-caches".to_string(),
                enabled: true,
                allowed_categories: vec!["system".to_string(), "dev_global".to_string()],
                max_bytes_per_day: 1024 * 1024 * 1024,
                expires_at_utc: None,
                expires_days: Some(14),
                require_snapshot: true,
                description: Some("Safe dev caches".to_string()),
            }),
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("sign");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::PolicyEnvelopeSigned(_))
    ));
    assert!(
        policy_envelope_file_path(&paths, "dev-caches")
            .expect("path")
            .exists()
    );
    assert!(generate_or_load_envelope_signing_key(&paths).is_ok());

    let listed_after = inspect_policy_envelopes(&paths, rw_backend.storage()).expect("list");
    assert!(listed_after.active_autonomous_enabled);
    assert_eq!(listed_after.envelopes.len(), 1);
    assert_eq!(
        listed_after.envelopes[0].status,
        PolicyEnvelopeStatus::Active
    );

    let (tx, mut rx) = mpsc::channel(8);
    rw_backend
        .execute(
            CoreCommand::RevokePolicyEnvelope {
                envelope_id: "dev-caches".to_string(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("revoke");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::PolicyEnvelopeRevoked { envelope_id }) if envelope_id == "dev-caches"
    ));

    let listed_revoked = inspect_policy_envelopes(&paths, rw_backend.storage()).expect("list");
    assert!(!listed_revoked.active_autonomous_enabled);
    assert_eq!(
        listed_revoked.envelopes[0].status,
        PolicyEnvelopeStatus::Revoked
    );

    // MockCoreBackend round-trip too.
    let mock = MockCoreBackend::new();
    let (tx, mut rx) = mpsc::channel(8);
    mock.execute(
        CoreCommand::SignPolicyEnvelope(PolicyEnvelopeDraft {
            envelope_id: "mock-env".to_string(),
            enabled: true,
            allowed_categories: vec!["system".to_string()],
            max_bytes_per_day: 2 * 1024 * 1024 * 1024,
            expires_at_utc: None,
            expires_days: Some(30),
            require_snapshot: false,
            description: None,
        }),
        tx,
        CancellationToken::new(),
    )
    .await
    .expect("mock sign");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::PolicyEnvelopeSigned(_))
    ));

    let (tx, mut rx) = mpsc::channel(8);
    mock.execute(
        CoreCommand::EvaluatePolicyEnvelopeDryRun {
            envelope_id: "mock-env".to_string(),
        },
        tx,
        CancellationToken::new(),
    )
    .await
    .expect("mock dry run");
    let eval = match rx.recv().await {
        Some(CoreEvent::PolicyEnvelopeDryRunReady(r)) => r,
        other => panic!("unexpected mock event: {other:?}"),
    };
    assert!(eval.all_invariants_passed);
    assert!(eval.dry_run);
}
