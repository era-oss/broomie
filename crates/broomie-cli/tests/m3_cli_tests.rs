#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use broomie_core::storage::StorageDb;
// The staged-update trampoline test launches `#!/bin/sh` fixtures, so these are POSIX-only.
#[cfg(unix)]
use broomie_core::update_handoff::{
    HandoffState, StageUpdateRequest, handoff_manifest_path, read_handoff_manifest,
    stage_and_verify_update, write_handoff_manifest_atomic,
};
#[cfg(unix)]
use broomie_core::update_install::UpdateMethod;
use serde_json::Value;

fn broomie_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("BROOMIE_NO_DAEMON", "1")
        .env("BROOMIE_NO_UPDATE_CHECK", "1")
        .env("NO_COLOR", "1");
    cmd
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn m3c_skill_install_harnesses_custom_dir_dry_run_and_symlink_guard() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let expected_skill = fs::read_to_string(repo_root().join("skills/broomie/SKILL.md"))
        .expect("read skills/broomie/SKILL.md");

    // 1. --dry-run --harness all writes 0 files
    let dry = broomie_cmd(&home)
        .args([
            "--json",
            "skill",
            "install",
            "--harness",
            "all",
            "--dry-run",
        ])
        .output()
        .expect("run skill install dry-run");
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_val: Value = serde_json::from_slice(&dry.stdout).expect("dry-run json");
    assert_eq!(dry_val["dry_run"], true);
    assert_eq!(dry_val["targets"].as_array().map(Vec::len), Some(4));
    assert!(!home.join(".claude/skills/broomie/SKILL.md").exists());

    // 2. Real install for --harness all writes all 4 standard locations byte-for-byte
    let real = broomie_cmd(&home)
        .args(["--json", "skill", "install", "--harness", "all"])
        .output()
        .expect("run skill install all");
    assert!(real.status.success());
    for rel in [
        ".claude/skills/broomie/SKILL.md",
        ".codex/skills/broomie/SKILL.md",
        ".cursor/skills/broomie/SKILL.md",
        ".gemini/antigravity/skills/broomie/SKILL.md",
    ] {
        let content = fs::read_to_string(home.join(rel))
            .unwrap_or_else(|e| panic!("expected {rel} to be written: {e}"));
        assert_eq!(content, expected_skill);
    }

    // 3. --dir custom directory
    let custom_dir = tmp.path().join("custom-skills");
    let custom = broomie_cmd(&home)
        .args([
            "--json",
            "skill",
            "install",
            "--dir",
            custom_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run skill install --dir");
    assert!(custom.status.success());
    assert_eq!(
        fs::read_to_string(custom_dir.join("broomie/SKILL.md")).expect("read custom SKILL.md"),
        expected_skill
    );

    // 4. Symlink refusal
    #[cfg(unix)]
    {
        let link_dir = tmp.path().join("link-skills/broomie");
        fs::create_dir_all(link_dir.parent().expect("parent")).expect("mkdir");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).expect("mkdir outside");
        std::os::unix::fs::symlink(&outside, &link_dir).expect("symlink");
        let sym_out = broomie_cmd(&home)
            .args([
                "--json",
                "skill",
                "install",
                "--dir",
                link_dir.parent().expect("parent").to_str().expect("utf8"),
            ])
            .output()
            .expect("run symlinked skill install");
        assert!(!sym_out.status.success(), "symlink target must be refused");
    }
}

#[test]
fn m3c_history_verify_chain_valid_and_tamper_detection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");
    let target = home.join("broomie-tamper-probe-target.tmp");
    fs::write(&target, b"audit-chain-payload").expect("write target");
    let list_file = tmp.path().join("list.txt");
    fs::write(&list_file, format!("{}\n", target.display())).expect("write list");

    let clean_out = broomie_cmd(&home)
        .args([
            "--json",
            "clean",
            "--paths-from",
            list_file.to_str().expect("utf8"),
            "--permanent",
            "--no-snapshot",
            "-y",
        ])
        .output()
        .expect("run clean to seed audit chain");
    assert!(
        clean_out.status.success(),
        "clean failed: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );

    // 1. Valid BLAKE3 chain exits 0
    let ok = broomie_cmd(&home)
        .args(["--json", "history", "--verify-chain"])
        .output()
        .expect("run history --verify-chain");
    assert!(
        ok.status.success(),
        "valid chain must exit 0: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_val: Value = serde_json::from_slice(&ok.stdout).expect("valid json");
    assert_eq!(ok_val["valid"], true);
    assert_eq!(ok_val["verified_entries"], 1);

    // 2. Tamper the recorded path bytes directly in SQLite file -> must exit non-zero (3)
    let db_path = home.join(".local/share/broomie/telemetry.db");
    let mut raw_db = fs::read(&db_path).expect("read telemetry.db");
    let needle = b"broomie-tamper-probe-target.tmp";
    let replacement = b"broomie-tamper-probe-XXXXXX.tmp";
    let pos = raw_db
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("find audit path bytes in telemetry.db");
    raw_db[pos..pos + needle.len()].copy_from_slice(replacement);
    fs::write(&db_path, &raw_db).expect("write tampered telemetry.db");

    let bad = broomie_cmd(&home)
        .args(["--json", "history", "--verify-chain"])
        .output()
        .expect("run history --verify-chain tampered");
    assert_eq!(bad.status.code(), Some(3));
    let bad_val: Value = serde_json::from_slice(&bad.stdout).expect("tamper json");
    assert_eq!(bad_val["valid"], false);
    assert_eq!(bad_val["first_broken_id"], 1);
}

#[test]
fn m3c_track_ab_binaries_json_schema_preserved_across_en_and_vi() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    for args in [
        vec!["backups", "status"],
        vec!["agents", "quotas"],
        vec!["dev", "models", "--vram-fit"],
        vec![
            "dev",
            "models",
            "--dedupe",
            "--action",
            "reflink",
            "--dry-run",
        ],
    ] {
        let mut en_args = vec!["--lang", "en", "--json"];
        en_args.extend(args.iter().copied());
        let mut vi_args = vec!["--lang", "vi", "--json"];
        vi_args.extend(args.iter().copied());

        let en_out = broomie_cmd(&home).args(&en_args).output().expect("en cmd");
        let vi_out = broomie_cmd(&home).args(&vi_args).output().expect("vi cmd");
        assert!(
            en_out.status.success(),
            "{en_args:?} failed: {}",
            String::from_utf8_lossy(&en_out.stderr)
        );
        assert!(
            vi_out.status.success(),
            "{vi_args:?} failed: {}",
            String::from_utf8_lossy(&vi_out.stderr)
        );

        let en_val: Value = serde_json::from_slice(&en_out.stdout).expect("en json");
        let vi_val: Value = serde_json::from_slice(&vi_out.stdout).expect("vi json");
        let en_keys: BTreeSet<&str> = en_val
            .as_object()
            .expect("en object")
            .keys()
            .map(String::as_str)
            .collect();
        let vi_keys: BTreeSet<&str> = vi_val
            .as_object()
            .expect("vi object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(en_keys, vi_keys, "JSON keys must stay English for {args:?}");
    }
}

#[test]
fn m3c_clean_snapshot_and_recover_rollback_snapshot_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    let target = home.join("precious_cache.bin");
    fs::write(&target, b"snapshot-restorable-payload").expect("write target");
    let list_file = tmp.path().join("clean_list.txt");
    fs::write(&list_file, format!("{}\n", target.display())).expect("write list");

    let clean_out = broomie_cmd(&home)
        .args([
            "--json",
            "clean",
            "--paths-from",
            list_file.to_str().expect("utf8"),
            "--permanent",
            "--snapshot",
            "-y",
        ])
        .output()
        .expect("run clean --permanent --snapshot -y");
    assert!(
        clean_out.status.success(),
        "clean failed: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
    assert!(!target.exists(), "permanent delete must remove target");

    let db = StorageDb::open(&home.join(".local/share/broomie/telemetry.db")).expect("open db");
    let logs = db.list_audit_logs(10).expect("list audit logs");
    assert_eq!(logs.len(), 1);
    let snap_json = db
        .get_audit_snapshot_ref(logs[0].id.expect("row id"))
        .expect("query snapshot_ref")
        .expect("PreMutationGuard must persist SnapshotRef");

    let rb_out = broomie_cmd(&home)
        .args(["--json", "recover", "rollback-snapshot", &snap_json, "-y"])
        .output()
        .expect("run recover rollback-snapshot");
    assert!(
        rb_out.status.success(),
        "rollback-snapshot failed: {}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let rb_val: Value = serde_json::from_slice(&rb_out.stdout).expect("rollback json");
    assert_eq!(rb_val["succeeded"], true);
    assert_eq!(
        fs::read(&target).expect("restored file"),
        b"snapshot-restorable-payload"
    );
}

#[cfg(unix)]
#[test]
fn m3c_early_apply_staged_update_trampoline_dispatch_e2e() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).expect("mkdir state");

    let target_bin = tmp.path().join("broomie-target");
    fs::write(&target_bin, "#!/bin/sh\necho old\n").expect("write old");
    fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755)).expect("chmod old");

    // Staged binary stays alive > 3.5s when launched so the 3s crash watchdog confirms healthy boot!
    let staged_bin = tmp.path().join("broomie-staged");
    fs::write(
        &staged_bin,
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"broomie 9.9.9\"; exit 0; fi\nsleep 4\n",
    )
    .expect("write staged");
    fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755)).expect("chmod staged");

    let mut manifest = stage_and_verify_update(&StageUpdateRequest {
        state_dir: state_dir.clone(),
        previous_version: "1.1.0".to_string(),
        target_version: "9.9.9".to_string(),
        sha256_verified: "cc".repeat(32),
        method: UpdateMethod::BinarySwap,
        staged_binary: staged_bin,
        target_binary: target_bin.clone(),
        relaunch_target: Some(target_bin.clone()),
        relaunch_args: Vec::new(),
        sibling_cli_staged: None,
        sibling_cli_target: None,
        pending_msi: None,
        helper_binary_staged: None,
        helper_binary_target: None,
        macos_app_bundle: None,
        macos_launchctl_label: None,
        run_smoke_probe: true,
        already_swapped: false,
    })
    .expect("stage_and_verify_update");

    let mpath = handoff_manifest_path(&state_dir);
    // Avoid having the trampoline wait on and SIGTERM the test runner process itself.
    manifest.parent_pid = 0;
    write_handoff_manifest_atomic(&mpath, &manifest).expect("clear parent_pid for test");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.args([
        "--apply-staged-update",
        "--manifest",
        mpath.to_str().expect("utf8"),
    ])
    .env("BROOMIE_HOME", tmp.path().join("isolated-home"))
    .env("BROOMIE_NO_DAEMON", "1");
    let out = cmd.output().expect("execute broomie --apply-staged-update");
    assert!(
        out.status.success(),
        "trampoline exited with {:?}: stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    let updated_manifest = read_handoff_manifest(&mpath)
        .expect("read manifest")
        .expect("manifest exists");
    assert_eq!(updated_manifest.state, HandoffState::AppliedUnverified);
    let swapped = fs::read_to_string(&target_bin).expect("read swapped");
    assert!(swapped.contains("9.9.9"));
}
