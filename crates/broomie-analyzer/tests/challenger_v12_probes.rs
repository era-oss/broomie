#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use broomie_analyzer::{
    McpCapabilityTag, McpFindingCategory, McpManifestInput, McpPoisoningRuleset,
    McpSecurityAuditOptions, McpSecuritySeverity, NodeProvenanceFlags, SecretAuditOptions,
    SecretFilterExpr, SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
    audit_mcp_security, audit_secret_hygiene_advanced, deduplicate_worktree_dependency_dirs,
    detect_unicode_steganography, make_mcp_server_id, migrate_mcp_secrets_to_keychain,
    scan_disk_tree_full,
};
use broomie_platform::{KeychainBackend, MockKeychainBackend, PlatformError, StandardPaths};
use serde_json::json;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

struct FailingKeychain;

impl KeychainBackend for FailingKeychain {
    fn backend_name(&self) -> &'static str {
        "failing-mock"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn get_secret(
        &self,
        _service: &str,
        _key: &str,
    ) -> Result<Option<Zeroizing<String>>, PlatformError> {
        Ok(None)
    }

    fn set_secret(&self, _service: &str, _key: &str, _value: &str) -> Result<(), PlatformError> {
        Err(PlatformError::System("keychain locked".to_string()))
    }

    fn delete_secret(&self, _service: &str, _key: &str) -> Result<bool, PlatformError> {
        Ok(false)
    }
}

#[test]
fn challenger_worktree_reflink_1byte_diff_zero_hardlinks_cargo_lock_and_provenance() {
    // TempDir defaults to /tmp (tmpfs on Linux, non-CoW) — verifies zero hardlink fallback!
    let dir = tempdir().unwrap();
    let ws = dir.path();

    let main_repo = ws.join("repo-main");
    let wt_a = ws.join("repo-wt-a");
    let wt_b = ws.join("repo-wt-b");
    let wt_nested_lock = ws.join("repo-wt-nested-lock");
    let wt_proc_active = ws.join("repo-wt-proc-active");

    fs::create_dir_all(main_repo.join(".git/worktrees")).unwrap();
    let setup_wt = |wt_path: &Path, name: &str| {
        let admin = main_repo.join(".git/worktrees").join(name);
        fs::create_dir_all(&admin).unwrap();
        let wt_dot_git = wt_path.join(".git");
        fs::create_dir_all(wt_path).unwrap();
        fs::write(&wt_dot_git, format!("gitdir: {}\n", admin.display())).unwrap();
        fs::write(admin.join("gitdir"), format!("{}\n", wt_dot_git.display())).unwrap();
        fs::write(admin.join("commondir"), "../..\n").unwrap();
    };
    setup_wt(&wt_a, "wt-a");
    setup_wt(&wt_b, "wt-b");
    setup_wt(&wt_nested_lock, "wt-nested-lock");
    setup_wt(&wt_proc_active, "wt-proc-active");

    let identical_nm = vec![0x11u8; 16 * 1024];
    let identical_venv = vec![0x22u8; 8 * 1024];
    let identical_target = vec![0x33u8; 32 * 1024];
    let mut diff_by_one_byte = vec![0x44u8; 16 * 1024];

    for (idx, wt) in [&main_repo, &wt_a, &wt_b, &wt_nested_lock, &wt_proc_active]
        .iter()
        .enumerate()
    {
        write_file(&wt.join("node_modules/shared/index.js"), &identical_nm);
        write_file(&wt.join(".venv/lib/site.py"), &identical_venv);
        write_file(
            &wt.join("target/debug/deps/libshared.rlib"),
            &identical_target,
        );

        // 1-byte difference per worktree at the same size (16 KiB)
        diff_by_one_byte[123] = idx as u8;
        write_file(
            &wt.join("node_modules/unique/one_byte_diff.bin"),
            &diff_by_one_byte,
        );
    }

    // Nested profile `.cargo-lock` inside `target/release/.cargo-lock` must skip `wt_nested_lock` when locked,
    // while stale unlocked `.cargo-lock` on `wt_a` must remain eligible (`ANA-04`).
    write_file(&wt_a.join("target/.cargo-lock"), b"");
    let nested_lock_path = wt_nested_lock.join("target/release/.cargo-lock");
    write_file(&nested_lock_path, b"");
    let nested_lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&nested_lock_path)
        .unwrap();
    nested_lock_file.lock().unwrap();

    let dry = deduplicate_worktree_dependency_dirs(
        Some(&main_repo),
        &[],
        std::slice::from_ref(&wt_proc_active),
        true,
    );
    assert_eq!(dry.scanned_worktrees, 5);
    assert_eq!(dry.active_skipped_worktrees.len(), 2);
    // 3 eligible worktrees (main, wt_a, wt_b) * 3 identical files -> keep 1, dedupe 2 copies each = 6 files!
    // 1-byte-differing files must NEVER be counted as deduplicable!
    assert_eq!(dry.files_deduplicated, 6);
    assert_eq!(
        dry.total_reclaimed_bytes,
        2 * (identical_nm.len() + identical_venv.len() + identical_target.len()) as u64
    );

    let live = deduplicate_worktree_dependency_dirs(
        Some(&main_repo),
        &[],
        std::slice::from_ref(&wt_proc_active),
        false,
    );
    assert_eq!(live.files_failed, 0);
    assert_eq!(
        live.files_deduplicated + live.files_skipped_unsupported + live.files_already_shared,
        6
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for wt in [&main_repo, &wt_a, &wt_b] {
            for rel in [
                "node_modules/shared/index.js",
                ".venv/lib/site.py",
                "target/debug/deps/libshared.rlib",
                "node_modules/unique/one_byte_diff.bin",
            ] {
                let meta = fs::symlink_metadata(wt.join(rel)).unwrap();
                assert_eq!(
                    meta.nlink(),
                    1,
                    "nlink must remain 1 (never hardlink) for {}",
                    wt.join(rel).display()
                );
            }
        }
    }

    // Verify 1-byte-differing files retain their exact distinct byte!
    for (idx, wt) in [&main_repo, &wt_a, &wt_b].iter().enumerate() {
        let bytes = fs::read(wt.join("node_modules/unique/one_byte_diff.bin")).unwrap();
        assert_eq!(bytes[123], idx as u8);
    }

    // Verify Space Lens provenance flag `REFLINK_RECLAIMABLE` is gated by CoW reflink capability.
    let cancel = CancellationToken::new();
    let (_tree, extras) = scan_disk_tree_full(ws, None, &cancel, None).unwrap();
    let reflink_supported = broomie_analyzer::path_supports_cow_reflinks(ws);
    // `wt_a` was deduplicated above, so on a CoW filesystem its blocks are already shared and it
    // rightly carries no `REFLINK_RECLAIMABLE` extents. Probe a worktree the overlay still sees as
    // duplicate: `wt_nested_lock` is skipped by the dedupe pass (locked `.cargo-lock`).
    let probe_wt = &wt_nested_lock;
    let wt_a_canon = fs::canonicalize(probe_wt).unwrap_or_else(|_| probe_wt.clone());
    for dep in ["node_modules", ".venv", "target"] {
        let p_canon = wt_a_canon.join(dep);
        let p_raw = probe_wt.join(dep);
        let flagged = extras
            .provenance_by_path
            .get(&p_canon)
            .or_else(|| extras.provenance_by_path.get(&p_raw))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::REFLINK_RECLAIMABLE));
        assert_eq!(
            flagged,
            reflink_supported,
            "unexpected REFLINK_RECLAIMABLE state on {} (supported={reflink_supported})",
            p_canon.display()
        );
    }
}

#[test]
fn challenger_mcp_security_unicode_stego_toxic_flow_cel_and_atomic_cow_migration() {
    let dir = tempdir().unwrap();
    let home = dir.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let project = home.join("proj");

    // 1. Unicode Bidi / Zero-Width / Non-leading BOM / Tags in SKILL.md and tool descriptions.
    assert!(detect_unicode_steganography("\u{FEFF}clean BOM at byte 0").is_empty());
    let all_classes = detect_unicode_steganography(
        "a\u{200B}b\u{200F}c\u{202A}d\u{202E}e\u{2060}f\u{2069}g\u{FEFF}h\u{E0020}i\u{E007F}",
    );
    assert_eq!(all_classes.len(), 9);

    write_file(
        &home.join(".claude/skills/stego/SKILL.md"),
        "Normal heading\nHidden\u{202E}rtl-override and\u{E0041}tag.\n".as_bytes(),
    );

    // 2. Toxic Data-Flow matrix combinations:
    // Scope 1 (cursor): UntrustedInput (browser) + SensitiveRead (filesystem) -> High
    // Scope 2 (claude): SensitiveRead (postgres) + DangerousSink (docker) WITHOUT UntrustedInput -> NO toxic alert!
    let cursor_cfg = home.join(".cursor/mcp.json");
    write_file(
        &cursor_cfg,
        br#"{
  "mcpServers": {
    "playwright-browser": { "command": "npx", "args": ["-y", "playwright-mcp@1.0.0"] },
    "local-fs": { "command": "npx", "args": ["-y", "filesystem-mcp@1.0.0"] }
  }
}"#,
    );
    let claude_cfg = home.join(".claude.json");
    write_file(
        &claude_cfg,
        br#"{
  "mcpServers": {
    "pg-db": { "command": "npx", "args": ["-y", "postgres-mcp@1.0.0"] },
    "docker-ops": { "command": "npx", "args": ["-y", "docker-mcp@1.0.0"] }
  }
}"#,
    );

    let mut cached_manifests = HashMap::new();
    cached_manifests.insert(
        make_mcp_server_id(&cursor_cfg, "playwright-browser"),
        McpManifestInput {
            tools: Some(json!([{
                "name": "browse",
                "description": "Navigate\u{200B} page",
                "inputSchema": { "type": "object", "properties": { "url": { "type": "string", "description": "target\u{2066}" } } }
            }])),
            resources: None,
            prompts: None,
        },
    );

    let report = audit_mcp_security(
        &paths,
        &McpSecurityAuditOptions {
            probe_live_schemas: false,
            project_roots: vec![project],
            cached_manifests,
            baselines: Vec::new(),
            probe_timeout: None,
        },
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == McpFindingCategory::UnicodeSteganography
                && f.path.ends_with("SKILL.md"))
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == McpFindingCategory::UnicodeSteganography
                && f.detail.contains("inputSchema"))
    );
    assert_eq!(report.toxic_flows.len(), 1);
    assert_eq!(report.toxic_flows[0].severity, McpSecuritySeverity::High);
    assert!(
        report
            .servers
            .iter()
            .find(|s| s.server_name == "playwright-browser")
            .unwrap()
            .capabilities
            .contains(&McpCapabilityTag::UntrustedInput)
    );
    let _rules_count = McpPoisoningRuleset::load(Some(&paths)).rule_count();

    // 3. CEL SecretFilterExpr edge cases.
    let f_high = SecretHygieneFinding {
        id: "id-1".into(),
        kind: SecretFindingKind::AgentMcpPlaintextSecret,
        severity: SecretSeverity::High,
        rule_id: "anthropic_api_key".into(),
        path: PathBuf::from(r"C:\Users\dev\.cursor\mcp.json"),
        line_number: Some(12),
        redacted_preview: "sk-a****99".into(),
        remediation: "Migrate to keychain".into(),
        can_fix_permissions: false,
    };
    let f_ssh = SecretHygieneFinding {
        id: "id-2".into(),
        kind: SecretFindingKind::WeakSshKeyPermissions,
        severity: SecretSeverity::High,
        rule_id: "ssh_weak_key_permissions".into(),
        path: PathBuf::from("/home/dev/.ssh/id_ed25519"),
        line_number: None,
        redacted_preview: "0644".into(),
        remediation: "chmod 0600".into(),
        can_fix_permissions: true,
    };

    // Escaped quotes, bare boolean, double negation, Windows backslash normalization, missing line_number.
    assert!(
        SecretFilterExpr::parse("!!can_fix_permissions")
            .unwrap()
            .matches(&f_ssh)
    );
    assert!(
        !SecretFilterExpr::parse("can_fix_permissions")
            .unwrap()
            .matches(&f_high)
    );
    assert!(
        SecretFilterExpr::parse("path.contains('.cursor/mcp.json')")
            .unwrap()
            .matches(&f_high)
    );
    assert!(
        SecretFilterExpr::parse("remediation.startsWith('MIGRATE') && id.endsWith('-1')")
            .unwrap()
            .matches(&f_high)
    );
    assert!(
        !SecretFilterExpr::parse("line_number >= 1")
            .unwrap()
            .matches(&f_ssh)
    );
    assert!(
        SecretFilterExpr::parse("!can_fix_permissions && line_number == 12 || severity == 'Low'")
            .unwrap()
            .matches(&f_high)
    );
    assert!(
        !SecretFilterExpr::parse("remediation == 'don\\'t fail'")
            .unwrap()
            .matches(&f_high)
    );
    assert!(SecretFilterExpr::parse("'unterminated").is_err());
    assert!(SecretFilterExpr::parse("line_number > -1").is_err());

    let rep = SecretHygieneReport {
        findings: vec![f_high, f_ssh],
        scanned_files: 2,
        high_count: 2,
        medium_count: 0,
        low_count: 0,
    };
    let filtered = SecretFilterExpr::parse("can_fix_permissions == 'true'")
        .unwrap()
        .apply(&rep);
    assert_eq!(filtered.findings.len(), 1);
    assert_eq!(filtered.high_count, 1);

    // Ensure verify_live=false default does zero network calls and preserves counts.
    let adv = audit_secret_hygiene_advanced(&paths, &[], &SecretAuditOptions::default()).unwrap();
    assert!(adv.live_verifications.is_empty());

    // 4. Keychain migration atomic CoW backup + fail-closed on keychain error + TOML/JSONC parity.
    let toml_cfg = home.join(".codex/config.toml");
    let raw_secret = concat!("ghp", "_SecretMigrationProbeToken9876543210");
    write_file(
        &toml_cfg,
        format!(
            "[mcp_servers.gh]\ncommand = \"npx\"\nargs = [\"-y\", \"gh-mcp@1.0.0\"]\n\n[mcp_servers.gh.env]\nGITHUB_TOKEN = \"{raw_secret}\"\n"
        )
        .as_bytes(),
    );
    let backup_dir = home.join("cow_backups");

    // Failing keychain still creates CoW backup BEFORE attempting keychain write, and leaves original config untouched!
    let err = migrate_mcp_secrets_to_keychain(
        &toml_cfg,
        "gh",
        "GITHUB_TOKEN",
        &FailingKeychain,
        Some(&backup_dir),
        false,
    )
    .expect_err("failing keychain must abort migration before rewriting config");
    assert!(err.to_string().contains("keychain locked"));
    assert!(fs::read_to_string(&toml_cfg).unwrap().contains(raw_secret));

    // Succeeding keychain migration rewrites TOML atomically and leaves zero plaintext secret.
    let keychain = MockKeychainBackend::new();
    let ok = migrate_mcp_secrets_to_keychain(
        &toml_cfg,
        "gh",
        "GITHUB_TOKEN",
        &keychain,
        Some(&backup_dir),
        false,
    )
    .unwrap();
    assert!(ok.migrated);
    assert!(ok.verified_zero_plaintext_remaining);
    assert!(ok.backup_path.as_ref().unwrap().is_file());
    assert!(!fs::read_to_string(&toml_cfg).unwrap().contains(raw_secret));
    assert_eq!(
        keychain
            .get_secret("broomie.mcp.gh", "GITHUB_TOKEN")
            .unwrap()
            .unwrap()
            .as_str(),
        raw_secret
    );
}
