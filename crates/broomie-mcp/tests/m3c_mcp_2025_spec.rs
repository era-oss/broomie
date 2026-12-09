#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use broomie_core::analyzer::{
    AppPermissionEntry, BadExtensionEntry, BrokenFileEntry, BrokenFilesReport, MediaDuplicateGroup,
    MediaDuplicateReport, MediaItem, MediaKind, PermissionCategory, PersistenceAuditReport,
    PersistenceCategory, PersistenceEntry, PersistenceScope, PrivacyPermissionsReport,
    SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
};
use broomie_core::cleaners::{GitHygieneReport, GitRepoBloatInfo, GitWorktreeInfo};
use broomie_core::llm::{LlmAuthKind, LlmConfig, LlmProfile, LlmProtocol};
use broomie_core::monitor::AlertSinkConfig;
use broomie_core::platform::trust::{BinaryTrustInfo, TrustStatus};
use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::storage::{AuditRecord, StorageDb};
use broomie_core::{
    BroomieConfig, BroomieError, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    DiagnosticEntry, DiagnosticLevel, MockCoreBackend, PROPOSAL_DEFAULT_TTL_SECS, RealCoreBackend,
    ScanProfile, build_cleanup_plan, build_signed_cleanup_proposal, ensure_proposal_device_key,
    proposal_to_storage_record,
};
use broomie_mcp::{
    MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_LEGACY, McpExecutionOptions, McpRateLimitConfig,
    McpServerOptions, PROMPT_AUDIT_AGENT_SECURITY, PROMPT_PREPARE_SAFE_CLEANUP,
    PROMPT_TRIAGE_DISK_BLOAT, PROMPT_VERIFY_BACKUP_READINESS, RESOURCE_BACKUPS_STATUS,
    RESOURCE_CONFIG, RESOURCE_FORECAST, RESOURCE_HEALTH, RESOURCE_LOGS_RECENT, RESOURCE_SNAPSHOTS,
    RESOURCE_TEMPLATE_PLAN, TOOL_AGENT_FLIGHT_SESSIONS, TOOL_AGENT_QUOTAS,
    TOOL_ALIAS_FIND_LARGE_FILES, TOOL_ALIAS_SCAN_BROKEN_FILES, TOOL_ALIAS_SCAN_MEDIA_DUPLICATES,
    TOOL_ALIAS_SCAN_OPTIMIZATIONS, TOOL_AUDIT_PERMISSIONS, TOOL_AUDIT_PERSISTENCE,
    TOOL_AUDIT_SECRET_HYGIENE, TOOL_BACKUP_HEALTH, TOOL_CAUSAL_FORENSICS,
    TOOL_FIND_EXACT_DUPLICATES, TOOL_FLEET_STATUS, TOOL_FORECAST_DISK, TOOL_GGUF_VRAM_ADVISOR,
    TOOL_HELPER_STATUS, TOOL_LIST_APPS, TOOL_LIST_AUDIT_LOGS, TOOL_LIST_BROWSER_EXTENSIONS,
    TOOL_LIST_GIT_WORKTREES, TOOL_LIST_POLICY_ENVELOPES, TOOL_MCP_FIREWALL, TOOL_NIX_GCROOTS,
    TOOL_POLICY_VALIDATE, TOOL_POOL_HEALTH, TOOL_SCAN_BROKEN_FILES, TOOL_SCAN_DISK_TREE,
    TOOL_SCAN_MEDIA_DUPLICATES, TOOL_SMART_STORY, TOOL_VERIFY_AUDIT_CHAIN, error_codes,
    handle_json_rpc_line, list_tools, run_reader_writer_with_options,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = serde_json::to_string(&payload).expect("serialize request");
    let resp = handle_json_rpc_line(&line, backend)
        .await
        .expect("expected JSON-RPC response");
    serde_json::from_str(&resp).expect("valid JSON-RPC response")
}

fn snapshot_tree_no_shm_wal(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, bool, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read_dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("dir entries");
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("-shm") || n.ends_with("-wal"))
            {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                out.push((path.clone(), true, Vec::new()));
                walk(&path, out);
            } else {
                let bytes = std::fs::read(&path).expect("read file");
                out.push((path, false, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

#[tokio::test]
async fn initialize_negotiates_2025_06_18_and_backward_compatible_2024_11_05() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());

    for (requested, expected) in [
        (Some(MCP_PROTOCOL_VERSION), MCP_PROTOCOL_VERSION),
        (
            Some(MCP_PROTOCOL_VERSION_LEGACY),
            MCP_PROTOCOL_VERSION_LEGACY,
        ),
        (Some("2099-01-01"), MCP_PROTOCOL_VERSION),
        (None, MCP_PROTOCOL_VERSION),
    ] {
        let params = match requested {
            Some(ver) => json!({ "protocolVersion": ver, "capabilities": {} }),
            None => json!({ "capabilities": {} }),
        };
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": params
            }),
        )
        .await;
        assert_eq!(resp["result"]["protocolVersion"], expected);
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        assert_eq!(
            resp["result"]["capabilities"]["resources"]["subscribe"],
            false
        );
        assert_eq!(
            resp["result"]["capabilities"]["resources"]["listChanged"],
            false
        );
        assert_eq!(
            resp["result"]["capabilities"]["prompts"]["listChanged"],
            false
        );
    }
}

#[tokio::test]
async fn tools_emit_output_schema_structured_content_and_support_legacy_aliases() {
    let tmp = TempDir::new().expect("tempdir");
    let img_path = tmp.path().join("disk.img");
    std::fs::write(&img_path, vec![0_u8; 4096]).expect("write img");
    let policy_path = tmp.path().join("policy.toml");
    std::fs::write(&policy_path, "version = 1\nrisk_ceiling = \"Safe\"\n")
        .expect("write policy.toml");

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());

    let tools = list_tools();
    assert_eq!(tools.len(), 60);
    for tool in &tools {
        assert_eq!(
            tool.output_schema["type"], "object",
            "tool {} must define object outputSchema",
            tool.name
        );
        assert!(
            tool.output_schema["properties"].is_object(),
            "tool {} outputSchema must define properties",
            tool.name
        );
    }

    // Verify all 13 new tools + 4 broomie_-prefixed aliases emit matching text + structuredContent.
    for (idx, (name, args)) in [
        (TOOL_SCAN_DISK_TREE, json!({ "max_depth": 3 })),
        (
            TOOL_FIND_EXACT_DUPLICATES,
            json!({ "min_size_bytes": 1024, "include_empty_broken": true }),
        ),
        (TOOL_LIST_APPS, json!({ "limit": 5, "offset": 0 })),
        (TOOL_CAUSAL_FORENSICS, json!({ "since_hours": 12 })),
        (TOOL_AGENT_FLIGHT_SESSIONS, json!({ "limit": 10 })),
        (TOOL_MCP_FIREWALL, json!({})),
        (TOOL_HELPER_STATUS, json!({})),
        (TOOL_SMART_STORY, json!({})),
        (TOOL_LIST_AUDIT_LOGS, json!({ "limit": 10 })),
        (TOOL_VERIFY_AUDIT_CHAIN, json!({})),
        (TOOL_BACKUP_HEALTH, json!({})),
        (TOOL_GGUF_VRAM_ADVISOR, json!({})),
        (TOOL_AGENT_QUOTAS, json!({})),
        (
            TOOL_FORECAST_DISK,
            json!({ "mount": "/", "lookback_days": 14 }),
        ),
        (TOOL_POOL_HEALTH, json!({})),
        (TOOL_FLEET_STATUS, json!({})),
        (
            TOOL_POLICY_VALIDATE,
            json!({ "path": policy_path.to_string_lossy() }),
        ),
        (TOOL_NIX_GCROOTS, json!({})),
        (TOOL_LIST_POLICY_ENVELOPES, json!({})),
        (TOOL_ALIAS_FIND_LARGE_FILES, json!({ "top": 5 })),
        (TOOL_ALIAS_SCAN_OPTIMIZATIONS, json!({})),
        (TOOL_ALIAS_SCAN_MEDIA_DUPLICATES, json!({})),
        (TOOL_ALIAS_SCAN_BROKEN_FILES, json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(resp["result"]["isError"], false, "{name} failed: {resp}");
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text block");
        let parsed: Value = serde_json::from_str(text).expect("valid JSON text");
        assert!(parsed.is_object(), "{name} must return JSON object");
        assert_eq!(
            resp["result"]["structuredContent"], parsed,
            "{name} structuredContent must match serialized content text"
        );
    }

    // Error responses (isError: true) omit structuredContent.
    let err_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 999,
            "method": "tools/call",
            "params": { "name": "nonexistent_tool", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(err_resp["result"]["isError"], true);
    assert!(err_resp["result"].get("structuredContent").is_none());

    // Helper status guarantees strict isolation even when helper_opt_in_enabled is true.
    let helper_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1000,
            "method": "tools/call",
            "params": { "name": TOOL_HELPER_STATUS, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(
        helper_resp["result"]["structuredContent"]["mcp_isolated"],
        true
    );
    assert_eq!(
        helper_resp["result"]["structuredContent"]["connected"],
        false
    );

    // broomie_smart_story must reject run_benchmark / benchmark_dir unknown parameters.
    let bad_story = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1001,
            "method": "tools/call",
            "params": { "name": TOOL_SMART_STORY, "arguments": { "run_benchmark": true } }
        }),
    )
    .await;
    assert_eq!(bad_story["error"]["code"], error_codes::INVALID_PARAMS);
}

struct ProgressBackend {
    inner: MockCoreBackend,
}

impl CoreBackend for ProgressBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        if matches!(cmd, CoreCommand::ScanDisk { .. }) {
            let inner = &self.inner;
            return Box::pin(async move {
                drop(
                    events
                        .send(CoreEvent::ScanProgress {
                            module_id: "disk_tree".to_string(),
                            scanned_files: 12,
                            found_bytes: 4096,
                        })
                        .await,
                );
                drop(
                    events
                        .send(CoreEvent::ScanProgress {
                            module_id: "disk_tree".to_string(),
                            scanned_files: 25,
                            found_bytes: 8192,
                        })
                        .await,
                );
                inner.execute(cmd, events, cancel).await
            });
        }
        self.inner.execute(cmd, events, cancel)
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
}

#[tokio::test]
async fn notifications_progress_streams_over_stdout_when_progress_token_provided() {
    let backend: Arc<dyn CoreBackend> = Arc::new(ProgressBackend {
        inner: MockCoreBackend::new(),
    });

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);
    let server_handle = tokio::spawn(async move {
        run_reader_writer_with_options(server_in, server_out, backend, McpServerOptions::default())
            .await
    });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    let req = json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": TOOL_SCAN_DISK_TREE,
            "arguments": {},
            "_meta": { "progressToken": "disk-tok-1" }
        }
    })
    .to_string();
    writer.write_all(req.as_bytes()).await.expect("write");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");
    drop(writer);

    let mut lines = Vec::new();
    let mut line = String::new();
    while reader.read_line(&mut line).await.expect("read") > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            lines.push(serde_json::from_str::<Value>(trimmed).expect("valid JSON line"));
        }
        line.clear();
    }
    server_handle.await.expect("join").expect("server ok");

    // 2 notifications/progress + 1 final response
    assert_eq!(
        lines.len(),
        3,
        "expected 2 progress + 1 response: {lines:?}"
    );
    assert_eq!(lines[0]["method"], "notifications/progress");
    assert!(lines[0].get("id").is_none());
    assert_eq!(lines[0]["params"]["progressToken"], "disk-tok-1");
    assert_eq!(lines[0]["params"]["progress"], 12);
    assert_eq!(lines[1]["method"], "notifications/progress");
    assert_eq!(lines[1]["params"]["progress"], 25);
    assert_eq!(lines[2]["id"], 77);
    assert_eq!(lines[2]["result"]["isError"], false);

    // Invalid _meta.progressToken returns INVALID_PARAMS (-32602).
    let mock: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let bad_meta = rpc(
        &mock,
        json!({
            "jsonrpc": "2.0",
            "id": 78,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_DISK_TREE,
                "arguments": {},
                "_meta": { "progressToken": "" }
            }
        }),
    )
    .await;
    assert_eq!(bad_meta["error"]["code"], error_codes::INVALID_PARAMS);
}

#[tokio::test]
async fn rate_limiter_enforces_burst_and_recovers() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let options = McpServerOptions {
        execution: McpExecutionOptions::default(),
        rate_limit: McpRateLimitConfig {
            burst: 2,
            requests_per_sec: 100.0,
        },
    };
    let server_handle = tokio::spawn(async move {
        run_reader_writer_with_options(server_in, server_out, backend, options).await
    });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    for id in 1..=3 {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": TOOL_HELPER_STATUS, "arguments": {} }
        })
        .to_string();
        writer.write_all(req.as_bytes()).await.expect("write");
        writer.write_all(b"\n").await.expect("nl");
    }
    writer.flush().await.expect("flush");

    // Wait briefly so 1 token refills (>10ms at 100 rps)
    tokio::time::sleep(Duration::from_millis(30)).await;
    let req4 = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": TOOL_HELPER_STATUS, "arguments": {} }
    })
    .to_string();
    writer.write_all(req4.as_bytes()).await.expect("write");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");
    drop(writer);

    let mut responses = Vec::new();
    let mut line = String::new();
    while reader.read_line(&mut line).await.expect("read") > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            responses.push(serde_json::from_str::<Value>(trimmed).expect("valid JSON"));
        }
        line.clear();
    }
    server_handle.await.expect("join").expect("server ok");

    assert_eq!(responses.len(), 4);
    let r3 = responses.iter().find(|r| r["id"] == 3).expect("id 3");
    assert_eq!(r3["error"]["code"], error_codes::RATE_LIMITED);
    assert!(r3["error"]["data"]["retry_after_ms"].as_u64().is_some());

    let r4 = responses.iter().find(|r| r["id"] == 4).expect("id 4");
    assert_eq!(
        r4["result"]["isError"], false,
        "4th request after refill should succeed: {r4}"
    );
}

struct PaginatedFixtureBackend {
    inner: MockCoreBackend,
}

impl CoreBackend for PaginatedFixtureBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let home = self.inner.paths().home;
        match cmd {
            CoreCommand::FindMediaDuplicates { .. } => Box::pin(async move {
                let groups = (0..3)
                    .map(|i| MediaDuplicateGroup {
                        kind: MediaKind::Image,
                        group_key: format!("grp-{i}"),
                        max_hamming_distance: 0,
                        wasted_bytes: 1024,
                        items: vec![MediaItem {
                            path: home.join(format!("img-{i}.png")),
                            size_bytes: 1024,
                            kind: MediaKind::Image,
                            width: Some(100),
                            height: Some(100),
                            bitrate: None,
                            duration_ms: None,
                            is_lossless: true,
                            dhash: Some(i as u64),
                            audio_key: None,
                            is_recommended_keep: true,
                            exif_taken_at: None,
                            acoustic_fp: None,
                        }],
                    })
                    .collect();
                drop(
                    events
                        .send(CoreEvent::MediaDuplicatesReady(MediaDuplicateReport {
                            scanned_images: 6,
                            groups,
                            total_wasted_bytes: 3072,
                            ..Default::default()
                        }))
                        .await,
                );
                Ok(())
            }),
            CoreCommand::ScanBrokenFiles { .. } => Box::pin(async move {
                let broken_files = (0..3)
                    .map(|i| BrokenFileEntry {
                        path: home.join(format!("broken-{i}.png")),
                        format: "PNG".to_string(),
                        reason: "truncated".to_string(),
                        size_bytes: 512,
                    })
                    .collect();
                let bad_extensions = (0..2)
                    .map(|i| BadExtensionEntry {
                        path: home.join(format!("bad-{i}.jpg")),
                        current_extension: "jpg".to_string(),
                        detected_extension: "png".to_string(),
                        detected_mime: "image/png".to_string(),
                        size_bytes: 256,
                    })
                    .collect();
                drop(
                    events
                        .send(CoreEvent::BrokenFilesReady(BrokenFilesReport {
                            scanned_files: 10,
                            broken_files,
                            bad_extensions,
                        }))
                        .await,
                );
                Ok(())
            }),
            CoreCommand::AuditPersistence { .. } => Box::pin(async move {
                let entries = (0..3)
                    .map(|i| PersistenceEntry {
                        id: format!("p-{i}"),
                        category: PersistenceCategory::SystemdUserUnit,
                        name: format!("svc-{i}"),
                        scope: PersistenceScope::User,
                        definition_path: Some(home.join(format!("svc-{i}.service"))),
                        executable_path: None,
                        command_line: None,
                        trust: BinaryTrustInfo {
                            status: TrustStatus::Unsigned,
                            publisher: None,
                            authority: None,
                            sha256: None,
                            detail: "unsigned".to_string(),
                        },
                        enabled: true,
                        risk_notes: Vec::new(),
                    })
                    .collect();
                drop(
                    events
                        .send(CoreEvent::PersistenceAuditReady(Box::new(
                            PersistenceAuditReport {
                                entries,
                                total_count: 3,
                                unsigned_count: 3,
                                ..Default::default()
                            },
                        )))
                        .await,
                );
                Ok(())
            }),
            CoreCommand::AuditSecretHygiene { .. } => Box::pin(async move {
                let findings = (0..3)
                    .map(|i| SecretHygieneFinding {
                        id: format!("sec-{i}"),
                        kind: SecretFindingKind::StaleEnvBackup,
                        severity: SecretSeverity::High,
                        rule_id: "stale_env_backup".to_string(),
                        path: home.join(format!(".env.{i}")),
                        line_number: Some(1),
                        redacted_preview: "abcd****yz".to_string(),
                        remediation: "remove stale .env backup".to_string(),
                        can_fix_permissions: false,
                    })
                    .collect();
                drop(
                    events
                        .send(CoreEvent::SecretHygieneReady(Box::new(
                            SecretHygieneReport {
                                findings,
                                scanned_files: 5,
                                high_count: 3,
                                medium_count: 0,
                                low_count: 0,
                            },
                        )))
                        .await,
                );
                Ok(())
            }),
            CoreCommand::AuditPrivacyPermissions => Box::pin(async move {
                let entries = (0..3)
                    .map(|i| AppPermissionEntry {
                        app_name: format!("app-{i}"),
                        app_id: format!("org.app.{i}"),
                        source: "flatpak".to_string(),
                        category: PermissionCategory::FilesAndFolders,
                        detail: "home".to_string(),
                        granted: true,
                    })
                    .collect();
                drop(
                    events
                        .send(CoreEvent::PrivacyPermissionsReady(Box::new(
                            PrivacyPermissionsReport {
                                entries,
                                source_notes: vec!["ok".to_string()],
                            },
                        )))
                        .await,
                );
                Ok(())
            }),
            CoreCommand::ScanGitHygiene { .. } => Box::pin(async move {
                let repos = (0..3)
                    .map(|i| GitRepoBloatInfo {
                        repo_root: home.join(format!("repo-{i}")),
                        git_dir_bytes: 1000,
                        objects_bytes: 800,
                        loose_objects_estimate: 5,
                        lfs_bytes: 0,
                        has_orphaned_worktrees: true,
                        recommendations: vec!["gc".to_string()],
                        ..Default::default()
                    })
                    .collect();
                let worktrees = (0..3)
                    .map(|i| GitWorktreeInfo {
                        repo_root: home.join(format!("repo-{i}")),
                        gitdir_admin_path: home.join(format!("repo-{i}/.git/worktrees/wt-{i}")),
                        worktree_name: format!("wt-{i}"),
                        worktree_path: home.join(format!("wt-{i}")),
                        is_orphaned: true,
                        is_prunable: true,
                        size_bytes: 128,
                        ..Default::default()
                    })
                    .collect();
                drop(
                    events
                        .send(CoreEvent::GitHygieneReady(Box::new(GitHygieneReport {
                            repos,
                            worktrees,
                            total_orphaned_worktree_bytes: 384,
                            total_bloated_git_bytes: 3000,
                        })))
                        .await,
                );
                Ok(())
            }),
            other => self.inner.execute(other, events, cancel),
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
}

#[tokio::test]
async fn pagination_limit_offset_total_has_more_on_large_list_tools() {
    let backend: Arc<dyn CoreBackend> = Arc::new(PaginatedFixtureBackend {
        inner: MockCoreBackend::new(),
    });

    for (tool, items_key, extra_args) in [
        (TOOL_SCAN_MEDIA_DUPLICATES, "groups", json!({})),
        (TOOL_SCAN_BROKEN_FILES, "broken_files", json!({})),
        (TOOL_AUDIT_PERSISTENCE, "entries", json!({})),
        (TOOL_AUDIT_SECRET_HYGIENE, "findings", json!({})),
        (TOOL_AUDIT_PERMISSIONS, "entries", json!({})),
        (TOOL_LIST_GIT_WORKTREES, "worktrees", json!({})),
    ] {
        let mut args = extra_args.as_object().cloned().unwrap();
        args.insert("limit".to_string(), json!(2));
        args.insert("offset".to_string(), json!(1));
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": Value::Object(args) }
            }),
        )
        .await;
        assert_eq!(resp["result"]["isError"], false, "{tool}: {resp}");
        let sc = &resp["result"]["structuredContent"];
        assert_eq!(sc["limit"], 2, "{tool}");
        assert_eq!(sc["offset"], 1, "{tool}");
        assert!(sc["total"].as_u64().unwrap() >= 3, "{tool}: {sc}");
        assert_eq!(sc[items_key].as_array().map(Vec::len), Some(2), "{tool}");
        assert_eq!(sc["has_more"], false, "{tool}: {sc}");

        // First page of 1 must have has_more == true
        let page1 = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": tool, "arguments": { "limit": 1, "offset": 0 } }
            }),
        )
        .await;
        assert_eq!(
            page1["result"]["structuredContent"]["has_more"], true,
            "{tool} page 1 should set has_more=true: {page1}"
        );
    }

    // broomie_list_browser_extensions domain_storage pagination
    let mock: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let ext_resp = rpc(
        &mock,
        json!({
            "jsonrpc": "2.0",
            "id": 300,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_BROWSER_EXTENSIONS,
                "arguments": { "include_domains": true, "limit": 1, "offset": 0 }
            }
        }),
    )
    .await;
    assert_eq!(ext_resp["result"]["isError"], false, "{ext_resp}");
    let sc = &ext_resp["result"]["structuredContent"];
    assert_eq!(sc["limit"], 1);
    assert_eq!(sc["total"], 2);
    assert_eq!(sc["has_more"], true);
    let ds = &sc["domain_storage"];
    assert_eq!(ds["limit"], 1);
    assert_eq!(ds["offset"], 0);
    assert!(ds["total"].is_u64());
    assert!(ds["has_more"].is_boolean());
    assert!(ds["domains"].as_array().unwrap().len() <= 1);
}

struct SecretConfigBackend {
    inner: MockCoreBackend,
    cfg: BroomieConfig,
    logs: Vec<DiagnosticEntry>,
}

impl CoreBackend for SecretConfigBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        if matches!(cmd, CoreCommand::ListDiagnosticLogs { .. }) {
            let logs = self.logs.clone();
            return Box::pin(async move {
                drop(events.send(CoreEvent::DiagnosticLogsReady(logs)).await);
                Ok(())
            });
        }
        self.inner.execute(cmd, events, cancel)
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.cfg.clone()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }

    fn is_read_only(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn resources_and_templates_read_safely_with_zero_secret_leaks() {
    let mut cfg = BroomieConfig {
        virustotal_api_key: Some("vt-super-secret-key-999".to_string()),
        explainer_byok_api_key: Some("sk-byok-secret-key-888".to_string()),
        explainer_ollama_endpoint: Some(
            "http://admin:ollama-secret-pass@127.0.0.1:11434".to_string(),
        ),
        alert_sinks: vec![
            AlertSinkConfig::Discord {
                webhook_url: "https://discord.com/api/webhooks/123/discord-secret-hook".to_string(),
                username: Some("Broomie".to_string()),
                avatar_url: None,
            },
            AlertSinkConfig::Gotify {
                server_url: "https://gotify.example.internal".to_string(),
                app_token: "gotify-secret-app-token".to_string(),
                priority: Some(5),
            },
            AlertSinkConfig::Telegram {
                bot_token: "12345:tg-secret-bot-token".to_string(),
                chat_id: "99".to_string(),
                api_base_url: None,
                disable_notification: false,
            },
            AlertSinkConfig::GenericWebhook {
                url: "https://hook.example.internal/ingest?token=qs-secret".to_string(),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer header-secret-abc".to_string(),
                )],
            },
        ],
        llm: LlmConfig {
            enabled: true,
            active_profile_id: Some("custom".to_string()),
            profiles: vec![LlmProfile {
                id: "custom".to_string(),
                display_name: "Custom".to_string(),
                preset_id: None,
                protocol: LlmProtocol::OpenAiChat,
                auth_kind: LlmAuthKind::Bearer,
                endpoint: "https://user:endpoint-secret-pass@api.example.com/v1".to_string(),
                model: "gpt-4o-mini".to_string(),
                extra_headers: vec![(
                    "X-Api-Key".to_string(),
                    "extra-header-secret-777".to_string(),
                )],
                ..Default::default()
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.idle_days = 21;

    let logs = vec![DiagnosticEntry {
        id: 1,
        level: DiagnosticLevel::Warn,
        category: broomie_core::DiagnosticCategory::General,
        origin: broomie_core::DiagnosticOrigin::Live,
        source: "test".to_string(),
        message: "auth failed with Bearer log-bearer-secret-123 and api_key=log-key-456"
            .to_string(),
        error_code: None,
        ..DiagnosticEntry::default()
    }];

    let backend: Arc<dyn CoreBackend> = Arc::new(SecretConfigBackend {
        inner: MockCoreBackend::new(),
        cfg,
        logs,
    });

    // resources/list & resources/templates/list
    let rlist = rpc(
        &backend,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list" }),
    )
    .await;
    let res_arr = rlist["result"]["resources"]
        .as_array()
        .expect("resources array");
    assert_eq!(res_arr.len(), 6);

    let tlist = rpc(
        &backend,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/templates/list" }),
    )
    .await;
    let tmpl_arr = tlist["result"]["resourceTemplates"]
        .as_array()
        .expect("resourceTemplates array");
    assert_eq!(tmpl_arr.len(), 1);
    assert_eq!(tmpl_arr[0]["uriTemplate"], RESOURCE_TEMPLATE_PLAN);

    // Read all 6 static resources
    for uri in [
        RESOURCE_HEALTH,
        RESOURCE_CONFIG,
        RESOURCE_LOGS_RECENT,
        RESOURCE_SNAPSHOTS,
        RESOURCE_BACKUPS_STATUS,
        RESOURCE_FORECAST,
    ] {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "resources/read",
                "params": { "uri": uri }
            }),
        )
        .await;
        assert!(
            resp["error"].is_null(),
            "resources/read({uri}) error: {resp}"
        );
        let contents = resp["result"]["contents"].as_array().expect("contents");
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["uri"], uri);
        assert_eq!(contents[0]["mimeType"], "application/json");
        let text = contents[0]["text"].as_str().expect("text");
        let parsed: Value = serde_json::from_str(text).expect("valid JSON resource");
        assert!(parsed.is_object());

        // Zero secrets in ANY resource response
        for secret in [
            "vt-super-secret-key-999",
            "sk-byok-secret-key-888",
            "ollama-secret-pass",
            "discord-secret-hook",
            "gotify-secret-app-token",
            "tg-secret-bot-token",
            "header-secret-abc",
            "endpoint-secret-pass",
            "extra-header-secret-777",
            "log-bearer-secret-123",
            "log-key-456",
        ] {
            assert!(
                !text.contains(secret),
                "resource {uri} leaked secret '{secret}': {text}"
            );
        }
    }

    // Unknown resource -> -32002 RESOURCE_NOT_FOUND
    let missing = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "resources/read",
            "params": { "uri": "broomie://unknown" }
        }),
    )
    .await;
    assert_eq!(missing["error"]["code"], error_codes::RESOURCE_NOT_FOUND);

    // Path traversal or malformed plan URI -> -32602 INVALID_PARAMS
    let bad_plan = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "resources/read",
            "params": { "uri": "broomie://plan/../etc/passwd" }
        }),
    )
    .await;
    assert_eq!(bad_plan["error"]["code"], error_codes::INVALID_PARAMS);
}

#[tokio::test]
async fn real_read_only_backend_resolves_plan_resource_and_all_new_tools_with_zero_disk_writes() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cache_dir = home.join(".cache/sample");
    std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
    std::fs::write(cache_dir.join("dup1.bin"), vec![0x5A_u8; 4096]).expect("write dup1");
    std::fs::write(cache_dir.join("dup2.bin"), vec![0x5A_u8; 4096]).expect("write dup2");
    let paths = StandardPaths::for_home(home.clone());

    // Seed telemetry.db with an audit record and a signed cleanup proposal.
    ensure_proposal_device_key(&paths).expect("seed proposal.key");
    let item_plan: CleanupPlan =
        build_cleanup_plan(ScanProfile::Quick, DeletionMode::DryRun, Vec::new())
            .expect("build cleanup plan");
    let proposal = build_signed_cleanup_proposal(
        &paths,
        item_plan,
        DeletionMode::DryRun,
        "test_seed",
        "Persisted test proposal",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build signed proposal");
    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry.db");
        let rec = proposal_to_storage_record(&proposal, "pending").expect("proposal record");
        db.upsert_signed_cleanup_proposal(&rec)
            .expect("insert proposal");
        db.record_audit(&AuditRecord {
            id: None,
            session_id: "sess-1".to_string(),
            timestamp: DiagnosticEntry::default().timestamp,
            cleaner_id: "test_cleaner".to_string(),
            path: cache_dir.join("old.tmp").to_string_lossy().into_owned(),
            size_bytes: 1024,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: None,
        })
        .expect("insert audit");
    }

    let fleet_inv = tmp.path().join("fleet.toml");
    std::fs::write(&fleet_inv, "hosts = []\n").expect("write fleet.toml");
    let ro_policy = tmp.path().join("ro_policy.toml");
    std::fs::write(&ro_policy, "version = 1\nrisk_ceiling = \"Safe\"\n")
        .expect("write policy.toml");

    let before = snapshot_tree_no_shm_wal(tmp.path());
    let ro_backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend"));

    // 1. Read persisted broomie://plan/<hash> resource
    let plan_res = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": { "uri": proposal.uri }
        }),
    )
    .await;
    assert!(
        plan_res["error"].is_null(),
        "plan resource error: {plan_res}"
    );
    let plan_text = plan_res["result"]["contents"][0]["text"]
        .as_str()
        .expect("plan text");
    let plan_val: Value = serde_json::from_str(plan_text).expect("valid plan JSON");
    assert_eq!(plan_val["proposal_hash"], proposal.proposal_hash);
    assert_eq!(plan_val["status"], "verified");
    assert_eq!(plan_val["mac_verified"], true);

    // Missing proposal hash -> -32002 RESOURCE_NOT_FOUND
    let missing_plan = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": "broomie://plan/0000000000000000000000000000000000000000000000000000000000000000" }
        }),
    )
    .await;
    assert_eq!(
        missing_plan["error"]["code"],
        error_codes::RESOURCE_NOT_FOUND
    );

    // 2. Call read-only new tools against RealCoreBackend::new_read_only_with_paths
    for (idx, (tool, args)) in [
        (
            TOOL_SCAN_DISK_TREE,
            json!({ "path": cache_dir.to_string_lossy(), "max_depth": 2 }),
        ),
        (
            TOOL_FIND_EXACT_DUPLICATES,
            json!({ "path": cache_dir.to_string_lossy(), "min_size_bytes": 1024 }),
        ),
        (TOOL_LIST_APPS, json!({ "limit": 5 })),
        (TOOL_CAUSAL_FORENSICS, json!({ "since_hours": 1 })),
        (TOOL_AGENT_FLIGHT_SESSIONS, json!({ "limit": 5 })),
        (TOOL_MCP_FIREWALL, json!({})),
        (TOOL_HELPER_STATUS, json!({})),
        (TOOL_SMART_STORY, json!({})),
        (TOOL_LIST_AUDIT_LOGS, json!({ "limit": 10 })),
        (TOOL_VERIFY_AUDIT_CHAIN, json!({})),
        (TOOL_BACKUP_HEALTH, json!({})),
        (TOOL_GGUF_VRAM_ADVISOR, json!({})),
        (TOOL_AGENT_QUOTAS, json!({})),
        (TOOL_FORECAST_DISK, json!({})),
        (TOOL_POOL_HEALTH, json!({})),
        (
            TOOL_FLEET_STATUS,
            json!({ "inventory_path": fleet_inv.to_string_lossy() }),
        ),
        (
            TOOL_POLICY_VALIDATE,
            json!({ "path": ro_policy.to_string_lossy() }),
        ),
        (TOOL_NIX_GCROOTS, json!({})),
        (TOOL_LIST_POLICY_ENVELOPES, json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = rpc(
            &ro_backend,
            json!({
                "jsonrpc": "2.0",
                "id": 20 + idx,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["result"]["isError"], false,
            "real tool {tool} failed: {resp}"
        );
        if tool == TOOL_VERIFY_AUDIT_CHAIN {
            assert_eq!(resp["result"]["structuredContent"]["valid"], true);
            assert_eq!(resp["result"]["structuredContent"]["verified_entries"], 1);
        }
    }

    drop(ro_backend);
    let after = snapshot_tree_no_shm_wal(tmp.path());
    assert_eq!(
        before, after,
        "read-only MCP calls & resources must write 0 bytes"
    );
}

#[tokio::test]
async fn prompts_list_and_get_validate_arguments_and_render_workflows() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());

    let plist = rpc(
        &backend,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "prompts/list" }),
    )
    .await;
    let prompts = plist["result"]["prompts"]
        .as_array()
        .expect("prompts array");
    assert_eq!(prompts.len(), 4);

    for (idx, (name, args)) in [
        (
            PROMPT_TRIAGE_DISK_BLOAT,
            json!({ "root": "/home/user/src", "min_size_mb": "250" }),
        ),
        (
            PROMPT_AUDIT_AGENT_SECURITY,
            json!({ "project_roots": "/home/user/src", "max_files": "100" }),
        ),
        (
            PROMPT_PREPARE_SAFE_CLEANUP,
            json!({ "profile": "dev", "deletion_mode": "dry_run" }),
        ),
        (
            PROMPT_VERIFY_BACKUP_READINESS,
            json!({ "device_id": "/dev/nvme0n1" }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 10 + idx,
                "method": "prompts/get",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        assert!(resp["error"].is_null(), "prompt {name} failed: {resp}");
        let msgs = resp["result"]["messages"].as_array().expect("messages");
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[0]["content"]["type"], "text");
        assert!(!msgs[0]["content"]["text"].as_str().unwrap().is_empty());
    }

    // Invalid prompt name and unsafe deletion_mode must fail with -32602
    for (id, name, args) in [
        (50, "unknown-prompt", json!({})),
        (
            51,
            PROMPT_PREPARE_SAFE_CLEANUP,
            json!({ "deletion_mode": "permanent" }),
        ),
        (
            52,
            PROMPT_PREPARE_SAFE_CLEANUP,
            json!({ "deletion_mode": "shred" }),
        ),
        (53, PROMPT_TRIAGE_DISK_BLOAT, json!({ "min_size_mb": 250 })),
        (54, PROMPT_TRIAGE_DISK_BLOAT, json!({ "unknown": "x" })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "prompts/get",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "id {id}: {bad}"
        );
    }
}
