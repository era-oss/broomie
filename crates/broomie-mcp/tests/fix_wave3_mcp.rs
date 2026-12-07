//! Regression tests for review findings MCP-01, MCP-02 and MCP-03.

#![allow(clippy::expect_used)]

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use broomie_core::monitor::{
    AgentUsageReport, DailyUsageSummary, HarnessUsageSummary, RollingQuotaWindow, UsageTokenTotals,
};
use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend,
    ProposalVerifyStatus, SignedCleanupProposal,
};
use broomie_mcp::tools::{MAX_PACKAGE_LIST_ITEMS, MAX_ROOT_LIST_ITEMS, list_tools};
use broomie_mcp::{
    TOOL_AGENT_USAGE_SUMMARY, TOOL_LIST_GIT_WORKTREES, TOOL_MCP_SECURITY_AUDIT,
    TOOL_PLAN_UNIVERSAL_UPGRADE, TOOL_PROPOSE_CLEANUP_PLAN, error_codes, handle_json_rpc_line,
};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = serde_json::to_string(&payload).expect("serialize request");
    let Some(resp) = handle_json_rpc_line(&line, backend).await else {
        panic!("expected JSON-RPC response for {line}");
    };
    serde_json::from_str(&resp).expect("valid JSON-RPC response")
}

async fn call_tool(backend: &Arc<dyn CoreBackend>, name: &str, arguments: Value) -> Value {
    rpc(
        backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
    )
    .await
}

fn tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("expected tool text content: {resp}"))
}

fn totals(tokens: u64, usd: f64) -> UsageTokenTotals {
    UsageTokenTotals {
        input_tokens: tokens,
        output_tokens: 0,
        cache_create_tokens: 0,
        cache_read_tokens: 0,
        total_tokens: tokens,
        prompt_cache_hit_ratio_pct: 0.0,
        estimated_usd: usd,
    }
}

/// Wraps [`MockCoreBackend`], answers `ScanAgentUsage` with a two-harness report carrying
/// cross-harness rolling/daily/unpriced aggregates, and records every command name.
struct RecordingBackend {
    inner: MockCoreBackend,
    commands: Mutex<Vec<String>>,
}

impl RecordingBackend {
    fn new() -> Self {
        Self {
            inner: MockCoreBackend::new(),
            commands: Mutex::new(Vec::new()),
        }
    }

    fn commands(&self) -> Vec<String> {
        self.commands.lock().expect("lock commands").clone()
    }
}

fn two_harness_report() -> AgentUsageReport {
    AgentUsageReport {
        totals: totals(3_000, 30.0),
        rolling_window: RollingQuotaWindow {
            window_hours: 5,
            window_tokens: 3_000,
            window_usd: 30.0,
            burn_rate_usd_per_hour: 6.0,
            burn_rate_tokens_per_min: 10.0,
            estimated_minutes_to_limit: Some(42),
            window_reset_at: None,
        },
        by_harness: vec![
            HarnessUsageSummary {
                harness_id: "claude".to_string(),
                totals: totals(2_000, 20.0),
                file_count: 2,
                last_activity_at: None,
            },
            HarnessUsageSummary {
                harness_id: "codex".to_string(),
                totals: totals(1_000, 10.0),
                file_count: 1,
                last_activity_at: None,
            },
        ],
        by_day: vec![DailyUsageSummary {
            day: "2026-12-07".to_string(),
            totals: totals(3_000, 30.0),
        }],
        unpriced_model_count: 7,
        files_scanned: 3,
        files_cache_hit: 0,
        statusline_compact: "all".to_string(),
        ..AgentUsageReport::default()
    }
}

impl CoreBackend for RecordingBackend {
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
        let name = format!("{cmd:?}");
        let name = name
            .split(|c: char| !c.is_alphanumeric())
            .next()
            .unwrap_or_default()
            .to_string();
        self.commands.lock().expect("lock commands").push(name);
        if matches!(cmd, CoreCommand::ScanAgentUsage { .. }) {
            return Box::pin(async move {
                events
                    .send(CoreEvent::AgentUsageReady(Box::new(two_harness_report())))
                    .await
                    .map_err(|err| BroomieError::Other(err.to_string()))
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

// ---------------------------------------------------------------------------
// MCP-01: unpersisted proposal must not advertise an unapplyable URI hint.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mcp01_propose_cleanup_plan_hints_file_based_apply_and_verify() {
    let mock = Arc::new(MockCoreBackend::new());
    let backend: Arc<dyn CoreBackend> = mock.clone();
    let resp = call_tool(
        &backend,
        TOOL_PROPOSE_CLEANUP_PLAN,
        json!({ "profile": "quick", "deletion_mode": "trash" }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let text = tool_text(&resp).to_string();
    let val: Value = serde_json::from_str(&text).expect("proposal value");
    let proposal: SignedCleanupProposal = serde_json::from_str(&text).expect("proposal");

    let apply = val["apply_command_hint"].as_str().expect("apply hint");
    let verify = val["verify_command_hint"].as_str().expect("verify hint");
    assert_eq!(apply, "broomie plan apply <proposal.json>");
    assert_eq!(verify, "broomie plan verify <proposal.json>");
    assert!(
        !apply.contains(&proposal.uri) && !apply.contains("broomie://"),
        "apply hint must not reference the unpersisted URI: {apply}"
    );
    assert!(!apply.contains("--file"), "plan apply has no --file flag");
    assert_eq!(val["persisted"], false);
    let note = val["handoff_note"].as_str().expect("handoff note");
    assert!(note.contains("not persisted"), "{note}");
    assert!(note.contains(&proposal.uri), "{note}");
    assert!(note.contains(verify) && note.contains(apply), "{note}");

    // Saving the tool output verbatim must yield a file the CLI's verify path accepts:
    // extra hint fields are ignored and integrity checks still pass.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("proposal.json");
    std::fs::write(&path, &text).expect("write proposal");
    let raw = std::fs::read_to_string(&path).expect("read proposal");
    let (tx, mut rx) = mpsc::channel(16);
    mock.execute(
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: String::new(),
            raw_json: Some(raw),
        },
        tx,
        CancellationToken::new(),
    )
    .await
    .expect("verify saved proposal JSON");
    let mut inspection = None;
    while let Some(ev) = rx.recv().await {
        if let CoreEvent::SignedCleanupProposalVerified(found) = ev {
            inspection = Some(*found);
        }
    }
    let inspection = inspection.expect("SignedCleanupProposalVerified");
    assert_eq!(inspection.proposal.proposal_hash, proposal.proposal_hash);
    assert!(
        !matches!(
            inspection.status,
            ProposalVerifyStatus::HashMismatch | ProposalVerifyStatus::Expired
        ),
        "saved MCP output must pass integrity checks, got {:?}",
        inspection.status
    );
}

#[test]
fn mcp01_propose_cleanup_plan_description_points_at_file_flow() {
    let tools = list_tools();
    let tool = tools
        .iter()
        .find(|t| t.name == TOOL_PROPOSE_CLEANUP_PLAN)
        .expect("propose tool");
    assert!(
        tool.description
            .contains("broomie plan apply <proposal.json>"),
        "{}",
        tool.description
    );
    assert!(
        tool.description
            .contains("broomie plan verify <proposal.json>"),
        "{}",
        tool.description
    );
}

// ---------------------------------------------------------------------------
// MCP-02: harness filter must not mix cross-harness aggregates.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mcp02_harness_filter_omits_cross_harness_aggregates() {
    let backend: Arc<dyn CoreBackend> = Arc::new(RecordingBackend::new());

    let resp = call_tool(
        &backend,
        TOOL_AGENT_USAGE_SUMMARY,
        json!({ "harness": "codex" }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let val: Value = serde_json::from_str(tool_text(&resp)).expect("usage json");

    assert_eq!(val["harness_filter"], "codex");
    assert_eq!(val["by_harness"].as_array().map(Vec::len), Some(1));
    assert_eq!(val["totals"]["total_tokens"], 1_000);
    assert_eq!(val["files_scanned"], 1);
    for field in ["rolling_window", "by_day", "unpriced_model_count"] {
        assert!(
            val.get(field).is_some_and(Value::is_null),
            "{field} must be null under a harness filter, got {}",
            val[field]
        );
    }
    assert_eq!(
        val["unavailable_with_harness_filter"],
        json!(["rolling_window", "by_day", "unpriced_model_count"])
    );
    assert!(
        val["harness_filter_note"]
            .as_str()
            .is_some_and(|n| n.contains("all harnesses")),
        "{}",
        val["harness_filter_note"]
    );
}

#[tokio::test]
async fn mcp02_unfiltered_summary_keeps_cross_harness_aggregates() {
    let backend: Arc<dyn CoreBackend> = Arc::new(RecordingBackend::new());
    let resp = call_tool(&backend, TOOL_AGENT_USAGE_SUMMARY, json!({})).await;
    assert_eq!(resp["result"]["isError"], false, "{resp}");
    let text = tool_text(&resp);
    let report: AgentUsageReport = serde_json::from_str(text).expect("full report");
    assert_eq!(report, two_harness_report());
    let val: Value = serde_json::from_str(text).expect("usage json");
    assert!(val.get("harness_filter").is_none());
    assert!(val.get("unavailable_with_harness_filter").is_none());
    assert!(val.get("harness_filter_note").is_none());
}

// ---------------------------------------------------------------------------
// MCP-03: array length bounds in schemas and Rust validation.
// ---------------------------------------------------------------------------

#[test]
fn mcp03_list_schemas_declare_max_items() {
    assert_eq!(MAX_ROOT_LIST_ITEMS, 64);
    assert_eq!(MAX_PACKAGE_LIST_ITEMS, 128);
    let tools = list_tools();
    let schema = |tool: &str, field: &str| -> Value {
        let def = tools
            .iter()
            .find(|t| t.name == tool)
            .unwrap_or_else(|| panic!("missing tool {tool}"));
        let schema = serde_json::to_value(def).expect("tool json");
        schema["inputSchema"]["properties"][field]["maxItems"].clone()
    };
    assert_eq!(schema(TOOL_LIST_GIT_WORKTREES, "roots"), 64);
    assert_eq!(schema(TOOL_MCP_SECURITY_AUDIT, "project_roots"), 64);
    assert_eq!(schema(TOOL_PLAN_UNIVERSAL_UPGRADE, "managers"), 128);
    assert_eq!(schema(TOOL_PLAN_UNIVERSAL_UPGRADE, "pinned_packages"), 128);
}

fn strings(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("/tmp/broomie-mcp03-{i}")).collect()
}

#[tokio::test]
async fn mcp03_oversized_lists_are_rejected_before_backend_dispatch() {
    let cases = [
        (TOOL_LIST_GIT_WORKTREES, "roots", MAX_ROOT_LIST_ITEMS),
        (
            TOOL_MCP_SECURITY_AUDIT,
            "project_roots",
            MAX_ROOT_LIST_ITEMS,
        ),
        (
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            "managers",
            MAX_PACKAGE_LIST_ITEMS,
        ),
        (
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            "pinned_packages",
            MAX_PACKAGE_LIST_ITEMS,
        ),
    ];
    for (tool, field, max) in cases {
        let recorder = Arc::new(RecordingBackend::new());
        let backend: Arc<dyn CoreBackend> = recorder.clone();
        let resp = call_tool(&backend, tool, json!({ field: strings(max + 1) })).await;
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "{tool}.{field} with {} items must be rejected: {resp}",
            max + 1
        );
        let msg = resp["error"]["message"].as_str().unwrap_or_default();
        assert!(
            msg.contains(field) && msg.contains(&format!("at most {max}")),
            "{msg}"
        );
        assert!(
            recorder.commands().is_empty(),
            "{tool} must not reach the backend: {:?}",
            recorder.commands()
        );
    }
}

#[tokio::test]
async fn mcp03_lists_at_the_bound_are_accepted() {
    let cases = [
        (TOOL_LIST_GIT_WORKTREES, "roots", MAX_ROOT_LIST_ITEMS),
        (
            TOOL_MCP_SECURITY_AUDIT,
            "project_roots",
            MAX_ROOT_LIST_ITEMS,
        ),
        (
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            "managers",
            MAX_PACKAGE_LIST_ITEMS,
        ),
        (
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            "pinned_packages",
            MAX_PACKAGE_LIST_ITEMS,
        ),
    ];
    for (tool, field, max) in cases {
        let recorder = Arc::new(RecordingBackend::new());
        let backend: Arc<dyn CoreBackend> = recorder.clone();
        let resp = call_tool(&backend, tool, json!({ field: strings(max) })).await;
        assert!(
            resp.get("error").is_none(),
            "{tool}.{field} with {max} items must pass validation: {resp}"
        );
        assert_eq!(recorder.commands().len(), 1, "{tool} must dispatch once");
    }
}

#[tokio::test]
async fn mcp03_blank_entries_still_rejected_for_worktree_roots() {
    let backend: Arc<dyn CoreBackend> = Arc::new(RecordingBackend::new());
    let resp = call_tool(
        &backend,
        TOOL_LIST_GIT_WORKTREES,
        json!({ "roots": ["/tmp", "  "] }),
    )
    .await;
    assert_eq!(resp["error"]["code"], error_codes::INVALID_PARAMS, "{resp}");
    let msg = resp["error"]["message"].as_str().unwrap_or_default();
    assert!(msg.contains("'roots' entries must not be empty"), "{msg}");
}
