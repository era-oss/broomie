use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend,
};
use broomie_mcp::{
    McpError, McpExecutionOptions, McpPathJailConfig, TOOL_LIST_SNAPSHOTS, TOOL_SCAN_JUNK,
    TOOL_SYSTEM_HEALTH, call_tool_rpc_cancellable_with_options,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct SlowBackend {
    inner: MockCoreBackend,
    delay: Duration,
}

impl CoreBackend for SlowBackend {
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
        let delay = self.delay;
        let inner = &self.inner;
        Box::pin(async move {
            tokio::select! {
                _ = cancel.cancelled() => Err(BroomieError::Cancelled),
                _ = tokio::time::sleep(delay) => inner.execute(cmd, events, cancel).await,
            }
        })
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

#[derive(Clone, Default)]
struct AuditCaptureSubscriber {
    records: Arc<Mutex<Vec<String>>>,
}

impl tracing::Subscriber for AuditCaptureSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "broomie_mcp::audit"
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() != "broomie_mcp::audit" {
            return;
        }
        struct Visitor(Vec<String>);
        impl tracing::field::Visit for Visitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push(format!("{}={:?}", field.name(), value));
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.push(format!("{}={}", field.name(), value));
            }
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                self.0.push(format!("{}={}", field.name(), value));
            }
            fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
                self.0.push(format!("{}={}", field.name(), value));
            }
        }
        let mut visitor = Visitor(Vec::new());
        event.record(&mut visitor);
        if let Ok(mut guard) = self.records.lock() {
            guard.push(visitor.0.join(" "));
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

#[test]
fn m0_mcp_structured_tracing_audit_records_ok_invalid_params_cancelled_and_timeout() {
    let subscriber = AuditCaptureSubscriber::default();
    let records = subscriber.records.clone();
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    else {
        panic!("tokio runtime build failed");
    };

    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let slow_backend: Arc<dyn CoreBackend> = Arc::new(SlowBackend {
                inner: MockCoreBackend::new(),
                delay: Duration::from_secs(5),
            });
            let fast_backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());

            let timeout_opts = McpExecutionOptions {
                tool_timeout: Some(Duration::from_millis(30)),
                path_jail: McpPathJailConfig::default(),
                ..Default::default()
            };
            let timeout_res = call_tool_rpc_cancellable_with_options(
                TOOL_SYSTEM_HEALTH,
                serde_json::Map::new(),
                &slow_backend,
                CancellationToken::new(),
                &timeout_opts,
            )
            .await;
            assert!(matches!(timeout_res, Err(McpError::Timeout { .. })));

            let ok_opts = McpExecutionOptions {
                tool_timeout: Some(Duration::from_secs(5)),
                path_jail: McpPathJailConfig::default(),
                ..Default::default()
            };
            let ok_res = call_tool_rpc_cancellable_with_options(
                TOOL_LIST_SNAPSHOTS,
                serde_json::Map::new(),
                &fast_backend,
                CancellationToken::new(),
                &ok_opts,
            )
            .await;
            assert!(matches!(ok_res, Ok(ref res) if !res.is_error));

            let Some(bad_args) = json!({ "limit": 9999 }).as_object().cloned() else {
                panic!("json object expected");
            };
            let invalid_res = call_tool_rpc_cancellable_with_options(
                TOOL_SCAN_JUNK,
                bad_args,
                &fast_backend,
                CancellationToken::new(),
                &ok_opts,
            )
            .await;
            assert!(matches!(invalid_res, Err(McpError::InvalidParams(_))));

            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let cancel_res = call_tool_rpc_cancellable_with_options(
                TOOL_LIST_SNAPSHOTS,
                serde_json::Map::new(),
                &fast_backend,
                cancelled,
                &ok_opts,
            )
            .await;
            assert!(matches!(cancel_res, Ok(ref res) if res.is_error));
        });
    });

    let Ok(guard) = records.lock() else {
        panic!("audit records mutex poisoned");
    };
    let captured = guard.clone();
    assert_eq!(
        captured.len(),
        4,
        "expected 4 audit records, got {captured:?}"
    );
    assert!(
        captured[0].contains("tool=broomie_system_health")
            && captured[0].contains("status=timeout")
            && captured[0].contains("error_kind=Timeout"),
        "missing timeout audit fields: {}",
        captured[0]
    );
    assert!(
        captured[1].contains("tool=broomie_list_snapshots")
            && captured[1].contains("status=ok")
            && captured[1].contains("is_error=false"),
        "missing ok audit fields: {}",
        captured[1]
    );
    assert!(
        captured[2].contains("tool=broomie_scan_junk")
            && captured[2].contains("status=invalid_params")
            && captured[2].contains("error_kind=InvalidParams"),
        "missing invalid_params audit fields: {}",
        captured[2]
    );
    assert!(
        captured[3].contains("tool=broomie_list_snapshots")
            && captured[3].contains("status=cancelled")
            && captured[3].contains("error_kind=Cancelled"),
        "missing cancelled audit fields: {}",
        captured[3]
    );
}
