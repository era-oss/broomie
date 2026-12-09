#![no_main]

use std::io::Cursor;
use std::sync::{Arc, OnceLock};

use broomie_core::{CoreBackend, MockCoreBackend};
use broomie_mcp::{handle_json_rpc_line, run_reader_writer};
use libfuzzer_sys::fuzz_target;
use tokio::runtime::Runtime;

const MAX_FUZZ_BYTES: usize = 256 * 1024;

struct McpHarness {
    rt: Runtime,
    backend: Arc<dyn CoreBackend>,
}

static HARNESS: OnceLock<Option<McpHarness>> = OnceLock::new();

fn harness() -> Option<&'static McpHarness> {
    HARNESS
        .get_or_init(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
            Some(McpHarness { rt, backend })
        })
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_FUZZ_BYTES {
        return;
    }
    let Some(h) = harness() else {
        return;
    };

    h.rt.block_on(async {
        // Exercises BoundedLineReader framing + parse_and_route across raw/multiline bytes.
        let _ =
            run_reader_writer(Cursor::new(data), tokio::io::sink(), Arc::clone(&h.backend)).await;

        // Exercises single-line parse_and_route + handle_json_rpc_line directly.
        if let Ok(line) = std::str::from_utf8(data) {
            let _ = handle_json_rpc_line(line, &h.backend).await;
        }
    });
});
