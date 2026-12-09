#![no_main]

use std::io::Cursor;
use std::sync::OnceLock;

use broomie_helper::peer_auth::validate_windows_sid_format;
use broomie_helper::priority::{
    PriorityTargetContext, is_protected_process_name, map_windows_priority_class,
    parse_proc_status_uid, validate_priority_request, validate_windows_sid_match,
};
use broomie_helper::protocol::{parse_helper_request_frame, read_bounded_frame};
use broomie_helper::{build_helper_pipe_sddl, validate_helper_socket_override};
use libfuzzer_sys::fuzz_target;
use tokio::io::BufReader;
use tokio::runtime::Runtime;

const MAX_FUZZ_BYTES: usize = 256 * 1024;

static RT: OnceLock<Option<Runtime>> = OnceLock::new();

fn runtime() -> Option<&'static Runtime> {
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
    })
    .as_ref()
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_FUZZ_BYTES {
        return;
    }

    if let Some(rt) = runtime() {
        rt.block_on(async {
            let mut reader = BufReader::new(Cursor::new(data));
            let _ = read_bounded_frame(&mut reader).await;
        });
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(req) = parse_helper_request_frame(text) {
            let _ = req.validate_bounds();
        }
        let _ = validate_windows_sid_format(text);
        let _ = build_helper_pipe_sddl(text);
        let _ = validate_helper_socket_override(text);
        let _ = is_protected_process_name(text, None);
        let _ = is_protected_process_name(text, Some(2));
        let _ = parse_proc_status_uid(text);
        let _ = validate_windows_sid_match(text, "S-1-5-18");
    }

    if data.len() >= 16 {
        let req_pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let start_time = u64::from_le_bytes([
            data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
        ]);
        let cpu_nice = data[12] as i8;
        let current_nice = data[13] as i8;
        let flags = data[14];
        let peer_uid = u32::from(data[15]);
        let proc_name = String::from_utf8_lossy(&data[16..]).into_owned();

        let ctx = PriorityTargetContext {
            pid: req_pid,
            ppid: if (flags & 1) != 0 { Some(2) } else { Some(1) },
            name: proc_name,
            start_time_secs: start_time,
            target_uid: u32::from(flags >> 4),
            current_nice,
            is_realtime_scheduler: (flags & 2) != 0,
            is_protected_ancestor_or_self: (flags & 4) != 0,
            is_critical_session: (flags & 8) != 0,
        };
        let _ = validate_priority_request(&ctx, req_pid, start_time, cpu_nice, peer_uid);
        let _ = map_windows_priority_class(req_pid);
    }
});
