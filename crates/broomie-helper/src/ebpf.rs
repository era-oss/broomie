//! Real Linux CO-RE eBPF tracepoint + ringbuf telemetry, Windows read-only ETW telemetry,
//! and automatic unprivileged `UserSpaceFallback` (`/proc` + `NETLINK_SOCK_DIAG`).
//!
//! ## Architecture (Strictly Read-Only Telemetry Observation)
//!
//! - **Linux (`>= 5.8` + BTF + `CAP_BPF` & `CAP_PERFMON` or `CAP_SYS_ADMIN`)**:
//!   - Builds pure-Rust CO-RE `BPF_PROG_TYPE_TRACEPOINT` bytecode without external LLVM/clang,
//!     dynamically resolving kernel tracepoint IDs and field offsets from tracefs `format` files.
//!   - Creates a `BPF_MAP_TYPE_RINGBUF` map (`bpf(BPF_MAP_CREATE)`), verifies and loads programs
//!     for `sched/sched_process_exec`, `syscalls/sys_enter_openat`, and `sock/inet_sock_set_state`
//!     (`bpf(BPF_PROG_LOAD)`), attaches them via `perf_event_open` + `BPF_LINK_CREATE` /
//!     `PERF_EVENT_IOC_SET_BPF`, and consumes events via non-blocking `poll` + `mmap` ringbuf.
//!   - Seamlessly falls back to `UserSpaceFallback` (`/proc` + `NETLINK_SOCK_DIAG`) when
//!     unprivileged, on kernels `< 5.8`, without BTF, or inside restricted containers.
//! - **Windows (Elevated / Service Context)**:
//!   - Starts a strictly read-only real-time ETW session (`StartTraceW` / `EnableTraceEx2` /
//!     `OpenTraceW` / `ProcessTrace`, stopping cleanly via `ControlTraceW(EVENT_TRACE_CONTROL_STOP)`
//!     on drop) subscribing to `Microsoft-Windows-Kernel-Network` and `Microsoft-Windows-Kernel-File`.
//!   - Seamlessly falls back to `UserSpaceFallback` when running unprivileged (non-Admin).
//! - **Cross-Platform Purity**:
//!   - All BPF bytecode assembly, static verification, tracefs offset parsing, ringbuf binary
//!     record decoding, ETW `EVENT_RECORD` payload parsing, Windows NT device path normalization,
//!     and sensitive-path filtering live in unconditional cross-platform functions tested on Linux.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Mutex;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use broomie_platform::{ProcessInspector, SysProcessBackend};

use crate::protocol::{
    EbpfEventFilter, EbpfEventKind, EbpfProbeMode, EbpfRuntimeEvent, HelperRejectCode,
    MAX_EBPF_EVENTS_PER_CALL, MAX_EBPF_TIMEOUT_MS,
};

/// Linux capability bit index for `CAP_SYS_ADMIN` (fallback legacy eBPF capability).
pub const CAP_SYS_ADMIN_BIT: u32 = 21;
/// Linux capability bit index for `CAP_PERFMON` (kernel >= 5.8).
pub const CAP_PERFMON_BIT: u32 = 38;
/// Linux capability bit index for `CAP_BPF` (kernel >= 5.8).
pub const CAP_BPF_BIT: u32 = 39;

/// Minimum Linux kernel major/minor version required for CO-RE BTF + `CAP_BPF`.
pub const MIN_CORE_KERNEL_VERSION: (u32, u32) = (5, 8);

/// Path to kernel BTF metadata on Linux.
pub const KERNEL_BTF_PATH: &str = "/sys/kernel/btf/vmlinux";

/// Canonical BTF magic header (`0xEB9F`).
pub const BTF_MAGIC: u16 = 0xEB9F;

/// BPF instruction class/opcode constants (Linux `uapi/linux/bpf_common.h` + `bpf.h`).
pub const BPF_CLASS_MASK: u8 = 0x07;
pub const BPF_LD: u8 = 0x00;
pub const BPF_LDX: u8 = 0x01;
pub const BPF_ST: u8 = 0x02;
pub const BPF_STX: u8 = 0x03;
pub const BPF_ALU: u8 = 0x04;
pub const BPF_JMP: u8 = 0x05;
pub const BPF_JMP32: u8 = 0x06;
pub const BPF_ALU64: u8 = 0x07;

/// `BPF_ALU64 | BPF_MOV | BPF_K` (`dst = imm`).
pub const BPF_MOV64_IMM: u8 = 0xb7;
/// `BPF_ALU64 | BPF_MOV | BPF_X` (`dst = src`).
pub const BPF_MOV64_REG: u8 = 0xbf;
/// `BPF_ALU64 | BPF_ADD | BPF_K` (`dst += imm`).
pub const BPF_ADD64_IMM: u8 = 0x07;
/// `BPF_ALU64 | BPF_RSH | BPF_K` (`dst >>= imm`).
pub const BPF_RSH64_IMM: u8 = 0x77;
/// `BPF_JMP | BPF_EXIT`.
pub const BPF_EXIT: u8 = 0x95;
/// `BPF_JMP | BPF_CALL`.
pub const BPF_CALL: u8 = 0x85;
/// `BPF_JMP | BPF_JA` (unconditional jump).
pub const BPF_JA: u8 = 0x05;
/// `BPF_JMP | BPF_JEQ | BPF_K` (`if dst == imm goto +off`).
pub const BPF_JEQ_IMM: u8 = 0x15;
/// `BPF_LD | BPF_DW | BPF_IMM` (64-bit wide immediate load occupying 2 instruction slots).
pub const BPF_LD_IMM64: u8 = 0x18;
/// `BPF_LDX | BPF_H | BPF_MEM` (`dst = *(u16 *)(src + off)`).
pub const BPF_LDX_MEM_H: u8 = 0x69;
/// `BPF_LDX | BPF_W | BPF_MEM` (`dst = *(u32 *)(src + off)`).
pub const BPF_LDX_MEM_W: u8 = 0x61;
/// `BPF_LDX | BPF_DW | BPF_MEM` (`dst = *(u64 *)(src + off)`).
pub const BPF_LDX_MEM_DW: u8 = 0x79;
/// `BPF_STX | BPF_H | BPF_MEM` (`*(u16 *)(dst + off) = src`).
pub const BPF_STX_MEM_H: u8 = 0x6b;
/// `BPF_STX | BPF_W | BPF_MEM` (`*(u32 *)(dst + off) = src`).
pub const BPF_STX_MEM_W: u8 = 0x63;
/// `BPF_STX | BPF_DW | BPF_MEM` (`*(u64 *)(dst + off) = src`).
pub const BPF_STX_MEM_DW: u8 = 0x7b;
/// `BPF_PSEUDO_MAP_FD` source register tag for `LD_IMM64`.
pub const BPF_PSEUDO_MAP_FD: u8 = 1;

/// Read-only BPF helper IDs (`uapi/linux/bpf.h`).
pub const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_FUNC_KTIME_GET_NS: i32 = 5;
pub const BPF_FUNC_GET_CURRENT_PID_TGID: i32 = 14;
pub const BPF_FUNC_GET_CURRENT_COMM: i32 = 16;
pub const BPF_FUNC_PROBE_READ_KERNEL: i32 = 113;
pub const BPF_FUNC_PROBE_READ_USER_STR: i32 = 114;
pub const BPF_FUNC_PROBE_READ_KERNEL_STR: i32 = 115;
pub const BPF_FUNC_RINGBUF_RESERVE: i32 = 131;
pub const BPF_FUNC_RINGBUF_SUBMIT: i32 = 132;
pub const BPF_FUNC_RINGBUF_DISCARD: i32 = 133;

/// Sentinel key (`0`) in the bounded `BPF_MAP_TYPE_HASH` PID allowlist map indicating whether
/// in-kernel PID filtering is currently active (`1` = active, absent = emit all PIDs).
pub const BPF_PID_FILTER_SENTINEL_KEY: u32 = 0;

/// Maximum watched PIDs stored in the bounded `BPF_MAP_TYPE_HASH` PID allowlist map.
pub const MAX_EBPF_WATCHED_PIDS: u32 = 256;

/// Maximum instructions permitted in a helper CO-RE tracepoint program.
pub const MAX_VERIFIED_BPF_INSNS: usize = 4096;

/// Fixed binary record layout emitted by Broomie CO-RE eBPF programs into `BPF_MAP_TYPE_RINGBUF`.
///
/// Layout (160 bytes, 8-byte aligned):
/// - `0..8`:   `timestamp_ns: u64` (`bpf_ktime_get_ns`)
/// - `8..12`:  `pid: u32` (tgid)
/// - `12..16`: `kind: u32` (`1=ProcessExec`, `2=FileOpen`, `3=SocketConnect`)
/// - `16..32`: `comm: [u8; 16]` (`bpf_get_current_comm`)
/// - `32..160`: `detail: [u8; 128]`
///   - `kind == 1` (`ProcessExec`): `detail[0..4]` = `old_pid` (u32 LE), `detail[4..128]` = optional NUL-terminated path
///   - `kind == 2` (`FileOpen`): `detail[0..128]` = NUL-terminated UTF-8/OS filename from `sys_enter_openat`
///   - `kind == 3` (`SocketConnect`): structured inet_sock_set_state payload:
///     - `detail[0..2]` = `family` (`u16` LE: `2=AF_INET`, `10=AF_INET6`)
///     - `detail[2..4]` = `sport` (`u16` LE)
///     - `detail[4..6]` = `dport` (`u16` LE)
///     - `detail[6..8]` = `newstate` (`u16` LE: `1=ESTABLISHED`, `2=SYN_SENT`, `10=LISTEN`, ...)
///     - `detail[8..24]` = `saddr` (IPv4 in `8..12` or IPv6 in `8..24`)
///     - `detail[24..40]` = `daddr` (IPv4 in `24..28` or IPv6 in `24..40`)
pub const EBPF_RINGBUF_RECORD_SIZE: usize = 160;
pub const EBPF_RINGBUF_COMM_LEN: usize = 16;
pub const EBPF_RINGBUF_DETAIL_LEN: usize = 128;

pub const EBPF_RINGBUF_KIND_EXEC: u32 = 1;
pub const EBPF_RINGBUF_KIND_FILE_OPEN: u32 = 2;
pub const EBPF_RINGBUF_KIND_SOCK_STATE: u32 = 3;

/// Linux kernel ringbuf record header constants (`kernel/bpf/ringbuf.c`).
pub const BPF_RINGBUF_HDR_SZ: usize = 8;
pub const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
pub const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
pub const BPF_RINGBUF_LEN_MASK: u32 = 0x3FFF_FFFF;

/// Default ringbuf capacity in bytes (64 KiB, power-of-two multiple of 4 KiB page size).
pub const DEFAULT_EBPF_RINGBUF_BYTES: usize = 64 * 1024;

/// Maximum buffered ETW events retained in memory between `StreamEbpfEvents` polls.
pub const MAX_ETW_QUEUE_CAPACITY: usize = 4096;

/// `Microsoft-Windows-Kernel-Network` ETW provider GUID (`{7dd42a49-5329-4832-8dfd-43d979153a88}`).
pub const WINDOWS_ETW_KERNEL_NETWORK_GUID_U128: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;
/// `Microsoft-Windows-Kernel-File` ETW provider GUID (`{edd08927-9cc4-4e65-b970-c2560fb5c289}`).
pub const WINDOWS_ETW_KERNEL_FILE_GUID_U128: u128 = 0xedd08927_9cc4_4e65_b970_c2560fb5c289;

/// Tracepoint hooks targeted by `broomie-helper` CO-RE eBPF ringbuf telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfHookKind {
    SchedProcessExec,
    SysEnterOpenat,
    InetSockSetState,
}

impl EbpfHookKind {
    /// Kernel tracepoint category/name string (`category:name`).
    pub const fn tracepoint_name(self) -> &'static str {
        match self {
            Self::SchedProcessExec => "sched:sched_process_exec",
            Self::SysEnterOpenat => "syscalls:sys_enter_openat",
            Self::InetSockSetState => "sock:inet_sock_set_state",
        }
    }

    /// Tracefs `(category, name)` directory tuple under `/sys/kernel/tracing/events`.
    pub const fn tracefs_parts(self) -> (&'static str, &'static str) {
        match self {
            Self::SchedProcessExec => ("sched", "sched_process_exec"),
            Self::SysEnterOpenat => ("syscalls", "sys_enter_openat"),
            Self::InetSockSetState => ("sock", "inet_sock_set_state"),
        }
    }

    /// Short BPF `prog_name` (<= 15 ASCII bytes).
    pub const fn prog_name(self) -> &'static str {
        match self {
            Self::SchedProcessExec => "broomie_exec",
            Self::SysEnterOpenat => "broomie_openat",
            Self::InetSockSetState => "broomie_sock",
        }
    }

    /// Corresponding runtime event category.
    pub const fn event_kind(self) -> EbpfEventKind {
        match self {
            Self::SchedProcessExec => EbpfEventKind::ProcessExec,
            Self::SysEnterOpenat => EbpfEventKind::FileOpen,
            Self::InetSockSetState => EbpfEventKind::SocketConnect,
        }
    }

    /// Numeric ringbuf record tag for this hook.
    pub const fn ringbuf_kind_tag(self) -> u32 {
        match self {
            Self::SchedProcessExec => EBPF_RINGBUF_KIND_EXEC,
            Self::SysEnterOpenat => EBPF_RINGBUF_KIND_FILE_OPEN,
            Self::InetSockSetState => EBPF_RINGBUF_KIND_SOCK_STATE,
        }
    }
}

/// Raw 8-byte eBPF instruction matching `struct bpf_insn`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub dst_src: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    /// Constructs a `BPF_MOV64_IMM` (`dst = imm`) instruction.
    pub const fn mov64_imm(dst: u8, imm: i32) -> Self {
        Self {
            code: BPF_MOV64_IMM,
            dst_src: dst & 0x0f,
            off: 0,
            imm,
        }
    }

    /// Constructs a `BPF_MOV64_REG` (`dst = src`) instruction.
    pub const fn mov64_reg(dst: u8, src: u8) -> Self {
        Self {
            code: BPF_MOV64_REG,
            dst_src: ((src & 0x0f) << 4) | (dst & 0x0f),
            off: 0,
            imm: 0,
        }
    }

    /// Constructs a `BPF_ADD64_IMM` (`dst += imm`) instruction.
    pub const fn add64_imm(dst: u8, imm: i32) -> Self {
        Self {
            code: BPF_ADD64_IMM,
            dst_src: dst & 0x0f,
            off: 0,
            imm,
        }
    }

    /// Constructs a `BPF_RSH64_IMM` (`dst >>= imm`) instruction.
    pub const fn rsh64_imm(dst: u8, imm: i32) -> Self {
        Self {
            code: BPF_RSH64_IMM,
            dst_src: dst & 0x0f,
            off: 0,
            imm,
        }
    }

    /// Constructs a 2-slot `LD_IMM64` pseudo map-FD load (`dst = map_fd`).
    pub const fn ld_imm64_map_fd(dst: u8, map_fd: i32) -> [Self; 2] {
        [
            Self {
                code: BPF_LD_IMM64,
                dst_src: ((BPF_PSEUDO_MAP_FD & 0x0f) << 4) | (dst & 0x0f),
                off: 0,
                imm: map_fd,
            },
            Self {
                code: 0,
                dst_src: 0,
                off: 0,
                imm: 0,
            },
        ]
    }

    /// Constructs a memory load `dst = *(T *)(src + off)`.
    pub const fn ldx_mem(code: u8, dst: u8, src: u8, off: i16) -> Self {
        Self {
            code,
            dst_src: ((src & 0x0f) << 4) | (dst & 0x0f),
            off,
            imm: 0,
        }
    }

    /// Constructs a memory store `*(T *)(dst + off) = src`.
    pub const fn stx_mem(code: u8, dst: u8, src: u8, off: i16) -> Self {
        Self {
            code,
            dst_src: ((src & 0x0f) << 4) | (dst & 0x0f),
            off,
            imm: 0,
        }
    }

    /// Constructs `if dst == imm goto +off`.
    pub const fn jmp_jeq_imm(dst: u8, imm: i32, off: i16) -> Self {
        Self {
            code: BPF_JEQ_IMM,
            dst_src: dst & 0x0f,
            off,
            imm,
        }
    }

    /// Constructs a `BPF_CALL` to a kernel helper ID.
    pub const fn call(func_id: i32) -> Self {
        Self {
            code: BPF_CALL,
            dst_src: 0,
            off: 0,
            imm: func_id,
        }
    }

    /// Constructs a `BPF_EXIT` instruction.
    pub const fn exit() -> Self {
        Self {
            code: BPF_EXIT,
            dst_src: 0,
            off: 0,
            imm: 0,
        }
    }

    /// Destination register index (`0..=15`).
    pub const fn dst_reg(self) -> u8 {
        self.dst_src & 0x0f
    }

    /// Source register index (`0..=15`).
    pub const fn src_reg(self) -> u8 {
        (self.dst_src >> 4) & 0x0f
    }
}

/// Tracepoint context field byte offsets parsed from tracefs `format` (CO-RE portable across kernels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracepointFieldOffsets {
    /// `sched_process_exec`: offset of `old_pid` (u32), if present.
    pub old_pid_off: Option<i16>,
    /// `sys_enter_openat`: offset of `filename` (`const char __user *`, u64 on 64-bit).
    pub filename_ptr_off: Option<i16>,
    /// `inet_sock_set_state`: offsets for socket state transition fields.
    pub newstate_off: Option<i16>,
    pub sport_off: Option<i16>,
    pub dport_off: Option<i16>,
    pub family_off: Option<i16>,
    pub saddr_off: Option<i16>,
    pub daddr_off: Option<i16>,
    pub saddr_v6_off: Option<i16>,
    pub daddr_v6_off: Option<i16>,
}

impl TracepointFieldOffsets {
    /// Canonical x86_64/arm64 Linux >= 5.8 defaults used when building offline/test programs
    /// or when tracefs format omits an optional field.
    pub const fn default_for(hook: EbpfHookKind) -> Self {
        match hook {
            EbpfHookKind::SchedProcessExec => Self {
                old_pid_off: Some(16),
                filename_ptr_off: None,
                newstate_off: None,
                sport_off: None,
                dport_off: None,
                family_off: None,
                saddr_off: None,
                daddr_off: None,
                saddr_v6_off: None,
                daddr_v6_off: None,
            },
            EbpfHookKind::SysEnterOpenat => Self {
                old_pid_off: None,
                // trace_event_raw_sys_enter (64-bit): common(8) + nr(8) + dfd(8) -> filename at 24.
                filename_ptr_off: Some(24),
                newstate_off: None,
                sport_off: None,
                dport_off: None,
                family_off: None,
                saddr_off: None,
                daddr_off: None,
                saddr_v6_off: None,
                daddr_v6_off: None,
            },
            EbpfHookKind::InetSockSetState => Self {
                old_pid_off: None,
                filename_ptr_off: None,
                // Standard Linux 5.8+ trace_event_raw_inet_sock_set_state field layout.
                newstate_off: Some(20),
                sport_off: Some(24),
                dport_off: Some(26),
                family_off: Some(28),
                saddr_off: Some(32),
                daddr_off: Some(36),
                saddr_v6_off: Some(40),
                daddr_v6_off: Some(56),
            },
        }
    }
}

/// Parses a tracefs `events/<category>/<name>/id` text file into a numeric tracepoint ID.
pub fn parse_tracefs_event_id(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok().filter(|&id| id > 0)
}

/// Parses a tracefs `events/<category>/<name>/format` file into a map of `field_name -> (offset, size)`.
pub fn parse_tracefs_event_format(raw: &str) -> HashMap<String, (i16, usize)> {
    let mut fields = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("field:") {
            continue;
        }
        let mut field_decl: Option<&str> = None;
        let mut offset: Option<i16> = None;
        let mut size: Option<usize> = None;
        for part in trimmed.split(';') {
            let p = part.trim();
            if let Some(rest) = p.strip_prefix("field:") {
                field_decl = Some(rest.trim());
            } else if let Some(rest) = p.strip_prefix("offset:") {
                offset = rest.trim().parse::<i16>().ok();
            } else if let Some(rest) = p.strip_prefix("size:") {
                size = rest.trim().parse::<usize>().ok();
            }
        }
        if let (Some(decl), Some(off), Some(sz)) = (field_decl, offset, size)
            && let Some(raw_name) = decl.split_whitespace().last()
        {
            // Strip array suffix (`saddr[4]` -> `saddr`) and leading pointer stars (`*filename` -> `filename`).
            let no_arr = raw_name.split('[').next().unwrap_or(raw_name);
            let clean_name = no_arr.trim_start_matches('*');
            if !clean_name.is_empty() && off >= 0 {
                fields.insert(clean_name.to_string(), (off, sz));
            }
        }
    }
    fields
}

/// Extracts [`TracepointFieldOffsets`] for `hook` from parsed tracefs `format` metadata.
pub fn resolve_tracepoint_offsets(
    hook: EbpfHookKind,
    format_fields: &HashMap<String, (i16, usize)>,
) -> TracepointFieldOffsets {
    let mut out = TracepointFieldOffsets::default_for(hook);
    match hook {
        EbpfHookKind::SchedProcessExec => {
            out.old_pid_off = format_fields
                .get("old_pid")
                .filter(|&&(_, sz)| sz == 4)
                .map(|&(off, _)| off);
        }
        EbpfHookKind::SysEnterOpenat => {
            if let Some(&(off, sz)) = format_fields.get("filename")
                && sz == 8
            {
                out.filename_ptr_off = Some(off);
            } else if let Some(&(off, sz)) = format_fields.get("args")
                && sz >= 16
            {
                // Generic sys_enter: args[1] is filename at args + 8.
                out.filename_ptr_off = off.checked_add(8);
            }
        }
        EbpfHookKind::InetSockSetState => {
            out.newstate_off = format_fields
                .get("newstate")
                .filter(|&&(_, sz)| sz == 4)
                .map(|&(off, _)| off);
            out.sport_off = format_fields
                .get("sport")
                .filter(|&&(_, sz)| sz == 2)
                .map(|&(off, _)| off);
            out.dport_off = format_fields
                .get("dport")
                .filter(|&&(_, sz)| sz == 2)
                .map(|&(off, _)| off);
            out.family_off = format_fields
                .get("family")
                .filter(|&&(_, sz)| sz == 2)
                .map(|&(off, _)| off);
            out.saddr_off = format_fields
                .get("saddr")
                .filter(|&&(_, sz)| sz == 4)
                .map(|&(off, _)| off);
            out.daddr_off = format_fields
                .get("daddr")
                .filter(|&&(_, sz)| sz == 4)
                .map(|&(off, _)| off);
            out.saddr_v6_off = format_fields
                .get("saddr_v6")
                .filter(|&&(_, sz)| sz == 16)
                .map(|&(off, _)| off);
            out.daddr_v6_off = format_fields
                .get("daddr_v6")
                .filter(|&&(_, sz)| sz == 16)
                .map(|&(off, _)| off);
        }
    }
    out
}

/// Builds a real, verifier-safe pure-Rust CO-RE eBPF tracepoint program that reserves a
/// [`EBPF_RINGBUF_RECORD_SIZE`]-byte slot in `ringbuf_map_fd`, records timestamp, PID (tgid),
/// hook kind, process `comm`, and hook-specific tracepoint metadata, and submits it to the ringbuf.
pub fn build_core_ringbuf_program(
    hook: EbpfHookKind,
    ringbuf_map_fd: i32,
    offsets: &TracepointFieldOffsets,
) -> Vec<BpfInsn> {
    build_core_ringbuf_program_with_pid_filter(hook, ringbuf_map_fd, None, offsets)
}

/// Builds a verifier-safe CO-RE eBPF tracepoint program with an optional bounded
/// `BPF_MAP_TYPE_HASH` PID allowlist map (`pid_filter_map_fd`).
///
/// When `pid_filter_map_fd` is `Some(fd)` for `SysEnterOpenat`, the BPF program checks whether
/// sentinel key `0` exists in the map; if active, only processes whose TGID is present in the
/// map reserve ringbuf space, preventing host-wide `openat()` churn from saturating the ringbuf.
pub fn build_core_ringbuf_program_with_pid_filter(
    hook: EbpfHookKind,
    ringbuf_map_fd: i32,
    pid_filter_map_fd: Option<i32>,
    offsets: &TracepointFieldOffsets,
) -> Vec<BpfInsn> {
    let mut insns = Vec::with_capacity(72);

    // Save tracepoint ctx pointer in callee-saved R6.
    insns.push(BpfInsn::mov64_reg(6, 1));

    let mut early_exit_jmps: Vec<usize> = Vec::new();
    let mut skip_pid_filter_jmp: Option<usize> = None;

    if hook == EbpfHookKind::SysEnterOpenat
        && let Some(pid_map_fd) = pid_filter_map_fd
    {
        // Check sentinel key 0 on stack (`*(u32 *)(r10 - 4) = 0`) to see if PID allowlist is active.
        insns.push(BpfInsn::mov64_imm(0, BPF_PID_FILTER_SENTINEL_KEY as i32));
        insns.push(BpfInsn::stx_mem(BPF_STX_MEM_W, 10, 0, -4));
        let [m0, m1] = BpfInsn::ld_imm64_map_fd(1, pid_map_fd);
        insns.push(m0);
        insns.push(m1);
        insns.push(BpfInsn::mov64_reg(2, 10));
        insns.push(BpfInsn::add64_imm(2, -4));
        insns.push(BpfInsn::call(BPF_FUNC_MAP_LOOKUP_ELEM));

        // If sentinel key is absent (r0 == NULL), PID allowlist is inactive; proceed to ringbuf reserve.
        skip_pid_filter_jmp = Some(insns.len());
        insns.push(BpfInsn::jmp_jeq_imm(0, 0, 0));

        // Sentinel present: look up current TGID (`bpf_get_current_pid_tgid() >> 32`) in allowlist map.
        insns.push(BpfInsn::call(BPF_FUNC_GET_CURRENT_PID_TGID));
        insns.push(BpfInsn::rsh64_imm(0, 32));
        insns.push(BpfInsn::stx_mem(BPF_STX_MEM_W, 10, 0, -4));
        let [p0, p1] = BpfInsn::ld_imm64_map_fd(1, pid_map_fd);
        insns.push(p0);
        insns.push(p1);
        insns.push(BpfInsn::mov64_reg(2, 10));
        insns.push(BpfInsn::add64_imm(2, -4));
        insns.push(BpfInsn::call(BPF_FUNC_MAP_LOOKUP_ELEM));

        // If current PID is not in allowlist (r0 == NULL), exit immediately without reserving ringbuf.
        early_exit_jmps.push(insns.len());
        insns.push(BpfInsn::jmp_jeq_imm(0, 0, 0));
    }

    let reserve_idx = insns.len();
    if let Some(jmp_idx) = skip_pid_filter_jmp {
        insns[jmp_idx].off = (reserve_idx - jmp_idx - 1) as i16;
    }

    // r0 = bpf_ringbuf_reserve(ringbuf_map_fd, EBPF_RINGBUF_RECORD_SIZE, 0)
    let [ld0, ld1] = BpfInsn::ld_imm64_map_fd(1, ringbuf_map_fd);
    insns.push(ld0);
    insns.push(ld1);
    insns.push(BpfInsn::mov64_imm(2, EBPF_RINGBUF_RECORD_SIZE as i32));
    insns.push(BpfInsn::mov64_imm(3, 0));
    insns.push(BpfInsn::call(BPF_FUNC_RINGBUF_RESERVE));

    // If reservation returned NULL, jump directly to `r0 = 0; exit`.
    early_exit_jmps.push(insns.len());
    insns.push(BpfInsn::jmp_jeq_imm(0, 0, 0));

    // Save ringbuf record pointer in callee-saved R7.
    insns.push(BpfInsn::mov64_reg(7, 0));

    // rec->timestamp_ns = bpf_ktime_get_ns()
    insns.push(BpfInsn::call(BPF_FUNC_KTIME_GET_NS));
    insns.push(BpfInsn::stx_mem(BPF_STX_MEM_DW, 7, 0, 0));

    // rec->pid = (u32)(bpf_get_current_pid_tgid() >> 32)
    insns.push(BpfInsn::call(BPF_FUNC_GET_CURRENT_PID_TGID));
    insns.push(BpfInsn::rsh64_imm(0, 32));
    insns.push(BpfInsn::stx_mem(BPF_STX_MEM_W, 7, 0, 8));

    // rec->kind = hook.ringbuf_kind_tag()
    insns.push(BpfInsn::mov64_imm(0, hook.ringbuf_kind_tag() as i32));
    insns.push(BpfInsn::stx_mem(BPF_STX_MEM_W, 7, 0, 12));

    // bpf_get_current_comm(&rec->comm, 16)
    insns.push(BpfInsn::mov64_reg(1, 7));
    insns.push(BpfInsn::add64_imm(1, 16));
    insns.push(BpfInsn::mov64_imm(2, EBPF_RINGBUF_COMM_LEN as i32));
    insns.push(BpfInsn::call(BPF_FUNC_GET_CURRENT_COMM));

    // Hook-specific context extraction into rec->detail (offset 32..160).
    match hook {
        EbpfHookKind::SchedProcessExec => {
            if let Some(old_pid_off) = offsets.old_pid_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_W, 0, 6, old_pid_off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_W, 7, 0, 32));
            }
        }
        EbpfHookKind::SysEnterOpenat => {
            if let Some(filename_off) = offsets.filename_ptr_off {
                // bpf_probe_read_user_str(&rec->detail[0], 128, ctx->filename)
                insns.push(BpfInsn::mov64_reg(1, 7));
                insns.push(BpfInsn::add64_imm(1, 32));
                insns.push(BpfInsn::mov64_imm(2, EBPF_RINGBUF_DETAIL_LEN as i32));
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_DW, 3, 6, filename_off));
                insns.push(BpfInsn::call(BPF_FUNC_PROBE_READ_USER_STR));
            }
        }
        EbpfHookKind::InetSockSetState => {
            if let Some(off) = offsets.family_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_H, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_H, 7, 0, 32));
            }
            if let Some(off) = offsets.sport_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_H, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_H, 7, 0, 34));
            }
            if let Some(off) = offsets.dport_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_H, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_H, 7, 0, 36));
            }
            if let Some(off) = offsets.newstate_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_W, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_H, 7, 0, 38));
            }
            if let Some(off) = offsets.saddr_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_W, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_W, 7, 0, 40));
            }
            if let Some(off) = offsets.daddr_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_W, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_W, 7, 0, 56));
            }
            if let Some(off) = offsets.saddr_v6_off {
                // Only overwrite v6 slots when reading IPv6; copy 16 bytes into detail[8..24] if v4 wasn't set
                // Actually store IPv6 in detail[40..72] (`rec + 72..104`) so IPv4 & IPv6 never clobber each other!
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_DW, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_DW, 7, 0, 72));
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_DW, 0, 6, off + 8));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_DW, 7, 0, 80));
            }
            if let Some(off) = offsets.daddr_v6_off {
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_DW, 0, 6, off));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_DW, 7, 0, 88));
                insns.push(BpfInsn::ldx_mem(BPF_LDX_MEM_DW, 0, 6, off + 8));
                insns.push(BpfInsn::stx_mem(BPF_STX_MEM_DW, 7, 0, 96));
            }
        }
    }

    // bpf_ringbuf_submit(r7, 0)
    insns.push(BpfInsn::mov64_reg(1, 7));
    insns.push(BpfInsn::mov64_imm(2, 0));
    insns.push(BpfInsn::call(BPF_FUNC_RINGBUF_SUBMIT));

    // Patch all early-exit jump targets (PID filter miss + NULL reserve) to land on `r0 = 0; exit`.
    let exit_idx = insns.len();
    for jmp_idx in early_exit_jmps {
        let jump_delta = (exit_idx - jmp_idx - 1) as i16;
        insns[jmp_idx].off = jump_delta;
    }

    insns.push(BpfInsn::mov64_imm(0, 0));
    insns.push(BpfInsn::exit());
    insns
}

/// Descriptor for one CO-RE eBPF tracepoint ringbuf program.
#[derive(Debug, Clone)]
pub struct CoreEbpfHookDescriptor {
    pub hook: EbpfHookKind,
    pub tracepoint: &'static str,
    pub btf_target_type: &'static str,
    pub insns: Vec<BpfInsn>,
}

/// Returns the canonical CO-RE eBPF ringbuf tracepoint descriptors for all 3 read-only hooks
/// (`sched:sched_process_exec`, `syscalls:sys_enter_openat`, `sock:inet_sock_set_state`).
///
/// The returned programs contain real ringbuf-emitting BPF bytecode (with placeholder `map_fd = 0`,
/// substituted with the live `BPF_MAP_TYPE_RINGBUF` FD at attach time on Linux).
pub fn default_core_hook_descriptors() -> Vec<CoreEbpfHookDescriptor> {
    vec![
        CoreEbpfHookDescriptor {
            hook: EbpfHookKind::SchedProcessExec,
            tracepoint: EbpfHookKind::SchedProcessExec.tracepoint_name(),
            btf_target_type: "trace_event_raw_sched_process_exec",
            insns: build_core_ringbuf_program(
                EbpfHookKind::SchedProcessExec,
                0,
                &TracepointFieldOffsets::default_for(EbpfHookKind::SchedProcessExec),
            ),
        },
        CoreEbpfHookDescriptor {
            hook: EbpfHookKind::SysEnterOpenat,
            tracepoint: EbpfHookKind::SysEnterOpenat.tracepoint_name(),
            btf_target_type: "trace_event_raw_sys_enter",
            insns: build_core_ringbuf_program(
                EbpfHookKind::SysEnterOpenat,
                0,
                &TracepointFieldOffsets::default_for(EbpfHookKind::SysEnterOpenat),
            ),
        },
        CoreEbpfHookDescriptor {
            hook: EbpfHookKind::InetSockSetState,
            tracepoint: EbpfHookKind::InetSockSetState.tracepoint_name(),
            btf_target_type: "trace_event_raw_inet_sock_set_state",
            insns: build_core_ringbuf_program(
                EbpfHookKind::InetSockSetState,
                0,
                &TracepointFieldOffsets::default_for(EbpfHookKind::InetSockSetState),
            ),
        },
    ]
}

/// Pure-Rust static eBPF bytecode & BTF header verifier run prior to `bpf(BPF_PROG_LOAD)`.
pub struct EbpfBytecodeVerifier;

impl EbpfBytecodeVerifier {
    /// Returns `true` if `func_id` is in the strict allowlist of read-only telemetry BPF helpers.
    pub const fn is_allowed_readonly_helper(func_id: i32) -> bool {
        matches!(
            func_id,
            BPF_FUNC_MAP_LOOKUP_ELEM
                | BPF_FUNC_KTIME_GET_NS
                | BPF_FUNC_GET_CURRENT_PID_TGID
                | BPF_FUNC_GET_CURRENT_COMM
                | BPF_FUNC_PROBE_READ_KERNEL
                | BPF_FUNC_PROBE_READ_USER_STR
                | BPF_FUNC_PROBE_READ_KERNEL_STR
                | BPF_FUNC_RINGBUF_RESERVE
                | BPF_FUNC_RINGBUF_SUBMIT
                | BPF_FUNC_RINGBUF_DISCARD
        )
    }

    /// Validates a slice of [`BpfInsn`] instructions for structural safety:
    /// non-empty, bounded length, valid registers `R0..=R10`, read-only `R10` frame pointer,
    /// valid wide `LD_IMM64` pairs, strict read-only helper allowlist on `BPF_CALL`,
    /// in-bounds jump targets, and `BPF_EXIT` termination.
    pub fn verify_instructions(insns: &[BpfInsn]) -> Result<(), String> {
        if insns.is_empty() {
            return Err("eBPF program must contain at least one instruction".to_string());
        }
        if insns.len() > MAX_VERIFIED_BPF_INSNS {
            return Err(format!(
                "eBPF program length {} exceeds maximum {MAX_VERIFIED_BPF_INSNS}",
                insns.len()
            ));
        }

        let mut idx = 0usize;
        let mut saw_exit = false;
        while idx < insns.len() {
            let insn = insns[idx];
            let dst = insn.dst_reg();
            let src = insn.src_reg();
            if dst > 10 || src > 10 {
                return Err(format!(
                    "instruction {idx} references out-of-range BPF register (dst={dst}, src={src})"
                ));
            }

            let class = insn.code & BPF_CLASS_MASK;
            if matches!(class, BPF_ALU | BPF_ALU64 | BPF_LDX | BPF_LD) && dst == 10 {
                return Err(format!(
                    "instruction {idx} attempts illegal write to read-only frame pointer R10"
                ));
            }

            if insn.code == BPF_LD_IMM64 {
                if idx + 1 >= insns.len() {
                    return Err(format!(
                        "instruction {idx} is an incomplete 64-bit LD_IMM64 instruction"
                    ));
                }
                let next = insns[idx + 1];
                if next.code != 0 || next.dst_src != 0 || next.off != 0 {
                    return Err(format!(
                        "instruction {idx} has malformed second slot for LD_IMM64"
                    ));
                }
                idx += 2;
                continue;
            }

            if matches!(class, BPF_JMP | BPF_JMP32) {
                if insn.code == BPF_EXIT {
                    if insn.dst_src != 0 || insn.off != 0 || insn.imm != 0 {
                        return Err(format!(
                            "instruction {idx} has non-zero operands on BPF_EXIT"
                        ));
                    }
                    saw_exit = true;
                } else if insn.code == BPF_CALL {
                    if !Self::is_allowed_readonly_helper(insn.imm) {
                        return Err(format!(
                            "instruction {idx} calls disallowed BPF helper id {}",
                            insn.imm
                        ));
                    }
                } else {
                    let target = idx as isize + 1 + insn.off as isize;
                    if target < 0 || (target as usize) >= insns.len() {
                        return Err(format!(
                            "instruction {idx} jump target {target} is out of bounds (len={})",
                            insns.len()
                        ));
                    }
                }
            }

            idx += 1;
        }

        if !saw_exit {
            return Err("eBPF program contains no BPF_EXIT instruction".to_string());
        }
        if insns.last().map(|i| i.code) != Some(BPF_EXIT) {
            return Err("eBPF program must end with BPF_EXIT".to_string());
        }
        Ok(())
    }

    /// Validates minimal BTF binary header (`magic == 0xEB9F`, `version == 1`, `hdr_len >= 24`).
    pub fn verify_btf_header(bytes: &[u8]) -> Result<(), String> {
        if bytes.len() < 24 {
            return Err(format!(
                "BTF header too short ({} bytes, expected >= 24)",
                bytes.len()
            ));
        }
        let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
        if magic != BTF_MAGIC {
            return Err(format!(
                "invalid BTF magic {magic:#06x} (expected {BTF_MAGIC:#06x})"
            ));
        }
        let version = bytes[2];
        if version != 1 {
            return Err(format!("unsupported BTF version {version}"));
        }
        let hdr_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if hdr_len < 24 || hdr_len > bytes.len() {
            return Err(format!(
                "invalid BTF header length {hdr_len} for {}-byte buffer",
                bytes.len()
            ));
        }
        Ok(())
    }
}

/// Decoded raw 160-byte ringbuf record emitted by Broomie CO-RE eBPF programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfRingbufRecord {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub kind: u32,
    pub comm: [u8; EBPF_RINGBUF_COMM_LEN],
    pub detail: [u8; EBPF_RINGBUF_DETAIL_LEN],
}

impl EbpfRingbufRecord {
    /// Serializes this record into its canonical 160-byte little-endian binary representation.
    pub fn to_bytes(&self) -> [u8; EBPF_RINGBUF_RECORD_SIZE] {
        let mut out = [0u8; EBPF_RINGBUF_RECORD_SIZE];
        out[0..8].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[8..12].copy_from_slice(&self.pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.kind.to_le_bytes());
        out[16..32].copy_from_slice(&self.comm);
        out[32..160].copy_from_slice(&self.detail);
        out
    }

    /// Parses a 160-byte little-endian binary ringbuf record.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < EBPF_RINGBUF_RECORD_SIZE {
            return None;
        }
        let timestamp_ns = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let pid = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
        let kind = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
        let mut comm = [0u8; EBPF_RINGBUF_COMM_LEN];
        comm.copy_from_slice(&bytes[16..32]);
        let mut detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
        detail.copy_from_slice(&bytes[32..160]);
        Some(Self {
            timestamp_ns,
            pid,
            kind,
            comm,
            detail,
        })
    }
}

fn decode_cstr_bytes(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn tcp_state_label(state: u16) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        _ => "STATE",
    }
}

/// Decodes a binary 160-byte ringbuf payload into an [`EbpfRuntimeEvent`].
///
/// `boot_epoch_ms` converts monotonic `bpf_ktime_get_ns()` timestamps to Unix epoch milliseconds;
/// pass `0` if timestamps are already relative or synthetic.
pub fn decode_ebpf_ringbuf_record(bytes: &[u8], boot_epoch_ms: u64) -> Option<EbpfRuntimeEvent> {
    let rec = EbpfRingbufRecord::from_bytes(bytes)?;
    let comm = decode_cstr_bytes(&rec.comm);
    let timestamp_ms = boot_epoch_ms.saturating_add(rec.timestamp_ns / 1_000_000);

    match rec.kind {
        EBPF_RINGBUF_KIND_EXEC => {
            let old_pid = u32::from_le_bytes(rec.detail[0..4].try_into().ok()?);
            let explicit_path = decode_cstr_bytes(&rec.detail[4..]);
            let detail = if !explicit_path.is_empty() {
                explicit_path
            } else if old_pid > 0 && old_pid != rec.pid {
                format!("{comm} (old_pid={old_pid})")
            } else {
                comm.clone()
            };
            Some(EbpfRuntimeEvent {
                timestamp_ms,
                kind: EbpfEventKind::ProcessExec,
                pid: rec.pid,
                comm,
                detail,
            })
        }
        EBPF_RINGBUF_KIND_FILE_OPEN => {
            let path = decode_cstr_bytes(&rec.detail);
            if path.is_empty() {
                return None;
            }
            Some(EbpfRuntimeEvent {
                timestamp_ms,
                kind: EbpfEventKind::FileOpen,
                pid: rec.pid,
                comm,
                detail: path,
            })
        }
        EBPF_RINGBUF_KIND_SOCK_STATE => {
            let family = u16::from_le_bytes([rec.detail[0], rec.detail[1]]);
            let sport = u16::from_le_bytes([rec.detail[2], rec.detail[3]]);
            let dport = u16::from_le_bytes([rec.detail[4], rec.detail[5]]);
            let newstate = u16::from_le_bytes([rec.detail[6], rec.detail[7]]);
            let state_label = tcp_state_label(newstate);

            let detail = match family {
                // AF_INET
                2 => {
                    let saddr =
                        Ipv4Addr::new(rec.detail[8], rec.detail[9], rec.detail[10], rec.detail[11]);
                    let daddr = Ipv4Addr::new(
                        rec.detail[24],
                        rec.detail[25],
                        rec.detail[26],
                        rec.detail[27],
                    );
                    format!("{state_label} {saddr}:{sport} -> {daddr}:{dport}")
                }
                // AF_INET6
                10 => {
                    let s6: [u8; 16] = rec.detail[40..56].try_into().ok()?;
                    let d6: [u8; 16] = rec.detail[56..72].try_into().ok()?;
                    let saddr = Ipv6Addr::from(s6);
                    let daddr = Ipv6Addr::from(d6);
                    format!("{state_label} [{saddr}]:{sport} -> [{daddr}]:{dport}")
                }
                _ => return None,
            };
            Some(EbpfRuntimeEvent {
                timestamp_ms,
                kind: EbpfEventKind::SocketConnect,
                pid: rec.pid,
                comm,
                detail,
            })
        }
        _ => None,
    }
}

/// Consumes framed kernel ringbuf records from a double-mapped ringbuf data slice (`len >= 2 * ring_size`),
/// honoring `BPF_RINGBUF_BUSY_BIT` (stops consuming), `BPF_RINGBUF_DISCARD_BIT` (skips record),
/// 8-byte record alignment, and corrupt/truncated length bounds.
///
/// Updates `*cons_pos` to the new consumer cursor and returns decoded [`EbpfRuntimeEvent`] items.
pub fn consume_ringbuf_bytes(
    double_mapped_data: &[u8],
    ring_size: usize,
    cons_pos: &mut usize,
    prod_pos: usize,
    boot_epoch_ms: u64,
    max_events: usize,
) -> Vec<EbpfRuntimeEvent> {
    if ring_size == 0
        || !ring_size.is_power_of_two()
        || double_mapped_data.len() < ring_size.saturating_mul(2)
        || max_events == 0
    {
        return Vec::new();
    }

    let mask = ring_size - 1;
    let mut out = Vec::new();

    while *cons_pos < prod_pos && out.len() < max_events {
        let avail = prod_pos.saturating_sub(*cons_pos);
        if avail < BPF_RINGBUF_HDR_SZ {
            break;
        }
        let off = *cons_pos & mask;
        let hdr_end = off + BPF_RINGBUF_HDR_SZ;
        if hdr_end > double_mapped_data.len() {
            break;
        }
        let raw_len = u32::from_le_bytes([
            double_mapped_data[off],
            double_mapped_data[off + 1],
            double_mapped_data[off + 2],
            double_mapped_data[off + 3],
        ]);

        // Kernel is still writing this record; wait for next poll.
        if (raw_len & BPF_RINGBUF_BUSY_BIT) != 0 {
            break;
        }

        let payload_len = (raw_len & BPF_RINGBUF_LEN_MASK) as usize;
        // Guard against corrupt header claiming more than ring_size or exceeding prod_pos.
        let total_unaligned = match BPF_RINGBUF_HDR_SZ.checked_add(payload_len) {
            Some(v) => v,
            None => {
                *cons_pos = prod_pos;
                break;
            }
        };
        let step = (total_unaligned.saturating_add(7)) & !7;
        if step == 0 || step > ring_size || step > avail {
            // Corrupt/truncated frame: resync cursor to prod_pos so consumer never loops forever.
            *cons_pos = prod_pos;
            break;
        }

        let is_discard = (raw_len & BPF_RINGBUF_DISCARD_BIT) != 0;
        let payload_start = off + BPF_RINGBUF_HDR_SZ;
        let payload_end = payload_start + payload_len;
        if !is_discard && payload_end <= double_mapped_data.len() {
            let payload = &double_mapped_data[payload_start..payload_end];
            if let Some(ev) = decode_ebpf_ringbuf_record(payload, boot_epoch_ms) {
                out.push(ev);
            }
        }

        *cons_pos = cons_pos.saturating_add(step);
    }

    out
}

/// Returns `true` when `event` matches `filter.pids` and `filter.kinds`.
pub fn matches_ebpf_filter(event: &EbpfRuntimeEvent, filter: &EbpfEventFilter) -> bool {
    let pid_ok = filter.pids.is_empty() || filter.pids.contains(&event.pid);
    let kind_ok = filter.kinds.is_empty() || filter.kinds.contains(&event.kind);
    pid_ok && kind_ok
}

/// Returns `true` when a decoded ringbuf event should be retained for `StreamEbpfEvents`:
/// matches `filter` AND suppresses non-sensitive `FileOpen` noise (`is_sensitive_telemetry_path`)
/// so host-wide `openat()` churn never crowds out credential accesses or hits the batch cap.
pub fn should_retain_ringbuf_event(event: &EbpfRuntimeEvent, filter: &EbpfEventFilter) -> bool {
    if !matches_ebpf_filter(event, filter) {
        return false;
    }
    if event.kind == EbpfEventKind::FileOpen {
        return is_sensitive_telemetry_path(&event.detail);
    }
    true
}

/// Consumes framed kernel ringbuf records while applying [`should_retain_ringbuf_event`] BEFORE
/// hitting `max_events`, ensuring non-sensitive `FileOpen` noise is discarded during drain without
/// saturating the output batch.
pub fn consume_ringbuf_bytes_filtered(
    double_mapped_data: &[u8],
    ring_size: usize,
    cons_pos: &mut usize,
    prod_pos: usize,
    boot_epoch_ms: u64,
    filter: &EbpfEventFilter,
    max_events: usize,
) -> Vec<EbpfRuntimeEvent> {
    if ring_size == 0
        || !ring_size.is_power_of_two()
        || double_mapped_data.len() < ring_size.saturating_mul(2)
        || max_events == 0
    {
        return Vec::new();
    }

    let mask = ring_size - 1;
    let mut out = Vec::new();
    let max_frames_scanned = (ring_size / BPF_RINGBUF_HDR_SZ).max(MAX_EBPF_EVENTS_PER_CALL);
    let mut scanned = 0usize;

    while *cons_pos < prod_pos && out.len() < max_events && scanned < max_frames_scanned {
        let avail = prod_pos.saturating_sub(*cons_pos);
        if avail < BPF_RINGBUF_HDR_SZ {
            break;
        }
        let off = *cons_pos & mask;
        let hdr_end = off + BPF_RINGBUF_HDR_SZ;
        if hdr_end > double_mapped_data.len() {
            break;
        }
        let raw_len = u32::from_le_bytes([
            double_mapped_data[off],
            double_mapped_data[off + 1],
            double_mapped_data[off + 2],
            double_mapped_data[off + 3],
        ]);

        if (raw_len & BPF_RINGBUF_BUSY_BIT) != 0 {
            break;
        }

        let payload_len = (raw_len & BPF_RINGBUF_LEN_MASK) as usize;
        let total_unaligned = match BPF_RINGBUF_HDR_SZ.checked_add(payload_len) {
            Some(v) => v,
            None => {
                *cons_pos = prod_pos;
                break;
            }
        };
        let step = (total_unaligned.saturating_add(7)) & !7;
        if step == 0 || step > ring_size || step > avail {
            *cons_pos = prod_pos;
            break;
        }

        let is_discard = (raw_len & BPF_RINGBUF_DISCARD_BIT) != 0;
        let payload_start = off + BPF_RINGBUF_HDR_SZ;
        let payload_end = payload_start + payload_len;
        if !is_discard && payload_end <= double_mapped_data.len() {
            let payload = &double_mapped_data[payload_start..payload_end];
            if let Some(ev) = decode_ebpf_ringbuf_record(payload, boot_epoch_ms)
                && should_retain_ringbuf_event(&ev, filter)
            {
                out.push(ev);
            }
        }

        *cons_pos = cons_pos.saturating_add(step);
        scanned += 1;
    }

    out
}

/// Checks whether a file path observed by eBPF/ETW targets a sensitive credential location
/// (`~/.aws`, `~/.ssh`, `~/.gnupg`, `~/.kube`, `.npmrc`, `.netrc`, `.env`, Windows DPAPI/Credentials).
pub fn is_sensitive_telemetry_path(raw_path: &str) -> bool {
    let norm = raw_path.trim().replace('\\', "/").to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    for marker in [
        "/.aws/",
        "/.ssh/",
        "/.gnupg/",
        "/.kube/",
        "/appdata/roaming/microsoft/credentials/",
        "/appdata/roaming/microsoft/protect/",
    ] {
        if norm.contains(marker) {
            return true;
        }
    }
    let basename = norm.rsplit('/').next().unwrap_or(&norm);
    if matches!(
        basename,
        ".npmrc" | ".netrc" | ".env" | "id_rsa" | "id_ed25519"
    ) {
        return true;
    }
    basename.starts_with(".env.")
        && !matches!(
            basename,
            ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
        )
}

// ---------------------------------------------------------------------------
// Cross-Platform Windows ETW EVENT_RECORD Parsers & Bounded Queue
// ---------------------------------------------------------------------------

/// Allocates 8-byte-aligned backing storage for a Windows `EVENT_TRACE_PROPERTIES` struct
/// followed immediately by a null-terminated UTF-16 session logger name.
pub fn allocate_etw_properties_buffer(props_size: usize, wide_name: &[u16]) -> (Vec<u64>, usize) {
    let name_bytes = std::mem::size_of_val(wide_name);
    let total_bytes = props_size.saturating_add(name_bytes);
    let mut backing = vec![0u64; total_bytes.div_ceil(std::mem::size_of::<u64>())];
    if !wide_name.is_empty() {
        // SAFETY: `backing` contains `backing.len() * 8 >= props_size + name_bytes` zeroed bytes;
        // copying UTF-16LE bytes at byte offset `props_size` is in-bounds and unaligned-safe.
        unsafe {
            let base = backing.as_mut_ptr().cast::<u8>();
            std::ptr::copy_nonoverlapping(
                wide_name.as_ptr().cast::<u8>(),
                base.add(props_size),
                name_bytes,
            );
        }
    }
    (backing, total_bytes)
}

/// Normalizes a Windows ETW file path (`\Device\HarddiskVolume3\...`, `\\?\C:\...`, `\??\C:\...`,
/// `\\?\UNC\server\share\...`, or `C:\...`) into a clean filesystem path string, filtering out
/// non-filesystem device namespaces (pipes, sockets, console).
pub fn normalize_windows_etw_device_path(
    raw: &str,
    volume_map: &[(String, String)],
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }

    for unc_prefix in [r"\\?\UNC\", r"\\?\unc\", r"\??\UNC\", r"\??\unc\"] {
        if let Some(rest) = trimmed.strip_prefix(unc_prefix) {
            return (!rest.is_empty()).then(|| format!(r"\\{rest}"));
        }
    }

    let candidate = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .or_else(|| trimmed.strip_prefix(r"\\.\"))
        .unwrap_or(trimmed);

    let bytes = candidate.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Some(candidate.to_string());
    }

    if let Some(unc_body) = candidate.strip_prefix(r"\\") {
        let first = unc_body.split(['\\', '/']).next().unwrap_or("");
        if !first.is_empty() && first != "." && first != "?" && unc_body.contains(['\\', '/']) {
            return Some(candidate.to_string());
        }
        return None;
    }

    let cand_lower = candidate.to_ascii_lowercase();
    let mut best: Option<(&str, &str)> = None;
    for (nt_prefix, drive_letter) in volume_map {
        let nt_clean = nt_prefix.trim_end_matches(['\\', '/']);
        if nt_clean.is_empty() {
            continue;
        }
        let nt_lower = nt_clean.to_ascii_lowercase();
        let matched = cand_lower == nt_lower
            || cand_lower
                .strip_prefix(&nt_lower)
                .is_some_and(|r| r.starts_with('\\') || r.starts_with('/'));
        if matched && best.is_none_or(|(prev, _)| nt_clean.len() > prev.len()) {
            best = Some((nt_clean, drive_letter.as_str()));
        }
    }
    if let Some((nt_prefix, drive_letter)) = best {
        let rest = &candidate[nt_prefix.len()..];
        let drive = drive_letter.trim_end_matches(['\\', '/']);
        return Some(if rest.is_empty() {
            format!(r"{drive}\")
        } else {
            format!("{drive}{rest}")
        });
    }

    None
}

fn decode_utf16le_nul_terminated(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

/// Decodes a `Microsoft-Windows-Kernel-Network` ETW `EVENT_RECORD` payload (IPv4/IPv6 TCP/UDP
/// send/recv/connect/accept events) into an [`EbpfRuntimeEvent`].
pub fn decode_windows_etw_network_record(
    event_id: u16,
    header_pid: u32,
    timestamp_ms: u64,
    payload: &[u8],
) -> Option<EbpfRuntimeEvent> {
    // Event IDs in Microsoft-Windows-Kernel-Network:
    // IPv4 (20+ bytes): 10=TcpSend, 11=TcpRecv, 12=TcpConnect, 15=TcpAccept, 42=UdpSend, 43=UdpRecv
    // IPv6 (44+ bytes): 26=TcpSend6, 27=TcpRecv6, 28=TcpConnect6, 31=TcpAccept6, 58=UdpSend6, 59=UdpRecv6
    let (is_ipv6, label) = match event_id {
        10 => (false, "TCP_SEND"),
        11 => (false, "TCP_RECV"),
        12 => (false, "ESTABLISHED"),
        15 => (false, "ACCEPT"),
        42 => (false, "UDP_SEND"),
        43 => (false, "UDP_RECV"),
        26 => (true, "TCP6_SEND"),
        27 => (true, "TCP6_RECV"),
        28 => (true, "ESTABLISHED"),
        31 => (true, "ACCEPT"),
        58 => (true, "UDP6_SEND"),
        59 => (true, "UDP6_RECV"),
        _ => return None,
    };

    if !is_ipv6 {
        if payload.len() < 20 {
            return None;
        }
        let payload_pid = u32::from_le_bytes(payload[0..4].try_into().ok()?);
        let pid = if header_pid > 0 {
            header_pid
        } else {
            payload_pid
        };
        let daddr = Ipv4Addr::new(payload[8], payload[9], payload[10], payload[11]);
        let saddr = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
        let dport = u16::from_be_bytes([payload[16], payload[17]]);
        let sport = u16::from_be_bytes([payload[18], payload[19]]);
        Some(EbpfRuntimeEvent {
            timestamp_ms,
            kind: EbpfEventKind::SocketConnect,
            pid,
            comm: format!("pid-{pid}"),
            detail: format!("{label} {saddr}:{sport} -> {daddr}:{dport}"),
        })
    } else {
        if payload.len() < 44 {
            return None;
        }
        let payload_pid = u32::from_le_bytes(payload[0..4].try_into().ok()?);
        let pid = if header_pid > 0 {
            header_pid
        } else {
            payload_pid
        };
        let d6: [u8; 16] = payload[8..24].try_into().ok()?;
        let s6: [u8; 16] = payload[24..40].try_into().ok()?;
        let daddr = Ipv6Addr::from(d6);
        let saddr = Ipv6Addr::from(s6);
        let dport = u16::from_be_bytes([payload[40], payload[41]]);
        let sport = u16::from_be_bytes([payload[42], payload[43]]);
        Some(EbpfRuntimeEvent {
            timestamp_ms,
            kind: EbpfEventKind::SocketConnect,
            pid,
            comm: format!("pid-{pid}"),
            detail: format!("{label} [{saddr}]:{sport} -> [{daddr}]:{dport}"),
        })
    }
}

/// Decodes a `Microsoft-Windows-Kernel-File` ETW `EVENT_RECORD` payload (`FileCreate`=12,
/// `CreateNewFile`=30, `NameCreate`=10) into a normalized [`EbpfRuntimeEvent`].
pub fn decode_windows_etw_file_record(
    event_id: u16,
    header_pid: u32,
    timestamp_ms: u64,
    is_64bit: bool,
    payload: &[u8],
    volume_map: &[(String, String)],
) -> Option<EbpfRuntimeEvent> {
    let ptr_size: usize = if is_64bit { 8 } else { 4 };
    let path_offset = match event_id {
        // Create / CreateNewFile: Irp(ptr) + FileObject(ptr) + IssuingThreadId(4) +
        // CreateOptions(4) + CreateAttributes(4) + ShareAccess(4) + OpenPath(UTF-16LE NUL)
        12 | 30 => ptr_size * 2 + 16,
        // NameCreate: FileObject(ptr) + FileName(UTF-16LE NUL)
        10 => ptr_size,
        _ => return None,
    };
    if payload.len() <= path_offset + 2 {
        return None;
    }
    let raw_path = decode_utf16le_nul_terminated(&payload[path_offset..])?;
    let resolved = normalize_windows_etw_device_path(&raw_path, volume_map)?;
    Some(EbpfRuntimeEvent {
        timestamp_ms,
        kind: EbpfEventKind::FileOpen,
        pid: header_pid,
        comm: format!("pid-{header_pid}"),
        detail: resolved,
    })
}

/// Evaluates Windows ETW probe state transitions cleanly (cross-platform testable).
pub fn evaluate_windows_etw_probe(
    is_elevated: bool,
    session_active: bool,
    failure_reason: Option<&str>,
) -> EbpfProbeMode {
    if is_elevated && session_active {
        return EbpfProbeMode::CoreEbpfActive;
    }
    let reason = if let Some(msg) = failure_reason {
        format!("Windows ETW session unavailable ({msg}); using user-space fallback")
    } else if !is_elevated {
        "Windows ETW session requires elevated privileges; using user-space fallback".to_string()
    } else {
        "Windows ETW session inactive; using user-space fallback".to_string()
    };
    EbpfProbeMode::UserSpaceFallback { reason }
}

/// Bounded thread-safe ring queue for buffering live ETW events between `StreamEbpfEvents` calls.
#[derive(Debug)]
pub struct BoundedEtwEventQueue {
    cap: usize,
    inner: Mutex<VecDeque<EbpfRuntimeEvent>>,
}

impl BoundedEtwEventQueue {
    /// Creates a new bounded queue capped at `cap` events (minimum 1).
    pub fn new(cap: usize) -> Self {
        let bounded = cap.max(1);
        Self {
            cap: bounded,
            inner: Mutex::new(VecDeque::with_capacity(bounded.min(512))),
        }
    }

    /// Pushes an event, evicting the oldest non-sensitive event (or oldest entry) if full.
    pub fn push(&self, event: EbpfRuntimeEvent) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if guard.len() >= self.cap {
            if let Some(pos) = guard
                .iter()
                .position(|ev| !is_sensitive_telemetry_path(&ev.detail))
            {
                let _ = guard.remove(pos);
            } else {
                let _ = guard.pop_front();
            }
        }
        guard.push_back(event);
    }

    /// Drains up to `max_events` matching `filter` from the queue.
    pub fn drain_filtered(
        &self,
        filter: &EbpfEventFilter,
        max_events: usize,
    ) -> Vec<EbpfRuntimeEvent> {
        if max_events == 0 {
            return Vec::new();
        }
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let Some(first_match) = guard.iter().position(|ev| matches_ebpf_filter(ev, filter)) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(max_events.min(guard.len().saturating_sub(first_match)));
        let mut retained = VecDeque::with_capacity(guard.len().saturating_sub(1));
        retained.extend(guard.drain(..first_match));
        while let Some(ev) = guard.pop_front() {
            if out.len() < max_events && matches_ebpf_filter(&ev, filter) {
                out.push(ev);
            } else {
                retained.push_back(ev);
            }
        }
        *guard = retained;
        out
    }

    /// Returns the number of currently queued events.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when no events are queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Capability and environment probe summary for CO-RE eBPF / Windows ETW support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbpfCapabilityReport {
    pub platform: String,
    pub kernel_version: Option<(u32, u32)>,
    pub kernel_ok: bool,
    pub btf_present: bool,
    pub cap_bpf: bool,
    pub cap_perfmon: bool,
    pub cap_sys_admin: bool,
    pub mode: EbpfProbeMode,
}

/// Parses `(major, minor)` from a Linux `uname -r` release string (e.g. `"6.12.1-arch1-1"` -> `(6, 12)`).
pub fn parse_kernel_release(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

/// Returns `true` when `(major, minor) >= (5, 8)`.
pub const fn kernel_supports_core_ebpf(major: u32, minor: u32) -> bool {
    major > MIN_CORE_KERNEL_VERSION.0
        || (major == MIN_CORE_KERNEL_VERSION.0 && minor >= MIN_CORE_KERNEL_VERSION.1)
}

/// Parses Linux `/proc/self/status` `CapEff:` hexadecimal bitmask.
pub fn parse_cap_eff_from_proc_status(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let trimmed = rest.trim();
            return u64::from_str_radix(trimmed, 16).ok();
        }
    }
    None
}

/// Evaluates whether a `CapEff` bitmask grants `CAP_BPF` + `CAP_PERFMON` (or legacy `CAP_SYS_ADMIN`).
pub const fn capability_mask_details(cap_eff: u64) -> (bool, bool, bool) {
    let cap_bpf = (cap_eff & (1u64 << CAP_BPF_BIT)) != 0;
    let cap_perfmon = (cap_eff & (1u64 << CAP_PERFMON_BIT)) != 0;
    let cap_sys_admin = (cap_eff & (1u64 << CAP_SYS_ADMIN_BIT)) != 0;
    (cap_bpf, cap_perfmon, cap_sys_admin)
}

/// Evaluates pure host eligibility for CO-RE eBPF from explicit inputs (deterministic across OSes).
pub fn evaluate_ebpf_probe(
    os: &str,
    kernel_release: Option<&str>,
    btf_present: bool,
    cap_eff: Option<u64>,
) -> EbpfCapabilityReport {
    if os != "linux" {
        return EbpfCapabilityReport {
            platform: os.to_string(),
            kernel_version: None,
            kernel_ok: false,
            btf_present: false,
            cap_bpf: false,
            cap_perfmon: false,
            cap_sys_admin: false,
            mode: EbpfProbeMode::UserSpaceFallback {
                reason: format!("CO-RE eBPF is Linux-only; using user-space fallback on {os}"),
            },
        };
    }

    let kernel_version = kernel_release.and_then(parse_kernel_release);
    let kernel_ok = kernel_version.is_some_and(|(maj, min)| kernel_supports_core_ebpf(maj, min));
    let (cap_bpf, cap_perfmon, cap_sys_admin) = cap_eff
        .map(capability_mask_details)
        .unwrap_or((false, false, false));

    let mode = if !kernel_ok {
        EbpfProbeMode::UserSpaceFallback {
            reason: format!(
                "kernel {:?} is below minimum {}.{} for CO-RE eBPF; using /proc user-space fallback",
                kernel_version, MIN_CORE_KERNEL_VERSION.0, MIN_CORE_KERNEL_VERSION.1
            ),
        }
    } else if !btf_present {
        EbpfProbeMode::UserSpaceFallback {
            reason: format!(
                "kernel BTF metadata missing at {KERNEL_BTF_PATH}; using /proc user-space fallback"
            ),
        }
    } else if !(cap_bpf && cap_perfmon) && !cap_sys_admin {
        EbpfProbeMode::UserSpaceFallback {
            reason:
                "unprivileged process lacks CAP_BPF + CAP_PERFMON; using /proc user-space fallback"
                    .to_string(),
        }
    } else {
        EbpfProbeMode::CoreEbpfActive
    };

    EbpfCapabilityReport {
        platform: os.to_string(),
        kernel_version,
        kernel_ok,
        btf_present,
        cap_bpf,
        cap_perfmon,
        cap_sys_admin,
        mode,
    }
}

/// Returns `true` when `candidate` may replace `existing` in the cached eBPF probe slot.
///
/// Refuses to downgrade an already-active [`EbpfProbeMode::CoreEbpfActive`] result to a fallback
/// so a slower transient failure can never clobber an active session for the backoff window.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn should_replace_cached_probe(
    existing: Option<&EbpfProbeMode>,
    candidate: &EbpfProbeMode,
) -> bool {
    !(matches!(existing, Some(EbpfProbeMode::CoreEbpfActive))
        && !matches!(candidate, EbpfProbeMode::CoreEbpfActive))
}

/// Applies a PID-filter map transition using injectable delete/update callbacks.
///
/// When widening to wildcard (`desired.is_none()`), deletes [`BPF_PID_FILTER_SENTINEL_KEY`]
/// **first** so the kernel immediately stops filtering before old PID entries are removed.
/// When narrowing to a PID set, inserts new PIDs, prunes stale PIDs, and activates the sentinel
/// last. Returns `Err` on the first syscall failure so callers do not commit `applied_pid_filter`.
#[cfg(any(target_os = "linux", test))]
fn apply_pid_filter_transition(
    applied: Option<&[u32]>,
    desired: Option<&[u32]>,
    mut delete_key: impl FnMut(u32) -> Result<(), String>,
    mut update_key: impl FnMut(u32, u8) -> Result<(), String>,
) -> Result<(), String> {
    match desired {
        None => {
            delete_key(BPF_PID_FILTER_SENTINEL_KEY)?;
            let mut first_err = None;
            if let Some(old_pids) = applied {
                for &old_pid in old_pids {
                    if let Err(err) = delete_key(old_pid)
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
            Ok(())
        }
        Some(pids) => {
            for &pid in pids {
                update_key(pid, 1)?;
            }
            let mut first_err = None;
            if let Some(old_pids) = applied {
                for &old_pid in old_pids {
                    if !pids.contains(&old_pid)
                        && let Err(err) = delete_key(old_pid)
                        && first_err.is_none()
                    {
                        first_err = Some(err);
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
            update_key(BPF_PID_FILTER_SENTINEL_KEY, 1)
        }
    }
}

/// Probes the local host for CO-RE eBPF (Linux) or real-time ETW (Windows) readiness,
/// starting the live read-only kernel telemetry session when privileges allow and cleanly
/// degrading to [`EbpfProbeMode::UserSpaceFallback`] otherwise.
///
/// Static host limitations (kernel version, missing BTF, missing capabilities) are cached
/// permanently, while transient session-start failures are retried after a short backoff.
pub fn probe_ebpf_support() -> EbpfCapabilityReport {
    #[cfg(target_os = "linux")]
    {
        type CachedProbe = Option<(EbpfCapabilityReport, Option<Instant>)>;
        const TRANSIENT_RETRY_BACKOFF: Duration = Duration::from_secs(5);
        static CACHED_PROBE: OnceLock<Mutex<CachedProbe>> = OnceLock::new();
        let cell = CACHED_PROBE.get_or_init(|| Mutex::new(None));
        let mut guard = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((ref report, retry_at)) = *guard
            && retry_at.is_none_or(|deadline| Instant::now() < deadline)
        {
            return report.clone();
        }

        let release = linux_kernel_release();
        let btf_present = Path::new(KERNEL_BTF_PATH).is_file();
        let cap_eff = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_cap_eff_from_proc_status(&s));
        let mut report = evaluate_ebpf_probe("linux", release.as_deref(), btf_present, cap_eff);
        let retry_at = if matches!(report.mode, EbpfProbeMode::CoreEbpfActive) {
            match ensure_linux_ebpf_session() {
                Ok(()) => {
                    report.mode = EbpfProbeMode::CoreEbpfActive;
                    None
                }
                Err(reason) => {
                    report.mode = EbpfProbeMode::UserSpaceFallback {
                        reason: format!("{reason}; using /proc + NETLINK_SOCK_DIAG fallback"),
                    };
                    Some(Instant::now() + TRANSIENT_RETRY_BACKOFF)
                }
            }
        } else {
            None
        };
        if should_replace_cached_probe(guard.as_ref().map(|(r, _)| &r.mode), &report.mode) {
            *guard = Some((report.clone(), retry_at));
        } else if let Some((ref existing, _)) = *guard {
            return existing.clone();
        }
        report
    }

    #[cfg(target_os = "windows")]
    {
        type CachedProbe = Option<(EbpfCapabilityReport, Option<Instant>)>;
        const TRANSIENT_RETRY_BACKOFF: Duration = Duration::from_secs(5);
        static CACHED_PROBE: OnceLock<Mutex<CachedProbe>> = OnceLock::new();
        let cell = CACHED_PROBE.get_or_init(|| Mutex::new(None));
        let mut guard = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((ref report, retry_at)) = *guard
            && retry_at.is_none_or(|deadline| Instant::now() < deadline)
        {
            return report.clone();
        }

        let _ = Path::new(KERNEL_BTF_PATH);
        let mut report = evaluate_ebpf_probe("windows", None, false, None);
        let retry_at = match ensure_windows_etw_session() {
            Ok(()) => {
                report.mode = evaluate_windows_etw_probe(true, true, None);
                None
            }
            Err(reason) => {
                report.mode = evaluate_windows_etw_probe(false, false, Some(&reason));
                Some(Instant::now() + TRANSIENT_RETRY_BACKOFF)
            }
        };
        if should_replace_cached_probe(guard.as_ref().map(|(r, _)| &r.mode), &report.mode) {
            *guard = Some((report.clone(), retry_at));
        } else if let Some((ref existing, _)) = *guard {
            return existing.clone();
        }
        report
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = Path::new(KERNEL_BTF_PATH);
        evaluate_ebpf_probe(std::env::consts::OS, None, false, None)
    }
}

// ---------------------------------------------------------------------------
// Linux Syscall / Ringbuf FFI Layer (Minimal #[cfg(target_os = "linux")])
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_bpf {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_LINK_CREATE: libc::c_long = 28;
    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_MAP_TYPE_RINGBUF: u32 = 27;
    const BPF_ANY: u64 = 0;
    const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;
    const BPF_PERF_EVENT_ATTACH_TYPE: u32 = 41;
    const PERF_TYPE_TRACEPOINT: u32 = 2;
    const PERF_SAMPLE_RAW: u64 = 1 << 10;
    const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;
    const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
    const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrMapCreate {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
        inner_map_fd: u32,
        numa_node: u32,
        map_name: [u8; 16],
        map_ifindex: u32,
        btf_fd: u32,
        btf_key_type_id: u32,
        btf_value_type_id: u32,
        btf_vmlinux_value_type_id: u32,
        map_extra: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
        prog_btf_fd: u32,
        func_info_rec_size: u32,
        func_info: u64,
        func_info_cnt: u32,
        line_info_rec_size: u32,
        line_info: u64,
        line_info_cnt: u32,
        attach_btf_id: u32,
        attach_prog_fd: u32,
        core_relo_cnt: u32,
        fd_array: u64,
        core_relos: u64,
        core_relo_rec_size: u32,
        log_true_size: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrMapElem {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfAttrLinkCreate {
        prog_fd: u32,
        target_fd: u32,
        attach_type: u32,
        flags: u32,
        _pad: [u64; 4],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PerfEventAttr {
        type_: u32,
        size: u32,
        config: u64,
        sample_period_or_freq: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup_events_or_watermark: u32,
        bp_type: u32,
        config1: u64,
        config2: u64,
        branch_sample_type: u64,
        sample_regs_user: u64,
        sample_stack_user: u32,
        clockid: i32,
        sample_regs_intr: u64,
        aux_watermark: u32,
        sample_max_stack: u16,
        reserved2: u16,
        aux_sample_size: u32,
        reserved3: u32,
        sig_data: u64,
        config3: u64,
    }

    struct OwnedFd(i32);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an exclusively owned Linux file descriptor.
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    pub fn bpf_map_create_ringbuf(ring_size: usize) -> Result<i32, String> {
        let page_size = linux_page_size();
        let aligned = ring_size.max(page_size).next_power_of_two();
        let max_entries =
            u32::try_from(aligned).map_err(|_| "ringbuf size overflow".to_string())?;
        let mut map_name = [0u8; 16];
        let name = b"broomie_rb";
        map_name[..name.len()].copy_from_slice(name);

        let mut attr = BpfAttrMapCreate {
            map_type: BPF_MAP_TYPE_RINGBUF,
            key_size: 0,
            value_size: 0,
            max_entries,
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name,
            map_ifindex: 0,
            btf_fd: 0,
            btf_key_type_id: 0,
            btf_value_type_id: 0,
            btf_vmlinux_value_type_id: 0,
            map_extra: 0,
        };

        // SAFETY: `attr` is a `#[repr(C)]` `bpf_attr` payload for `BPF_MAP_CREATE`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                (&raw mut attr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfAttrMapCreate>(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("BPF_MAP_CREATE(RINGBUF) failed ({err})"));
        }
        i32::try_from(rc).map_err(|_| "bpf(BPF_MAP_CREATE) returned invalid fd".to_string())
    }

    pub fn bpf_map_create_pid_filter_hash() -> Result<i32, String> {
        let mut map_name = [0u8; 16];
        let name = b"broomie_pids";
        map_name[..name.len()].copy_from_slice(name);

        let mut attr = BpfAttrMapCreate {
            map_type: BPF_MAP_TYPE_HASH,
            key_size: std::mem::size_of::<u32>() as u32,
            value_size: std::mem::size_of::<u8>() as u32,
            max_entries: MAX_EBPF_WATCHED_PIDS.saturating_add(4),
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name,
            map_ifindex: 0,
            btf_fd: 0,
            btf_key_type_id: 0,
            btf_value_type_id: 0,
            btf_vmlinux_value_type_id: 0,
            map_extra: 0,
        };

        // SAFETY: `attr` is a `#[repr(C)]` `bpf_attr` payload for `BPF_MAP_CREATE`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_CREATE,
                (&raw mut attr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfAttrMapCreate>(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("BPF_MAP_CREATE(HASH pid filter) failed ({err})"));
        }
        i32::try_from(rc).map_err(|_| "bpf(BPF_MAP_CREATE) returned invalid fd".to_string())
    }

    fn bpf_map_update_pid(map_fd: i32, key: u32, value: u8) -> Result<(), String> {
        let mut attr = BpfAttrMapElem {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (&raw const key) as usize as u64,
            value: (&raw const value) as usize as u64,
            flags: BPF_ANY,
        };
        // SAFETY: `attr` points to stack-owned `key` and `value` alive for the syscall duration.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_UPDATE_ELEM,
                (&raw mut attr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfAttrMapElem>(),
            )
        };
        if rc < 0 {
            return Err(format!(
                "BPF_MAP_UPDATE_ELEM failed ({})",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn bpf_map_delete_pid(map_fd: i32, key: u32) -> Result<(), String> {
        let mut attr = BpfAttrMapElem {
            map_fd: map_fd as u32,
            _pad: 0,
            key: (&raw const key) as usize as u64,
            value: 0,
            flags: 0,
        };
        // SAFETY: `attr` points to stack-owned `key` alive for the syscall duration.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_DELETE_ELEM,
                (&raw mut attr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfAttrMapElem>(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(format!("BPF_MAP_DELETE_ELEM failed ({err})"));
        }
        Ok(())
    }

    pub(super) fn poll_revents_is_fatal(revents: libc::c_short) -> bool {
        (revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
    }

    pub fn bpf_prog_load_tracepoint(prog_name: &str, insns: &[BpfInsn]) -> Result<i32, String> {
        EbpfBytecodeVerifier::verify_instructions(insns)?;

        let license = b"GPL\0";
        let mut name_buf = [0u8; 16];
        let copy_len = prog_name.len().min(15);
        name_buf[..copy_len].copy_from_slice(&prog_name.as_bytes()[..copy_len]);

        let mut attr = BpfAttrProgLoad {
            prog_type: BPF_PROG_TYPE_TRACEPOINT,
            insn_cnt: u32::try_from(insns.len())
                .map_err(|_| "instruction count overflow".to_string())?,
            insns: insns.as_ptr() as usize as u64,
            license: license.as_ptr() as usize as u64,
            log_level: 0,
            log_size: 0,
            log_buf: 0,
            kern_version: 0,
            prog_flags: 0,
            prog_name: name_buf,
            prog_ifindex: 0,
            expected_attach_type: 0,
            prog_btf_fd: 0,
            func_info_rec_size: 0,
            func_info: 0,
            func_info_cnt: 0,
            line_info_rec_size: 0,
            line_info: 0,
            line_info_cnt: 0,
            attach_btf_id: 0,
            attach_prog_fd: 0,
            core_relo_cnt: 0,
            fd_array: 0,
            core_relos: 0,
            core_relo_rec_size: 0,
            log_true_size: 0,
        };

        // SAFETY: `attr` is a `#[repr(C)]` `bpf_attr` payload sized to `size_of::<BpfAttrProgLoad>()`,
        // `insns` and `license` remain alive and valid for the duration of the syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_PROG_LOAD,
                (&raw mut attr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfAttrProgLoad>(),
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("BPF_PROG_LOAD rejected ({err})"));
        }
        i32::try_from(rc).map_err(|_| "bpf(2) returned invalid fd".to_string())
    }

    fn linux_page_size() -> usize {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is always safe to call on Linux.
        let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if raw > 0 { raw as usize } else { 4096 }
    }

    fn read_tracefs_file(category: &str, name: &str, leaf: &str) -> Option<String> {
        for root in [
            "/sys/kernel/tracing/events",
            "/sys/kernel/debug/tracing/events",
        ] {
            let path = format!("{root}/{category}/{name}/{leaf}");
            if let Ok(content) = std::fs::read_to_string(&path) {
                return Some(content);
            }
        }
        None
    }

    struct AttachedTracepoint {
        _prog_fd: OwnedFd,
        _perf_fd: OwnedFd,
        _link_fd: Option<OwnedFd>,
    }

    fn attach_tracepoint(
        hook: EbpfHookKind,
        ringbuf_fd: i32,
        pid_filter_fd: Option<i32>,
    ) -> Result<AttachedTracepoint, String> {
        let (cat, name) = hook.tracefs_parts();
        let id_raw = read_tracefs_file(cat, name, "id")
            .ok_or_else(|| format!("tracefs id missing for {cat}:{name}"))?;
        let tp_id = parse_tracefs_event_id(&id_raw)
            .ok_or_else(|| format!("invalid tracefs id for {cat}:{name}"))?;

        let offsets = read_tracefs_file(cat, name, "format")
            .map(|fmt| resolve_tracepoint_offsets(hook, &parse_tracefs_event_format(&fmt)))
            .unwrap_or_else(|| TracepointFieldOffsets::default_for(hook));

        let insns =
            build_core_ringbuf_program_with_pid_filter(hook, ringbuf_fd, pid_filter_fd, &offsets);
        let prog_fd = OwnedFd(bpf_prog_load_tracepoint(hook.prog_name(), &insns)?);

        // SAFETY: `PerfEventAttr` is a plain C POD struct initialized to zero.
        let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
        attr.type_ = PERF_TYPE_TRACEPOINT;
        attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
        attr.config = tp_id;
        attr.sample_type = PERF_SAMPLE_RAW;
        attr.wakeup_events_or_watermark = 1;

        // SAFETY: `attr` is valid for `SYS_perf_event_open` on tracepoint `tp_id`.
        let perf_rc = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &raw const attr,
                -1 as libc::pid_t,
                0 as libc::c_int,
                -1 as libc::c_int,
                PERF_FLAG_FD_CLOEXEC,
            )
        };
        if perf_rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("perf_event_open({cat}:{name}) failed ({err})"));
        }
        let perf_fd =
            OwnedFd(i32::try_from(perf_rc).map_err(|_| "perf_event_open invalid fd".to_string())?);

        // Prefer modern `BPF_LINK_CREATE` (Linux >= 5.15); fall back to `PERF_EVENT_IOC_SET_BPF` (5.8+).
        let mut link_attr = BpfAttrLinkCreate {
            prog_fd: prog_fd.0 as u32,
            target_fd: perf_fd.0 as u32,
            attach_type: BPF_PERF_EVENT_ATTACH_TYPE,
            flags: 0,
            _pad: [0; 4],
        };
        // SAFETY: `link_attr` is a `#[repr(C)]` `bpf_attr` payload for `BPF_LINK_CREATE`.
        let link_rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_LINK_CREATE,
                (&raw mut link_attr).cast::<libc::c_void>(),
                std::mem::size_of::<BpfAttrLinkCreate>(),
            )
        };
        let link_fd = if link_rc >= 0 {
            Some(OwnedFd(link_rc as i32))
        } else {
            // SAFETY: `perf_fd.0` is an open perf_event tracepoint fd and `prog_fd.0` is a loaded tracepoint prog fd.
            let set_rc = unsafe { libc::ioctl(perf_fd.0, PERF_EVENT_IOC_SET_BPF, prog_fd.0) };
            if set_rc < 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "PERF_EVENT_IOC_SET_BPF({cat}:{name}) failed ({err})"
                ));
            }
            // SAFETY: `perf_fd.0` is an open perf_event fd.
            let en_rc = unsafe { libc::ioctl(perf_fd.0, PERF_EVENT_IOC_ENABLE, 0) };
            if en_rc < 0 {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "PERF_EVENT_IOC_ENABLE({cat}:{name}) failed ({err})"
                ));
            }
            None
        };

        Ok(AttachedTracepoint {
            _prog_fd: prog_fd,
            _perf_fd: perf_fd,
            _link_fd: link_fd,
        })
    }

    fn compute_boot_epoch_ms() -> u64 {
        let now_epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // SAFETY: `timespec` is POD and filled by `clock_gettime(CLOCK_MONOTONIC)`.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: `ts` is a valid mutable pointer to `libc::timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            let mono_ms = (ts.tv_sec as u64)
                .saturating_mul(1000)
                .saturating_add((ts.tv_nsec as u64) / 1_000_000);
            now_epoch_ms.saturating_sub(mono_ms)
        } else {
            0
        }
    }

    fn event_matches_filter(ev: &EbpfRuntimeEvent, filter: &EbpfEventFilter) -> bool {
        let pid_ok = filter.pids.is_empty() || filter.pids.contains(&ev.pid);
        let kind_ok = filter.kinds.is_empty() || filter.kinds.contains(&ev.kind);
        pid_ok && kind_ok
    }

    struct LinuxEbpfRingbufState {
        active_pid_filters: HashMap<u64, Vec<u32>>,
        /// `None` means wildcard (sentinel deleted, capture all PIDs); `Some(pids)` is the
        /// sorted deduplicated union of active client PID filters.
        applied_pid_filter: Option<Vec<u32>>,
        next_client_id: u64,
        fanout: std::collections::VecDeque<(u64, EbpfRuntimeEvent)>,
        next_seq: u64,
    }

    const FANOUT_RING_CAP: usize = MAX_EBPF_EVENTS_PER_CALL * 2;

    /// Active Linux CO-RE eBPF ringbuf session owning the ringbuf map, bounded PID filter map,
    /// mmap'd pages, and attached tracepoint links/perf FDs (cleanly torn down on drop).
    ///
    /// Blocking `libc::poll()` runs completely outside `state` so concurrent clients never
    /// serialize on a 30s wait, never clobber each other's PID filters, and receive independent
    /// views via the bounded fanout queue.
    pub struct LinuxEbpfRingbufSession {
        ringbuf_fd: OwnedFd,
        pid_filter_fd: OwnedFd,
        state: Mutex<LinuxEbpfRingbufState>,
        _attached: Vec<AttachedTracepoint>,
        consumer_ptr: *mut libc::c_void,
        producer_ptr: *mut libc::c_void,
        page_size: usize,
        ring_size: usize,
        boot_epoch_ms: u64,
    }

    // SAFETY: `consumer_ptr` and `producer_ptr` refer to kernel-backed `mmap` regions owned
    // solely by this struct and accessed exclusively while holding `self.state`.
    unsafe impl Send for LinuxEbpfRingbufSession {}
    // SAFETY: All interior mutation (`consumer_pos`, PID filter map, fanout buffer) is serialized
    // by `self.state`; `ringbuf_fd` is only read concurrently by `libc::poll()`.
    unsafe impl Sync for LinuxEbpfRingbufSession {}

    impl Drop for LinuxEbpfRingbufSession {
        fn drop(&mut self) {
            if !self.consumer_ptr.is_null() && self.consumer_ptr != libc::MAP_FAILED {
                // SAFETY: `consumer_ptr` was mapped with length `page_size`.
                unsafe {
                    libc::munmap(self.consumer_ptr, self.page_size);
                }
            }
            if !self.producer_ptr.is_null() && self.producer_ptr != libc::MAP_FAILED {
                // SAFETY: `producer_ptr` was mapped with length `page_size + 2 * ring_size`.
                unsafe {
                    libc::munmap(self.producer_ptr, self.page_size + 2 * self.ring_size);
                }
            }
        }
    }

    impl LinuxEbpfRingbufSession {
        pub fn start() -> Result<Self, String> {
            let page_size = linux_page_size();
            let ring_size = DEFAULT_EBPF_RINGBUF_BYTES
                .max(page_size)
                .next_power_of_two();
            let ringbuf_fd = OwnedFd(bpf_map_create_ringbuf(ring_size)?);
            let pid_filter_fd = OwnedFd(bpf_map_create_pid_filter_hash()?);

            let mut attached = Vec::new();
            let mut last_err = None;
            for hook in [
                EbpfHookKind::SchedProcessExec,
                EbpfHookKind::SysEnterOpenat,
                EbpfHookKind::InetSockSetState,
            ] {
                let hook_pid_map =
                    (hook == EbpfHookKind::SysEnterOpenat).then_some(pid_filter_fd.0);
                match attach_tracepoint(hook, ringbuf_fd.0, hook_pid_map) {
                    Ok(tp) => attached.push(tp),
                    Err(err) => {
                        tracing::debug!(hook = hook.tracepoint_name(), error = %err, "tracepoint attach skipped");
                        last_err = Some(err);
                    }
                }
            }
            if attached.is_empty() {
                return Err(last_err
                    .unwrap_or_else(|| "no CO-RE eBPF tracepoints could be attached".to_string()));
            }

            // Map consumer position page (RW) at offset 0.
            // SAFETY: `ringbuf_fd.0` is an open `BPF_MAP_TYPE_RINGBUF` fd.
            let consumer_ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    ringbuf_fd.0,
                    0,
                )
            };
            if consumer_ptr == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                return Err(format!("ringbuf consumer mmap failed ({err})"));
            }

            // Map producer position page + double-mapped ring data region (RO) at offset `page_size`.
            let prod_map_len = page_size + 2 * ring_size;
            // SAFETY: `ringbuf_fd.0` is an open `BPF_MAP_TYPE_RINGBUF` fd; `page_size` is valid offset.
            let producer_ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    prod_map_len,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    ringbuf_fd.0,
                    page_size as libc::off_t,
                )
            };
            if producer_ptr == libc::MAP_FAILED {
                let err = std::io::Error::last_os_error();
                // SAFETY: `consumer_ptr` succeeded above and must be unmapped on error.
                unsafe {
                    libc::munmap(consumer_ptr, page_size);
                }
                return Err(format!("ringbuf producer mmap failed ({err})"));
            }

            Ok(Self {
                ringbuf_fd,
                pid_filter_fd,
                state: Mutex::new(LinuxEbpfRingbufState {
                    active_pid_filters: HashMap::new(),
                    applied_pid_filter: None,
                    next_client_id: 1,
                    fanout: std::collections::VecDeque::new(),
                    next_seq: 1,
                }),
                _attached: attached,
                consumer_ptr,
                producer_ptr,
                page_size,
                ring_size,
                boot_epoch_ms: compute_boot_epoch_ms(),
            })
        }

        fn sync_pid_filter_locked(&self, state: &mut LinuxEbpfRingbufState) {
            let any_wildcard = state.active_pid_filters.is_empty()
                || state.active_pid_filters.values().any(Vec::is_empty);
            let desired: Option<Vec<u32>> = if any_wildcard {
                None
            } else {
                let mut union: Vec<u32> = state
                    .active_pid_filters
                    .values()
                    .flat_map(|pids| pids.iter().copied())
                    .filter(|&pid| pid != BPF_PID_FILTER_SENTINEL_KEY)
                    .collect();
                union.sort_unstable();
                union.dedup();
                if union.len() > MAX_EBPF_WATCHED_PIDS as usize {
                    // Too many combined PIDs to fit in the bounded BPF hash map; widen to all PIDs
                    // and rely on per-client user-space filtering.
                    None
                } else {
                    Some(union)
                }
            };
            if desired == state.applied_pid_filter {
                return;
            }
            match apply_pid_filter_transition(
                state.applied_pid_filter.as_deref(),
                desired.as_deref(),
                |key| bpf_map_delete_pid(self.pid_filter_fd.0, key),
                |key, val| bpf_map_update_pid(self.pid_filter_fd.0, key, val),
            ) {
                Ok(()) => {
                    state.applied_pid_filter = desired;
                }
                Err(err) => {
                    tracing::debug!(
                        error = %err,
                        "failed to sync eBPF PID filter map; retaining previous applied state"
                    );
                }
            }
        }

        pub fn poll_events(
            &self,
            filter: &EbpfEventFilter,
            max_events: usize,
            deadline: Instant,
        ) -> Vec<EbpfRuntimeEvent> {
            struct FilterGuard<'a> {
                session: &'a LinuxEbpfRingbufSession,
                client_id: u64,
            }
            impl Drop for FilterGuard<'_> {
                fn drop(&mut self) {
                    if let Ok(mut state) = self.session.state.lock() {
                        state.active_pid_filters.remove(&self.client_id);
                        self.session.sync_pid_filter_locked(&mut state);
                    }
                }
            }

            let mut normalized: Vec<u32> = filter
                .pids
                .iter()
                .copied()
                .filter(|&pid| pid != BPF_PID_FILTER_SENTINEL_KEY)
                .take(MAX_EBPF_WATCHED_PIDS as usize)
                .collect();
            normalized.sort_unstable();
            normalized.dedup();

            let (client_id, mut cursor_seq) = {
                let Ok(mut state) = self.state.lock() else {
                    return Vec::new();
                };
                let id = state.next_client_id;
                state.next_client_id = state.next_client_id.wrapping_add(1).max(1);
                state.active_pid_filters.insert(id, normalized);
                self.sync_pid_filter_locked(&mut state);
                let start_seq = state.next_seq;
                (id, start_seq)
            };
            let _guard = FilterGuard {
                session: self,
                client_id,
            };

            let all_filter = EbpfEventFilter::default();
            let mut collected = Vec::new();
            let mut drained = Vec::new();
            loop {
                let remaining = max_events.saturating_sub(collected.len());
                if remaining == 0 {
                    break;
                }
                if let Ok(mut state) = self.state.lock() {
                    drained.clear();
                    self.drain_available(&all_filter, MAX_EBPF_EVENTS_PER_CALL, &mut drained);
                    for ev in drained.drain(..) {
                        let seq = state.next_seq;
                        state.next_seq = state.next_seq.saturating_add(1);
                        state.fanout.push_back((seq, ev));
                        while state.fanout.len() > FANOUT_RING_CAP {
                            state.fanout.pop_front();
                        }
                    }
                    let start_idx = state.fanout.partition_point(|(seq, _)| *seq < cursor_seq);
                    for (seq, ev) in state.fanout.iter().skip(start_idx) {
                        cursor_seq = seq.saturating_add(1);
                        if event_matches_filter(ev, filter) {
                            collected.push(ev.clone());
                            if collected.len() >= max_events {
                                break;
                            }
                        }
                    }
                }
                if collected.len() >= max_events {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let wait_ms = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(25))
                    .as_millis()
                    .clamp(1, i32::MAX as u128) as i32;
                let mut pfd = libc::pollfd {
                    fd: self.ringbuf_fd.0,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid single-element `pollfd` array for `ringbuf_fd`.
                let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc > 0 && poll_revents_is_fatal(pfd.revents) {
                    tracing::debug!(
                        revents = pfd.revents,
                        "eBPF ringbuf poll returned terminal revents; stopping poll"
                    );
                    break;
                }
            }
            collected
        }

        fn drain_available(
            &self,
            filter: &EbpfEventFilter,
            limit: usize,
            out: &mut Vec<EbpfRuntimeEvent>,
        ) {
            // SAFETY: `consumer_ptr` is page-aligned and points to kernel `consumer_pos` (`unsigned long`).
            let cons_atomic = unsafe { &*(self.consumer_ptr.cast::<AtomicUsize>()) };
            // SAFETY: `producer_ptr` is page-aligned and points to kernel `producer_pos` (`unsigned long`).
            let prod_atomic = unsafe { &*(self.producer_ptr.cast::<AtomicUsize>()) };

            let mut cons_pos = cons_atomic.load(Ordering::Relaxed);
            let prod_pos = prod_atomic.load(Ordering::Acquire);
            if cons_pos >= prod_pos {
                return;
            }

            // SAFETY: `producer_ptr + page_size` is the start of the `2 * ring_size` double-mapped ringbuf data.
            let data_slice = unsafe {
                std::slice::from_raw_parts(
                    self.producer_ptr.cast::<u8>().add(self.page_size),
                    2 * self.ring_size,
                )
            };

            let batch = consume_ringbuf_bytes_filtered(
                data_slice,
                self.ring_size,
                &mut cons_pos,
                prod_pos,
                self.boot_epoch_ms,
                filter,
                limit,
            );
            cons_atomic.store(cons_pos, Ordering::Release);

            for mut ev in batch {
                if out.len() >= limit {
                    break;
                }
                if ev.kind == EbpfEventKind::ProcessExec
                    && let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", ev.pid))
                {
                    ev.detail = exe.display().to_string();
                }
                out.push(ev);
            }
        }
    }

    static LINUX_EBPF_SESSION: OnceLock<Mutex<Option<std::sync::Arc<LinuxEbpfRingbufSession>>>> =
        OnceLock::new();

    pub fn ensure_session() -> Result<(), String> {
        let cell = LINUX_EBPF_SESSION.get_or_init(|| Mutex::new(None));
        let mut guard = cell
            .lock()
            .map_err(|_| "eBPF session lock poisoned".to_string())?;
        if guard.is_some() {
            return Ok(());
        }
        let session = std::sync::Arc::new(LinuxEbpfRingbufSession::start()?);
        *guard = Some(session);
        Ok(())
    }

    pub fn poll_active_session(
        filter: &EbpfEventFilter,
        max_events: usize,
        deadline: Instant,
    ) -> Option<Vec<EbpfRuntimeEvent>> {
        let session = {
            let cell = LINUX_EBPF_SESSION.get()?;
            let guard = cell.lock().ok()?;
            std::sync::Arc::clone(guard.as_ref()?)
        };
        Some(session.poll_events(filter, max_events, deadline))
    }

    /// Queries Linux `NETLINK_SOCK_DIAG` (`AF_NETLINK` / `NETLINK_INET_DIAG = 4`) for active TCP
    /// sockets into an `inode -> "STATE local -> remote"` lookup map for `UserSpaceFallback`.
    pub fn query_netlink_sock_diag_sockets() -> Option<HashMap<u64, String>> {
        const NETLINK_INET_DIAG: libc::c_int = 4;
        const SOCK_DIAG_BY_FAMILY: u16 = 20;
        const NLM_F_REQUEST: u16 = 0x01;
        const NLM_F_DUMP: u16 = 0x0300;
        const NLMSG_DONE: u16 = 3;
        const NLMSG_ERROR: u16 = 2;

        // SAFETY: Opening a read-only AF_NETLINK/NETLINK_INET_DIAG datagram socket.
        let sock = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                NETLINK_INET_DIAG,
            )
        };
        if sock < 0 {
            return None;
        }
        let _guard = OwnedFd(sock);

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 150_000,
        };
        // SAFETY: `tv` is a valid `timeval` for `SO_RCVTIMEO`.
        unsafe {
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut out = HashMap::new();
        let mut any_ok = false;

        for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
            // 16-byte nlmsghdr + 56-byte inet_diag_req_v2 = 72 bytes.
            let mut req = [0u8; 72];
            req[0..4].copy_from_slice(&72u32.to_ne_bytes()); // nlmsg_len
            req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes()); // nlmsg_type
            req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes()); // nlmsg_flags
            req[8..12].copy_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
            req[16] = family; // sdiag_family
            req[17] = libc::IPPROTO_TCP as u8; // sdiag_protocol
            // Active states bitmask: ESTABLISHED(1), SYN_SENT(2), SYN_RECV(3), LISTEN(10).
            let states: u32 = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 10);
            req[20..24].copy_from_slice(&states.to_ne_bytes());

            // SAFETY: `sock` is a valid AF_NETLINK socket and `req` is 72 bytes.
            let sent = unsafe { libc::send(sock, req.as_ptr().cast(), req.len(), 0) };
            if sent != req.len() as isize {
                continue;
            }
            any_ok = true;

            let mut buf = vec![0u8; 32 * 1024];
            for _ in 0..64 {
                // SAFETY: `buf` is a writable receive buffer of 32 KiB.
                let n = unsafe { libc::recv(sock, buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n <= 0 {
                    break;
                }
                let data = &buf[..n as usize];
                let mut pos = 0usize;
                let mut done = false;
                while pos + 16 <= data.len() {
                    let nl_len = u32::from_ne_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]) as usize;
                    let nl_type = u16::from_ne_bytes([data[pos + 4], data[pos + 5]]);
                    if nl_len < 16 || pos + nl_len > data.len() {
                        done = true;
                        break;
                    }
                    if nl_type == NLMSG_DONE || nl_type == NLMSG_ERROR {
                        done = true;
                        break;
                    }
                    if nl_type == SOCK_DIAG_BY_FAMILY && nl_len >= 16 + 72 {
                        let m = &data[pos + 16..pos + nl_len];
                        let msg_family = m[0];
                        let state = u16::from(m[1]);
                        let sport = u16::from_be_bytes([m[4], m[5]]);
                        let dport = u16::from_be_bytes([m[6], m[7]]);
                        let inode = u32::from_ne_bytes([m[68], m[69], m[70], m[71]]) as u64;
                        if inode > 0 {
                            let label = tcp_state_label(state);
                            if msg_family == libc::AF_INET as u8 {
                                let src = Ipv4Addr::new(m[8], m[9], m[10], m[11]);
                                let dst = Ipv4Addr::new(m[24], m[25], m[26], m[27]);
                                out.insert(
                                    inode,
                                    format!("{label} {src}:{sport} -> {dst}:{dport}"),
                                );
                            } else if msg_family == libc::AF_INET6 as u8 {
                                let mut s6 = [0u8; 16];
                                let mut d6 = [0u8; 16];
                                s6.copy_from_slice(&m[8..24]);
                                d6.copy_from_slice(&m[24..40]);
                                let src = Ipv6Addr::from(s6);
                                let dst = Ipv6Addr::from(d6);
                                out.insert(
                                    inode,
                                    format!("{label} [{src}]:{sport} -> [{dst}]:{dport}"),
                                );
                            }
                        }
                    }
                    let step = (nl_len + 3) & !3;
                    pos = pos.saturating_add(step);
                }
                if done {
                    break;
                }
            }
        }

        if any_ok { Some(out) } else { None }
    }
}

#[cfg(target_os = "linux")]
fn ensure_linux_ebpf_session() -> Result<(), String> {
    linux_bpf::ensure_session()
}

#[cfg(target_os = "linux")]
fn linux_kernel_release() -> Option<String> {
    let mut uts: libc::utsname = unsafe {
        // SAFETY: `utsname` is a plain C POD struct initialized by `libc::uname`.
        std::mem::zeroed()
    };
    // SAFETY: `uts` is a valid mutable pointer to `libc::utsname`.
    let rc = unsafe { libc::uname(&mut uts) };
    if rc != 0 {
        return std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string());
    }
    // SAFETY: `uts.release` is NUL-terminated by `uname(2)`.
    let cstr = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
    Some(cstr.to_string_lossy().into_owned())
}

/// Verifies CO-RE eBPF map creation (`BPF_MAP_TYPE_RINGBUF` + bounded `BPF_MAP_TYPE_HASH` PID
/// allowlist) and `bpf(BPF_PROG_LOAD)` of all 3 real ringbuf tracepoint programs, immediately
/// closing their temporary FDs.
#[cfg(target_os = "linux")]
pub fn try_load_core_ebpf_hooks() -> Result<(), String> {
    let map_fd = linux_bpf::bpf_map_create_ringbuf(DEFAULT_EBPF_RINGBUF_BYTES)?;
    let pid_map_fd = match linux_bpf::bpf_map_create_pid_filter_hash() {
        Ok(fd) => fd,
        Err(err) => {
            // SAFETY: `map_fd` was returned by `bpf_map_create_ringbuf`.
            unsafe {
                libc::close(map_fd);
            }
            return Err(err);
        }
    };
    let res = (|| {
        for hook in [
            EbpfHookKind::SchedProcessExec,
            EbpfHookKind::SysEnterOpenat,
            EbpfHookKind::InetSockSetState,
        ] {
            let hook_pid_map = (hook == EbpfHookKind::SysEnterOpenat).then_some(pid_map_fd);
            let insns = build_core_ringbuf_program_with_pid_filter(
                hook,
                map_fd,
                hook_pid_map,
                &TracepointFieldOffsets::default_for(hook),
            );
            EbpfBytecodeVerifier::verify_instructions(&insns)?;
            let prog_fd = linux_bpf::bpf_prog_load_tracepoint(hook.prog_name(), &insns)?;
            // SAFETY: `prog_fd` is an open file descriptor returned by `bpf(BPF_PROG_LOAD)`.
            unsafe {
                libc::close(prog_fd);
            }
        }
        Ok(())
    })();
    // SAFETY: `pid_map_fd` and `map_fd` are open file descriptors returned by `bpf(BPF_MAP_CREATE)`.
    unsafe {
        libc::close(pid_map_fd);
        libc::close(map_fd);
    }
    res
}

/// Pure-Rust `bpf(BPF_PROG_LOAD)` syscall wrapper for `BPF_PROG_TYPE_TRACEPOINT`.
#[cfg(target_os = "linux")]
pub fn bpf_prog_load_tracepoint(prog_name: &str, insns: &[BpfInsn]) -> Result<i32, String> {
    linux_bpf::bpf_prog_load_tracepoint(prog_name, insns)
}

// ---------------------------------------------------------------------------
// Windows Read-Only ETW FFI Session Layer (Minimal #[cfg(target_os = "windows")])
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod windows_etw {
    use super::*;
    use std::ffi::c_void;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
        EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2,
        OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
        PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW, TRACE_LEVEL_INFORMATION,
        WNODE_FLAG_TRACED_GUID,
    };
    use windows_sys::core::GUID;

    const SESSION_NAME: &str = "BroomieHelperTelemetryEtw";
    const INVALID_TRACE_HANDLE: u64 = u64::MAX;
    const EVENT_HEADER_FLAG_64_BIT_HEADER: u16 = 0x0040;
    const KERNEL_FILE_KEYWORD_FILENAME_AND_CREATE: u64 = 0x0000_0000_0000_0090;

    const NET_PROVIDER_GUID: GUID = GUID::from_u128(WINDOWS_ETW_KERNEL_NETWORK_GUID_U128);
    const FILE_PROVIDER_GUID: GUID = GUID::from_u128(WINDOWS_ETW_KERNEL_FILE_GUID_U128);

    fn guids_equal(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    fn query_windows_volume_map() -> Vec<(String, String)> {
        let mut volume_map = Vec::new();
        let mut dos_buf = [0u16; 512];
        for letter in b'A'..=b'Z' {
            let drive_str = format!("{}:", letter as char);
            let drive_w: [u16; 3] = [u16::from(letter), u16::from(b':'), 0];
            // SAFETY: `drive_w` is NUL-terminated and `dos_buf` holds 512 UTF-16 code units.
            let len = unsafe {
                QueryDosDeviceW(drive_w.as_ptr(), dos_buf.as_mut_ptr(), dos_buf.len() as u32)
            } as usize;
            if len > 0 {
                let end = dos_buf[..len.min(dos_buf.len())]
                    .iter()
                    .position(|&u| u == 0)
                    .unwrap_or(len.min(dos_buf.len()));
                let nt_name = String::from_utf16_lossy(&dos_buf[..end]);
                if !nt_name.is_empty() {
                    volume_map.push((nt_name, drive_str));
                }
            }
        }
        volume_map
    }

    struct EtwCallbackState {
        queue: BoundedEtwEventQueue,
        volume_map: Vec<(String, String)>,
        stop: AtomicBool,
    }

    unsafe extern "system" fn etw_buffer_callback(logfile: *mut EVENT_TRACE_LOGFILEW) -> u32 {
        if logfile.is_null() {
            return 0;
        }
        // SAFETY: `logfile.Context` points to a pinned `Arc<EtwCallbackState>` valid until `ProcessTrace` returns.
        let ctx_ptr = unsafe { (*logfile).Context };
        if ctx_ptr.is_null() {
            return 0;
        }
        // SAFETY: `ctx_ptr` was created via `Arc::as_ptr` and remains alive for the thread's lifetime.
        let state = unsafe { &*(ctx_ptr as *const EtwCallbackState) };
        if state.stop.load(Ordering::Relaxed) {
            0
        } else {
            1
        }
    }

    unsafe extern "system" fn etw_event_record_callback(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        // SAFETY: `record` is provided by ETW `ProcessTrace` for the duration of this callback.
        let rec = unsafe { &*record };
        if rec.UserContext.is_null() || rec.UserData.is_null() || rec.UserDataLength == 0 {
            return;
        }
        // SAFETY: `UserContext` points to the live `EtwCallbackState` owned by the session thread.
        let state = unsafe { &*(rec.UserContext as *const EtwCallbackState) };
        if state.stop.load(Ordering::Relaxed) {
            return;
        }

        // SAFETY: `UserData` is valid for `UserDataLength` bytes during `EventRecordCallback`.
        let payload = unsafe {
            std::slice::from_raw_parts(rec.UserData.cast::<u8>(), usize::from(rec.UserDataLength))
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let pid = rec.EventHeader.ProcessId;
        let event_id = rec.EventHeader.EventDescriptor.Id;

        if guids_equal(&rec.EventHeader.ProviderId, &NET_PROVIDER_GUID) {
            if let Some(ev) = decode_windows_etw_network_record(event_id, pid, now_ms, payload) {
                state.queue.push(ev);
            }
        } else if guids_equal(&rec.EventHeader.ProviderId, &FILE_PROVIDER_GUID) {
            let is_64bit = (rec.EventHeader.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
            if let Some(ev) = decode_windows_etw_file_record(
                event_id,
                pid,
                now_ms,
                is_64bit,
                payload,
                &state.volume_map,
            ) {
                state.queue.push(ev);
            }
        }
    }

    pub struct WindowsEtwSession {
        session_name_wide: Vec<u16>,
        control_handle: CONTROLTRACE_HANDLE,
        trace_handle: PROCESSTRACE_HANDLE,
        state: Arc<EtwCallbackState>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl WindowsEtwSession {
        pub fn start() -> Result<Self, String> {
            let session_name_wide: Vec<u16> = SESSION_NAME
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let (mut backing, total_bytes) =
                allocate_etw_properties_buffer(props_size, &session_name_wide);

            let init_props = |buf: &mut [u64]| {
                // SAFETY: `buf` is 8-byte aligned and at least `props_size` bytes long.
                let props = unsafe { &mut *(buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
                *props = EVENT_TRACE_PROPERTIES::default();
                props.Wnode.BufferSize = total_bytes as u32;
                props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                props.Wnode.ClientContext = 1; // QPC
                props.BufferSize = 64; // 64 KiB buffers
                props.MinimumBuffers = 2;
                props.MaximumBuffers = 8;
                props.FlushTimer = 1;
                props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                props.LoggerNameOffset = props_size as u32;
            };

            init_props(&mut backing);
            let mut control_handle = CONTROLTRACE_HANDLE { Value: 0 };
            // SAFETY: `backing` holds initialized `EVENT_TRACE_PROPERTIES` + wide session name.
            let mut rc = unsafe {
                StartTraceW(
                    &mut control_handle,
                    session_name_wide.as_ptr(),
                    backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                )
            };
            if rc == ERROR_ALREADY_EXISTS {
                // Clean up stale session left by an unclean exit, then retry once.
                let (mut stop_buf, _) =
                    allocate_etw_properties_buffer(props_size, &session_name_wide);
                init_props(&mut stop_buf);
                // SAFETY: Stopping stale session by name with valid properties buffer.
                unsafe {
                    let _ = ControlTraceW(
                        CONTROLTRACE_HANDLE { Value: 0 },
                        session_name_wide.as_ptr(),
                        stop_buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                init_props(&mut backing);
                // SAFETY: Retrying `StartTraceW` after stopping stale session.
                rc = unsafe {
                    StartTraceW(
                        &mut control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    )
                };
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("StartTraceW failed with Win32 error {rc}"));
            }

            let net_guid = NET_PROVIDER_GUID;
            let file_guid = FILE_PROVIDER_GUID;

            // SAFETY: Enabling read-only Kernel-Network provider on our newly started session.
            let rc_net = unsafe {
                EnableTraceEx2(
                    control_handle,
                    &net_guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    u64::MAX,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            // SAFETY: Enabling read-only Kernel-File provider (Create/FileName keywords).
            let rc_file = unsafe {
                EnableTraceEx2(
                    control_handle,
                    &file_guid,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_INFORMATION as u8,
                    KERNEL_FILE_KEYWORD_FILENAME_AND_CREATE,
                    0,
                    0,
                    std::ptr::null(),
                )
            };
            if rc_net != ERROR_SUCCESS && rc_file != ERROR_SUCCESS {
                // SAFETY: Neither provider enabled; stop the trace session cleanly.
                unsafe {
                    let _ = ControlTraceW(
                        control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                return Err(format!(
                    "EnableTraceEx2 failed (net={rc_net}, file={rc_file})"
                ));
            }

            let state = Arc::new(EtwCallbackState {
                queue: BoundedEtwEventQueue::new(MAX_ETW_QUEUE_CAPACITY),
                volume_map: query_windows_volume_map(),
                stop: AtomicBool::new(false),
            });

            let mut logger_name_mut = session_name_wide.clone();
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: logger_name_mut.as_mut_ptr(),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                        | PROCESS_TRACE_MODE_EVENT_RECORD,
                },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                    EventRecordCallback: Some(etw_event_record_callback),
                },
                BufferCallback: Some(etw_buffer_callback),
                Context: Arc::as_ptr(&state) as *mut c_void,
                ..EVENT_TRACE_LOGFILEW::default()
            };

            // SAFETY: `logfile` references valid NUL-terminated `logger_name_mut` and `state`.
            let trace_handle = unsafe { OpenTraceW(&mut logfile) };
            if trace_handle.Value == INVALID_TRACE_HANDLE {
                // SAFETY: `OpenTraceW` failed; stop trace session cleanly.
                unsafe {
                    let _ = ControlTraceW(
                        control_handle,
                        session_name_wide.as_ptr(),
                        backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                return Err("OpenTraceW returned INVALID_PROCESSTRACE_HANDLE".to_string());
            }

            let thread_state = Arc::clone(&state);
            let worker_handle_val = trace_handle.Value;
            let worker = std::thread::Builder::new()
                .name("broomie-helper-etw".to_string())
                .spawn(move || {
                    let _keep_alive = thread_state;
                    let handles = [PROCESSTRACE_HANDLE {
                        Value: worker_handle_val,
                    }];
                    // SAFETY: `handles[0]` is a valid trace handle opened by `OpenTraceW`;
                    // `_keep_alive` ensures `EtwCallbackState` outlives `ProcessTrace`.
                    unsafe {
                        let _ =
                            ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                    }
                })
                .map_err(|err| format!("failed to spawn ETW consumer thread: {err}"))?;

            Ok(Self {
                session_name_wide,
                control_handle,
                trace_handle,
                state,
                worker: Some(worker),
            })
        }

        pub fn poll_events(
            &self,
            filter: &EbpfEventFilter,
            max_events: usize,
            deadline: Instant,
        ) -> Vec<EbpfRuntimeEvent> {
            let mut out = self.state.queue.drain_filtered(filter, max_events);
            while out.len() < max_events && Instant::now() < deadline {
                let rem = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(20));
                if rem.is_zero() {
                    break;
                }
                std::thread::sleep(rem);
                let more = self
                    .state
                    .queue
                    .drain_filtered(filter, max_events.saturating_sub(out.len()));
                out.extend(more);
            }
            out
        }
    }

    impl Drop for WindowsEtwSession {
        fn drop(&mut self) {
            self.state.stop.store(true, Ordering::Relaxed);
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let (mut backing, total_bytes) =
                allocate_etw_properties_buffer(props_size, &self.session_name_wide);
            // SAFETY: `backing` is 8-byte aligned and sized for `EVENT_TRACE_PROPERTIES` + name.
            unsafe {
                let props = &mut *(backing.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>());
                *props = EVENT_TRACE_PROPERTIES::default();
                props.Wnode.BufferSize = total_bytes as u32;
                props.LoggerNameOffset = props_size as u32;
                let _ = ControlTraceW(
                    self.control_handle,
                    self.session_name_wide.as_ptr(),
                    props,
                    EVENT_TRACE_CONTROL_STOP,
                );
                let _ = CloseTrace(self.trace_handle);
            }
            if let Some(worker) = self.worker.take() {
                drop(worker.join());
            }
        }
    }

    static WINDOWS_ETW_SESSION: OnceLock<Mutex<Option<Arc<WindowsEtwSession>>>> = OnceLock::new();

    pub fn ensure_session() -> Result<(), String> {
        let cell = WINDOWS_ETW_SESSION.get_or_init(|| Mutex::new(None));
        let mut guard = cell
            .lock()
            .map_err(|_| "Windows ETW session lock poisoned".to_string())?;
        if guard.is_some() {
            return Ok(());
        }
        let session = Arc::new(WindowsEtwSession::start()?);
        *guard = Some(session);
        Ok(())
    }

    pub fn poll_active_session(
        filter: &EbpfEventFilter,
        max_events: usize,
        deadline: Instant,
    ) -> Option<Vec<EbpfRuntimeEvent>> {
        let session = {
            let cell = WINDOWS_ETW_SESSION.get()?;
            let guard = cell.lock().ok()?;
            Arc::clone(guard.as_ref()?)
        };
        Some(session.poll_events(filter, max_events, deadline))
    }
}

#[cfg(target_os = "windows")]
fn ensure_windows_etw_session() -> Result<(), String> {
    windows_etw::ensure_session()
}

/// Resolves the effective [`EbpfProbeMode`] after attempting to poll an active kernel telemetry
/// session, guaranteeing `UserSpaceFallback` is reported when the active session is unavailable.
pub fn resolve_ebpf_poll_mode(
    probe_mode: EbpfProbeMode,
    polled: Option<Vec<EbpfRuntimeEvent>>,
) -> (EbpfProbeMode, Option<Vec<EbpfRuntimeEvent>>) {
    match (probe_mode, polled) {
        (EbpfProbeMode::CoreEbpfActive, Some(events)) => {
            (EbpfProbeMode::CoreEbpfActive, Some(events))
        }
        (EbpfProbeMode::CoreEbpfActive, None) => (
            EbpfProbeMode::UserSpaceFallback {
                reason: "active kernel telemetry session unavailable; using user-space fallback"
                    .to_string(),
            },
            None,
        ),
        (fallback, _) => (fallback, None),
    }
}

/// Collects bounded runtime events from the live Linux CO-RE eBPF ringbuf or Windows read-only
/// ETW session when active, transparently falling back to `/proc` + `NETLINK_SOCK_DIAG` +
/// `ProcessInspector` user-space inspection when unprivileged or unsupported.
pub fn stream_ebpf_events(
    filter: &EbpfEventFilter,
    max_events: usize,
    timeout_ms: u64,
) -> Result<(EbpfProbeMode, Vec<EbpfRuntimeEvent>), (HelperRejectCode, String)> {
    if max_events == 0 || max_events > MAX_EBPF_EVENTS_PER_CALL {
        return Err((
            HelperRejectCode::BoundsExceeded,
            format!(
                "max_events {max_events} out of bounds (expected 1..={MAX_EBPF_EVENTS_PER_CALL})"
            ),
        ));
    }
    if timeout_ms > MAX_EBPF_TIMEOUT_MS {
        return Err((
            HelperRejectCode::BoundsExceeded,
            format!("timeout_ms {timeout_ms} exceeds maximum {MAX_EBPF_TIMEOUT_MS}"),
        ));
    }

    let report = probe_ebpf_support();
    let mode = report.mode;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));

    let polled = if matches!(mode, EbpfProbeMode::CoreEbpfActive) {
        #[cfg(target_os = "linux")]
        {
            linux_bpf::poll_active_session(filter, max_events, deadline)
        }
        #[cfg(target_os = "windows")]
        {
            windows_etw::poll_active_session(filter, max_events, deadline)
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            None
        }
    } else {
        None
    };

    let (effective_mode, events_opt) = resolve_ebpf_poll_mode(mode, polled);
    if let Some(events) = events_opt {
        return Ok((effective_mode, events));
    }

    let events = collect_userspace_runtime_events(filter, max_events, deadline);
    Ok((effective_mode, events))
}

fn collect_userspace_runtime_events(
    filter: &EbpfEventFilter,
    max_events: usize,
    deadline: Instant,
) -> Vec<EbpfRuntimeEvent> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let pid_filter: HashSet<u32> = filter.pids.iter().copied().collect();
    let kind_filter: HashSet<EbpfEventKind> = filter.kinds.iter().copied().collect();
    let allow_exec = kind_filter.is_empty() || kind_filter.contains(&EbpfEventKind::ProcessExec);
    let allow_file_open = kind_filter.is_empty() || kind_filter.contains(&EbpfEventKind::FileOpen);
    let allow_socket =
        kind_filter.is_empty() || kind_filter.contains(&EbpfEventKind::SocketConnect);

    if !allow_exec && !allow_file_open && !allow_socket {
        return Vec::new();
    }

    static PROC_BACKEND: std::sync::OnceLock<SysProcessBackend> = std::sync::OnceLock::new();
    let backend = PROC_BACKEND.get_or_init(SysProcessBackend::new);
    let procs = if !pid_filter.is_empty() && pid_filter.len() <= 32 {
        let mut matched = Vec::with_capacity(pid_filter.len());
        for &pid in &pid_filter {
            if let Ok(Some(info)) = backend.inspect_process_light(pid) {
                matched.push(info);
            }
        }
        matched
    } else {
        #[cfg(target_os = "linux")]
        let res = backend.list_processes_light();
        #[cfg(not(target_os = "linux"))]
        let res = if allow_socket {
            backend.list_processes()
        } else {
            backend.list_processes_light()
        };
        match res {
            Ok(list) => list,
            Err(_) => return Vec::new(),
        }
    };

    #[cfg(target_os = "linux")]
    let socket_table = if allow_socket {
        load_linux_proc_net_sockets()
    } else {
        HashMap::new()
    };

    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    let per_proc_fd_cap = if pid_filter.is_empty() { 64 } else { 512 };

    if allow_exec {
        for proc_info in &procs {
            if out.len() >= max_events || Instant::now() >= deadline {
                break;
            }
            if !pid_filter.is_empty() && !pid_filter.contains(&proc_info.pid) {
                continue;
            }
            let detail = proc_info
                .exe
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| proc_info.name.clone());
            out.push(EbpfRuntimeEvent {
                timestamp_ms: now_ms,
                kind: EbpfEventKind::ProcessExec,
                pid: proc_info.pid,
                comm: proc_info.name.clone(),
                detail,
            });
        }
    }

    if (allow_file_open || allow_socket) && out.len() < max_events && Instant::now() < deadline {
        let mut seen_listening_ports: HashSet<(u32, u16)> = HashSet::new();
        for proc_info in &procs {
            if out.len() >= max_events || Instant::now() >= deadline {
                break;
            }
            if !pid_filter.is_empty() && !pid_filter.contains(&proc_info.pid) {
                continue;
            }

            #[cfg(target_os = "linux")]
            {
                let fd_events_start = out.len();
                collect_linux_proc_fd_events(
                    proc_info.pid,
                    &proc_info.name,
                    now_ms,
                    allow_file_open,
                    allow_socket,
                    &socket_table,
                    per_proc_fd_cap,
                    max_events,
                    deadline,
                    &mut out,
                );
                if allow_socket {
                    seed_seen_ports_from_events(
                        &out[fd_events_start..],
                        proc_info.pid,
                        &mut seen_listening_ports,
                    );
                }
            }

            if allow_socket && out.len() < max_events && Instant::now() < deadline {
                append_listening_port_events(
                    proc_info.pid,
                    &proc_info.name,
                    &proc_info.listening_ports,
                    now_ms,
                    max_events,
                    &mut seen_listening_ports,
                    &mut out,
                );
            }
        }
    }

    out
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn seed_seen_ports_from_events(
    events: &[EbpfRuntimeEvent],
    pid: u32,
    seen_ports: &mut HashSet<(u32, u16)>,
) {
    for ev in events {
        if ev.kind == EbpfEventKind::SocketConnect && ev.pid == pid {
            for token in ev.detail.split_whitespace() {
                if let Some((_, port_str)) = token.rsplit_once(':')
                    && let Ok(port) = port_str.parse::<u16>()
                    && port > 0
                {
                    seen_ports.insert((pid, port));
                }
            }
        }
    }
}

fn append_listening_port_events(
    pid: u32,
    comm: &str,
    listening_ports: &[u16],
    now_ms: u64,
    max_events: usize,
    seen_ports: &mut HashSet<(u32, u16)>,
    out: &mut Vec<EbpfRuntimeEvent>,
) {
    for &port in listening_ports {
        if out.len() >= max_events {
            break;
        }
        if seen_ports.insert((pid, port)) {
            out.push(EbpfRuntimeEvent {
                timestamp_ms: now_ms,
                kind: EbpfEventKind::SocketConnect,
                pid,
                comm: comm.to_string(),
                detail: format!("listen 0.0.0.0:{port}"),
            });
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn collect_linux_proc_fd_events(
    pid: u32,
    comm: &str,
    now_ms: u64,
    allow_file_open: bool,
    allow_socket: bool,
    socket_table: &HashMap<u64, String>,
    per_proc_fd_cap: usize,
    max_events: usize,
    deadline: Instant,
    out: &mut Vec<EbpfRuntimeEvent>,
) {
    let fd_dir = format!("/proc/{pid}/fd");
    let Ok(entries) = std::fs::read_dir(fd_dir) else {
        return;
    };
    let mut seen_files: HashSet<String> = HashSet::new();
    for entry in entries.flatten().take(per_proc_fd_cap) {
        if out.len() >= max_events || Instant::now() >= deadline {
            break;
        }
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let target_str = target.to_string_lossy();
        if let Some(rest) = target_str
            .strip_prefix("socket:[")
            .and_then(|s| s.strip_suffix(']'))
        {
            if allow_socket
                && let Ok(inode) = rest.parse::<u64>()
                && let Some(desc) = socket_table.get(&inode)
            {
                out.push(EbpfRuntimeEvent {
                    timestamp_ms: now_ms,
                    kind: EbpfEventKind::SocketConnect,
                    pid,
                    comm: comm.to_string(),
                    detail: desc.clone(),
                });
            }
            continue;
        }

        if allow_file_open
            && target.is_absolute()
            && !target_str.starts_with("anon_inode:")
            && !target_str.starts_with("pipe:")
        {
            let path_s = target_str.trim_end_matches(" (deleted)").to_string();
            if seen_files.insert(path_s.clone()) {
                out.push(EbpfRuntimeEvent {
                    timestamp_ms: now_ms,
                    kind: EbpfEventKind::FileOpen,
                    pid,
                    comm: comm.to_string(),
                    detail: path_s,
                });
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn load_linux_proc_net_sockets() -> HashMap<u64, String> {
    if let Some(netlink_map) = linux_bpf::query_netlink_sock_diag_sockets()
        && !netlink_map.is_empty()
    {
        return netlink_map;
    }
    let mut map = HashMap::new();
    if let Ok(tcp) = std::fs::read_to_string("/proc/net/tcp") {
        parse_proc_net_tcp_sockets_into(&tcp, false, &mut map);
    }
    if let Ok(tcp6) = std::fs::read_to_string("/proc/net/tcp6") {
        parse_proc_net_tcp_sockets_into(&tcp6, true, &mut map);
    }
    map
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_proc_net_tcp_sockets_into(raw: &str, is_v6: bool, out: &mut HashMap<u64, String>) {
    for line in raw.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(_sl) = cols.next() else {
            continue;
        };
        let Some(local_raw) = cols.next() else {
            continue;
        };
        let Some(remote_raw) = cols.next() else {
            continue;
        };
        let Some(state) = cols.next() else {
            continue;
        };
        // Active TCP states: 01=ESTABLISHED, 02=SYN_SENT, 03=SYN_RECV, 0A=LISTEN
        if !matches!(state, "01" | "02" | "03" | "0A") {
            continue;
        }
        // Skip cols 4..=8 (`tx_queue:rx_queue`, `tr:tm->when`, `retrnsmt`, `uid`, `timeout`).
        let Some(inode_raw) = cols.nth(5) else {
            continue;
        };
        let Ok(inode) = inode_raw.parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let local = decode_proc_net_addr(local_raw, is_v6).unwrap_or_else(|| local_raw.to_string());
        let remote =
            decode_proc_net_addr(remote_raw, is_v6).unwrap_or_else(|| remote_raw.to_string());
        let state_label = match state {
            "01" => "ESTABLISHED",
            "02" => "SYN_SENT",
            "03" => "SYN_RECV",
            "0A" => "LISTEN",
            _ => state,
        };
        out.insert(inode, format!("{state_label} {local} -> {remote}"));
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn decode_proc_net_addr(token: &str, is_v6: bool) -> Option<String> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        Some(format!("{ip}:{port}"))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        let ip = Ipv6Addr::from(bytes);
        Some(format!("[{ip}]:{port}"))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn write_ringbuf_frame(
        ring: &mut [u8],
        ring_size: usize,
        pos: &mut usize,
        flags: u32,
        payload: &[u8],
    ) {
        let mask = ring_size - 1;
        let off = *pos & mask;
        let len_word = (payload.len() as u32) | flags;
        ring[off..off + 4].copy_from_slice(&len_word.to_le_bytes());
        ring[off + 4..off + 8].copy_from_slice(&0u32.to_le_bytes());
        ring[off + 8..off + 8 + payload.len()].copy_from_slice(payload);
        // Mirror across double-mapped second half so wrap-around tests match kernel mmap.
        let total = BPF_RINGBUF_HDR_SZ + payload.len();
        for i in 0..total {
            let idx = (off + i) % ring_size;
            ring[idx] = ring[off + i];
            ring[ring_size + idx] = ring[off + i];
        }
        let step = (total + 7) & !7;
        *pos += step;
    }

    #[test]
    fn core_ringbuf_program_builders_emit_real_verified_bpf_bytecode() {
        for hook in [
            EbpfHookKind::SchedProcessExec,
            EbpfHookKind::SysEnterOpenat,
            EbpfHookKind::InetSockSetState,
        ] {
            let offsets = TracepointFieldOffsets::default_for(hook);
            let prog = build_core_ringbuf_program(hook, 7, &offsets);
            assert!(
                prog.len() >= 18,
                "hook {hook:?} must emit real ringbuf program, not a 2-insn stub (got {} insns)",
                prog.len()
            );
            EbpfBytecodeVerifier::verify_instructions(&prog)
                .expect("generated CO-RE ringbuf program must pass static verifier");

            // Confirm LD_IMM64 map_fd = 7, ringbuf_reserve, and ringbuf_submit are emitted.
            assert!(
                prog.iter().any(|i| i.code == BPF_LD_IMM64
                    && i.src_reg() == BPF_PSEUDO_MAP_FD
                    && i.imm == 7),
                "program must embed BPF_PSEUDO_MAP_FD"
            );
            assert!(
                prog.iter()
                    .any(|i| i.code == BPF_CALL && i.imm == BPF_FUNC_RINGBUF_RESERVE)
            );
            assert!(
                prog.iter()
                    .any(|i| i.code == BPF_CALL && i.imm == BPF_FUNC_RINGBUF_SUBMIT)
            );
        }

        // Static verifier must reject non-allowlisted BPF helpers (e.g. packet-drop/mutation helpers).
        let disallowed_prog = vec![BpfInsn::call(42), BpfInsn::mov64_imm(0, 0), BpfInsn::exit()];
        assert!(EbpfBytecodeVerifier::verify_instructions(&disallowed_prog).is_err());
    }

    #[test]
    fn tracefs_format_and_id_parsers_resolve_kernel_offsets_portably() {
        assert_eq!(parse_tracefs_event_id(" 612\n"), Some(612));
        assert_eq!(parse_tracefs_event_id("0"), None);
        assert_eq!(parse_tracefs_event_id("bad"), None);

        let openat_fmt = "\
name: sys_enter_openat
ID: 612
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:int __syscall_nr;\toffset:8;\tsize:4;\tsigned:1;
\tfield:int dfd;\toffset:16;\tsize:8;\tsigned:0;
\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;
\tfield:int flags;\toffset:32;\tsize:8;\tsigned:0;
";
        let fields = parse_tracefs_event_format(openat_fmt);
        let offsets = resolve_tracepoint_offsets(EbpfHookKind::SysEnterOpenat, &fields);
        assert_eq!(offsets.filename_ptr_off, Some(24));

        let sock_fmt = "\
name: inet_sock_set_state
format:
\tfield:const void * skaddr;\toffset:8;\tsize:8;\tsigned:0;
\tfield:int oldstate;\toffset:16;\tsize:4;\tsigned:1;
\tfield:int newstate;\toffset:20;\tsize:4;\tsigned:1;
\tfield:__u16 sport;\toffset:24;\tsize:2;\tsigned:0;
\tfield:__u16 dport;\toffset:26;\tsize:2;\tsigned:0;
\tfield:__u16 family;\toffset:28;\tsize:2;\tsigned:0;
\tfield:__u8 saddr[4];\toffset:32;\tsize:4;\tsigned:0;
\tfield:__u8 daddr[4];\toffset:36;\tsize:4;\tsigned:0;
\tfield:__u8 saddr_v6[16];\toffset:40;\tsize:16;\tsigned:0;
\tfield:__u8 daddr_v6[16];\toffset:56;\tsize:16;\tsigned:0;
";
        let sock_fields = parse_tracefs_event_format(sock_fmt);
        let sock_off = resolve_tracepoint_offsets(EbpfHookKind::InetSockSetState, &sock_fields);
        assert_eq!(sock_off.newstate_off, Some(20));
        assert_eq!(sock_off.sport_off, Some(24));
        assert_eq!(sock_off.dport_off, Some(26));
        assert_eq!(sock_off.family_off, Some(28));
        assert_eq!(sock_off.saddr_off, Some(32));
        assert_eq!(sock_off.daddr_off, Some(36));
        assert_eq!(sock_off.saddr_v6_off, Some(40));
        assert_eq!(sock_off.daddr_v6_off, Some(56));
    }

    #[test]
    fn ringbuf_record_decoding_handles_exec_openat_sock_ipv4_ipv6_and_corrupt_frames() {
        let mut comm = [0u8; EBPF_RINGBUF_COMM_LEN];
        comm[..4].copy_from_slice(b"node");

        // 1. ProcessExec record
        let mut exec_detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
        exec_detail[0..4].copy_from_slice(&1200u32.to_le_bytes());
        exec_detail[4..13].copy_from_slice(b"/bin/bash");
        let exec_rec = EbpfRingbufRecord {
            timestamp_ns: 5_000_000_000,
            pid: 4242,
            kind: EBPF_RINGBUF_KIND_EXEC,
            comm,
            detail: exec_detail,
        };
        let ev_exec = decode_ebpf_ringbuf_record(&exec_rec.to_bytes(), 1_700_000_000_000)
            .expect("decode exec");
        assert_eq!(ev_exec.kind, EbpfEventKind::ProcessExec);
        assert_eq!(ev_exec.pid, 4242);
        assert_eq!(ev_exec.comm, "node");
        assert_eq!(ev_exec.detail, "/bin/bash");
        assert_eq!(ev_exec.timestamp_ms, 1_700_000_005_000);

        // 2. FileOpen record (sensitive path)
        let mut open_detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
        let path = b"/home/alice/.ssh/id_ed25519";
        open_detail[..path.len()].copy_from_slice(path);
        let open_rec = EbpfRingbufRecord {
            timestamp_ns: 6_000_000_000,
            pid: 4242,
            kind: EBPF_RINGBUF_KIND_FILE_OPEN,
            comm,
            detail: open_detail,
        };
        let ev_open = decode_ebpf_ringbuf_record(&open_rec.to_bytes(), 0).expect("decode open");
        assert_eq!(ev_open.kind, EbpfEventKind::FileOpen);
        assert_eq!(ev_open.detail, "/home/alice/.ssh/id_ed25519");
        assert!(is_sensitive_telemetry_path(&ev_open.detail));

        // 3. SocketConnect IPv4 record
        let mut sock4_detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
        sock4_detail[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
        sock4_detail[2..4].copy_from_slice(&54321u16.to_le_bytes()); // sport
        sock4_detail[4..6].copy_from_slice(&443u16.to_le_bytes()); // dport
        sock4_detail[6..8].copy_from_slice(&1u16.to_le_bytes()); // ESTABLISHED
        sock4_detail[8..12].copy_from_slice(&[192, 168, 1, 10]);
        sock4_detail[24..28].copy_from_slice(&[1, 1, 1, 1]);
        let sock4_rec = EbpfRingbufRecord {
            timestamp_ns: 7_000_000_000,
            pid: 4242,
            kind: EBPF_RINGBUF_KIND_SOCK_STATE,
            comm,
            detail: sock4_detail,
        };
        let ev_sock4 = decode_ebpf_ringbuf_record(&sock4_rec.to_bytes(), 0).expect("decode sock4");
        assert_eq!(ev_sock4.kind, EbpfEventKind::SocketConnect);
        assert_eq!(
            ev_sock4.detail,
            "ESTABLISHED 192.168.1.10:54321 -> 1.1.1.1:443"
        );

        // 4. SocketConnect IPv6 record
        let mut sock6_detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
        sock6_detail[0..2].copy_from_slice(&10u16.to_le_bytes()); // AF_INET6
        sock6_detail[2..4].copy_from_slice(&40000u16.to_le_bytes());
        sock6_detail[4..6].copy_from_slice(&8443u16.to_le_bytes());
        sock6_detail[6..8].copy_from_slice(&2u16.to_le_bytes()); // SYN_SENT
        let src6 = Ipv6Addr::LOCALHOST.octets();
        let dst6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets();
        sock6_detail[40..56].copy_from_slice(&src6);
        sock6_detail[56..72].copy_from_slice(&dst6);
        let sock6_rec = EbpfRingbufRecord {
            timestamp_ns: 8_000_000_000,
            pid: 4242,
            kind: EBPF_RINGBUF_KIND_SOCK_STATE,
            comm,
            detail: sock6_detail,
        };
        let ev_sock6 = decode_ebpf_ringbuf_record(&sock6_rec.to_bytes(), 0).expect("decode sock6");
        assert_eq!(
            ev_sock6.detail,
            "SYN_SENT [::1]:40000 -> [2606:4700:4700::1111]:8443"
        );

        // 5. Truncated / unknown kind records return None safely
        assert!(decode_ebpf_ringbuf_record(&[0u8; 32], 0).is_none());
        let mut bad_rec = exec_rec.clone();
        bad_rec.kind = 99;
        assert!(decode_ebpf_ringbuf_record(&bad_rec.to_bytes(), 0).is_none());

        // 6. Ringbuf framing consumer: handles normal, DISCARD, wrap-around, and BUSY bit.
        let ring_size = 1024usize;
        let mut ring = vec![0u8; ring_size * 2];
        let mut prod_pos = 900usize; // start near wrap boundary (first 168-byte frame wraps past 1024)
        let mut cons_pos = prod_pos;
        write_ringbuf_frame(&mut ring, ring_size, &mut prod_pos, 0, &open_rec.to_bytes());
        write_ringbuf_frame(
            &mut ring,
            ring_size,
            &mut prod_pos,
            BPF_RINGBUF_DISCARD_BIT,
            &exec_rec.to_bytes(),
        );
        write_ringbuf_frame(
            &mut ring,
            ring_size,
            &mut prod_pos,
            0,
            &sock4_rec.to_bytes(),
        );
        let busy_pos = prod_pos;
        write_ringbuf_frame(
            &mut ring,
            ring_size,
            &mut prod_pos,
            BPF_RINGBUF_BUSY_BIT,
            &sock6_rec.to_bytes(),
        );

        let drained = consume_ringbuf_bytes(&ring, ring_size, &mut cons_pos, prod_pos, 0, 16);
        assert_eq!(
            drained.len(),
            2,
            "must emit open + sock4, skip DISCARD, stop at BUSY"
        );
        assert_eq!(drained[0].kind, EbpfEventKind::FileOpen);
        assert_eq!(drained[1].kind, EbpfEventKind::SocketConnect);
        assert_eq!(
            cons_pos, busy_pos,
            "cursor must stop right before BUSY record"
        );

        // Corrupt huge length header must resync cleanly without panic or infinite loop.
        let mut corrupt_ring = vec![0u8; ring_size * 2];
        corrupt_ring[0..4].copy_from_slice(&0x1FFF_FFFFu32.to_le_bytes());
        let mut cpos = 0usize;
        let corrupt_out = consume_ringbuf_bytes(&corrupt_ring, ring_size, &mut cpos, 64, 0, 16);
        assert!(corrupt_out.is_empty());
        assert_eq!(cpos, 64);
    }

    #[test]
    fn windows_etw_network_and_file_record_parsers_and_bounded_queue_work_on_linux() {
        // 1. ETW IPv4 TCP Connect (event 12)
        let mut v4 = [0u8; 20];
        v4[0..4].copy_from_slice(&5150u32.to_le_bytes());
        v4[4..8].copy_from_slice(&512u32.to_le_bytes());
        v4[8..12].copy_from_slice(&[8, 8, 8, 8]); // daddr
        v4[12..16].copy_from_slice(&[10, 0, 0, 5]); // saddr
        v4[16..18].copy_from_slice(&443u16.to_be_bytes()); // dport
        v4[18..20].copy_from_slice(&51234u16.to_be_bytes()); // sport
        let ev_v4 = decode_windows_etw_network_record(12, 0, 1000, &v4).expect("decode etw v4");
        assert_eq!(ev_v4.pid, 5150);
        assert_eq!(ev_v4.kind, EbpfEventKind::SocketConnect);
        assert_eq!(ev_v4.detail, "ESTABLISHED 10.0.0.5:51234 -> 8.8.8.8:443");

        // 2. ETW IPv6 TCP Connect (event 28)
        let mut v6 = [0u8; 44];
        v6[0..4].copy_from_slice(&6000u32.to_le_bytes());
        v6[8..24]
            .copy_from_slice(&Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).octets());
        v6[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6[40..42].copy_from_slice(&443u16.to_be_bytes());
        v6[42..44].copy_from_slice(&60123u16.to_be_bytes());
        let ev_v6 = decode_windows_etw_network_record(28, 7777, 1001, &v6).expect("decode etw v6");
        assert_eq!(ev_v6.pid, 7777, "header_pid takes precedence when non-zero");
        assert_eq!(
            ev_v6.detail,
            "ESTABLISHED [::1]:60123 -> [2001:4860:4860::8888]:443"
        );

        // Truncated network payloads fail cleanly
        assert!(decode_windows_etw_network_record(12, 1, 0, &v4[..10]).is_none());
        assert!(decode_windows_etw_network_record(28, 1, 0, &v6[..30]).is_none());

        // 3. ETW FileCreate (event 12, 64-bit) with \Device\HarddiskVolume3\...
        let vol_map = vec![(r"\Device\HarddiskVolume3".to_string(), "C:".to_string())];
        let nt_path = r"\Device\HarddiskVolume3\Users\Alice\.aws\credentials";
        let mut file_payload = vec![0u8; 32];
        for u in nt_path.encode_utf16().chain(std::iter::once(0u16)) {
            file_payload.extend_from_slice(&u.to_le_bytes());
        }
        let ev_file = decode_windows_etw_file_record(12, 8888, 1002, true, &file_payload, &vol_map)
            .expect("decode etw file");
        assert_eq!(ev_file.pid, 8888);
        assert_eq!(ev_file.kind, EbpfEventKind::FileOpen);
        assert_eq!(ev_file.detail, r"C:\Users\Alice\.aws\credentials");
        assert!(is_sensitive_telemetry_path(&ev_file.detail));

        // Direct C:\ path in NameCreate (event 10, 32-bit)
        let dos_path = r"C:\Projects\repo\.env";
        let mut name_payload = vec![0u8; 4];
        for u in dos_path.encode_utf16().chain(std::iter::once(0u16)) {
            name_payload.extend_from_slice(&u.to_le_bytes());
        }
        let ev_name =
            decode_windows_etw_file_record(10, 8888, 1003, false, &name_payload, &vol_map)
                .expect("decode etw name");
        assert_eq!(ev_name.detail, dos_path);
        assert!(is_sensitive_telemetry_path(&ev_name.detail));

        // Named pipe / device paths must be filtered out
        assert_eq!(
            normalize_windows_etw_device_path(r"\Device\NamedPipe\broomie", &vol_map),
            None
        );

        // 4. Windows ETW probe state transitions
        assert_eq!(
            evaluate_windows_etw_probe(true, true, None),
            EbpfProbeMode::CoreEbpfActive
        );
        assert!(matches!(
            evaluate_windows_etw_probe(false, false, Some("StartTraceW failed with Win32 error 5")),
            EbpfProbeMode::UserSpaceFallback { .. }
        ));

        // 5. Bounded queue prioritizes retaining sensitive paths when full
        let q = BoundedEtwEventQueue::new(2);
        q.push(ev_file.clone());
        q.push(EbpfRuntimeEvent {
            timestamp_ms: 1004,
            kind: EbpfEventKind::FileOpen,
            pid: 8888,
            comm: "node".to_string(),
            detail: r"C:\Windows\Temp\benign.log".to_string(),
        });
        q.push(ev_v4.clone());
        assert_eq!(q.len(), 2);
        let drained = q.drain_filtered(&EbpfEventFilter::default(), 10);
        assert!(
            drained
                .iter()
                .any(|e| e.detail == r"C:\Users\Alice\.aws\credentials"),
            "sensitive credential event must be retained over benign entry"
        );

        // 5b. Non-matching drain_filtered returns empty without dropping or reordering queued items
        q.push(ev_file.clone());
        q.push(ev_v4.clone());
        let non_matching_filter = EbpfEventFilter {
            pids: vec![999_999],
            ..EbpfEventFilter::default()
        };
        assert!(q.drain_filtered(&non_matching_filter, 10).is_empty());
        assert_eq!(q.len(), 2);
        let retained = q.drain_filtered(&EbpfEventFilter::default(), 10);
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].pid, ev_file.pid);
        assert_eq!(retained[1].pid, ev_v4.pid);

        // 6. 8-byte aligned ETW properties backing
        let wide: Vec<u16> = "BroomieHelperTelemetryEtw\0".encode_utf16().collect();
        let (buf, total) = allocate_etw_properties_buffer(120, &wide);
        assert_eq!(buf.as_ptr() as usize % 8, 0);
        assert_eq!(total, 120 + wide.len() * 2);
    }

    #[test]
    fn help07_parses_proc_net_tcp_and_collects_file_open_and_socket_events() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 0200007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 00000000\n   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000\n   2: 0100007F:0016 0200007F:0400 06 00000000:00000000 00:00000000 00000000     0        0 55555 1 00000000\n";
        let mut map = HashMap::new();
        parse_proc_net_tcp_sockets_into(sample, false, &mut map);
        assert!(map.contains_key(&98765));
        assert!(map.contains_key(&12345));
        assert!(!map.contains_key(&55555), "TIME_WAIT must be skipped");

        let report = probe_ebpf_support();
        if !matches!(report.mode, EbpfProbeMode::CoreEbpfActive) {
            assert!(
                matches!(report.mode, EbpfProbeMode::UserSpaceFallback { .. }),
                "unprivileged hosts must report UserSpaceFallback cleanly"
            );
        }

        // Open a file in the current process so /proc/self/fd has a deterministic open fd on Linux.
        let tmp = tempfile::NamedTempFile::new().expect("temp file");
        let _keep = tmp.as_file();
        let pid = std::process::id();

        let (mode, file_events) = stream_ebpf_events(
            &EbpfEventFilter {
                pids: vec![pid],
                kinds: vec![EbpfEventKind::FileOpen],
            },
            32,
            500,
        )
        .expect("stream FileOpen events");
        assert!(file_events.len() <= 32);
        #[cfg(target_os = "linux")]
        if matches!(mode, EbpfProbeMode::UserSpaceFallback { .. }) {
            assert!(
                file_events
                    .iter()
                    .any(|e| e.kind == EbpfEventKind::FileOpen && e.pid == pid),
                "expected FileOpen events for self PID on Linux fallback"
            );
        }

        // Verify SocketConnect filter works cleanly without returning hardcoded empty when sockets exist.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        #[cfg(target_os = "linux")]
        let port = listener.local_addr().expect("local_addr").port();
        let (mode2, sock_events) = stream_ebpf_events(
            &EbpfEventFilter {
                pids: vec![pid],
                kinds: vec![EbpfEventKind::SocketConnect],
            },
            32,
            500,
        )
        .expect("stream SocketConnect events");
        assert!(sock_events.len() <= 32);
        #[cfg(target_os = "linux")]
        if matches!(mode2, EbpfProbeMode::UserSpaceFallback { .. }) {
            assert!(
                sock_events
                    .iter()
                    .any(|e| e.kind == EbpfEventKind::SocketConnect
                        && e.pid == pid
                        && e.detail.contains(&format!(":{port}"))),
                "expected SocketConnect event for bound loopback port {port}: {sock_events:?}"
            );
        }
        let _ = (&mode, &mode2);
        drop(listener);
    }

    #[test]
    fn listening_port_events_deduplicate_per_pid_and_port_in_o1() {
        let mut out = vec![EbpfRuntimeEvent {
            timestamp_ms: 10,
            kind: EbpfEventKind::SocketConnect,
            pid: 42,
            comm: "svc".to_string(),
            detail: "LISTEN 0.0.0.0:8080 -> 0.0.0.0:0".to_string(),
        }];
        let mut seen = HashSet::new();
        seed_seen_ports_from_events(&out, 42, &mut seen);
        assert!(seen.contains(&(42, 8080)));

        append_listening_port_events(
            42,
            "svc",
            &[8080, 9090, 9090, 80],
            20,
            10,
            &mut seen,
            &mut out,
        );
        append_listening_port_events(43, "other", &[9090], 20, 10, &mut seen, &mut out);

        assert_eq!(out.len(), 4);
        assert_eq!(out[1].detail, "listen 0.0.0.0:9090");
        assert_eq!(out[1].pid, 42);
        assert_eq!(out[2].detail, "listen 0.0.0.0:80");
        assert_eq!(out[2].pid, 42);
        assert_eq!(out[3].detail, "listen 0.0.0.0:9090");
        assert_eq!(out[3].pid, 43);
    }

    #[test]
    fn f03_openat_pid_filter_bytecode_and_ringbuf_drain_filter_non_sensitive_noise() {
        // 1. Verify openat program with bounded BPF_MAP_TYPE_HASH PID allowlist map passes static verifier.
        let pid_filtered_prog = build_core_ringbuf_program_with_pid_filter(
            EbpfHookKind::SysEnterOpenat,
            3,
            Some(4),
            &TracepointFieldOffsets::default_for(EbpfHookKind::SysEnterOpenat),
        );
        EbpfBytecodeVerifier::verify_instructions(&pid_filtered_prog)
            .expect("PID-filtered openat program must pass static verifier");
        let lookup_calls = pid_filtered_prog
            .iter()
            .filter(|i| i.code == BPF_CALL && i.imm == BPF_FUNC_MAP_LOOKUP_ELEM)
            .count();
        assert_eq!(
            lookup_calls, 2,
            "openat PID filter must check sentinel key 0 and current TGID in BPF_MAP_TYPE_HASH"
        );

        // 2. Verify `consume_ringbuf_bytes_filtered` discards benign FileOpen noise BEFORE hitting `max_events`.
        let ring_size = 8192usize;
        let mut ring = vec![0u8; ring_size * 2];
        let mut prod_pos = 0usize;
        let mut cons_pos = 0usize;

        let mut comm = [0u8; EBPF_RINGBUF_COMM_LEN];
        comm[..5].copy_from_slice(b"cargo");

        // Enqueue 30 benign FileOpen records (exceeding `max_events = 2`).
        for i in 0..30u32 {
            let mut detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
            let path = format!("/usr/lib/libfoo_{i}.so");
            detail[..path.len()].copy_from_slice(path.as_bytes());
            let rec = EbpfRingbufRecord {
                timestamp_ns: u64::from(i + 1) * 1_000_000,
                pid: 7000,
                kind: EBPF_RINGBUF_KIND_FILE_OPEN,
                comm,
                detail,
            };
            write_ringbuf_frame(&mut ring, ring_size, &mut prod_pos, 0, &rec.to_bytes());
        }

        // Enqueue 1 sensitive FileOpen record behind the noise.
        let mut ssh_detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
        let ssh_path = b"/home/alice/.ssh/id_ed25519";
        ssh_detail[..ssh_path.len()].copy_from_slice(ssh_path);
        let ssh_rec = EbpfRingbufRecord {
            timestamp_ns: 40_000_000,
            pid: 7000,
            kind: EBPF_RINGBUF_KIND_FILE_OPEN,
            comm,
            detail: ssh_detail,
        };
        write_ringbuf_frame(&mut ring, ring_size, &mut prod_pos, 0, &ssh_rec.to_bytes());

        // Enqueue 1 ProcessExec record behind that.
        let mut exec_detail = [0u8; EBPF_RINGBUF_DETAIL_LEN];
        exec_detail[0..4].copy_from_slice(&6999u32.to_le_bytes());
        exec_detail[4..13].copy_from_slice(b"/bin/curl");
        let exec_rec = EbpfRingbufRecord {
            timestamp_ns: 41_000_000,
            pid: 7000,
            kind: EBPF_RINGBUF_KIND_EXEC,
            comm,
            detail: exec_detail,
        };
        write_ringbuf_frame(&mut ring, ring_size, &mut prod_pos, 0, &exec_rec.to_bytes());

        let filter = EbpfEventFilter {
            pids: vec![7000],
            kinds: vec![],
        };
        let drained = consume_ringbuf_bytes_filtered(
            &ring,
            ring_size,
            &mut cons_pos,
            prod_pos,
            0,
            &filter,
            2,
        );
        assert_eq!(
            drained.len(),
            2,
            "benign FileOpen noise must be filtered before batch cap so sensitive open + exec survive"
        );
        assert_eq!(drained[0].kind, EbpfEventKind::FileOpen);
        assert_eq!(drained[0].detail, "/home/alice/.ssh/id_ed25519");
        assert_eq!(drained[1].kind, EbpfEventKind::ProcessExec);
        assert_eq!(cons_pos, prod_pos);
    }

    #[test]
    fn resolve_ebpf_poll_mode_falls_back_when_active_session_unavailable() {
        let (mode_none, events_none) = resolve_ebpf_poll_mode(EbpfProbeMode::CoreEbpfActive, None);
        assert!(
            matches!(mode_none, EbpfProbeMode::UserSpaceFallback { .. }),
            "None polled result must degrade mode to UserSpaceFallback"
        );
        assert!(events_none.is_none());

        let (mode_ok, events_ok) =
            resolve_ebpf_poll_mode(EbpfProbeMode::CoreEbpfActive, Some(Vec::new()));
        assert_eq!(mode_ok, EbpfProbeMode::CoreEbpfActive);
        assert_eq!(events_ok, Some(Vec::new()));

        let fallback = EbpfProbeMode::UserSpaceFallback {
            reason: "unprivileged".to_string(),
        };
        let (mode_fb, events_fb) = resolve_ebpf_poll_mode(fallback.clone(), Some(Vec::new()));
        assert_eq!(mode_fb, fallback);
        assert!(events_fb.is_none());
    }

    #[test]
    fn pid_filter_transition_deletes_sentinel_first_and_preserves_state_on_error() {
        let ops = std::cell::RefCell::new(Vec::new());
        apply_pid_filter_transition(
            Some(&[100, 200]),
            None,
            |key| {
                ops.borrow_mut().push(("del", key));
                Ok(())
            },
            |key, _val| {
                ops.borrow_mut().push(("upd", key));
                Ok(())
            },
        )
        .expect("widening to wildcard must succeed");
        assert_eq!(
            ops.into_inner(),
            vec![
                ("del", BPF_PID_FILTER_SENTINEL_KEY),
                ("del", 100),
                ("del", 200),
            ],
            "sentinel must be deleted before old PIDs when widening to wildcard"
        );

        let mut ops_err = Vec::new();
        let err = apply_pid_filter_transition(
            Some(&[100]),
            None,
            |key| {
                ops_err.push(("del", key));
                if key == BPF_PID_FILTER_SENTINEL_KEY {
                    Err("sentinel delete failed".to_string())
                } else {
                    Ok(())
                }
            },
            |_k, _v| Ok(()),
        );
        assert!(err.is_err());
        assert_eq!(
            ops_err,
            vec![("del", BPF_PID_FILTER_SENTINEL_KEY)],
            "must not delete old PIDs if sentinel delete fails"
        );

        let ops_narrow = std::cell::RefCell::new(Vec::new());
        let narrow_err = apply_pid_filter_transition(
            Some(&[100]),
            Some(&[200, 300]),
            |key| {
                ops_narrow.borrow_mut().push(("del", key));
                Ok(())
            },
            |key, _val| {
                ops_narrow.borrow_mut().push(("upd", key));
                if key == BPF_PID_FILTER_SENTINEL_KEY {
                    Err("sentinel update failed".to_string())
                } else {
                    Ok(())
                }
            },
        );
        assert!(narrow_err.is_err());
        assert_eq!(
            ops_narrow.into_inner(),
            vec![
                ("upd", 200),
                ("upd", 300),
                ("del", 100),
                ("upd", BPF_PID_FILTER_SENTINEL_KEY),
            ]
        );
    }

    #[test]
    fn cached_probe_refuses_to_downgrade_active_session_to_fallback() {
        let fallback = EbpfProbeMode::UserSpaceFallback {
            reason: "transient".to_string(),
        };
        assert!(!should_replace_cached_probe(
            Some(&EbpfProbeMode::CoreEbpfActive),
            &fallback
        ));
        assert!(should_replace_cached_probe(
            Some(&fallback),
            &EbpfProbeMode::CoreEbpfActive
        ));
        assert!(should_replace_cached_probe(None, &fallback));
        assert!(should_replace_cached_probe(
            Some(&EbpfProbeMode::CoreEbpfActive),
            &EbpfProbeMode::CoreEbpfActive
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_poll_revents_is_fatal_detects_error_hup_and_nval() {
        assert!(!linux_bpf::poll_revents_is_fatal(0));
        assert!(!linux_bpf::poll_revents_is_fatal(libc::POLLIN));
        assert!(linux_bpf::poll_revents_is_fatal(libc::POLLERR));
        assert!(linux_bpf::poll_revents_is_fatal(libc::POLLHUP));
        assert!(linux_bpf::poll_revents_is_fatal(libc::POLLNVAL));
        assert!(linux_bpf::poll_revents_is_fatal(
            libc::POLLIN | libc::POLLERR
        ));
    }
}
