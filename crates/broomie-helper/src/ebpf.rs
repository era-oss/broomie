//! Interim probe-only Linux CO-RE eBPF capability checker and `/proc` user-space fallback.
//!
//! ## Current Scope (Interim Probe-Only + `/proc` Fallback)
//!
//! `broomie-helper` currently implements:
//! - Pure-Rust kernel version (`>= 5.8`), `/sys/kernel/btf/vmlinux` BTF header, and `CapEff`
//!   (`CAP_BPF` + `CAP_PERFMON` or legacy `CAP_SYS_ADMIN`) eligibility checks.
//! - Static bytecode verification ([`EbpfBytecodeVerifier`]) and probe-only `bpf(BPF_PROG_LOAD)`
//!   verification of minimal no-op (`r0 = 0; exit`) `BPF_PROG_TYPE_TRACEPOINT` programs via
//!   [`try_load_core_ebpf_hooks`], closing the returned file descriptors immediately.
//! - Bounded `/proc` + `ProcessInspector` user-space event collection for `ProcessExec`,
//!   `FileOpen`, and `SocketConnect` in [`stream_ebpf_events`].
//!
//! Persistent kernel tracepoint attachment and eBPF ringbuf event streaming are **not** active
//! yet (planned for Milestone 3). Accordingly, [`probe_ebpf_support`] and [`stream_ebpf_events`]
//! always report [`EbpfProbeMode::UserSpaceFallback`] honestly on live hosts rather than claiming
//! live kernel ringbuf streaming.

use std::collections::{HashMap, HashSet};
use std::path::Path;
#[cfg(target_os = "linux")]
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

/// `BPF_ALU64 | BPF_MOV | BPF_K` (`r0 = imm`).
pub const BPF_MOV64_IMM: u8 = 0xb7;
/// `BPF_JMP | BPF_EXIT`.
pub const BPF_EXIT: u8 = 0x95;
/// `BPF_JMP | BPF_CALL`.
pub const BPF_CALL: u8 = 0x85;
/// `BPF_JMP | BPF_JA` (unconditional jump).
pub const BPF_JA: u8 = 0x05;
/// `BPF_LD | BPF_DW | BPF_IMM` (64-bit wide immediate load occupying 2 instruction slots).
pub const BPF_LD_IMM64: u8 = 0x18;

/// Maximum instructions permitted in a minimal helper CO-RE probe program.
pub const MAX_VERIFIED_BPF_INSNS: usize = 4096;

/// Tracepoint hooks targeted by `broomie-helper` (probe-only `BPF_PROG_LOAD` verification
/// today; persistent CO-RE tracepoint/ringbuf attachment lands in Milestone 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfHookKind {
    SchedProcessExec,
    SysEnterOpenat,
    InetSockSetState,
}

impl EbpfHookKind {
    /// Kernel tracepoint category/name string.
    pub const fn tracepoint_name(self) -> &'static str {
        match self {
            Self::SchedProcessExec => "sched:sched_process_exec",
            Self::SysEnterOpenat => "syscalls:sys_enter_openat",
            Self::InetSockSetState => "sock:inet_sock_set_state",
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

/// Descriptor for one minimal probe-only CO-RE eBPF stub (`r0 = 0; exit`) used to test
/// `bpf(BPF_PROG_LOAD)` readiness without attaching persistent kernel tracepoints.
#[derive(Debug, Clone)]
pub struct CoreEbpfHookDescriptor {
    pub hook: EbpfHookKind,
    pub tracepoint: &'static str,
    pub btf_target_type: &'static str,
    pub insns: Vec<BpfInsn>,
}

/// Returns the canonical minimal no-op (`r0 = 0; exit`) probe descriptors for all targeted
/// tracepoint hooks. These stubs verify `BPF_PROG_LOAD` capability only; live event streaming
/// currently runs via `/proc` user-space fallback until Milestone 3 attaches real CO-RE ringbufs.
pub fn default_core_hook_descriptors() -> Vec<CoreEbpfHookDescriptor> {
    vec![
        CoreEbpfHookDescriptor {
            hook: EbpfHookKind::SchedProcessExec,
            tracepoint: EbpfHookKind::SchedProcessExec.tracepoint_name(),
            btf_target_type: "trace_event_raw_sched_process_exec",
            insns: vec![BpfInsn::mov64_imm(0, 0), BpfInsn::exit()],
        },
        CoreEbpfHookDescriptor {
            hook: EbpfHookKind::SysEnterOpenat,
            tracepoint: EbpfHookKind::SysEnterOpenat.tracepoint_name(),
            btf_target_type: "trace_event_raw_sys_enter",
            insns: vec![BpfInsn::mov64_imm(0, 0), BpfInsn::exit()],
        },
        CoreEbpfHookDescriptor {
            hook: EbpfHookKind::InetSockSetState,
            tracepoint: EbpfHookKind::InetSockSetState.tracepoint_name(),
            btf_target_type: "trace_event_raw_inet_sock_set_state",
            insns: vec![BpfInsn::mov64_imm(0, 0), BpfInsn::exit()],
        },
    ]
}

/// Pure-Rust static eBPF bytecode & BTF header verifier run prior to `bpf(BPF_PROG_LOAD)`.
pub struct EbpfBytecodeVerifier;

impl EbpfBytecodeVerifier {
    /// Validates a slice of [`BpfInsn`] instructions for structural safety:
    /// non-empty, bounded length, valid registers `R0..=R10`, read-only `R10` frame pointer,
    /// valid wide `LD_IMM64` pairs, in-bounds jump targets, and `BPF_EXIT` termination.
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
                } else if insn.code != BPF_CALL {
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

/// Capability and environment probe summary for CO-RE eBPF support.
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
///
/// Note: This helper evaluates prerequisite eligibility only (kernel >= 5.8, BTF, and capabilities).
/// Live host probes go through [`probe_ebpf_support`], which currently downgrades eligible hosts to
/// [`EbpfProbeMode::UserSpaceFallback`] because `broomie-helper` runs in interim probe-only + `/proc`
/// fallback mode until Milestone 3 attaches real CO-RE ringbuf collectors.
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

/// Probes the local host for CO-RE eBPF readiness (never panics, cleanly degrades to fallback).
///
/// **Interim probe-only + `/proc` fallback mode:** `broomie-helper` does not yet attach persistent
/// kernel tracepoints or a CO-RE ringbuf collector (planned for Milestone 3). Even on hosts with
/// `CAP_BPF + CAP_PERFMON` where probe-only `BPF_PROG_LOAD` succeeds, this function reports
/// [`EbpfProbeMode::UserSpaceFallback`] honestly, and [`stream_ebpf_events`] collects all
/// requested event kinds (`ProcessExec`, `FileOpen`, `SocketConnect`) via `/proc` user-space
/// inspection.
pub fn probe_ebpf_support() -> EbpfCapabilityReport {
    #[cfg(target_os = "linux")]
    {
        static CACHED_PROBE: OnceLock<EbpfCapabilityReport> = OnceLock::new();
        CACHED_PROBE
            .get_or_init(|| {
                let release = linux_kernel_release();
                let btf_present = Path::new(KERNEL_BTF_PATH).is_file();
                let cap_eff = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|s| parse_cap_eff_from_proc_status(&s));
                let mut report =
                    evaluate_ebpf_probe("linux", release.as_deref(), btf_present, cap_eff);
                if matches!(report.mode, EbpfProbeMode::CoreEbpfActive) {
                    match try_load_core_ebpf_hooks() {
                        Ok(()) => {
                            report.mode = EbpfProbeMode::UserSpaceFallback {
                                reason: "probe-only BPF_PROG_LOAD verified minimal no-op hooks (CO-RE ringbuf collector not attached yet); streaming ProcessExec/FileOpen/SocketConnect via /proc UserSpaceFallback".to_string(),
                            };
                        }
                        Err(reason) => {
                            report.mode = EbpfProbeMode::UserSpaceFallback {
                                reason: format!("{reason}; using /proc UserSpaceFallback"),
                            };
                        }
                    }
                }
                report
            })
            .clone()
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = Path::new(KERNEL_BTF_PATH);
        evaluate_ebpf_probe(std::env::consts::OS, None, false, None)
    }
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

/// Probe-only verification: loads minimal no-op (`r0 = 0; exit`) `BPF_PROG_TYPE_TRACEPOINT`
/// stubs via `bpf(BPF_PROG_LOAD)` and immediately closes their file descriptors without attaching
/// persistent tracepoints or ringbufs.
///
/// Returns `Err(reason)` if verification or `bpf(2)` syscall fails, allowing clean `/proc` fallback.
#[cfg(target_os = "linux")]
pub fn try_load_core_ebpf_hooks() -> Result<(), String> {
    for desc in default_core_hook_descriptors() {
        EbpfBytecodeVerifier::verify_instructions(&desc.insns)?;
        let fd = bpf_prog_load_tracepoint(desc.hook.prog_name(), &desc.insns)?;
        // SAFETY: `fd` is an open file descriptor returned by `bpf(BPF_PROG_LOAD)`.
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

/// Pure-Rust `bpf(BPF_PROG_LOAD)` syscall wrapper for `BPF_PROG_TYPE_TRACEPOINT`.
#[cfg(target_os = "linux")]
pub fn bpf_prog_load_tracepoint(prog_name: &str, insns: &[BpfInsn]) -> Result<i32, String> {
    EbpfBytecodeVerifier::verify_instructions(insns)?;

    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;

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

/// Collects bounded runtime events via `/proc` + `ProcessInspector` user-space fallback
/// (reporting [`EbpfProbeMode::UserSpaceFallback`] honestly in interim probe-only mode until
/// Milestone 3 attaches CO-RE ringbuf collectors), respecting `timeout_ms` and `filter.kinds`.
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
    let events = collect_userspace_runtime_events(filter, max_events, deadline);
    Ok((mode, events))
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

    let backend = SysProcessBackend::new();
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
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let state = cols[3];
        // Active TCP states: 01=ESTABLISHED, 02=SYN_SENT, 03=SYN_RECV, 0A=LISTEN
        if !matches!(state, "01" | "02" | "03" | "0A") {
            continue;
        }
        let Ok(inode) = cols[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let local = decode_proc_net_addr(cols[1], is_v6).unwrap_or_else(|| cols[1].to_string());
        let remote = decode_proc_net_addr(cols[2], is_v6).unwrap_or_else(|| cols[2].to_string());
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
        let ip = std::net::Ipv4Addr::from(raw.to_ne_bytes());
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
        let ip = std::net::Ipv6Addr::from(bytes);
        Some(format!("[{ip}]:{port}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help07_parses_proc_net_tcp_and_collects_file_open_and_socket_events() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 0200007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 98765 1 00000000\n   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000\n   2: 0100007F:0016 0200007F:0400 06 00000000:00000000 00:00000000 00000000     0        0 55555 1 00000000\n";
        let mut map = HashMap::new();
        parse_proc_net_tcp_sockets_into(sample, false, &mut map);
        assert!(map.contains_key(&98765));
        assert!(map.contains_key(&12345));
        assert!(!map.contains_key(&55555), "TIME_WAIT must be skipped");

        let report = probe_ebpf_support();
        assert!(
            matches!(report.mode, EbpfProbeMode::UserSpaceFallback { .. }),
            "must report UserSpaceFallback honestly when no ringbuf collector is attached"
        );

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
        assert!(matches!(mode, EbpfProbeMode::UserSpaceFallback { .. }));
        assert!(file_events.len() <= 32);
        #[cfg(target_os = "linux")]
        assert!(
            file_events
                .iter()
                .any(|e| e.kind == EbpfEventKind::FileOpen && e.pid == pid),
            "expected FileOpen events for self PID on Linux"
        );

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
        assert!(matches!(mode2, EbpfProbeMode::UserSpaceFallback { .. }));
        assert!(sock_events.len() <= 32);
        #[cfg(target_os = "linux")]
        assert!(
            sock_events
                .iter()
                .any(|e| e.kind == EbpfEventKind::SocketConnect
                    && e.pid == pid
                    && e.detail.contains(&format!(":{port}"))),
            "expected SocketConnect event for bound loopback port {port}: {sock_events:?}"
        );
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

        // Duplicate 8080 (already in FD event) and duplicate 9090 in listening_ports;
        // 80 must NOT be falsely suppressed by `:8080` substring!
        append_listening_port_events(
            42,
            "svc",
            &[8080, 9090, 9090, 80],
            20,
            10,
            &mut seen,
            &mut out,
        );
        // Same port 9090 on a different PID must still be emitted.
        append_listening_port_events(43, "other", &[9090], 20, 10, &mut seen, &mut out);

        assert_eq!(out.len(), 4);
        assert_eq!(out[1].detail, "listen 0.0.0.0:9090");
        assert_eq!(out[1].pid, 42);
        assert_eq!(out[2].detail, "listen 0.0.0.0:80");
        assert_eq!(out[2].pid, 42);
        assert_eq!(out[3].detail, "listen 0.0.0.0:9090");
        assert_eq!(out[3].pid, 43);
    }
}
