//! Cross-platform on-demand daemon engine, IPC protocol, transport hardening,
//! and background job management for Broomie.

pub mod client;
pub mod protocol;
pub mod server;
pub mod transport;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

pub use client::{
    DaemonClientConfig, DaemonCoreBackend, connect_existing, connect_or_fallback, connect_or_spawn,
};
pub use protocol::{
    BackgroundJobInfo, BackgroundJobState, ClientFrame, ClientKind, DAEMON_PROTOCOL_VERSION,
    DaemonStatusInfo, MAX_DAEMON_FRAME_BYTES, ServerFrame, daemon_protocol_schema,
};
pub use server::{DaemonServer, DaemonServerConfig};
pub use transport::{
    DaemonEndpoint, DaemonLock, ensure_secure_socket_dir, resolve_daemon_endpoint,
    spawn_detached_daemon,
};

/// Environment variable disabling daemon auto-connect/auto-spawn (`1` / `true`).
pub const BROOMIE_NO_DAEMON_ENV: &str = "BROOMIE_NO_DAEMON";
/// Environment variable overriding the daemon IPC socket or named pipe path.
pub const BROOMIE_DAEMON_SOCKET_ENV: &str = "BROOMIE_DAEMON_SOCKET";
/// Environment variable set on spawned daemon child processes to prevent recursive auto-spawn.
pub const BROOMIE_DAEMON_CHILD_ENV: &str = "BROOMIE_DAEMON_CHILD";
/// Default idle timeout (seconds) before an on-demand daemon exits.
pub const DEFAULT_DAEMON_IDLE_TIMEOUT_SECS: u64 = 300;

static STARTUP_EXE: OnceLock<PathBuf> = OnceLock::new();
static BUILD_ID: OnceLock<String> = OnceLock::new();

/// Captures and caches the current executable path once at startup.
///
/// Calling this early ensures daemon spawning continues to resolve the binary path even if
/// the executable on disk is replaced during an update (e.g. `/proc/self/exe (deleted)`).
pub fn init_startup_exe() -> PathBuf {
    startup_exe()
}

/// Returns the cached executable path captured via [`init_startup_exe`] (or `std::env::current_exe()`).
pub fn startup_exe() -> PathBuf {
    STARTUP_EXE
        .get_or_init(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie")))
        .clone()
}

/// Returns a stable identifier for the running binary build, cached once in a [`OnceLock`].
///
/// On Linux, reads the ELF `.note.gnu.build-id` note from `/proc/self/exe` when present,
/// falling back to hashing file metadata `(dev, ino, len, mtime_nanos)`. On macOS and Windows,
/// hashes the startup executable metadata `(len, mtime_nanos)` and path.
pub fn build_id() -> &'static str {
    BUILD_ID.get_or_init(compute_build_id).as_str()
}

fn compute_build_id() -> String {
    #[cfg(target_os = "linux")]
    if let Some(id) = read_linux_elf_build_id(Path::new("/proc/self/exe")) {
        return format!("elf:{id}");
    }

    let exe = startup_exe();
    compute_metadata_build_id(&exe)
}

fn compute_metadata_build_id(exe: &Path) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;

    let mix = |acc: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *acc ^= u64::from(b);
            *acc = acc.wrapping_mul(0x0100_0000_01b3);
        }
    };

    mix(&mut h1, exe.to_string_lossy().as_bytes());
    mix(&mut h2, env!("CARGO_PKG_VERSION").as_bytes());

    if let Ok(meta) = std::fs::metadata(exe) {
        mix(&mut h1, &meta.len().to_le_bytes());
        mix(&mut h2, &meta.len().to_le_bytes());
        if let Ok(modified) = meta.modified()
            && let Ok(dur) = modified.duration_since(UNIX_EPOCH)
        {
            mix(&mut h1, &dur.as_nanos().to_le_bytes());
            mix(&mut h2, &dur.as_nanos().to_le_bytes());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            mix(&mut h1, &meta.dev().to_le_bytes());
            mix(&mut h1, &meta.ino().to_le_bytes());
            mix(&mut h2, &meta.ino().to_le_bytes());
        }
    }

    format!("meta:{h1:016x}{h2:016x}")
}

#[cfg(target_os = "linux")]
fn read_linux_elf_build_id(path: &Path) -> Option<String> {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};

    let mut file = File::open(path).ok()?;
    let mut ident = [0u8; 64];
    file.read_exact(&mut ident).ok()?;
    if ident.get(..4)? != b"\x7fELF" {
        return None;
    }

    let class = *ident.get(4)?;
    let data = *ident.get(5)?;
    let le = match data {
        1 => true,
        2 => false,
        _ => return None,
    };

    let read_u16 = |b: &[u8]| -> Option<u16> {
        let arr: [u8; 2] = b.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        })
    };
    let read_u32 = |b: &[u8]| -> Option<u32> {
        let arr: [u8; 4] = b.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    };
    let read_u64 = |b: &[u8]| -> Option<u64> {
        let arr: [u8; 8] = b.try_into().ok()?;
        Some(if le {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        })
    };

    // PT_NOTE = 4, NT_GNU_BUILD_ID = 3
    const PT_NOTE: u32 = 4;
    const NT_GNU_BUILD_ID: u32 = 3;

    let (phoff, phentsize, phnum) = match class {
        2 => {
            // ELF64
            (
                read_u64(ident.get(32..40)?)?,
                usize::from(read_u16(ident.get(54..56)?)?),
                usize::from(read_u16(ident.get(56..58)?)?),
            )
        }
        1 => {
            // ELF32
            (
                u64::from(read_u32(ident.get(28..32)?)?),
                usize::from(read_u16(ident.get(42..44)?)?),
                usize::from(read_u16(ident.get(44..46)?)?),
            )
        }
        _ => return None,
    };

    if phentsize == 0 || phnum == 0 || phnum > 512 || phentsize > 256 {
        return None;
    }

    let ph_total = phentsize.checked_mul(phnum)?;
    let mut ph_buf = vec![0u8; ph_total];
    file.seek(SeekFrom::Start(phoff)).ok()?;
    file.read_exact(&mut ph_buf).ok()?;

    for idx in 0..phnum {
        let off = idx * phentsize;
        let entry = ph_buf.get(off..off + phentsize)?;
        let p_type = read_u32(entry.get(0..4)?)?;
        if p_type != PT_NOTE {
            continue;
        }
        let (note_off, note_size) = match class {
            2 => (
                read_u64(entry.get(8..16)?)?,
                usize::try_from(read_u64(entry.get(32..40)?)?).ok()?,
            ),
            1 => (
                u64::from(read_u32(entry.get(4..8)?)?),
                usize::try_from(read_u32(entry.get(16..20)?)?).ok()?,
            ),
            _ => continue,
        };
        if note_size == 0 || note_size > 64 * 1024 {
            continue;
        }
        let mut notes = vec![0u8; note_size];
        file.seek(SeekFrom::Start(note_off)).ok()?;
        file.read_exact(&mut notes).ok()?;

        let mut pos = 0usize;
        while pos + 12 <= notes.len() {
            let namesz = usize::try_from(read_u32(notes.get(pos..pos + 4)?)?).ok()?;
            let descsz = usize::try_from(read_u32(notes.get(pos + 4..pos + 8)?)?).ok()?;
            let ntype = read_u32(notes.get(pos + 8..pos + 12)?)?;
            pos += 12;

            let name_aligned = (namesz + 3) & !3;
            let desc_aligned = (descsz + 3) & !3;
            let name_end = pos.checked_add(name_aligned)?;
            let desc_end = name_end.checked_add(desc_aligned)?;
            if desc_end > notes.len() {
                break;
            }
            let name = notes.get(pos..pos + namesz)?;
            let desc = notes.get(name_end..name_end + descsz)?;
            if ntype == NT_GNU_BUILD_ID && name == b"GNU\0" && !desc.is_empty() {
                let mut hex = String::with_capacity(desc.len() * 2);
                for b in desc {
                    use std::fmt::Write as _;
                    write!(hex, "{b:02x}").ok()?;
                }
                return Some(hex);
            }
            pos = desc_end;
        }
    }

    None
}
