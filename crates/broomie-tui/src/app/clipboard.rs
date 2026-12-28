#[cfg(unix)]
use std::io::IsTerminal as _;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt as _;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use crate::error::TuiError;

const CLIPBOARD_TOOL_TIMEOUT: Duration = Duration::from_secs(2);
const CLIPBOARD_CHANNEL_CAPACITY: usize = 32;
#[cfg(any(unix, test))]
const MAX_OSC52_RAW_BYTES: usize = 74_994;

/// Abstraction for writing text to a clipboard backend, enabling deterministic
/// mocked testing without touching the host OS clipboard.
pub trait ClipboardWriter: Send + Sync {
    fn write_text(&self, text: &str) -> Result<(), TuiError>;
}

impl<F> ClipboardWriter for F
where
    F: Fn(&str) -> Result<(), TuiError> + Send + Sync,
{
    fn write_text(&self, text: &str) -> Result<(), TuiError> {
        self(text)
    }
}

/// Default OS clipboard writer using native platform helpers and `arboard`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClipboard;

impl ClipboardWriter for SystemClipboard {
    fn write_text(&self, text: &str) -> Result<(), TuiError> {
        copy_to_clipboard(text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipboardPlatform {
    MacOs,
    Linux,
    Windows,
    OtherUnix,
}

impl ClipboardPlatform {
    fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::OtherUnix
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipboardTool {
    Pbcopy,
    WlCopy,
    Xclip,
    Xsel,
    PowerShell,
    Clip,
}

impl ClipboardTool {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pbcopy => "pbcopy",
            Self::WlCopy => "wl-copy",
            Self::Xclip => "xclip",
            Self::Xsel => "xsel",
            Self::PowerShell => "powershell",
            Self::Clip => "clip",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ClipboardEnv {
    pub wayland_display: Option<String>,
    pub display: Option<String>,
    pub has_utf8_locale: bool,
}

impl ClipboardEnv {
    pub(crate) fn from_process() -> Self {
        let env_wayland = std::env::var("WAYLAND_DISPLAY")
            .ok()
            .filter(|v| !v.is_empty());
        let wayland_display = env_wayland.or_else(resolve_cached_wayland_socket);
        let display = std::env::var("DISPLAY").ok().filter(|v| !v.is_empty());
        let has_utf8_locale = ["LC_ALL", "LC_CTYPE", "LANG"].iter().any(|k| {
            std::env::var(k).ok().is_some_and(|v| {
                v.to_ascii_uppercase().contains("UTF-8") || v.to_ascii_uppercase().contains("UTF8")
            })
        });
        Self {
            wayland_display,
            display,
            has_utf8_locale,
        }
    }

    pub(crate) fn has_wayland(&self) -> bool {
        self.wayland_display
            .as_deref()
            .is_some_and(|v| !v.is_empty())
    }

    pub(crate) fn has_x11(&self) -> bool {
        self.display.as_deref().is_some_and(|v| !v.is_empty())
    }

    pub(crate) fn has_display(&self) -> bool {
        self.has_wayland() || self.has_x11()
    }
}

type CachedWaylandSocket = Option<(PathBuf, Option<String>)>;

fn resolve_cached_wayland_socket() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())?;
    static CACHED_WAYLAND_SOCKET: OnceLock<Mutex<CachedWaylandSocket>> = OnceLock::new();
    let cache = CACHED_WAYLAND_SOCKET.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((cached_dir, cached_sock)) = guard.as_ref()
        && cached_dir == &dir
    {
        let name = cached_sock.as_deref()?;
        if std::fs::symlink_metadata(dir.join(name)).is_ok() {
            return Some(name.to_string());
        }
    }
    let resolved = probe_wayland_socket_in_dir(&dir);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((dir, resolved.clone()));
    }
    resolved
}

/// Probes `dir` (typically `$XDG_RUNTIME_DIR`) for a single live Wayland socket (`wayland-*`),
/// ignoring `.lock` files and returning `None` when 0 or >1 live sockets exist.
pub(crate) fn probe_wayland_socket_in_dir(dir: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        let entries = std::fs::read_dir(dir).ok()?;
        let mut live_sockets = Vec::new();
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            if !name.starts_with("wayland-") || name.ends_with(".lock") {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_socket() {
                continue;
            }
            if UnixStream::connect(entry.path()).is_ok() {
                live_sockets.push(name.to_string());
                if live_sockets.len() > 1 {
                    return None;
                }
            }
        }
        if live_sockets.len() == 1 {
            live_sockets.into_iter().next()
        } else {
            None
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

pub(crate) fn clipboard_tool_candidates(
    platform: ClipboardPlatform,
    env: &ClipboardEnv,
) -> Vec<ClipboardTool> {
    match platform {
        ClipboardPlatform::MacOs => vec![ClipboardTool::Pbcopy],
        ClipboardPlatform::Linux => {
            let mut tools = Vec::new();
            if env.has_wayland() {
                tools.push(ClipboardTool::WlCopy);
            }
            if env.has_x11() {
                tools.push(ClipboardTool::Xclip);
                tools.push(ClipboardTool::Xsel);
            }
            tools
        }
        ClipboardPlatform::Windows => vec![ClipboardTool::PowerShell, ClipboardTool::Clip],
        ClipboardPlatform::OtherUnix => {
            if env.has_display() {
                vec![ClipboardTool::Xclip, ClipboardTool::Xsel]
            } else {
                Vec::new()
            }
        }
    }
}

fn check_display_available(
    platform: ClipboardPlatform,
    env: &ClipboardEnv,
) -> Result<(), TuiError> {
    if matches!(
        platform,
        ClipboardPlatform::Linux | ClipboardPlatform::OtherUnix
    ) && !env.has_display()
    {
        return Err(TuiError::Clipboard(
            "headless session (DISPLAY and WAYLAND_DISPLAY unset)".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn build_clipboard_tool_command(tool: ClipboardTool, env: &ClipboardEnv) -> Command {
    let mut cmd = match tool {
        ClipboardTool::Pbcopy => {
            let mut c = Command::new("pbcopy");
            if !env.has_utf8_locale {
                c.env("LC_CTYPE", "UTF-8");
            }
            c
        }
        ClipboardTool::WlCopy => {
            let mut c = Command::new("wl-copy");
            c.args(["--type", "text/plain;charset=utf-8"]);
            if let Some(wayland) = env.wayland_display.as_deref().filter(|v| !v.is_empty()) {
                c.env("WAYLAND_DISPLAY", wayland);
            }
            c
        }
        ClipboardTool::Xclip => {
            let mut c = Command::new("xclip");
            c.args(["-selection", "clipboard"]);
            c
        }
        ClipboardTool::Xsel => {
            let mut c = Command::new("xsel");
            c.args(["--clipboard", "--input"]);
            c
        }
        ClipboardTool::PowerShell => {
            let mut c = Command::new("powershell.exe");
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; Set-Clipboard -Value ([Console]::In.ReadToEnd())",
            ]);
            c
        }
        ClipboardTool::Clip => Command::new("clip.exe"),
    };

    // Null out stdout/stderr so backgrounded X11/Wayland clipboard daemons (`wl-copy`, `xclip`)
    // never keep pipe descriptors open across process exit.
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd
}

fn run_clipboard_tool_process(
    tool: ClipboardTool,
    text: &str,
    env: &ClipboardEnv,
) -> Result<(), TuiError> {
    let cmd = build_clipboard_tool_command(tool, env);
    run_command_with_stdin_timeout(cmd, tool.name(), text, CLIPBOARD_TOOL_TIMEOUT)
}

pub(crate) fn run_command_with_stdin_timeout(
    mut cmd: Command,
    tool_name: &str,
    text: &str,
    timeout: Duration,
) -> Result<(), TuiError> {
    let mut child = cmd
        .spawn()
        .map_err(|e| TuiError::Clipboard(format!("{tool_name} unavailable: {e}")))?;

    let (write_rx, mut writer_handle) = if let Some(mut stdin) = child.stdin.take() {
        let payload = text.as_bytes().to_vec();
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(), std::io::Error>>(1);
        let handle = std::thread::Builder::new()
            .name("broomie-tui-clipboard-stdin".to_string())
            .spawn(move || {
                let res = stdin.write_all(&payload).and_then(|()| stdin.flush());
                drop(stdin);
                drop(tx.send(res));
            })
            .map_err(|e| {
                drop(child.kill());
                drop(child.wait());
                TuiError::Clipboard(format!("{tool_name} stdin thread failed: {e}"))
            })?;
        (Some(rx), Some(handle))
    } else {
        (None, None)
    };

    let deadline = Instant::now() + timeout;
    let mut write_finished = write_rx.is_none();
    loop {
        if !write_finished && let Some(rx) = &write_rx {
            match rx.try_recv() {
                Ok(Ok(())) => {
                    write_finished = true;
                    if let Some(handle) = writer_handle.take() {
                        drop(handle.join());
                    }
                }
                Ok(Err(err)) => {
                    drop(child.kill());
                    drop(child.wait());
                    if let Some(handle) = writer_handle.take() {
                        drop(handle.join());
                    }
                    return Err(TuiError::Clipboard(format!(
                        "{tool_name} stdin write failed: {err}"
                    )));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    drop(child.kill());
                    drop(child.wait());
                    if let Some(handle) = writer_handle.take() {
                        drop(handle.join());
                    }
                    return Err(TuiError::Clipboard(format!(
                        "{tool_name} stdin writer terminated unexpectedly"
                    )));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                if let Some(handle) = writer_handle.take() {
                    drop(handle.join());
                }
                if status.success() {
                    return Ok(());
                }
                return Err(TuiError::Clipboard(format!(
                    "{tool_name} exited with status {status}"
                )));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    let timeout_label = if timeout.subsec_nanos() == 0 {
                        format!("{}s", timeout.as_secs())
                    } else {
                        format!("{}ms", timeout.as_millis())
                    };
                    return Err(TuiError::Clipboard(format!(
                        "{tool_name} timed out after {timeout_label}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => {
                drop(child.kill());
                drop(child.wait());
                return Err(TuiError::Clipboard(format!(
                    "{tool_name} wait failed: {err}"
                )));
            }
        }
    }
}

#[cfg(any(unix, test))]
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(any(unix, test))]
pub(crate) fn format_osc52_sequence(text: &str) -> Result<String, TuiError> {
    if text.len() > MAX_OSC52_RAW_BYTES {
        return Err(TuiError::Clipboard(format!(
            "payload too large for OSC 52 ({} > {} bytes)",
            text.len(),
            MAX_OSC52_RAW_BYTES
        )));
    }
    Ok(format!("\x1b]52;c;{}\x07", base64_encode(text.as_bytes())))
}

fn write_osc52_to_tty(text: &str) -> Result<(), TuiError> {
    #[cfg(unix)]
    {
        let seq = format_osc52_sequence(text)?;
        let mut tty = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/tty")
            .map_err(|e| TuiError::Clipboard(format!("osc52 /dev/tty unavailable: {e}")))?;
        if !tty.is_terminal() {
            return Err(TuiError::Clipboard(
                "osc52 /dev/tty is not a terminal".to_string(),
            ));
        }
        tty.write_all(seq.as_bytes())
            .and_then(|()| tty.flush())
            .map_err(|e| TuiError::Clipboard(format!("osc52 write failed: {e}")))
    }
    #[cfg(not(unix))]
    {
        let _ = text;
        Err(TuiError::Clipboard(
            "osc52 fallback unavailable on this OS".to_string(),
        ))
    }
}

#[cfg(test)]
pub(crate) fn copy_with_runners<FTool, FArboard>(
    platform: ClipboardPlatform,
    env: &ClipboardEnv,
    text: &str,
    run_tool: FTool,
    run_arboard: FArboard,
) -> Result<(), TuiError>
where
    FTool: FnMut(ClipboardTool, &str) -> Result<(), TuiError>,
    FArboard: FnMut(&str) -> Result<(), TuiError>,
{
    copy_with_runners_and_osc52(platform, env, text, run_tool, run_arboard, |_| {
        Err(TuiError::Clipboard("osc52 disabled".to_string()))
    })
}

pub(crate) fn copy_with_runners_and_osc52<FTool, FArboard, FOsc52>(
    platform: ClipboardPlatform,
    env: &ClipboardEnv,
    text: &str,
    mut run_tool: FTool,
    mut run_arboard: FArboard,
    mut run_osc52: FOsc52,
) -> Result<(), TuiError>
where
    FTool: FnMut(ClipboardTool, &str) -> Result<(), TuiError>,
    FArboard: FnMut(&str) -> Result<(), TuiError>,
    FOsc52: FnMut(&str) -> Result<(), TuiError>,
{
    let mut errors = Vec::new();
    if let Err(err) = check_display_available(platform, env) {
        errors.push(err.to_string());
        if run_osc52(text).is_ok() {
            return Ok(());
        }
        return Err(TuiError::Clipboard(errors.join("; ")));
    }

    let tools = clipboard_tool_candidates(platform, env);

    if platform == ClipboardPlatform::Windows {
        match run_arboard(text) {
            Ok(()) => return Ok(()),
            Err(err) => errors.push(err.to_string()),
        }
        for tool in tools {
            match run_tool(tool, text) {
                Ok(()) => return Ok(()),
                Err(err) => errors.push(err.to_string()),
            }
        }
    } else {
        for tool in tools {
            match run_tool(tool, text) {
                Ok(()) => return Ok(()),
                Err(err) => errors.push(err.to_string()),
            }
        }
        match run_arboard(text) {
            Ok(()) => return Ok(()),
            Err(err) => errors.push(err.to_string()),
        }
    }

    if matches!(
        platform,
        ClipboardPlatform::Linux | ClipboardPlatform::OtherUnix | ClipboardPlatform::MacOs
    ) {
        match run_osc52(text) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if !err.to_string().contains("osc52 disabled") {
                    errors.push(err.to_string());
                }
            }
        }
    }

    let detail = if errors.is_empty() {
        "no clipboard backend available".to_string()
    } else {
        errors.join("; ")
    };
    Err(TuiError::Clipboard(detail))
}

/// Attempts to copy `text` into the OS clipboard across macOS (`pbcopy`/NSPasteboard),
/// Linux (`wl-copy`/`xclip`/`xsel`/`arboard`), and Windows (`arboard`/PowerShell/`clip`),
/// falling back safely to TTY-only OSC 52 (`/dev/tty`) when native tools fail or headless.
pub fn copy_to_clipboard(text: &str) -> Result<(), TuiError> {
    let platform = ClipboardPlatform::current();
    let env = ClipboardEnv::from_process();
    copy_with_runners_and_osc52(
        platform,
        &env,
        text,
        |tool, payload| run_clipboard_tool_process(tool, payload, &env),
        |payload| {
            let mut clipboard = arboard::Clipboard::new()
                .map_err(|e| TuiError::Clipboard(format!("arboard init failed: {e}")))?;
            clipboard
                .set_text(payload.to_string())
                .map_err(|e| TuiError::Clipboard(format!("arboard set_text failed: {e}")))
        },
        write_osc52_to_tty,
    )
}

/// Copies `text` using an explicit [`ClipboardWriter`] (useful for tests or custom backends).
pub fn copy_to_clipboard_with(text: &str, writer: &dyn ClipboardWriter) -> Result<(), TuiError> {
    writer.write_text(text)
}

pub(crate) struct ClipboardResult {
    pub cmd: String,
    pub result: Result<(), TuiError>,
}

/// Persistent off-UI-thread clipboard worker keeping any fallback `arboard::Clipboard` instance
/// alive for the lifetime of the TUI so X11/Wayland clipboard ownership persists without blocking `select!`.
pub(crate) struct PersistentClipboard {
    tx: mpsc::Sender<String>,
}

impl PersistentClipboard {
    pub(crate) fn spawn(res_tx: mpsc::Sender<ClipboardResult>) -> Result<Self, TuiError> {
        let (tx, mut rx) = mpsc::channel::<String>(CLIPBOARD_CHANNEL_CAPACITY);
        std::thread::Builder::new()
            .name("broomie-tui-clipboard".to_string())
            .spawn(move || {
                let mut cached_clipboard: Option<arboard::Clipboard> = None;
                let platform = ClipboardPlatform::current();
                while let Some(cmd) = rx.blocking_recv() {
                    let env = ClipboardEnv::from_process();
                    let result = copy_with_runners_and_osc52(
                        platform,
                        &env,
                        &cmd,
                        |tool, payload| run_clipboard_tool_process(tool, payload, &env),
                        |payload| {
                            if cached_clipboard.is_none() {
                                cached_clipboard =
                                    Some(arboard::Clipboard::new().map_err(|e| {
                                        TuiError::Clipboard(format!("arboard init failed: {e}"))
                                    })?);
                            }
                            if let Some(cb) = cached_clipboard.as_mut()
                                && let Err(err) = cb.set_text(payload.to_string())
                            {
                                cached_clipboard = None;
                                return Err(TuiError::Clipboard(format!(
                                    "arboard set_text failed: {err}"
                                )));
                            }
                            Ok(())
                        },
                        write_osc52_to_tty,
                    );
                    if res_tx
                        .blocking_send(ClipboardResult { cmd, result })
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self { tx })
    }

    #[cfg(test)]
    pub(crate) fn spawn_with_writer(
        res_tx: mpsc::Sender<ClipboardResult>,
        writer: Arc<dyn ClipboardWriter>,
    ) -> Result<Self, TuiError> {
        let (tx, mut rx) = mpsc::channel::<String>(CLIPBOARD_CHANNEL_CAPACITY);
        std::thread::Builder::new()
            .name("broomie-tui-clipboard-mock".to_string())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    let result = writer.write_text(&cmd);
                    if res_tx
                        .blocking_send(ClipboardResult { cmd, result })
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self { tx })
    }

    pub(crate) fn copy_async(&self, text: String) {
        match self.tx.try_send(text) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::debug!("clipboard worker queue full; dropping copy request");
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::debug!("clipboard worker channel closed");
            }
        }
    }
}

/// Ensures `Arc<dyn ClipboardWriter>` itself implements `ClipboardWriter` ergonomically.
impl ClipboardWriter for Arc<dyn ClipboardWriter> {
    fn write_text(&self, text: &str) -> Result<(), TuiError> {
        (**self).write_text(text)
    }
}
