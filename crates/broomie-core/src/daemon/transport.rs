use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use broomie_platform::StandardPaths;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::daemon::{BROOMIE_DAEMON_CHILD_ENV, BROOMIE_DAEMON_SOCKET_ENV, GUI_DAEMON_CHILD_ARG};
use crate::error::BroomieError;

/// Maximum safe `sockaddr_un.sun_path` UTF-8 byte length across Linux (108) and macOS (104).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Resolved IPC socket/pipe and lockfile paths for a Broomie daemon instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonEndpoint {
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
}

/// Cross-platform async duplex IPC stream wrapping Unix domain sockets or Windows named pipes.
pub enum DaemonStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(target_os = "windows")]
    PipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    #[cfg(target_os = "windows")]
    PipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl AsyncRead for DaemonStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            DaemonStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeServer(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeClient(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DaemonStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            DaemonStream::Unix(s) => Pin::new(s).poll_write(cx, data),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeServer(s) => Pin::new(s).poll_write(cx, data),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeClient(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            DaemonStream::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeServer(s) => Pin::new(s).poll_flush(cx),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeClient(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            DaemonStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeServer(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(target_os = "windows")]
            DaemonStream::PipeClient(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Resolves the IPC socket/named-pipe and lockfile endpoint for the current user.
///
/// Honors `BROOMIE_DAEMON_SOCKET` when set and valid. On Unix, enforces `sun_path <= 100`
/// UTF-8 bytes and falls back to `/tmp/broomie-<uid>/daemon.sock` when runtime paths exceed it.
pub fn resolve_daemon_endpoint(paths: &StandardPaths) -> Result<DaemonEndpoint, BroomieError> {
    if let Some(override_val) = std::env::var_os(BROOMIE_DAEMON_SOCKET_ENV) {
        let raw = override_val.to_string_lossy().trim().to_string();
        if !raw.is_empty() {
            return endpoint_from_override(&raw, paths);
        }
    }

    #[cfg(unix)]
    {
        let uid = nix::unistd::geteuid().as_raw();
        let xdg_env = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        let socket_path = resolve_unix_socket_path_for(xdg_env.as_deref(), &paths.temp_dir, uid)?;
        let lock_path = socket_path.with_extension("lock");
        Ok(DaemonEndpoint {
            socket_path,
            lock_path,
        })
    }

    #[cfg(target_os = "windows")]
    {
        let id = windows_platform::current_user_pipe_suffix();
        let socket_path = PathBuf::from(format!(r"\\.\pipe\broomie-daemon-{id}"));
        let lock_path = paths.state_dir.join("daemon.lock");
        Ok(DaemonEndpoint {
            socket_path,
            lock_path,
        })
    }
}

fn endpoint_from_override(
    raw: &str,
    paths: &StandardPaths,
) -> Result<DaemonEndpoint, BroomieError> {
    #[cfg(unix)]
    {
        let _ = paths;
        let path = PathBuf::from(raw);
        if !path.is_absolute() {
            return Err(BroomieError::Other(format!(
                "{BROOMIE_DAEMON_SOCKET_ENV} must be an absolute path: {raw}"
            )));
        }
        if raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(BroomieError::Other(format!(
                "{BROOMIE_DAEMON_SOCKET_ENV} exceeds {MAX_UNIX_SOCKET_PATH_BYTES} byte sun_path limit: {raw}"
            )));
        }
        let lock_path = path.with_extension("lock");
        Ok(DaemonEndpoint {
            socket_path: path,
            lock_path,
        })
    }

    #[cfg(target_os = "windows")]
    {
        if !raw.starts_with(r"\\.\pipe\") && !raw.starts_with(r"\\?\pipe\") {
            return Err(BroomieError::Other(format!(
                "{BROOMIE_DAEMON_SOCKET_ENV} must be a Windows named pipe path (\\\\.\\pipe\\...): {raw}"
            )));
        }
        let suffix: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let lock_path = paths.state_dir.join(format!("daemon-{suffix}.lock"));
        Ok(DaemonEndpoint {
            socket_path: PathBuf::from(raw),
            lock_path,
        })
    }
}

/// Resolves the Unix daemon socket path for an explicit `XDG_RUNTIME_DIR` and `temp_dir`,
/// enforcing the 100-byte `sun_path` limit with `/tmp/broomie-<uid>/daemon.sock` fallback.
#[cfg(unix)]
pub fn resolve_unix_socket_path_for(
    xdg_runtime_dir: Option<&Path>,
    temp_dir: &Path,
    uid: u32,
) -> Result<PathBuf, BroomieError> {
    let fallback_tmp = PathBuf::from(format!("/tmp/broomie-{uid}/daemon.sock"));
    let candidate_dir = resolve_unix_runtime_dir(xdg_runtime_dir, uid, temp_dir);
    let candidate_sock = candidate_dir.join("daemon.sock");
    let sock_str = candidate_sock.to_string_lossy();
    if sock_str.len() <= MAX_UNIX_SOCKET_PATH_BYTES {
        Ok(candidate_sock)
    } else {
        let fb_str = fallback_tmp.to_string_lossy();
        if fb_str.len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(BroomieError::Other(format!(
                "Unix daemon socket path exceeds {MAX_UNIX_SOCKET_PATH_BYTES} bytes: {fb_str}"
            )));
        }
        Ok(fallback_tmp)
    }
}

#[cfg(unix)]
fn resolve_unix_runtime_dir(xdg_runtime_dir: Option<&Path>, uid: u32, temp_dir: &Path) -> PathBuf {
    use std::os::unix::fs::MetadataExt;

    if let Some(p) = xdg_runtime_dir
        && p.is_absolute()
        && std::fs::symlink_metadata(p)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir() && m.uid() == uid)
    {
        return p.join("broomie");
    }

    #[cfg(target_os = "linux")]
    {
        let run_user = PathBuf::from(format!("/run/user/{uid}"));
        if std::fs::symlink_metadata(&run_user)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir() && m.uid() == uid)
        {
            return run_user.join("broomie");
        }
    }

    let base_temp = if temp_dir.is_absolute() {
        temp_dir.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    base_temp.join(format!("broomie-{uid}"))
}

/// Ensures `dir` exists as a real `0o700` directory owned by the current effective UID.
///
/// Fails closed if `dir` is a symlink, not a directory, owned by another user, or grants any
/// group/other permission bits (`mode & 0o077 != 0`).
pub fn ensure_secure_socket_dir(dir: &Path) -> Result<(), BroomieError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                validate_unix_dir_metadata(dir, &meta)?;
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(BroomieError::Io(err)),
        }

        if let Some(parent) = dir.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent)?;
        }

        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(BroomieError::Io(err)),
        }

        let meta = std::fs::symlink_metadata(dir)?;
        validate_unix_dir_metadata(dir, &meta)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        Ok(())
    }
}

#[cfg(unix)]
fn validate_unix_dir_metadata(dir: &Path, meta: &std::fs::Metadata) -> Result<(), BroomieError> {
    use std::os::unix::fs::MetadataExt;

    if meta.file_type().is_symlink() {
        return Err(BroomieError::Other(format!(
            "refusing symlink daemon socket directory: {}",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(BroomieError::Other(format!(
            "daemon socket directory path is not a directory: {}",
            dir.display()
        )));
    }
    let euid = nix::unistd::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(BroomieError::Other(format!(
            "daemon socket directory {} is owned by UID {}, expected {euid}",
            dir.display(),
            meta.uid()
        )));
    }
    let perm = meta.mode() & 0o777;
    if (perm & 0o077) != 0 {
        return Err(BroomieError::Other(format!(
            "insecure permissions {perm:#o} on daemon socket directory {} (expected 0o700)",
            dir.display()
        )));
    }
    Ok(())
}

/// Validates an existing socket directory and socket path before connecting on Unix.
#[cfg(unix)]
pub fn validate_unix_connect_target(socket_path: &Path) -> Result<(), BroomieError> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let meta = std::fs::symlink_metadata(parent)?;
        validate_unix_dir_metadata(parent, &meta)?;
    }
    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(BroomieError::Other(format!(
            "refusing symlink daemon socket: {}",
            socket_path.display()
        ))),
        Ok(_) | Err(_) => Ok(()),
    }
}

/// Exclusive advisory lockfile guarding daemon auto-spawn against concurrent client races.
pub struct DaemonLock {
    #[cfg(unix)]
    _guard: nix::fcntl::Flock<std::fs::File>,
    #[cfg(target_os = "windows")]
    _file: std::fs::File,
}

impl DaemonLock {
    /// Attempts a non-blocking exclusive lock on `lock_path`, returning `Ok(None)` if held elsewhere.
    pub fn try_acquire(lock_path: &Path) -> Result<Option<Self>, BroomieError> {
        prepare_lock_parent(lock_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            let file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(lock_path)?;

            match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
                Ok(guard) => Ok(Some(Self { _guard: guard })),
                Err((_, nix::errno::Errno::EAGAIN)) => Ok(None),
                Err((_, errno)) => Err(BroomieError::Io(std::io::Error::from_raw_os_error(
                    errno as i32,
                ))),
            }
        }

        #[cfg(target_os = "windows")]
        {
            windows_platform::try_acquire_lock(lock_path)
        }
    }

    /// Acquires the exclusive daemon lock within `timeout`, yielding between attempts.
    pub async fn acquire_with_timeout(
        lock_path: &Path,
        timeout: Duration,
    ) -> Result<Self, BroomieError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(lock) = Self::try_acquire(lock_path)? {
                return Ok(lock);
            }
            if Instant::now() >= deadline {
                return Err(BroomieError::Other(format!(
                    "timed out waiting for daemon lock {}",
                    lock_path.display()
                )));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn prepare_lock_parent(lock_path: &Path) -> Result<(), BroomieError> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        ensure_secure_socket_dir(parent)?;
        #[cfg(not(unix))]
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Returns `true` if `err` is a transient IPC accept/peer-probe error (such as macOS
/// `ENOTCONN` / os error 57 when a client disconnects before `getpeereid` / `peer_cred`).
pub(crate) fn is_transient_accept_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::Interrupted
    ) {
        return true;
    }
    #[cfg(target_os = "windows")]
    if matches!(err.raw_os_error(), Some(232 | 233)) {
        // ERROR_NO_DATA (232), ERROR_PIPE_NOT_CONNECTED (233)
        return true;
    }
    false
}

/// Bound IPC listener that cleans up its Unix socket only if `(st_dev, st_ino)` still matches.
pub struct DaemonListener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    bound_inode: Option<(u64, u64)>,
    #[cfg(unix)]
    cleaned_up: bool,
    #[cfg(target_os = "windows")]
    pipe_path: PathBuf,
    #[cfg(target_os = "windows")]
    next_server: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
    #[cfg(target_os = "windows")]
    sddl: String,
}

impl DaemonListener {
    /// Binds a hardened daemon listener on `endpoint`, recovering from stale Unix sockets if dead.
    pub async fn bind(endpoint: &DaemonEndpoint) -> Result<Self, BroomieError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

            let sock_str = endpoint.socket_path.to_string_lossy();
            if sock_str.len() > MAX_UNIX_SOCKET_PATH_BYTES {
                return Err(BroomieError::Other(format!(
                    "Unix daemon socket path exceeds {MAX_UNIX_SOCKET_PATH_BYTES} bytes: {sock_str}"
                )));
            }

            if let Some(parent) = endpoint.socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                ensure_secure_socket_dir(parent)?;
            }

            if let Ok(meta) = std::fs::symlink_metadata(&endpoint.socket_path) {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(BroomieError::Other(format!(
                        "existing path {} is not a Unix socket",
                        endpoint.socket_path.display()
                    )));
                }
                match std::os::unix::net::UnixStream::connect(&endpoint.socket_path) {
                    Ok(_) => {
                        return Err(BroomieError::Io(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!(
                                "daemon already listening on {}",
                                endpoint.socket_path.display()
                            ),
                        )));
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        match std::fs::remove_file(&endpoint.socket_path) {
                            Ok(()) => {}
                            Err(rm_err) if rm_err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(rm_err) => return Err(BroomieError::Io(rm_err)),
                        }
                    }
                    Err(err) => return Err(BroomieError::Io(err)),
                }
            }

            let listener = tokio::net::UnixListener::bind(&endpoint.socket_path)?;
            std::fs::set_permissions(
                &endpoint.socket_path,
                std::fs::Permissions::from_mode(0o600),
            )?;
            let meta = std::fs::symlink_metadata(&endpoint.socket_path)?;
            let bound_inode = Some((meta.dev(), meta.ino()));

            Ok(Self {
                inner: listener,
                socket_path: endpoint.socket_path.clone(),
                bound_inode,
                cleaned_up: false,
            })
        }

        #[cfg(target_os = "windows")]
        {
            let sddl = windows_platform::build_pipe_sddl()?;
            let first = windows_platform::create_pipe_instance(&endpoint.socket_path, &sddl, true)?;
            Ok(Self {
                pipe_path: endpoint.socket_path.clone(),
                next_server: Some(first),
                sddl,
            })
        }
    }

    /// Accepts one incoming IPC client and verifies peer identity before returning the stream.
    pub async fn accept(&mut self) -> Result<DaemonStream, BroomieError> {
        #[cfg(unix)]
        {
            loop {
                let stream = match self.inner.accept().await {
                    Ok((stream, _addr)) => stream,
                    Err(err) if is_transient_accept_error(&err) => {
                        tracing::debug!(%err, "ignoring transient daemon listener accept error");
                        continue;
                    }
                    Err(err) => return Err(BroomieError::Io(err)),
                };
                match verify_peer_uid(&stream) {
                    Ok(()) => return Ok(DaemonStream::Unix(stream)),
                    Err(BroomieError::Io(err)) if is_transient_accept_error(&err) => {
                        tracing::debug!(%err, "ignoring transient peer_cred error on closed probe");
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            loop {
                // Lazily (re)create a pending instance if a previous replacement allocation failed,
                // so a single transient error never leaves the listener permanently without a pipe.
                let pending = match self.next_server.take() {
                    Some(server) => server,
                    None => {
                        windows_platform::create_pipe_instance(&self.pipe_path, &self.sddl, false)?
                    }
                };
                // Keep the pending instance in the slot while awaiting `connect()` so that dropping
                // this future (e.g. losing a `tokio::select!` race) stays cancel-safe and does not
                // tear down a pipe instance a client may be connecting to.
                let pending = self.next_server.insert(pending);
                let connect_res = pending.connect().await;
                // Never retain a connected or errored handle: always take it out of the slot and
                // stage a fresh replacement instance, regardless of whether `connect()` succeeded.
                let finished = self.next_server.take();
                let has_replacement = match windows_platform::create_pipe_instance(
                    &self.pipe_path,
                    &self.sddl,
                    false,
                ) {
                    Ok(replacement) => {
                        self.next_server = Some(replacement);
                        true
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "failed to stage replacement named pipe instance; will retry on next accept"
                        );
                        false
                    }
                };
                let connected = finished.ok_or_else(|| {
                    BroomieError::Other("named pipe listener lost pending instance".to_string())
                })?;
                match connect_res {
                    Ok(()) => return Ok(DaemonStream::PipeServer(connected)),
                    Err(err) if is_transient_accept_error(&err) && has_replacement => {
                        drop(connected);
                        tracing::debug!(
                            %err,
                            "ignoring transient Windows named pipe accept error"
                        );
                        continue;
                    }
                    Err(err) => {
                        drop(connected);
                        return Err(BroomieError::Io(err));
                    }
                }
            }
        }
    }

    /// Removes the bound Unix socket only if its `(st_dev, st_ino)` still matches this listener.
    pub fn cleanup(&mut self) {
        #[cfg(unix)]
        {
            if self.cleaned_up {
                return;
            }
            self.cleaned_up = true;
            if let Some((dev, ino)) = self.bound_inode {
                use std::os::unix::fs::MetadataExt;
                if let Ok(meta) = std::fs::symlink_metadata(&self.socket_path)
                    && !meta.file_type().is_symlink()
                    && meta.dev() == dev
                    && meta.ino() == ino
                {
                    drop(std::fs::remove_file(&self.socket_path));
                }
            }
        }
    }
}

impl Drop for DaemonListener {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Verifies that the connected Unix peer runs under the same effective UID as this daemon.
#[cfg(unix)]
pub fn verify_peer_uid(stream: &tokio::net::UnixStream) -> Result<(), BroomieError> {
    let cred = stream.peer_cred()?;
    let expected = nix::unistd::geteuid().as_raw();
    if cred.uid() != expected {
        return Err(BroomieError::Other(format!(
            "rejected daemon IPC peer UID {} (expected {expected})",
            cred.uid()
        )));
    }
    Ok(())
}

/// Connects to an existing daemon listener over Unix socket or Windows named pipe.
pub async fn connect_stream(endpoint: &DaemonEndpoint) -> Result<DaemonStream, std::io::Error> {
    #[cfg(unix)]
    {
        if let Err(err) = validate_unix_connect_target(&endpoint.socket_path) {
            return Err(match err {
                BroomieError::Io(io_err) => io_err,
                other => {
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, other.to_string())
                }
            });
        }
        let stream = tokio::net::UnixStream::connect(&endpoint.socket_path).await?;
        if let Err(err) = verify_peer_uid(&stream) {
            return Err(match err {
                BroomieError::Io(io_err) => io_err,
                other => {
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, other.to_string())
                }
            });
        }
        Ok(DaemonStream::Unix(stream))
    }

    #[cfg(target_os = "windows")]
    {
        windows_platform::connect_named_pipe(&endpoint.socket_path).await
    }
}

/// Removes a stale Unix socket file when `connect_stream` reports `ConnectionRefused`.
pub fn remove_stale_socket_if_dead(endpoint: &DaemonEndpoint) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(&endpoint.socket_path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
            && matches!(
                std::os::unix::net::UnixStream::connect(&endpoint.socket_path),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused
            )
        {
            drop(std::fs::remove_file(&endpoint.socket_path));
        }
    }
    #[cfg(not(unix))]
    let _ = endpoint;
}

/// Spawns a detached `broomie daemon run` child process without `fork()`-ing Tokio state.
pub fn spawn_detached_daemon(
    exe: &Path,
    endpoint: &DaemonEndpoint,
    idle_timeout_secs: Option<u64>,
    embed_sentinel: bool,
) -> Result<(), BroomieError> {
    spawn_detached_daemon_with_headless(exe, endpoint, idle_timeout_secs, embed_sentinel, false)
}

/// Spawns a detached `broomie daemon run` child process with optional headless server mode.
pub fn spawn_detached_daemon_with_headless(
    exe: &Path,
    endpoint: &DaemonEndpoint,
    idle_timeout_secs: Option<u64>,
    embed_sentinel: bool,
    headless: bool,
) -> Result<(), BroomieError> {
    let mut cmd = Command::new(exe);
    cmd.args(["daemon", "run"]);
    if headless {
        cmd.arg("--headless");
    } else {
        match idle_timeout_secs {
            Some(secs) => {
                cmd.arg("--idle-timeout").arg(secs.to_string());
            }
            None => {
                cmd.arg("--no-idle-exit");
            }
        }
    }
    if embed_sentinel {
        cmd.arg("--embed-sentinel");
    }
    spawn_daemon_process(cmd, endpoint).map(|_| ())
}

pub(super) fn spawn_detached_gui_daemon_pid(
    exe: &Path,
    endpoint: &DaemonEndpoint,
    idle_timeout_secs: Option<u64>,
) -> Result<u32, BroomieError> {
    let mut cmd = Command::new(exe);
    cmd.arg(GUI_DAEMON_CHILD_ARG)
        .arg(idle_timeout_secs.unwrap_or_default().to_string());
    spawn_daemon_process(cmd, endpoint)
}

fn spawn_daemon_process(mut cmd: Command, endpoint: &DaemonEndpoint) -> Result<u32, BroomieError> {
    cmd.env(BROOMIE_DAEMON_CHILD_ENV, "1");
    cmd.env(BROOMIE_DAEMON_SOCKET_ENV, &endpoint.socket_path);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        // SAFETY: `nix::unistd::setsid()` calls POSIX `setsid()`, which is async-signal-safe and
        // places the spawned child into a new session before `exec` without sharing parent TTY signals.
        unsafe {
            cmd.pre_exec(|| {
                nix::unistd::setsid().map_err(std::io::Error::other)?;
                Ok(())
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        // Prevent the detached daemon child from inheriting parent stdout/stderr pipes
        // (e.g. when `broomie daemon start` is invoked via `Command::output()`), which
        // would otherwise keep the caller's pipe open until the daemon exits.
        let _stdio_guard = windows_platform::StdioInheritGuard::suppress();
        let child = cmd.spawn()?;
        Ok(child.id())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut child = cmd.spawn()?;
        let pid = child.id();
        // Reap the exited daemon process asynchronously so short-lived CLI/GUI/TUI invocations
        // that outlive a stopped or replaced daemon do not leave `[broomie] <defunct>` zombies.
        if let Err(err) = std::thread::Builder::new()
            .name("broomie-daemon-reaper".to_string())
            .spawn(move || {
                if let Err(err) = child.wait() {
                    tracing::debug!(error = %err, "daemon reaper wait failed");
                }
            })
        {
            tracing::warn!(error = %err, "failed to spawn daemon reaper thread");
        }
        Ok(pid)
    }
}

#[cfg(target_os = "windows")]
mod windows_platform {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::time::Duration;

    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Temporarily clears `HANDLE_FLAG_INHERIT` on the current process's standard handles
    /// across a detached child `spawn()`, restoring any previously-inheritable handles on drop.
    pub struct StdioInheritGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
        restore: Vec<HANDLE>,
    }

    impl StdioInheritGuard {
        pub fn suppress() -> Self {
            static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
            let lock = LOCK
                .get_or_init(|| std::sync::Mutex::new(()))
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut restore = Vec::with_capacity(3);
            for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                // SAFETY: `GetStdHandle` is safe for standard handle constants; we validate
                // non-null / non-invalid before calling `GetHandleInformation` and `SetHandleInformation`.
                unsafe {
                    let handle = GetStdHandle(std_id);
                    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                        continue;
                    }
                    let mut flags: u32 = 0;
                    if GetHandleInformation(handle, &mut flags) != 0
                        && (flags & HANDLE_FLAG_INHERIT) != 0
                        && SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) != 0
                    {
                        restore.push(handle);
                    }
                }
            }
            Self {
                _lock: lock,
                restore,
            }
        }
    }

    impl Drop for StdioInheritGuard {
        fn drop(&mut self) {
            for &handle in &self.restore {
                // SAFETY: `handle` is one of this process's standard handles whose
                // `HANDLE_FLAG_INHERIT` bit was set before `suppress()` cleared it.
                unsafe {
                    SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
                }
            }
        }
    }

    use super::{DaemonLock, DaemonStream};
    use crate::error::BroomieError;

    struct LocalAllocGuard(*mut c_void);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
                // or `ConvertSidToStringSidW` and must be freed once via `LocalFree`.
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid token handle returned by `OpenProcessToken`.
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(self.0);
                }
            }
        }
    }

    pub fn current_user_pipe_suffix() -> String {
        if let Some(sid) = current_user_sid_string() {
            return sanitize_pipe_id(&sid);
        }
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        sanitize_pipe_id(&user)
    }

    fn sanitize_pipe_id(raw: &str) -> String {
        raw.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    fn sid_to_string(sid: PSID) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut sid_wide: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid non-null SID pointer for the duration of this call.
        let conv = unsafe { ConvertSidToStringSidW(sid, &mut sid_wide) };
        if conv == 0 || sid_wide.is_null() {
            return None;
        }
        let _sid_guard = LocalAllocGuard(sid_wide.cast::<c_void>());
        let mut len = 0usize;
        // SAFETY: `ConvertSidToStringSidW` guarantees a null-terminated UTF-16 string.
        unsafe {
            while *sid_wide.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_wide, len);
            Some(String::from_utf16_lossy(slice))
        }
    }

    fn current_user_sid_string() -> Option<String> {
        const _: () = assert!(std::mem::align_of::<u64>() >= std::mem::align_of::<TOKEN_USER>());
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle and `token` receives the opened handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let _guard = HandleGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer length for `TokenUser` with null buffer.
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let buf_bytes = buf.len() * std::mem::size_of::<u64>();
        let mut returned: u32 = 0;
        // SAFETY: `buf` is 8-byte aligned and has at least `needed` bytes allocated for `TOKEN_USER`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes as u32,
                &mut returned,
            )
        };
        if ok == 0 || (returned as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        // SAFETY: `buf` is `u64`-aligned (>= `align_of::<TOKEN_USER>()`), has `>= size_of::<TOKEN_USER>()`
        // bytes, and `GetTokenInformation(TokenUser)` populated `TOKEN_USER` at the start of `buf`.
        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        sid_to_string(token_user.User.Sid)
    }

    fn is_process_elevated() -> bool {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle and `token` receives the opened handle.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return false;
        }
        let _guard = HandleGuard(token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut out_len: u32 = 0;
        // SAFETY: `elevation` is sized to `size_of::<TOKEN_ELEVATION>()`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut out_len,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    pub fn build_pipe_sddl() -> Result<String, BroomieError> {
        let sid = current_user_sid_string().ok_or_else(|| {
            BroomieError::Other(
                "failed to resolve current user SID for named pipe security descriptor".to_string(),
            )
        })?;
        let integrity = if is_process_elevated() { "HI" } else { "ME" };
        Ok(format!(
            "O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NRNW;;;{integrity})"
        ))
    }

    pub fn create_pipe_instance(
        pipe_path: &Path,
        sddl: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, BroomieError> {
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_wide` is a valid null-terminated UTF-16 SDDL string and `sd` receives the descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(BroomieError::Io(std::io::Error::last_os_error()));
        }
        let _sd_guard = LocalAllocGuard(sd);

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(64 * 1024)
            .out_buffer_size(64 * 1024);

        // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` with live `sd` for the duration of `create_with_security_attributes_raw`.
        let server = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_path.as_os_str(),
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
            )?
        };
        Ok(server)
    }

    fn verify_pipe_owner(client: &NamedPipeClient) -> Result<(), std::io::Error> {
        let expected_sid = current_user_sid_string().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "failed to resolve current user SID for pipe owner verification",
            )
        })?;
        let handle = client.as_raw_handle() as HANDLE;
        let mut owner_sid: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `handle` is an open named pipe client handle; `GetSecurityInfo` writes `owner_sid`
        // pointing inside the `LocalAlloc`-allocated `sd` which is freed by `LocalAllocGuard`.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        let _sd_guard = LocalAllocGuard(sd);
        if status != 0 || owner_sid.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("failed to query named pipe owner SID (error {status})"),
            ));
        }
        let actual_sid = sid_to_string(owner_sid).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "failed to convert named pipe owner SID to string",
            )
        })?;
        const BUILTIN_ADMINISTRATORS_SID: &str = "S-1-5-32-544";
        let owner_allowed = actual_sid == expected_sid
            || (is_process_elevated() && actual_sid == BUILTIN_ADMINISTRATORS_SID);
        if !owner_allowed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "rejected daemon named pipe owned by SID {actual_sid} (expected {expected_sid})"
                ),
            ));
        }
        Ok(())
    }

    pub async fn connect_named_pipe(pipe_path: &Path) -> Result<DaemonStream, std::io::Error> {
        const ERROR_PIPE_BUSY: i32 = 231;
        let mut opts = ClientOptions::new();
        opts.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);

        for attempt in 0..8u32 {
            match opts.open(pipe_path) {
                Ok(client) => {
                    verify_pipe_owner(&client)?;
                    return Ok(DaemonStream::PipeClient(client));
                }
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "named pipe remained busy",
        ))
    }

    pub fn try_acquire_lock(lock_path: &Path) -> Result<Option<DaemonLock>, BroomieError> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let handle = file.as_raw_handle() as HANDLE;
        // SAFETY: `OVERLAPPED` zeroed is valid for synchronous `LockFileEx` at offset 0.
        let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED =
            unsafe { std::mem::zeroed() };
        // SAFETY: `handle` is an open file handle and `overlapped` is valid for the duration of the call.
        let ok = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(Some(DaemonLock { _file: file }));
        }
        let err = std::io::Error::last_os_error();
        const ERROR_LOCK_VIOLATION: i32 = 33;
        if err.raw_os_error() == Some(ERROR_LOCK_VIOLATION)
            || err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
        {
            Ok(None)
        } else {
            Err(BroomieError::Io(err))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::is_transient_accept_error;

    #[test]
    fn is_transient_accept_error_matches_expected_io_kinds() {
        for kind in [
            ErrorKind::NotConnected,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
            ErrorKind::Interrupted,
        ] {
            let err = Error::new(kind, "transient");
            assert!(
                is_transient_accept_error(&err),
                "expected {kind:?} to be treated as transient accept error"
            );
        }

        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::AddrInUse,
            ErrorKind::NotFound,
            ErrorKind::Other,
        ] {
            let err = Error::new(kind, "fatal");
            assert!(
                !is_transient_accept_error(&err),
                "expected {kind:?} not to be treated as transient accept error"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spawn_detached_daemon_reaps_short_lived_child_without_zombie() {
        use std::path::PathBuf;

        let Some(true_bin) = ["/usr/bin/true", "/bin/true"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
        else {
            return;
        };
        let ep = super::DaemonEndpoint {
            socket_path: std::env::temp_dir()
                .join(format!("broomie-reaper-test-{}.sock", std::process::id())),
            lock_path: std::env::temp_dir()
                .join(format!("broomie-reaper-test-{}.lock", std::process::id())),
        };
        super::spawn_detached_daemon(&true_bin, &ep, Some(5), false)
            .expect("spawn detached short-lived child");

        let my_ppid = std::process::id().to_string();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut saw_clean = false;
        while std::time::Instant::now() < deadline {
            let mut has_zombie_child = false;
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if !name.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
                        continue;
                    };
                    let mut ppid_match = false;
                    let mut is_zombie = false;
                    for line in status.lines() {
                        if let Some(rest) = line.strip_prefix("PPid:")
                            && rest.trim() == my_ppid
                        {
                            ppid_match = true;
                        }
                        if let Some(rest) = line.strip_prefix("State:")
                            && rest.trim_start().starts_with('Z')
                        {
                            is_zombie = true;
                        }
                    }
                    if ppid_match && is_zombie {
                        has_zombie_child = true;
                        break;
                    }
                }
            }
            if !has_zombie_child {
                saw_clean = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            saw_clean,
            "spawn_detached_daemon left an unreaped zombie child process"
        );
    }
}
