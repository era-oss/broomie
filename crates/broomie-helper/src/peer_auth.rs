#[cfg(unix)]
use std::path::Component;
use std::path::PathBuf;

use crate::protocol::{BROOMIE_HELPER_SOCKET_ENV, HelperError};

/// Maximum safe `sockaddr_un.sun_path` UTF-8 byte length across Linux (108) and macOS (104).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Default Linux helper Unix domain socket path.
pub const DEFAULT_LINUX_HELPER_SOCKET: &str = "/run/broomie-helper/helper.sock";

/// Default macOS helper Unix domain socket path (`/var/run` avoids sealed APFS `/run` EROFS).
pub const DEFAULT_MACOS_HELPER_SOCKET: &str = "/var/run/broomie-helper/helper.sock";

/// Default privileged helper Unix domain socket path for the active OS.
#[cfg(target_os = "macos")]
pub const DEFAULT_UNIX_HELPER_SOCKET: &str = DEFAULT_MACOS_HELPER_SOCKET;

/// Default privileged helper Unix domain socket path for the active OS.
#[cfg(not(target_os = "macos"))]
pub const DEFAULT_UNIX_HELPER_SOCKET: &str = DEFAULT_LINUX_HELPER_SOCKET;

/// Default privileged helper Windows named pipe path.
pub const DEFAULT_WINDOWS_HELPER_PIPE: &str = r"\\.\pipe\broomie-helper";

/// Validates an explicit `BROOMIE_HELPER_SOCKET` override value for the current OS.
pub fn validate_helper_socket_override(raw: &str) -> Result<PathBuf, HelperError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HelperError::InvalidEndpoint(format!(
            "{BROOMIE_HELPER_SOCKET_ENV} must not be empty"
        )));
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err(HelperError::InvalidEndpoint(format!(
            "{BROOMIE_HELPER_SOCKET_ENV} contains disallowed control or NUL characters"
        )));
    }

    #[cfg(unix)]
    {
        let path = PathBuf::from(trimmed);
        if !path.is_absolute() {
            return Err(HelperError::InvalidEndpoint(format!(
                "{BROOMIE_HELPER_SOCKET_ENV} must be an absolute Unix path: {trimmed}"
            )));
        }
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(HelperError::InvalidEndpoint(format!(
                "{BROOMIE_HELPER_SOCKET_ENV} must not contain '..' components: {trimmed}"
            )));
        }
        if trimmed.len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(HelperError::InvalidEndpoint(format!(
                "{BROOMIE_HELPER_SOCKET_ENV} exceeds {MAX_UNIX_SOCKET_PATH_BYTES}-byte sun_path limit: {trimmed}"
            )));
        }
        Ok(path)
    }

    #[cfg(target_os = "windows")]
    {
        let prefix = if let Some(rest) = trimmed.strip_prefix(r"\\.\pipe\") {
            Some(rest)
        } else {
            trimmed.strip_prefix(r"\\?\pipe\")
        };
        let Some(pipe_name) = prefix else {
            return Err(HelperError::InvalidEndpoint(format!(
                "{BROOMIE_HELPER_SOCKET_ENV} must be a Windows named pipe path (\\\\.\\pipe\\...): {trimmed}"
            )));
        };
        if pipe_name.is_empty()
            || pipe_name.contains('/')
            || pipe_name.contains('\\')
            || pipe_name.contains("..")
        {
            return Err(HelperError::InvalidEndpoint(format!(
                "{BROOMIE_HELPER_SOCKET_ENV} has invalid named pipe name: {trimmed}"
            )));
        }
        Ok(PathBuf::from(trimmed))
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        Err(HelperError::UnsupportedPlatform(
            "helper socket endpoint validation is unsupported on this OS".to_string(),
        ))
    }
}

/// Resolves the helper socket/named-pipe endpoint, honoring `BROOMIE_HELPER_SOCKET` if set.
pub fn resolve_helper_socket_endpoint() -> Result<PathBuf, HelperError> {
    if let Some(val) = std::env::var_os(BROOMIE_HELPER_SOCKET_ENV) {
        let raw = val.to_string_lossy();
        if !raw.trim().is_empty() {
            return validate_helper_socket_override(&raw);
        }
    }

    #[cfg(unix)]
    {
        Ok(PathBuf::from(DEFAULT_UNIX_HELPER_SOCKET))
    }

    #[cfg(target_os = "windows")]
    {
        Ok(PathBuf::from(DEFAULT_WINDOWS_HELPER_PIPE))
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        Err(HelperError::UnsupportedPlatform(
            "helper socket endpoint is unsupported on this OS".to_string(),
        ))
    }
}

/// Validates a Windows SID string (`S-1-<authority>-<subauth>...`) to prevent SDDL and command injection.
pub fn validate_windows_sid_format(sid: &str) -> Result<(), HelperError> {
    if sid.is_empty() || sid.len() > 128 {
        return Err(HelperError::InvalidEndpoint(
            "Windows SID must be 1..=128 characters".to_string(),
        ));
    }
    if sid.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(HelperError::InvalidEndpoint(
            "Windows SID must not contain whitespace or control characters".to_string(),
        ));
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(HelperError::InvalidEndpoint(format!(
            "invalid Windows SID prefix: {sid}"
        )));
    };
    let mut parts = rest.split('-');
    let Some(first) = parts.next() else {
        return Err(HelperError::InvalidEndpoint(format!(
            "Windows SID missing authority: {sid}"
        )));
    };
    if first.is_empty()
        || !first.bytes().all(|b| b.is_ascii_digit())
        || first
            .parse::<u64>()
            .ok()
            .is_none_or(|a| a > 0xFFFF_FFFF_FFFF)
    {
        return Err(HelperError::InvalidEndpoint(format!(
            "invalid Windows SID authority: {sid}"
        )));
    }
    let mut sub_count = 0usize;
    for sub in parts {
        if sub.is_empty() || !sub.bytes().all(|b| b.is_ascii_digit()) || sub.parse::<u32>().is_err()
        {
            return Err(HelperError::InvalidEndpoint(format!(
                "invalid Windows SID sub-authority: {sid}"
            )));
        }
        sub_count += 1;
        if sub_count > 15 {
            return Err(HelperError::InvalidEndpoint(format!(
                "Windows SID has too many sub-authorities: {sid}"
            )));
        }
    }
    if sub_count == 0 {
        return Err(HelperError::InvalidEndpoint(format!(
            "Windows SID missing sub-authority: {sid}"
        )));
    }
    Ok(())
}

/// Builds a strict Windows Named Pipe SDDL permitting ONLY `LOCAL SYSTEM`,
/// `LOCAL SERVICE`, and `user_sid`, omitting `O:{user_sid}` so `LocalService`
/// (which lacks `SeRestorePrivilege`) can create pipe instances cleanly.
pub fn build_helper_pipe_sddl(user_sid: &str) -> Result<String, HelperError> {
    validate_windows_sid_format(user_sid)?;
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;LS)(A;;GA;;;{user_sid})S:(ML;;NRNW;;;ME)"
    ))
}

#[cfg(unix)]
pub use unix_impl::{
    bind_unix_helper_listener, bind_unix_helper_listener_for_uid, ensure_secure_socket_dir,
    validate_unix_connect_target, validate_unix_dir_metadata, validate_unix_socket_metadata,
    verify_peer_uid,
};

#[cfg(unix)]
mod unix_impl {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::Path;

    use tokio::net::{UnixListener, UnixStream};

    use super::MAX_UNIX_SOCKET_PATH_BYTES;
    use crate::protocol::HelperError;

    /// Verifies that `dir` is a non-symlink directory owned by the current effective UID (or root)
    /// with no group or world permission bits (`mode & 0o077 == 0`, i.e., `0o700` or stricter).
    pub fn validate_unix_dir_metadata(
        dir: &Path,
        meta: &std::fs::Metadata,
    ) -> Result<(), HelperError> {
        let euid = nix::unistd::geteuid().as_raw();
        validate_unix_dir_metadata_for_uid(dir, meta, euid)
    }

    fn validate_unix_dir_metadata_for_uid(
        dir: &Path,
        meta: &std::fs::Metadata,
        allowed_uid: u32,
    ) -> Result<(), HelperError> {
        if meta.file_type().is_symlink() {
            return Err(HelperError::UnauthorizedPeer(format!(
                "refusing symlink helper socket directory: {}",
                dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(HelperError::InvalidEndpoint(format!(
                "helper socket directory path is not a directory: {}",
                dir.display()
            )));
        }
        let euid = nix::unistd::geteuid().as_raw();
        if meta.uid() != euid && meta.uid() != 0 && meta.uid() != allowed_uid {
            return Err(HelperError::UnauthorizedPeer(format!(
                "helper socket directory {} is owned by UID {}, expected {euid}, {allowed_uid}, or 0",
                dir.display(),
                meta.uid()
            )));
        }
        let perm = meta.mode() & 0o777;
        if (perm & 0o077) != 0 {
            return Err(HelperError::UnauthorizedPeer(format!(
                "insecure permissions {perm:#o} on helper socket directory {} (expected 0o700)",
                dir.display()
            )));
        }
        Ok(())
    }

    /// Validates an existing socket file is a non-symlink Unix socket owned by the current
    /// effective UID (or root) with `0o600` (or stricter) permissions.
    pub fn validate_unix_socket_metadata(
        socket_path: &Path,
        meta: &std::fs::Metadata,
    ) -> Result<(), HelperError> {
        let euid = nix::unistd::geteuid().as_raw();
        validate_unix_socket_metadata_for_uid(socket_path, meta, euid)
    }

    fn validate_unix_socket_metadata_for_uid(
        socket_path: &Path,
        meta: &std::fs::Metadata,
        allowed_uid: u32,
    ) -> Result<(), HelperError> {
        if meta.file_type().is_symlink() {
            return Err(HelperError::UnauthorizedPeer(format!(
                "refusing symlink helper socket: {}",
                socket_path.display()
            )));
        }
        if !meta.file_type().is_socket() {
            return Err(HelperError::InvalidEndpoint(format!(
                "helper endpoint {} is not a Unix socket",
                socket_path.display()
            )));
        }
        let euid = nix::unistd::geteuid().as_raw();
        if meta.uid() != euid && meta.uid() != allowed_uid && meta.uid() != 0 {
            return Err(HelperError::UnauthorizedPeer(format!(
                "helper socket {} is owned by UID {}, expected {euid}, {allowed_uid}, or 0",
                socket_path.display(),
                meta.uid()
            )));
        }
        let perm = meta.mode() & 0o777;
        if (perm & 0o077) != 0 {
            return Err(HelperError::UnauthorizedPeer(format!(
                "insecure permissions {perm:#o} on helper socket {} (expected 0o600)",
                socket_path.display()
            )));
        }
        Ok(())
    }

    /// Ensures `dir` exists as a non-symlink `0o700` directory.
    pub fn ensure_secure_socket_dir(dir: &Path) -> Result<(), HelperError> {
        let euid = nix::unistd::geteuid().as_raw();
        ensure_secure_socket_dir_for_uid(dir, euid)
    }

    fn ensure_secure_socket_dir_for_uid(dir: &Path, allowed_uid: u32) -> Result<(), HelperError> {
        let euid = nix::unistd::geteuid().as_raw();
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                validate_unix_dir_metadata_for_uid(dir, &meta, allowed_uid)?;
                if euid == 0
                    && allowed_uid != 0
                    && meta.uid() != allowed_uid
                    && !matches!(
                        dir.to_str(),
                        Some("/" | "/tmp" | "/var/tmp" | "/run" | "/var/run")
                    )
                {
                    nix::unistd::chown(dir, Some(nix::unistd::Uid::from_raw(allowed_uid)), None)
                        .map_err(|err| HelperError::Io(std::io::Error::from(err)))?;
                }
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(HelperError::Io(err)),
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
            Err(err) => return Err(HelperError::Io(err)),
        }

        let meta = std::fs::symlink_metadata(dir)?;
        validate_unix_dir_metadata_for_uid(dir, &meta, allowed_uid)?;
        if euid == 0
            && allowed_uid != 0
            && !matches!(
                dir.to_str(),
                Some("/" | "/tmp" | "/var/tmp" | "/run" | "/var/run")
            )
        {
            nix::unistd::chown(dir, Some(nix::unistd::Uid::from_raw(allowed_uid)), None)
                .map_err(|err| HelperError::Io(std::io::Error::from(err)))?;
        }
        Ok(())
    }

    /// Validates socket parent directory (`0o700`) and socket file (`0o600`, non-symlink) before connecting.
    pub fn validate_unix_connect_target(socket_path: &Path) -> Result<(), HelperError> {
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let dir_meta = std::fs::symlink_metadata(parent)?;
            validate_unix_dir_metadata(parent, &dir_meta)?;
        }
        let sock_meta = std::fs::symlink_metadata(socket_path)?;
        validate_unix_socket_metadata(socket_path, &sock_meta)?;
        Ok(())
    }

    /// Binds a hardened Unix domain socket listener with `0o700` dir and `0o600` socket permissions.
    pub fn bind_unix_helper_listener(socket_path: &Path) -> Result<UnixListener, HelperError> {
        let euid = nix::unistd::geteuid().as_raw();
        bind_unix_helper_listener_for_uid(socket_path, euid)
    }

    /// Binds a hardened Unix domain socket listener with `0o700` dir and `0o600` socket
    /// permissions, transferring directory and socket ownership to `allowed_uid` when
    /// running as UID 0 so the unprivileged allowed user can connect.
    pub fn bind_unix_helper_listener_for_uid(
        socket_path: &Path,
        allowed_uid: u32,
    ) -> Result<UnixListener, HelperError> {
        let sock_str = socket_path.to_string_lossy();
        if sock_str.len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(HelperError::InvalidEndpoint(format!(
                "Unix helper socket path exceeds {MAX_UNIX_SOCKET_PATH_BYTES} bytes: {sock_str}"
            )));
        }

        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_secure_socket_dir_for_uid(parent, allowed_uid)?;
        }

        if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(HelperError::InvalidEndpoint(format!(
                    "existing path {} is not a Unix socket",
                    socket_path.display()
                )));
            }
            match std::os::unix::net::UnixStream::connect(socket_path) {
                Ok(_) => {
                    return Err(HelperError::Io(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        format!("helper already listening on {}", socket_path.display()),
                    )));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    match std::fs::remove_file(socket_path) {
                        Ok(()) => {}
                        Err(rm_err) if rm_err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(rm_err) => return Err(HelperError::Io(rm_err)),
                    }
                }
                Err(err) => return Err(HelperError::Io(err)),
            }
        }

        let listener = UnixListener::bind(socket_path)?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
        let euid = nix::unistd::geteuid().as_raw();
        if euid == 0 && allowed_uid != 0 {
            nix::unistd::chown(
                socket_path,
                Some(nix::unistd::Uid::from_raw(allowed_uid)),
                None,
            )
            .map_err(|err| HelperError::Io(std::io::Error::from(err)))?;
        }
        let bound_meta = std::fs::symlink_metadata(socket_path)?;
        validate_unix_socket_metadata_for_uid(socket_path, &bound_meta, allowed_uid)?;
        Ok(listener)
    }

    /// Verifies the connected Unix peer's kernel credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`)
    /// match `allowed_uid`, returning the verified peer UID.
    pub fn verify_peer_uid(stream: &UnixStream, allowed_uid: u32) -> Result<u32, HelperError> {
        let cred = stream.peer_cred()?;
        let peer_uid = cred.uid();
        if peer_uid != allowed_uid {
            return Err(HelperError::UnauthorizedPeer(format!(
                "rejected helper peer UID {peer_uid} (expected {allowed_uid})"
            )));
        }
        Ok(peer_uid)
    }
}

#[cfg(target_os = "windows")]
pub(crate) use windows_impl::process_user_sid;
#[cfg(target_os = "windows")]
pub use windows_impl::{
    create_helper_pipe_instance, current_user_sid_string, resolve_named_pipe_client_sid,
    verify_named_pipe_client_sid, verify_pipe_server_owner,
};

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::{build_helper_pipe_sddl, validate_windows_sid_format};
    use crate::protocol::{HelperError, HelperRejectCode};

    struct LocalAllocGuard(*mut c_void);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`,
                // `ConvertSidToStringSidW`, or `GetSecurityInfo` and must be freed via `LocalFree`.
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
                // SAFETY: `self.0` is an open Win32 token or process handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn sid_to_string(sid: PSID) -> Option<String> {
        if sid.is_null() {
            return None;
        }
        let mut sid_wide: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid non-null SID pointer for the duration of this call.
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut sid_wide) };
        if ok == 0 || sid_wide.is_null() {
            return None;
        }
        let _guard = LocalAllocGuard(sid_wide.cast::<c_void>());
        let mut len = 0usize;
        // SAFETY: `ConvertSidToStringSidW` guarantees a NUL-terminated UTF-16 string.
        unsafe {
            while *sid_wide.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                sid_wide, len,
            )))
        }
    }

    fn token_user_sid(token: HANDLE) -> Option<String> {
        const _: () = assert!(std::mem::align_of::<u64>() >= std::mem::align_of::<TOKEN_USER>());
        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer size for `TokenUser`.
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
        // SAFETY: `buf` is 8-byte aligned and large enough for `needed` bytes.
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
        // SAFETY: `buf` starts with a populated `TOKEN_USER` struct.
        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        sid_to_string(token_user.User.Sid)
    }

    /// Returns the string SID of the current process's user token.
    pub fn current_user_sid_string() -> Option<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` receives the opened token.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return None;
        }
        let _guard = HandleGuard(token);
        token_user_sid(token)
    }

    /// Creates a hardened Windows named pipe server instance using `build_helper_pipe_sddl(user_sid)`.
    pub fn create_helper_pipe_instance(
        pipe_path: &Path,
        user_sid: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, HelperError> {
        let sddl = build_helper_pipe_sddl(user_sid)?;
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_wide` is NUL-terminated UTF-16 and `sd` receives the allocated descriptor.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(HelperError::Io(std::io::Error::last_os_error()));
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

        // SAFETY: `sa` points to live `sd` for the duration of `create_with_security_attributes_raw`.
        let server = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_path.as_os_str(),
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
            )?
        };
        Ok(server)
    }

    /// Resolves the `TokenUser` SID string for a live Windows process ID.
    pub(crate) fn process_user_sid(pid: u32) -> Result<String, (HelperRejectCode, String)> {
        const ERROR_ACCESS_DENIED: i32 = 5;
        // SAFETY: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, ...)` opens `pid` read-only.
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_handle.is_null() {
            let err = std::io::Error::last_os_error();
            let code = if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
                HelperRejectCode::CrossUidDenied
            } else {
                HelperRejectCode::InternalError
            };
            return Err((code, format!("OpenProcess failed for PID {pid}: {err}")));
        }
        let _proc_guard = HandleGuard(proc_handle);

        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `proc_handle` is a valid process handle and `token` receives its token handle.
        let tok_ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) };
        if tok_ok == 0 || token.is_null() {
            let err = std::io::Error::last_os_error();
            let code = if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
                HelperRejectCode::CrossUidDenied
            } else {
                HelperRejectCode::InternalError
            };
            return Err((
                code,
                format!("OpenProcessToken failed for PID {pid}: {err}"),
            ));
        }
        let _tok_guard = HandleGuard(token);

        token_user_sid(token).ok_or_else(|| {
            (
                HelperRejectCode::InternalError,
                format!("failed to resolve TokenUser SID for PID {pid}"),
            )
        })
    }

    /// Verifies the connected client on `pipe_handle` matches `expected_sid` using
    /// `GetNamedPipeClientProcessId` -> `OpenProcess` -> `OpenProcessToken` -> `TokenUser`,
    /// avoiding `ImpersonateNamedPipeClient` before reading a byte (`ERROR_CANNOT_IMPERSONATE`).
    ///
    /// # Safety
    ///
    /// `pipe_handle` must be either null or a valid, currently open Windows named pipe server
    /// handle for the duration of the call.
    pub unsafe fn resolve_named_pipe_client_sid(
        pipe_handle: HANDLE,
        expected_sid: &str,
    ) -> Result<String, HelperError> {
        validate_windows_sid_format(expected_sid)?;
        if pipe_handle.is_null() {
            return Err(HelperError::UnauthorizedPeer(
                "null named pipe handle".to_string(),
            ));
        }

        let mut client_pid: u32 = 0;
        // SAFETY: `pipe_handle` is a connected server named pipe handle.
        let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe_handle, &mut client_pid) };
        if pid_ok == 0 || client_pid == 0 {
            return Err(HelperError::UnauthorizedPeer(format!(
                "GetNamedPipeClientProcessId failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let actual_sid =
            process_user_sid(client_pid).map_err(|(_, msg)| HelperError::UnauthorizedPeer(msg))?;
        if !actual_sid.eq_ignore_ascii_case(expected_sid) {
            return Err(HelperError::UnauthorizedPeer(format!(
                "rejected helper named pipe client SID {actual_sid} (expected {expected_sid})"
            )));
        }
        Ok(actual_sid)
    }

    /// Verifies the connected client on `pipe_handle` matches `expected_sid`.
    ///
    /// # Safety
    ///
    /// `pipe_handle` must be either null or a valid, currently open Windows named pipe server
    /// handle for the duration of the call.
    pub unsafe fn verify_named_pipe_client_sid(
        pipe_handle: HANDLE,
        expected_sid: &str,
    ) -> Result<(), HelperError> {
        // SAFETY: Caller guarantees `pipe_handle` is valid or null.
        unsafe { resolve_named_pipe_client_sid(pipe_handle, expected_sid) }.map(|_| ())
    }

    /// Verifies the server side of a connected client pipe handle is owned by `expected_sid`,
    /// `LOCAL SYSTEM` (`S-1-5-18`), `LOCAL SERVICE` (`S-1-5-19`), or `BUILTIN\Administrators`
    /// (`S-1-5-32-544`).
    pub fn verify_pipe_server_owner(
        client: &NamedPipeClient,
        expected_sid: &str,
    ) -> Result<(), HelperError> {
        validate_windows_sid_format(expected_sid)?;
        let handle = client.as_raw_handle() as HANDLE;
        let mut owner_sid: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `handle` is an open named pipe client handle.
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
            return Err(HelperError::UnauthorizedPeer(format!(
                "failed to query named pipe owner SID (error {status})"
            )));
        }
        let actual_sid = sid_to_string(owner_sid).ok_or_else(|| {
            HelperError::UnauthorizedPeer("failed to convert named pipe owner SID".to_string())
        })?;
        const LOCAL_SYSTEM_SID: &str = "S-1-5-18";
        const LOCAL_SERVICE_SID: &str = "S-1-5-19";
        const BUILTIN_ADMINS_SID: &str = "S-1-5-32-544";
        if actual_sid.eq_ignore_ascii_case(expected_sid)
            || actual_sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
            || actual_sid.eq_ignore_ascii_case(LOCAL_SERVICE_SID)
            || actual_sid.eq_ignore_ascii_case(BUILTIN_ADMINS_SID)
        {
            Ok(())
        } else {
            Err(HelperError::UnauthorizedPeer(format!(
                "rejected helper named pipe owned by SID {actual_sid}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::validate_windows_sid_format;

    #[test]
    fn windows_sid_validation_enforces_strict_numeric_subauthorities() {
        assert!(validate_windows_sid_format("S-1-5-18").is_ok());
        assert!(validate_windows_sid_format("S-1-5-32-544").is_ok());
        assert!(validate_windows_sid_format("S-1-5-21-100-200-300-1001").is_ok());

        for bad in [
            "",
            "S-1-5",
            "S-1-5-",
            "S-2-5-18",
            "S-1-5-18;whoami",
            "S-1-5-18 & calc.exe",
            "S-1-5-18\"--foo",
            "S-1-5-18\n",
            "S-1-5-4294967296",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        ] {
            assert!(
                validate_windows_sid_format(bad).is_err(),
                "SID `{bad}` must be rejected"
            );
        }
    }
}
