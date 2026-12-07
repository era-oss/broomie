//! Cross-platform OS keychain abstraction for storing and retrieving secrets without
//! exposing secret values in process command-line arguments or temporary files.
//!
//! - **macOS:** `/usr/bin/security` (`find-generic-password`, `security -i` via stdin pipe,
//!   `delete-generic-password`).
//! - **Linux:** `secret-tool` (`lookup`, `store` via stdin pipe, `clear`).
//! - **Windows:** Native Win32 Credential Manager FFI (`CredWriteW`, `CredReadW`,
//!   `CredDeleteW`, `CredFree`) with `Zeroizing<Vec<u16>>` buffers.
//! - **Tests:** [`MockKeychainBackend`] backed by `Mutex<BTreeMap<(String, String), Zeroizing<String>>>`.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::error::PlatformError;

/// Maximum permitted byte length for a keychain `service` or `key` identifier.
pub const MAX_KEYCHAIN_IDENTIFIER_LEN: usize = 128;

/// Validates a keychain `service` or `key` identifier.
///
/// Identifiers must be `1..=128` bytes and consist strictly of ASCII `[A-Za-z0-9._:/-]`,
/// rejecting whitespace, NUL bytes, newlines, control characters, and shell metacharacters.
pub fn validate_keychain_identifier(identifier: &str) -> Result<(), PlatformError> {
    if identifier.is_empty() || identifier.len() > MAX_KEYCHAIN_IDENTIFIER_LEN {
        return Err(PlatformError::System(format!(
            "keychain identifier length must be 1..={MAX_KEYCHAIN_IDENTIFIER_LEN} bytes (got {})",
            identifier.len()
        )));
    }
    if !identifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err(PlatformError::System(
            "keychain identifier must contain only ASCII [A-Za-z0-9._:/-]".to_string(),
        ));
    }
    if identifier.starts_with('-') {
        return Err(PlatformError::System(
            "keychain identifier must not start with '-'".to_string(),
        ));
    }
    Ok(())
}

/// Abstract OS keychain / secret storage backend.
pub trait KeychainBackend: Send + Sync {
    /// Human-readable identifier for the active keychain backend.
    fn backend_name(&self) -> &'static str;

    /// Returns `true` if the backend appears usable on this host.
    fn is_available(&self) -> bool;

    /// Retrieves a secret for `(service, key)` wrapped in [`Zeroizing<String>`].
    ///
    /// Returns `Ok(None)` when no entry exists for `(service, key)`.
    fn get_secret(
        &self,
        service: &str,
        key: &str,
    ) -> Result<Option<Zeroizing<String>>, PlatformError>;

    /// Stores or updates a secret for `(service, key)`.
    fn set_secret(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError>;

    /// Deletes a secret for `(service, key)`, returning `true` if an entry was removed.
    fn delete_secret(&self, service: &str, key: &str) -> Result<bool, PlatformError>;
}

/// Thread-safe in-memory [`KeychainBackend`] for deterministic unit and integration tests.
#[derive(Debug)]
pub struct MockKeychainBackend {
    entries: Mutex<BTreeMap<(String, String), Zeroizing<String>>>,
    available: AtomicBool,
}

impl Default for MockKeychainBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockKeychainBackend {
    /// Creates an available empty [`MockKeychainBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            available: AtomicBool::new(true),
        }
    }

    /// Creates a [`MockKeychainBackend`] whose [`KeychainBackend::is_available`] returns `false`.
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            available: AtomicBool::new(false),
        }
    }

    /// Returns the number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    /// Returns `true` when no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl KeychainBackend for MockKeychainBackend {
    fn backend_name(&self) -> &'static str {
        "mock"
    }

    fn is_available(&self) -> bool {
        self.available.load(Ordering::Relaxed)
    }

    fn get_secret(
        &self,
        service: &str,
        key: &str,
    ) -> Result<Option<Zeroizing<String>>, PlatformError> {
        validate_keychain_identifier(service)?;
        validate_keychain_identifier(key)?;
        if !self.is_available() {
            return Err(PlatformError::Unsupported(
                "mock keychain backend is marked unavailable".to_string(),
            ));
        }
        let guard = self
            .entries
            .lock()
            .map_err(|_| PlatformError::System("mock keychain lock poisoned".to_string()))?;
        Ok(guard
            .get(&(service.to_string(), key.to_string()))
            .map(|secret| Zeroizing::new(secret.as_str().to_owned())))
    }

    fn set_secret(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError> {
        validate_keychain_identifier(service)?;
        validate_keychain_identifier(key)?;
        if value.contains('\0') {
            return Err(PlatformError::System(
                "keychain secret value must not contain NUL bytes".to_string(),
            ));
        }
        if !self.is_available() {
            return Err(PlatformError::Unsupported(
                "mock keychain backend is marked unavailable".to_string(),
            ));
        }
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| PlatformError::System("mock keychain lock poisoned".to_string()))?;
        guard.insert(
            (service.to_string(), key.to_string()),
            Zeroizing::new(value.to_owned()),
        );
        Ok(())
    }

    fn delete_secret(&self, service: &str, key: &str) -> Result<bool, PlatformError> {
        validate_keychain_identifier(service)?;
        validate_keychain_identifier(key)?;
        if !self.is_available() {
            return Err(PlatformError::Unsupported(
                "mock keychain backend is marked unavailable".to_string(),
            ));
        }
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| PlatformError::System("mock keychain lock poisoned".to_string()))?;
        Ok(guard
            .remove(&(service.to_string(), key.to_string()))
            .is_some())
    }
}

/// Native OS [`KeychainBackend`] delegating to macOS Keychain, Linux Secret Service, or Windows
/// Credential Manager.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeychainBackend;

impl OsKeychainBackend {
    /// Creates a new [`OsKeychainBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(unix)]
mod unix_exec {
    use std::io::{ErrorKind, Read, Write};
    use std::path::Path;
    use std::process::{Command, ExitStatus, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use zeroize::Zeroizing;

    use crate::error::PlatformError;

    const MAX_STDIO_BYTES: usize = 64 * 1024;
    pub(super) const KEYCHAIN_CMD_TIMEOUT: Duration = Duration::from_secs(5);

    pub(super) struct KeychainCmdOutput {
        pub(super) status: ExitStatus,
        pub(super) stdout: Zeroizing<Vec<u8>>,
        pub(super) stderr: String,
    }

    fn spawn_zeroizing_reader<R: Read + Send + 'static>(
        mut reader: R,
        cap: usize,
    ) -> mpsc::Receiver<Zeroizing<Vec<u8>>> {
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut buf = Zeroizing::new(Vec::new());
            let mut chunk = Zeroizing::new([0u8; 4096]);
            loop {
                match reader.read(chunk.as_mut()) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = cap.saturating_sub(buf.len());
                        if remaining > 0 {
                            buf.extend_from_slice(&chunk[..n.min(remaining)]);
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            drop(tx.send(buf));
        });
        rx
    }

    pub(super) fn run_keychain_command(
        program: &Path,
        args: &[&str],
        stdin_bytes: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<KeychainCmdOutput, PlatformError> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::cmd::apply_enriched_path(&mut cmd);

        let mut child = cmd.spawn()?;
        let stdout_rx = child
            .stdout
            .take()
            .map(|s| spawn_zeroizing_reader(s, MAX_STDIO_BYTES));
        let stderr_rx = child
            .stderr
            .take()
            .map(|s| spawn_zeroizing_reader(s, MAX_STDIO_BYTES));

        let stdin_rx = if let Some(payload) = stdin_bytes {
            child.stdin.take().map(|mut stdin| {
                let (tx, rx) = mpsc::sync_channel(1);
                std::thread::spawn(move || {
                    let res = match stdin.write_all(&payload) {
                        Ok(()) => match stdin.flush() {
                            Ok(()) => Ok(()),
                            Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
                            Err(err) => Err(err),
                        },
                        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
                        Err(err) => Err(err),
                    };
                    drop(stdin);
                    drop(payload);
                    drop(tx.send(res));
                });
                rx
            })
        } else {
            None
        };

        let deadline = Instant::now() + KEYCHAIN_CMD_TIMEOUT;
        let status = loop {
            if let Some(rx) = &stdin_rx
                && let Ok(Err(err)) = rx.try_recv()
            {
                drop(child.kill());
                drop(child.wait());
                return Err(PlatformError::Io(err));
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        drop(child.kill());
                        drop(child.wait());
                        return Err(PlatformError::System(format!(
                            "keychain command {} timed out",
                            program.display()
                        )));
                    }
                    let sleep_for = deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(10));
                    std::thread::sleep(sleep_for);
                }
                Err(err) => {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(PlatformError::Io(err));
                }
            }
        };

        let drain_wait = deadline
            .saturating_duration_since(Instant::now())
            .clamp(Duration::from_millis(25), Duration::from_millis(150));
        let stdout = stdout_rx
            .and_then(|rx| rx.recv_timeout(drain_wait).ok())
            .unwrap_or_else(|| Zeroizing::new(Vec::new()));
        let stderr_bytes = stderr_rx
            .and_then(|rx| rx.recv_timeout(drain_wait).ok())
            .unwrap_or_else(|| Zeroizing::new(Vec::new()));
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();

        Ok(KeychainCmdOutput {
            status,
            stdout,
            stderr,
        })
    }

    pub(super) fn stdout_to_zeroizing_string(
        mut raw: Zeroizing<Vec<u8>>,
        strip_trailing_newline: bool,
    ) -> Result<Zeroizing<String>, PlatformError> {
        if strip_trailing_newline && raw.ends_with(b"\n") {
            raw.pop();
            if raw.ends_with(b"\r") {
                raw.pop();
            }
        }
        let s = std::str::from_utf8(&raw)
            .map_err(|_| PlatformError::System("keychain secret is not valid UTF-8".to_string()))?;
        Ok(Zeroizing::new(s.to_owned()))
    }
}

#[cfg(target_os = "macos")]
mod os_impl {
    use std::path::Path;

    use zeroize::Zeroizing;

    use super::unix_exec::{run_keychain_command, stdout_to_zeroizing_string};
    use super::{KeychainBackend, OsKeychainBackend, validate_keychain_identifier};
    use crate::error::PlatformError;

    const MACOS_SECURITY_BIN: &str = "/usr/bin/security";

    fn security_bin() -> Result<&'static Path, PlatformError> {
        let path = Path::new(MACOS_SECURITY_BIN);
        if path.is_file() {
            Ok(path)
        } else {
            Err(PlatformError::Unsupported(
                "/usr/bin/security is unavailable on this macOS host".to_string(),
            ))
        }
    }

    fn is_not_found(status_code: Option<i32>, stderr: &str) -> bool {
        status_code == Some(44)
            || stderr
                .to_ascii_lowercase()
                .contains("could not be found in the keychain")
    }

    fn encode_hex_zeroizing(bytes: &[u8]) -> Zeroizing<String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    impl KeychainBackend for OsKeychainBackend {
        fn backend_name(&self) -> &'static str {
            "macos-keychain"
        }

        fn is_available(&self) -> bool {
            Path::new(MACOS_SECURITY_BIN).is_file()
        }

        fn get_secret(
            &self,
            service: &str,
            key: &str,
        ) -> Result<Option<Zeroizing<String>>, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            let bin = security_bin()?;
            let out = run_keychain_command(
                bin,
                &["find-generic-password", "-s", service, "-a", key, "-w"],
                None,
            )?;
            if out.status.success() {
                return stdout_to_zeroizing_string(out.stdout, true).map(Some);
            }
            if is_not_found(out.status.code(), &out.stderr) {
                return Ok(None);
            }
            Err(PlatformError::System(format!(
                "macOS keychain lookup failed: {}",
                out.stderr
            )))
        }

        fn set_secret(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            if value.contains('\0') {
                return Err(PlatformError::System(
                    "secret value cannot contain NUL characters on macOS keychain".to_string(),
                ));
            }
            let bin = security_bin()?;
            // Pass the secret over `security -i` stdin pipe using `-X <hex>` so arbitrary
            // UTF-8/quotes/newlines never break `security -i` parsing and secrets stay off `ps`.
            let cmd_line = if value.is_empty() {
                Zeroizing::new(
                    format!("add-generic-password -U -s {service} -a {key} -w \"\"\n").into_bytes(),
                )
            } else {
                let hex = encode_hex_zeroizing(value.as_bytes());
                Zeroizing::new(
                    format!(
                        "add-generic-password -U -s {service} -a {key} -X {}\n",
                        hex.as_str()
                    )
                    .into_bytes(),
                )
            };
            let out = run_keychain_command(bin, &["-i"], Some(cmd_line))?;
            if out.status.success() && out.stderr.trim().is_empty() {
                return Ok(());
            }
            Err(PlatformError::System(format!(
                "macOS keychain store failed: {}",
                if out.stderr.is_empty() {
                    format!("exit status {}", out.status)
                } else {
                    out.stderr
                }
            )))
        }

        fn delete_secret(&self, service: &str, key: &str) -> Result<bool, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            let bin = security_bin()?;
            let out = run_keychain_command(
                bin,
                &["delete-generic-password", "-s", service, "-a", key],
                None,
            )?;
            if out.status.success() {
                return Ok(true);
            }
            if is_not_found(out.status.code(), &out.stderr) {
                return Ok(false);
            }
            Err(PlatformError::System(format!(
                "macOS keychain delete failed: {}",
                out.stderr
            )))
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod os_impl {
    use std::path::PathBuf;

    use zeroize::Zeroizing;

    use super::unix_exec::{run_keychain_command, stdout_to_zeroizing_string};
    use super::{KeychainBackend, OsKeychainBackend, validate_keychain_identifier};
    use crate::cmd::find_executable_in_enriched_path;
    use crate::error::PlatformError;

    fn resolve_secret_tool() -> Result<PathBuf, PlatformError> {
        find_executable_in_enriched_path("secret-tool").ok_or_else(|| {
            PlatformError::Unsupported(
                "secret-tool is not installed; Linux Secret Service unavailable".to_string(),
            )
        })
    }

    fn is_secret_service_unavailable(stderr: &str) -> bool {
        let lower = stderr.to_ascii_lowercase();
        lower.contains("dbus")
            || lower.contains("cannot autolaunch")
            || lower.contains("no such interface")
            || lower.contains("org.freedesktop.secrets")
            || lower.contains("the name is not activatable")
    }

    fn classify_secret_tool_error(action: &str, stderr: &str) -> PlatformError {
        if is_secret_service_unavailable(stderr) {
            PlatformError::Unsupported(format!("Linux Secret Service unavailable: {stderr}"))
        } else {
            PlatformError::System(format!("secret-tool {action} failed: {stderr}"))
        }
    }

    impl KeychainBackend for OsKeychainBackend {
        fn backend_name(&self) -> &'static str {
            "linux-secret-service"
        }

        fn is_available(&self) -> bool {
            find_executable_in_enriched_path("secret-tool").is_some()
        }

        fn get_secret(
            &self,
            service: &str,
            key: &str,
        ) -> Result<Option<Zeroizing<String>>, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            let bin = resolve_secret_tool()?;
            let out = run_keychain_command(
                &bin,
                &["lookup", "--", "service", service, "account", key],
                None,
            )?;
            if out.status.success() {
                return stdout_to_zeroizing_string(out.stdout, false).map(Some);
            }
            if out.status.code() == Some(1) && !is_secret_service_unavailable(&out.stderr) {
                return Ok(None);
            }
            Err(classify_secret_tool_error("lookup", &out.stderr))
        }

        fn set_secret(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            if value.contains('\0') {
                return Err(PlatformError::System(
                    "keychain secret value must not contain NUL bytes".to_string(),
                ));
            }
            let bin = resolve_secret_tool()?;
            let label = format!("broomie: {service}/{key}");
            let payload = Zeroizing::new(value.as_bytes().to_vec());
            let out = run_keychain_command(
                &bin,
                &[
                    "store", "--label", &label, "--", "service", service, "account", key,
                ],
                Some(payload),
            )?;
            if out.status.success() {
                return Ok(());
            }
            Err(classify_secret_tool_error("store", &out.stderr))
        }

        fn delete_secret(&self, service: &str, key: &str) -> Result<bool, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            let bin = resolve_secret_tool()?;
            let existing = self.get_secret(service, key)?;
            if existing.is_none() {
                return Ok(false);
            }
            let out = run_keychain_command(
                &bin,
                &["clear", "--", "service", service, "account", key],
                None,
            )?;
            if out.status.success() {
                return Ok(true);
            }
            Err(classify_secret_tool_error("clear", &out.stderr))
        }
    }
}

#[cfg(windows)]
mod os_impl {
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{KeychainBackend, OsKeychainBackend, validate_keychain_identifier};
    use crate::error::PlatformError;

    struct CredGuard(*mut CREDENTIALW);

    impl Drop for CredGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `CredReadW`; wipe `CredentialBlob` before freeing.
                unsafe {
                    let cred = &*self.0;
                    if !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
                        std::slice::from_raw_parts_mut(
                            cred.CredentialBlob,
                            cred.CredentialBlobSize as usize,
                        )
                        .zeroize();
                    }
                    CredFree(self.0.cast());
                }
            }
        }
    }

    fn windows_target_name(service: &str, key: &str) -> String {
        format!("broomie|{service}|{key}")
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn to_wide_zeroizing(s: &str) -> Zeroizing<Vec<u16>> {
        Zeroizing::new(s.encode_utf16().collect())
    }

    impl KeychainBackend for OsKeychainBackend {
        fn backend_name(&self) -> &'static str {
            "windows-credential-manager"
        }

        fn is_available(&self) -> bool {
            true
        }

        fn get_secret(
            &self,
            service: &str,
            key: &str,
        ) -> Result<Option<Zeroizing<String>>, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            let target_wide = to_wide_nul(&windows_target_name(service, key));
            let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();

            // SAFETY: `target_wide` is NUL-terminated UTF-16 and `cred_ptr` receives the
            // credential allocation owned by Windows until `CredFree`.
            let ok =
                unsafe { CredReadW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
            if ok == 0 {
                // SAFETY: `GetLastError` reads the calling thread's Win32 error code immediately
                // after `CredReadW` failed.
                let err_code = unsafe { GetLastError() };
                if err_code == ERROR_NOT_FOUND {
                    return Ok(None);
                }
                return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                    err_code as i32,
                )));
            }

            if cred_ptr.is_null() {
                return Err(PlatformError::System(
                    "Windows Credential Manager returned null credential pointer".to_string(),
                ));
            }
            let _guard = CredGuard(cred_ptr);
            // SAFETY: `CredReadW` succeeded and `cred_ptr` was checked non-null, so it points
            // to a valid `CREDENTIALW` until `_guard` drops.
            let cred = unsafe { &*cred_ptr };
            let blob_len = cred.CredentialBlobSize as usize;
            if blob_len == 0 {
                return Ok(Some(Zeroizing::new(String::new())));
            }
            if cred.CredentialBlob.is_null() {
                return Err(PlatformError::System(
                    "Windows Credential Manager returned null blob with non-zero size".to_string(),
                ));
            }
            // SAFETY: `CredentialBlob` is valid for `blob_len` bytes until `_guard` drops.
            let raw_bytes = unsafe { std::slice::from_raw_parts(cred.CredentialBlob, blob_len) };
            if blob_len.is_multiple_of(2) {
                let mut wide = Zeroizing::new(Vec::with_capacity(blob_len / 2));
                let (pairs, _) = raw_bytes.as_chunks::<2>();
                for &[lo, hi] in pairs {
                    wide.push(u16::from_le_bytes([lo, hi]));
                }
                if let Ok(decoded) = String::from_utf16(&wide) {
                    return Ok(Some(Zeroizing::new(decoded)));
                }
            }
            let utf8_buf = Zeroizing::new(raw_bytes.to_vec());
            std::str::from_utf8(&utf8_buf)
                .map(|s| Some(Zeroizing::new(s.to_owned())))
                .map_err(|_| {
                    PlatformError::System(
                        "Windows Credential Manager blob is neither valid UTF-16 nor UTF-8"
                            .to_string(),
                    )
                })
        }

        fn set_secret(&self, service: &str, key: &str, value: &str) -> Result<(), PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            if value.contains('\0') {
                return Err(PlatformError::System(
                    "keychain secret value must not contain NUL bytes".to_string(),
                ));
            }

            let mut target_wide = to_wide_nul(&windows_target_name(service, key));
            let mut user_wide = to_wide_nul(key);
            let mut secret_wide = to_wide_zeroizing(value);
            let byte_len = u32::try_from(secret_wide.len().saturating_mul(2)).map_err(|_| {
                PlatformError::System("secret exceeds Windows credential blob size".to_string())
            })?;

            let cred = CREDENTIALW {
                Type: CRED_TYPE_GENERIC,
                TargetName: target_wide.as_mut_ptr(),
                CredentialBlobSize: byte_len,
                CredentialBlob: if byte_len == 0 {
                    std::ptr::null_mut()
                } else {
                    secret_wide.as_mut_ptr().cast::<u8>()
                },
                Persist: CRED_PERSIST_LOCAL_MACHINE,
                UserName: user_wide.as_mut_ptr(),
                ..Default::default()
            };

            // SAFETY: `cred` points to valid NUL-terminated UTF-16 target/user buffers and
            // `secret_wide` remains alive for `byte_len` bytes during `CredWriteW`.
            let ok = unsafe { CredWriteW(&cred, 0) };
            if ok == 0 {
                return Err(PlatformError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }

        fn delete_secret(&self, service: &str, key: &str) -> Result<bool, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            let target_wide = to_wide_nul(&windows_target_name(service, key));
            // SAFETY: `target_wide` is NUL-terminated UTF-16.
            let ok = unsafe { CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok != 0 {
                return Ok(true);
            }
            // SAFETY: `GetLastError` reads the calling thread's Win32 error code immediately
            // after `CredDeleteW` failed.
            let err_code = unsafe { GetLastError() };
            if err_code == ERROR_NOT_FOUND {
                return Ok(false);
            }
            Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                err_code as i32,
            )))
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod os_impl {
    use zeroize::Zeroizing;

    use super::{KeychainBackend, OsKeychainBackend, validate_keychain_identifier};
    use crate::error::PlatformError;

    impl KeychainBackend for OsKeychainBackend {
        fn backend_name(&self) -> &'static str {
            "unsupported"
        }

        fn is_available(&self) -> bool {
            false
        }

        fn get_secret(
            &self,
            service: &str,
            key: &str,
        ) -> Result<Option<Zeroizing<String>>, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            Err(PlatformError::Unsupported(
                "OS keychain backend is unsupported on this platform".to_string(),
            ))
        }

        fn set_secret(&self, service: &str, key: &str, _value: &str) -> Result<(), PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            Err(PlatformError::Unsupported(
                "OS keychain backend is unsupported on this platform".to_string(),
            ))
        }

        fn delete_secret(&self, service: &str, key: &str) -> Result<bool, PlatformError> {
            validate_keychain_identifier(service)?;
            validate_keychain_identifier(key)?;
            Err(PlatformError::Unsupported(
                "OS keychain backend is unsupported on this platform".to_string(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_validation_enforces_length_and_allowed_charset() {
        for valid in [
            "broomie.mcp.github",
            "OPENAI_API_KEY",
            "org.broomie:token/v1-prod",
            "a",
        ] {
            assert!(
                validate_keychain_identifier(valid).is_ok(),
                "expected valid identifier: {valid}"
            );
        }

        let max_len = "a".repeat(MAX_KEYCHAIN_IDENTIFIER_LEN);
        assert!(validate_keychain_identifier(&max_len).is_ok());

        let too_long = "a".repeat(MAX_KEYCHAIN_IDENTIFIER_LEN + 1);
        assert!(validate_keychain_identifier(&too_long).is_err());

        for invalid in [
            "",
            "has space",
            "has\nnewline",
            "has\rreturn",
            "has\0nul",
            "has\ttab",
            "quote\"here",
            "single'quote",
            "shell$var",
            "semi;colon",
            "pipe|char",
            "non_ascii_é",
            "-flag-injection",
            "--help",
        ] {
            assert!(
                validate_keychain_identifier(invalid).is_err(),
                "expected invalid identifier to be rejected: {invalid:?}"
            );
        }
    }

    #[test]
    fn mock_keychain_backend_roundtrip_and_isolation() {
        let backend = MockKeychainBackend::new();
        assert_eq!(backend.backend_name(), "mock");
        assert!(backend.is_available());
        assert!(backend.is_empty());

        assert_eq!(
            backend
                .get_secret("broomie.mcp.github", "GITHUB_TOKEN")
                .expect("missing lookup should succeed")
                .as_deref()
                .map(String::as_str),
            None
        );

        backend
            .set_secret("broomie.mcp.github", "GITHUB_TOKEN", "ghp_mock_secret_123")
            .expect("set_secret should succeed");
        backend
            .set_secret("broomie.mcp.slack", "SLACK_TOKEN", "xoxb-mock-456")
            .expect("second set_secret should succeed");
        assert_eq!(backend.len(), 2);

        let fetched = backend
            .get_secret("broomie.mcp.github", "GITHUB_TOKEN")
            .expect("lookup should succeed")
            .expect("secret should exist");
        assert_eq!(fetched.as_str(), "ghp_mock_secret_123");

        // Update in place
        backend
            .set_secret("broomie.mcp.github", "GITHUB_TOKEN", "ghp_rotated_999")
            .expect("overwrite should succeed");
        let rotated = backend
            .get_secret("broomie.mcp.github", "GITHUB_TOKEN")
            .expect("lookup should succeed")
            .expect("secret should exist");
        assert_eq!(rotated.as_str(), "ghp_rotated_999");

        // Delete present vs absent
        assert!(
            backend
                .delete_secret("broomie.mcp.github", "GITHUB_TOKEN")
                .expect("delete should succeed")
        );
        assert!(
            !backend
                .delete_secret("broomie.mcp.github", "GITHUB_TOKEN")
                .expect("second delete should return false")
        );
        assert_eq!(backend.len(), 1);
    }

    #[test]
    fn mock_keychain_rejects_invalid_identifiers_nul_and_unavailable() {
        let backend = MockKeychainBackend::new();
        assert!(backend.set_secret("bad space", "KEY", "val").is_err());
        assert!(backend.get_secret("good.svc", "bad\nkey").is_err());
        assert!(backend.delete_secret("good.svc", "bad\0key").is_err());
        assert!(backend.set_secret("good.svc", "KEY", "val\0nul").is_err());

        let unavailable = MockKeychainBackend::unavailable();
        assert!(!unavailable.is_available());
        assert!(matches!(
            unavailable.get_secret("good.svc", "KEY"),
            Err(PlatformError::Unsupported(_))
        ));
        assert!(matches!(
            unavailable.set_secret("good.svc", "KEY", "val"),
            Err(PlatformError::Unsupported(_))
        ));
        assert!(matches!(
            unavailable.delete_secret("good.svc", "KEY"),
            Err(PlatformError::Unsupported(_))
        ));
    }

    #[test]
    fn os_keychain_backend_validates_identifiers_before_os_call() {
        let os_backend = OsKeychainBackend::new();
        assert!(!os_backend.backend_name().is_empty());
        assert!(os_backend.get_secret("bad id", "KEY").is_err());
        assert!(os_backend.set_secret("svc", "bad\nkey", "secret").is_err());
        assert!(os_backend.delete_secret("", "KEY").is_err());
    }
}
