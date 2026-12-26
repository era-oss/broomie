use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};

use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags};

use crate::error::StorageError;
use crate::migrations::{apply_migrations, check_not_newer_schema, ensure_incremental_auto_vacuum};

const READER_POOL_MIN: usize = 2;
const READER_POOL_MAX: usize = 4;
const READER_CHECKOUT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const WRITER_CACHE_SIZE_KIB: i64 = -16_384; // 16 MiB
const READER_CACHE_SIZE_KIB: i64 = -4_096; // 4 MiB
// Safe only on explicit `immutable=1` handles (no cross-process `incremental_vacuum` SIGBUS).
const IMMUTABLE_MMAP_SIZE_BYTES: i64 = 64 * 1024 * 1024;
const OPEN_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
pub(crate) const DEFAULT_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub(crate) const WAL_AUTOCHECKPOINT_PAGES: i64 = 1000;
static OPEN_MUTEXES: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();

fn path_open_key(path: &Path) -> PathBuf {
    let resolved = if let Ok(canon) = std::fs::canonicalize(path) {
        canon
    } else {
        let base = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let mut cur = base.as_path();
        let mut tail = Vec::new();
        let mut found = None;
        loop {
            if let Ok(canon) = std::fs::canonicalize(cur) {
                let mut joined = canon;
                for component in tail.into_iter().rev() {
                    joined.push(component);
                }
                found = Some(joined);
                break;
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            if let Some(comp) = cur.components().next_back()
                && matches!(
                    comp,
                    std::path::Component::Normal(_)
                        | std::path::Component::ParentDir
                        | std::path::Component::CurDir
                )
            {
                tail.push(comp.as_os_str().to_os_string());
            }
            if parent == cur {
                break;
            }
            cur = parent;
        }
        found.unwrap_or(base)
    };

    let raw = resolved.to_string_lossy();
    if let Ok(mut norm) = broomie_platform::normalize_sandbox_path_str(&raw) {
        let case_insensitive = broomie_platform::SandboxOs::current()
            != broomie_platform::SandboxOs::Linux
            || broomie_platform::is_windows_style_path_str(&raw);
        if case_insensitive {
            norm.make_ascii_lowercase();
        }
        PathBuf::from(norm)
    } else {
        resolved
    }
}

fn path_open_mutex(path: &Path) -> Arc<Mutex<()>> {
    let key = path_open_key(path);
    let map = OPEN_MUTEXES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(PoisonError::into_inner);
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let mutex = Arc::new(Mutex::new(()));
    guard.insert(key, Arc::downgrade(&mutex));
    mutex
}

#[derive(Debug)]
struct ReaderPoolState {
    conns: Vec<Connection>,
    created: usize,
}

#[derive(Debug)]
pub(crate) struct ReaderPool {
    path: PathBuf,
    force_immutable: bool,
    pub(crate) max_conns: usize,
    state: Mutex<ReaderPoolState>,
    available: Condvar,
}

pub(crate) struct ReaderGuard<'a> {
    pool: &'a ReaderPool,
    conn: Option<Connection>,
}

impl std::ops::Deref for ReaderGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        // SAFETY/INVARIANT: `conn` is always `Some` until `Drop`.
        #[allow(clippy::expect_used)]
        self.conn
            .as_ref()
            .expect("reader guard connection must be present before drop")
    }
}

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let mut guard = self
                .pool
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.conns.push(conn);
            self.pool.available.notify_one();
        }
    }
}

impl ReaderPool {
    fn open(path: &Path, force_immutable: bool) -> Result<Self, StorageError> {
        Self::open_with_initial(path, None, force_immutable)
    }

    fn open_with_initial(
        path: &Path,
        initial: Option<Connection>,
        force_immutable: bool,
    ) -> Result<Self, StorageError> {
        let max_conns = std::thread::available_parallelism()
            .map(|n| n.get().clamp(READER_POOL_MIN, READER_POOL_MAX))
            .unwrap_or(READER_POOL_MAX);
        let mut conns = Vec::with_capacity(max_conns);
        if let Some(conn) = initial {
            conns.push(conn);
        } else {
            // Seed a single eager connection and open additional readers lazily under contention.
            let (conn, _) = open_read_only_connection(path, false, force_immutable)?;
            conns.push(conn);
        }
        let created = conns.len();
        Ok(Self {
            path: path.to_path_buf(),
            force_immutable,
            max_conns,
            state: Mutex::new(ReaderPoolState { conns, created }),
            available: Condvar::new(),
        })
    }

    pub(crate) fn checkout(&self) -> Result<ReaderGuard<'_>, StorageError> {
        self.checkout_with_timeout(READER_CHECKOUT_TIMEOUT)
    }

    pub(crate) fn checkout_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> Result<ReaderGuard<'_>, StorageError> {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let conn = loop {
            if let Some(conn) = guard.conns.pop() {
                break conn;
            }
            if guard.created < self.max_conns {
                guard.created += 1;
                drop(guard);
                // Open the new read-only connection outside the pool lock to avoid blocking returns.
                match open_read_only_connection(&self.path, false, self.force_immutable) {
                    Ok((conn, _)) => break conn,
                    Err(err) => {
                        let mut rollback =
                            self.state.lock().unwrap_or_else(PoisonError::into_inner);
                        rollback.created = rollback.created.saturating_sub(1);
                        self.available.notify_one();
                        return Err(err);
                    }
                }
            }
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return Err(StorageError::Lock(
                    "timed out waiting for storage reader pool connection".to_string(),
                ));
            };
            let (next_guard, wait_res) = self
                .available
                .wait_timeout(guard, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next_guard;
            if wait_res.timed_out() && guard.conns.is_empty() && guard.created >= self.max_conns {
                return Err(StorageError::Lock(
                    "timed out waiting for storage reader pool connection".to_string(),
                ));
            }
        };
        Ok(ReaderGuard {
            pool: self,
            conn: Some(conn),
        })
    }
}

/// Thread-safe bundled SQLite database handle for audit logs and Junk Radar telemetry.
#[derive(Debug)]
pub struct StorageDb {
    pub(crate) writer: Option<Mutex<Connection>>,
    pub(crate) readers: Option<ReaderPool>,
    db_path: Option<PathBuf>,
    read_only: bool,
}

impl Drop for StorageDb {
    fn drop(&mut self) {
        // Close pooled readers before the writer so SQLite sees zero remaining local
        // connections on writer close and checkpoints/truncates `-wal` into the main DB.
        drop(self.readers.take());
        drop(self.writer.take());
    }
}

impl StorageDb {
    /// Opens (or creates) the SQLite database at `path`, configures WAL + busy timeout,
    /// applies schema migrations, and initializes the concurrent WAL reader pool.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_inner(path, true)
    }

    /// Opens (or creates) the SQLite database with a single writer connection and no reader pool.
    ///
    /// Preferred for short-lived CLI commands that do not need concurrent WAL reads.
    pub fn open_single(path: &Path) -> Result<Self, StorageError> {
        Self::open_inner(path, false)
    }

    fn open_inner(path: &Path, with_reader_pool: bool) -> Result<Self, StorageError> {
        let open_mutex = path_open_mutex(path);
        let _open_guard = open_mutex
            .lock()
            .map_err(|_| StorageError::Lock("storage open mutex poisoned".to_string()))?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            #[cfg(unix)]
            create_dir_private_unix(parent)?;
            #[cfg(not(unix))]
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        precreate_private_db_file_unix(path)?;
        let mut conn = Connection::open(path)?;
        // Set busy_timeout before WAL/migrations so concurrent processes wait instead of failing immediately.
        conn.busy_timeout(DEFAULT_BUSY_TIMEOUT)?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "cache_size", WRITER_CACHE_SIZE_KIB)?;
        register_unicode_lower(&conn)?;
        retry_on_busy(|| {
            check_not_newer_schema(&conn)?;
            let table_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
                [],
                |r| r.get(0),
            )?;
            if table_count == 0 {
                conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
            }
            let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                conn.pragma_update(None, "journal_mode", "WAL")?;
            }
            conn.pragma_update(None, "wal_autocheckpoint", WAL_AUTOCHECKPOINT_PAGES)?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            apply_migrations(&mut conn)?;
            ensure_incremental_auto_vacuum(&conn)
        })?;
        let readers = if with_reader_pool {
            Some(ReaderPool::open(path, false)?)
        } else {
            None
        };
        #[cfg(unix)]
        harden_sqlite_files_0600_unix(path);
        tracing::debug!(path = %path.display(), with_reader_pool, "opened broomie storage database");
        Ok(Self {
            writer: Some(Mutex::new(conn)),
            readers,
            db_path: Some(path.to_path_buf()),
            read_only: false,
        })
    }

    /// Opens an existing SQLite database in strict read-only mode without creating or mutating files.
    ///
    /// Returns `Ok(None)` if `path` does not exist.
    pub fn open_read_only(path: &Path) -> Result<Option<Self>, StorageError> {
        Self::open_read_only_with_mode(path, false)
    }

    /// Opens an existing SQLite database in explicit SQLite `immutable=1` read-only mode.
    ///
    /// Returns `Ok(None)` if `path` does not exist.
    pub fn open_read_only_immutable(path: &Path) -> Result<Option<Self>, StorageError> {
        Self::open_read_only_with_mode(path, true)
    }

    fn open_read_only_with_mode(
        path: &Path,
        force_immutable: bool,
    ) -> Result<Option<Self>, StorageError> {
        match std::fs::metadata(path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StorageError::Io(err)),
        }
        let (conn, used_immutable) = open_read_only_connection(path, true, force_immutable)?;
        check_not_newer_schema(&conn)?;
        let readers = ReaderPool::open_with_initial(path, Some(conn), used_immutable)?;
        tracing::debug!(
            path = %path.display(),
            used_immutable,
            "opened broomie storage database read-only"
        );
        Ok(Some(Self {
            writer: None,
            readers: Some(readers),
            db_path: Some(path.to_path_buf()),
            read_only: true,
        }))
    }

    /// Opens an isolated in-memory SQLite database with all schema migrations applied.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        register_unicode_lower(&conn)?;
        apply_migrations(&mut conn)?;
        Ok(Self {
            writer: Some(Mutex::new(conn)),
            readers: None,
            db_path: None,
            read_only: false,
        })
    }

    /// Returns the filesystem path of the opened database, or `None` for in-memory handles.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// Returns `true` if this database handle was opened strictly read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub(crate) fn with_reader<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        if let Some(ref pool) = self.readers {
            let guard = pool.checkout()?;
            op(&guard)
        } else {
            let Some(ref writer) = self.writer else {
                return Err(StorageError::Lock(
                    "storage handle has neither reader pool nor writer connection".to_string(),
                ));
            };
            let guard = writer
                .lock()
                .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
            op(&guard)
        }
    }

    pub(crate) fn read_only_write_err() -> StorageError {
        StorageError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
            Some("attempt to write a readonly database".to_string()),
        ))
    }

    pub(crate) fn with_writer<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        if self.read_only {
            return Err(Self::read_only_write_err());
        }
        let Some(ref writer) = self.writer else {
            return Err(Self::read_only_write_err());
        };
        let guard = writer
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        op(&guard)
    }

    pub(crate) fn with_writer_mut<T, F>(&self, op: F) -> Result<T, StorageError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StorageError>,
    {
        if self.read_only {
            return Err(Self::read_only_write_err());
        }
        let Some(ref writer) = self.writer else {
            return Err(Self::read_only_write_err());
        };
        let mut guard = writer
            .lock()
            .map_err(|_| StorageError::Lock("storage mutex poisoned".to_string()))?;
        op(&mut guard)
    }

    fn sqlite_readonly_immutable_uri(path: &Path) -> String {
        let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Self::format_readonly_immutable_uri_raw(&resolved.to_string_lossy())
    }

    pub(crate) fn format_readonly_immutable_uri_raw(raw: &str) -> String {
        let (is_unc, body): (bool, String) = if let Some(rest) = raw
            .strip_prefix(r"\\?\UNC\")
            .or_else(|| raw.strip_prefix("//?/UNC/"))
        {
            (true, rest.replace('\\', "/"))
        } else if let Some(rest) = raw
            .strip_prefix(r"\\?\")
            .or_else(|| raw.strip_prefix("//?/"))
        {
            (false, rest.replace('\\', "/"))
        } else if let Some(rest) = raw.strip_prefix(r"\\").or_else(|| raw.strip_prefix("//")) {
            (true, rest.replace('\\', "/"))
        } else {
            (false, raw.replace('\\', "/"))
        };

        let mut encoded = String::with_capacity(body.len() + 32);
        encoded.push_str("file:");
        if is_unc || body.starts_with('/') {
            encoded.push_str("//");
        } else {
            let bytes = body.as_bytes();
            let is_win_drive = bytes.len() >= 2
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes.len() == 2 || bytes[2] == b'/');
            if is_win_drive {
                encoded.push_str("///");
            }
        }
        for ch in body.chars() {
            match ch {
                '%' => encoded.push_str("%25"),
                '?' => encoded.push_str("%3F"),
                '#' => encoded.push_str("%23"),
                _ => encoded.push(ch),
            }
        }
        encoded.push_str("?mode=ro&immutable=1");
        encoded
    }
}

fn configure_read_only_connection(
    conn: &Connection,
    is_immutable: bool,
) -> Result<(), StorageError> {
    conn.busy_timeout(DEFAULT_BUSY_TIMEOUT)?;
    conn.pragma_update(None, "query_only", "ON")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "cache_size", READER_CACHE_SIZE_KIB)?;
    if is_immutable && cfg!(target_pointer_width = "64") && !cfg!(windows) {
        conn.pragma_update(None, "mmap_size", IMMUTABLE_MMAP_SIZE_BYTES)?;
    }
    register_unicode_lower(conn)?;
    Ok(())
}

pub(crate) fn can_safely_fallback_to_immutable(path: &Path) -> bool {
    let mut wal_os = path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    match std::fs::metadata(&wal_path) {
        Ok(meta) if meta.len() > 0 => return false,
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }

    // If the database file itself is unreadable, `immutable=1` cannot read it either.
    match std::fs::File::open(path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if broomie_platform::fs_probe::is_read_only_filesystem(parent) {
        return true;
    }

    let Ok(meta) = std::fs::metadata(parent) else {
        return false;
    };
    if meta.permissions().readonly() {
        return true;
    }

    #[cfg(unix)]
    let probe = probe_dir_not_writable_unix(parent);
    #[cfg(not(unix))]
    let probe = false;
    probe
}

#[cfg(unix)]
fn probe_dir_not_writable_unix(dir: &Path) -> bool {
    broomie_platform::fs_probe::probe_dir_not_writable_unix(dir)
}

fn open_read_only_connection(
    path: &Path,
    allow_immutable_fallback: bool,
    force_immutable: bool,
) -> Result<(Connection, bool), StorageError> {
    if !force_immutable {
        let normal_err = match Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(conn) => match configure_read_only_connection(&conn, false) {
                Ok(()) => return Ok((conn, false)),
                Err(StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, msg)))
                    if matches!(err.code, ErrorCode::ReadOnly | ErrorCode::CannotOpen) =>
                {
                    StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, msg))
                }
                Err(err) => return Err(err),
            },
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if matches!(err.code, ErrorCode::ReadOnly | ErrorCode::CannotOpen) =>
            {
                StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, msg))
            }
            Err(err) => return Err(StorageError::Sqlite(err)),
        };

        if !allow_immutable_fallback || !can_safely_fallback_to_immutable(path) {
            return Err(normal_err);
        }

        tracing::warn!(
            path = %path.display(),
            "falling back to SQLite immutable=1 read-only mode in non-writable directory without active WAL"
        );
    }

    let uri = StorageDb::sqlite_readonly_immutable_uri(path);
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure_read_only_connection(&conn, true)?;
    Ok((conn, true))
}

#[cfg(unix)]
fn create_dir_private_unix(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    if path.exists() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = path;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
            _ => break,
        }
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path)?;
    for dir in missing {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok();
    }
    Ok(())
}

#[cfg(unix)]
fn precreate_private_db_file_unix(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).ok();
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn harden_sqlite_files_0600_unix(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    for suffix in ["", "-wal", "-shm"] {
        let target = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            PathBuf::from(os)
        };
        if let Err(err) = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %target.display(),
                error = %err,
                "failed to set restrictive permissions on SQLite file"
            );
        }
    }
}

pub(crate) fn is_missing_table_error(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(_, Some(msg))
        | rusqlite::Error::SqlInputError { msg, .. } => msg.contains("no such table"),
        _ => false,
    }
}

pub(crate) fn is_missing_column_error(err: &rusqlite::Error) -> bool {
    match err {
        rusqlite::Error::SqliteFailure(_, Some(msg))
        | rusqlite::Error::SqlInputError { msg, .. } => msg.contains("no such column"),
        _ => false,
    }
}

pub(crate) fn push_filter_clause(
    sql: &mut String,
    bind_values: &mut Vec<rusqlite::types::Value>,
    condition: &str,
    value: rusqlite::types::Value,
) {
    use std::fmt::Write as _;
    let idx = bind_values.len() + 1;
    write!(sql, " AND {condition} ?{idx}").ok();
    bind_values.push(value);
}

pub(crate) fn escape_like(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn lower_bytes_fast(bytes: &[u8]) -> String {
    let mut has_upper = false;
    let mut is_ascii = true;
    for &b in bytes {
        if b >= 0x80 {
            is_ascii = false;
            break;
        }
        if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if is_ascii {
        if !has_upper {
            return std::str::from_utf8(bytes).unwrap_or_default().to_owned();
        }
        let mut buf = bytes.to_vec();
        buf.make_ascii_lowercase();
        return String::from_utf8(buf).unwrap_or_default();
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_lowercase(),
        Err(_) => String::from_utf8_lossy(bytes).to_lowercase(),
    }
}

fn unicode_lower_fn(
    ctx: &mut rusqlite::functions::Context<'_>,
) -> rusqlite::Result<Option<String>> {
    match ctx.get_raw(0) {
        ValueRef::Null => Ok(None),
        // Invalid UTF-8 bytes in legacy TEXT/BLOB values degrade safely instead of aborting queries.
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => Ok(Some(lower_bytes_fast(bytes))),
        ValueRef::Integer(i) => Ok(Some(i.to_string())),
        ValueRef::Real(f) => Ok(Some(f.to_string())),
    }
}

pub(crate) fn register_unicode_lower(conn: &Connection) -> Result<(), StorageError> {
    let flags = FunctionFlags::SQLITE_UTF8
        | FunctionFlags::SQLITE_DETERMINISTIC
        | FunctionFlags::SQLITE_INNOCUOUS;
    conn.create_scalar_function("lower", 1, flags, unicode_lower_fn)?;
    conn.create_scalar_function("unicode_lower", 1, flags, unicode_lower_fn)?;
    Ok(())
}

fn retry_on_busy<T, F>(mut op: F) -> Result<T, StorageError>
where
    F: FnMut() -> Result<T, StorageError>,
{
    let deadline = std::time::Instant::now() + OPEN_RETRY_BUDGET;
    let mut backoff_ms = 5_u64;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(StorageError::Sqlite(err))
                if std::time::Instant::now() < deadline
                    && matches!(
                        err.sqlite_error_code(),
                        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
                    ) =>
            {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let sleep_dur = std::time::Duration::from_millis(backoff_ms).min(remaining);
                if sleep_dur.is_zero() {
                    return Err(StorageError::Sqlite(err));
                }
                std::thread::sleep(sleep_dur);
                backoff_ms = (backoff_ms * 2).min(50);
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmap_size_is_zero_on_mutable_and_bounded_on_immutable_ro() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("mmap.db");
        {
            let db = StorageDb::open(&db_path).expect("open mutable db");
            let writer_mmap: i64 = db
                .with_writer(|conn| Ok(conn.query_row("PRAGMA mmap_size", [], |r| r.get(0))?))
                .expect("query writer mmap_size");
            assert_eq!(writer_mmap, 0);
            let reader_mmap: i64 = db
                .with_reader(|conn| Ok(conn.query_row("PRAGMA mmap_size", [], |r| r.get(0))?))
                .expect("query reader mmap_size");
            assert_eq!(reader_mmap, 0);
        }
        let imm = StorageDb::open_read_only_immutable(&db_path)
            .expect("open immutable ro")
            .expect("db exists");
        let imm_mmap: i64 = imm
            .with_reader(|conn| Ok(conn.query_row("PRAGMA mmap_size", [], |r| r.get(0))?))
            .expect("query immutable mmap_size");
        if cfg!(target_pointer_width = "64") && !cfg!(windows) {
            assert_eq!(imm_mmap, IMMUTABLE_MMAP_SIZE_BYTES);
        } else {
            assert_eq!(imm_mmap, 0);
        }
    }

    #[test]
    fn schema_includes_four_new_retention_and_query_indexes() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("indexes.db");
        let db = StorageDb::open(&db_path).expect("open db");
        let indexes: std::collections::HashSet<String> = db
            .with_reader(|conn| {
                let mut stmt =
                    conn.prepare("SELECT name FROM sqlite_master WHERE type = 'index'")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                let mut out = std::collections::HashSet::new();
                for row in rows {
                    out.insert(row?);
                }
                Ok(out)
            })
            .expect("query indexes");
        for expected in [
            "idx_agent_usage_offsets_updated_at",
            "idx_disk_snapshots_captured_at",
            "idx_smart_samples_sampled_at",
            "idx_privacy_rollback_reverted_at",
        ] {
            assert!(indexes.contains(expected), "missing index {expected}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn probe_dir_not_writable_unix_does_not_create_probe_files() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        assert!(!probe_dir_not_writable_unix(tmp.path()));
        let entries: Vec<_> = std::fs::read_dir(tmp.path()).expect("read_dir").collect();
        assert!(entries.is_empty(), "must not leave probe files behind");
    }

    #[test]
    fn path_open_key_and_concurrent_first_open_handle_nonexistent_nested_dirs() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let real_root = tmp.path().join("real");
        std::fs::create_dir_all(&real_root).expect("create real root");
        let target_db = real_root
            .join("nested")
            .join("deeper")
            .join("concurrent.db");
        let dotted_db = real_root
            .join("nested")
            .join("tmp")
            .join("..")
            .join("deeper")
            .join("concurrent.db");
        assert_eq!(
            path_open_key(&target_db),
            path_open_key(&dotted_db),
            "canonicalized ancestor + lexical normalization must unify nested non-existent paths"
        );

        #[cfg(unix)]
        let alias_db = {
            let link_root = tmp.path().join("link");
            std::os::unix::fs::symlink(&real_root, &link_root).expect("create symlink");
            let linked = link_root
                .join("nested")
                .join("deeper")
                .join("concurrent.db");
            assert_eq!(
                path_open_key(&target_db),
                path_open_key(&linked),
                "symlinked ancestor must resolve to the same open mutex key"
            );
            linked
        };
        #[cfg(not(unix))]
        let alias_db = dotted_db.clone();

        let barrier = Arc::new(std::sync::Barrier::new(6));
        let mut handles = Vec::new();
        for i in 0..6 {
            let b = Arc::clone(&barrier);
            let p = match i % 3 {
                0 => target_db.clone(),
                1 => dotted_db.clone(),
                _ => alias_db.clone(),
            };
            handles.push(std::thread::spawn(move || {
                b.wait();
                let db = StorageDb::open(&p).expect("concurrent first open should succeed");
                db.with_reader(|conn| {
                    let v: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
                    assert_eq!(v, 1);
                    Ok(())
                })
                .expect("reader query should succeed");
            }));
        }
        for handle in handles {
            handle.join().expect("worker thread panicked");
        }
        assert!(target_db.exists());
    }
}
