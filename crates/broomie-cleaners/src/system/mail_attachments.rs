use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use jwalk::WalkDir;
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    list_processes_blocking_safe, make_item_id, matching_process_pids, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Minimum attachment file size (10 MiB) surfaced by [`MailAttachmentsCleaner`].
pub const DEFAULT_MIN_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
/// Minimum attachment age (30 days) surfaced by [`MailAttachmentsCleaner`].
pub const DEFAULT_MIN_ATTACHMENT_AGE_DAYS: u64 = 30;

const ATTACHMENT_CACHE_TEMPLATES: &[&str] = &[
    // macOS Apple Mail attachment download caches
    "~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
    "~/Library/Mail Downloads",
    // macOS Microsoft Outlook cached attachment files
    "~/Library/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/*/Files",
];

const MAIL_PROCESS_NAMES: &[&str] = &["Mail", "thunderbird", "thunderbird-bin", "outlook"];

const FORBIDDEN_MAILBOX_FILENAMES: &[&str] = &[
    "inbox",
    "sent",
    "sent items",
    "sent messages",
    "drafts",
    "trash",
    "deleted",
    "deleted items",
    "deleted messages",
    "archives",
    "archive",
    "junk",
    "spam",
    "outbox",
    "msgfilterrules.dat",
    "folders.dat",
    "envelope index",
    ".ds_store",
];

const FORBIDDEN_MAIL_EXTENSIONS: &[&str] = &[
    "msf",
    "sqlite",
    "sqlite3",
    "sqlite-wal",
    "sqlite-shm",
    "sqlite-journal",
    "db",
    "db-wal",
    "db-shm",
    "db-journal",
    "mbox",
    "emlx",
];

/// Cleaner for large, aged cached email attachments in Apple Mail and Outlook.
///
/// Only targets attachment cache directories and strictly excludes mail databases, indices,
/// and mailbox stores (`.msf`, `.sqlite`, `.db`, extensionless folders, `From ` mbox files,
/// `INBOX`, `Sent`, `Drafts`, `Trash`).
pub struct MailAttachmentsCleaner;

#[async_trait]
impl CleanerModule for MailAttachmentsCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.mail_attachments".to_string(),
            name: "Mail & Messaging Heavy Attachments".to_string(),
            description: "Large (>=10 MiB) aged (>=30 days) cached attachments in Apple Mail and Outlook (preserves mail databases and Thunderbird mbox stores)"
                .to_string(),
            category: CleanerCategory::App,
            risk: RiskLevel::Moderate,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let procs = list_processes_blocking_safe(ctx.inspector)?;
        let proc_names: Vec<String> = MAIL_PROCESS_NAMES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let active_pids = matching_process_pids(&procs, &proc_names);

        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut seen_dirs = HashSet::new();
            let mut seen_files = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for tmpl in ATTACHMENT_CACHE_TEMPLATES {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let Some(expanded) = paths.expand_template(tmpl) else {
                    continue;
                };
                for dir in expand_glob_path_with_cancel(&expanded, &cancel_bg)? {
                    if !seen_dirs.insert(dir.clone()) {
                        continue;
                    }
                    if is_excluded(&dir, &excludes) || is_protected_cleaner_target(&dir) {
                        continue;
                    }

                    let candidates = scan_heavy_attachments_in(
                        &dir,
                        DEFAULT_MIN_ATTACHMENT_BYTES,
                        DEFAULT_MIN_ATTACHMENT_AGE_DAYS,
                        &cancel_bg,
                    );
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }

                    for mut item in candidates {
                        if !seen_files.insert(item.path.clone()) {
                            continue;
                        }
                        if is_excluded(&item.path, &excludes)
                            || is_protected_cleaner_target(&item.path)
                        {
                            continue;
                        }

                        total_files = total_files.saturating_add(item.file_count);
                        total_bytes = total_bytes.saturating_add(item.size_bytes);

                        item.selected_by_default = false;
                        item.active_pids = active_pids.clone();
                        item.guard_process_names = proc_names.clone();
                        item.guard_app_label = Some("Mail Client".to_string());
                        if !active_pids.is_empty() {
                            let guard_note = format!(
                                "Active process guard: {} running mail client(s) detected",
                                active_pids.len()
                            );
                            item.notes = Some(match item.notes {
                                Some(existing) => format!("{existing}; {guard_note}"),
                                None => guard_note,
                            });
                        }

                        items.push(item);
                    }
                }
            }

            items.sort_by(|a, b| a.path.cmp(&b.path));
            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.mail_attachments", total_files, total_bytes);
        }

        Ok(items)
    }
}

/// Scans `dir` for non-database attachment files whose size is `>= min_bytes` and whose
/// modification age is `>= min_age_days` days.
///
/// Strictly excludes mail databases, index files, and mailbox files (`.msf`, `.sqlite`, `.db`,
/// `.mbox`, `INBOX`, `Sent`, `Drafts`, `Trash`), skips symlinks, and respects `cancel`.
pub fn scan_heavy_attachments_in(
    dir: &Path,
    min_bytes: u64,
    min_age_days: u64,
    cancel: &CancellationToken,
) -> Vec<CleanItem> {
    if cancel.is_cancelled() {
        return Vec::new();
    }

    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return Vec::new();
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Vec::new();
    }

    let now = SystemTime::now();
    let min_age = Duration::from_secs(min_age_days.saturating_mul(86_400));
    let mut items = Vec::new();
    let allowed_root: PathBuf = dir.to_path_buf();

    for entry in WalkDir::new(dir)
        .parallelism(jwalk::Parallelism::Serial)
        .follow_links(false)
        .skip_hidden(false)
        .into_iter()
        .flatten()
    {
        if cancel.is_cancelled() {
            break;
        }

        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }

        if is_protected_cleaner_target(&path) || is_forbidden_mail_file(&path) {
            continue;
        }

        let size_bytes = meta.len();
        if size_bytes < min_bytes {
            continue;
        }

        let Ok(mtime) = meta.modified() else {
            continue;
        };
        let is_old_enough = now.duration_since(mtime).is_ok_and(|age| age >= min_age);
        if !is_old_enough {
            continue;
        }

        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "attachment".to_string());
        let size_mib = size_bytes as f64 / (1024.0 * 1024.0);

        items.push(CleanItem {
            id: make_item_id("system.mail_attachments", &path.to_string_lossy()),
            cleaner_id: "system.mail_attachments".to_string(),
            label: format!("Mail attachment: {file_name}"),
            path,
            allowed_root: Some(allowed_root.clone()),
            size_bytes,
            file_count: 1,
            category: CleanerCategory::App,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some(format!(
                "Cached mail attachment ({size_mib:.1} MiB, >= {min_age_days}d old); mail databases preserved"
            )),
        });
    }

    items.sort_by(|a, b| a.path.cmp(&b.path));
    items
}

fn is_forbidden_mail_file(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return true;
    };
    let lower = name.to_string_lossy().to_ascii_lowercase();

    if FORBIDDEN_MAILBOX_FILENAMES.contains(&lower.as_str()) {
        return true;
    }

    if lower.starts_with("envelope index") {
        return true;
    }

    // Extensionless files in mail trees (e.g. Thunderbird mbox folders like `Invoices`) must
    // never be treated as attachments.
    if path.extension().is_none() {
        return true;
    }

    if let Some(ext) = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        && FORBIDDEN_MAIL_EXTENSIONS.contains(&ext.as_str())
    {
        return true;
    }

    // Also catch compound SQLite sidecars like `global-messages-db.sqlite-wal`.
    for suffix in [
        ".sqlite-wal",
        ".sqlite-shm",
        ".sqlite-journal",
        ".db-wal",
        ".db-shm",
        ".db-journal",
    ] {
        if lower.ends_with(suffix) {
            return true;
        }
    }

    // Thunderbird pairs mailbox stores with a `<filename>.msf` summary index file.
    let mut msf_name = name.to_os_string();
    msf_name.push(".msf");
    if std::fs::symlink_metadata(path.with_file_name(msf_name)).is_ok() {
        return true;
    }

    // Standard mbox files begin with the `"From "` message separator line.
    if has_mbox_header(path) {
        return true;
    }

    false
}

fn has_mbox_header(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 5];
    file.read_exact(&mut header).is_ok() && &header == b"From "
}
