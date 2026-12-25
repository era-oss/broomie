use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    jwalk_busy_to_timed_out, list_processes_blocking_safe, make_item_id, matching_process_pids,
    run_blocking_scan, run_walk_with_serial_fallback,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Minimum attachment file size (10 MiB) surfaced by [`MailAttachmentsCleaner`].
pub const DEFAULT_MIN_ATTACHMENT_BYTES: u64 = 10 * 1024 * 1024;
/// Minimum attachment age (30 days) surfaced by [`MailAttachmentsCleaner`].
pub const DEFAULT_MIN_ATTACHMENT_AGE_DAYS: u64 = 30;

struct MailClientSpec {
    app_label: &'static str,
    process_names: &'static [&'static str],
    templates: &'static [&'static str],
}

const MAIL_CLIENT_SPECS: &[MailClientSpec] = &[
    MailClientSpec {
        app_label: "Apple Mail",
        process_names: &["Mail"],
        templates: &[
            "~/Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
            "~/Library/Mail Downloads",
        ],
    },
    MailClientSpec {
        app_label: "Microsoft Outlook",
        process_names: &[
            "outlook",
            "OUTLOOK.EXE",
            "olk.exe",
            "Microsoft Outlook",
            "outlook-for-linux",
        ],
        templates: &[
            // macOS Microsoft Outlook cached attachment files
            "~/Library/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/*/Files",
            // Windows Microsoft Outlook temporary attachment & Olk caches (never .pst/.ost)
            "%LOCALAPPDATA%/Microsoft/Windows/INetCache/Content.Outlook",
            "%LOCALAPPDATA%/Microsoft/Windows/Temporary Internet Files/Content.Outlook",
            "%LOCALAPPDATA%/Microsoft/Olk/Attachments",
            // Linux Outlook / PWA / Electron client caches
            "$XDG_CONFIG_HOME/outlook-for-linux/Cache",
            "~/.config/outlook-for-linux/Cache",
            "$XDG_CACHE_HOME/outlook-for-linux",
            "~/.cache/outlook-for-linux",
        ],
    },
    MailClientSpec {
        app_label: "Thunderbird",
        process_names: &["thunderbird", "thunderbird-bin", "Thunderbird"],
        templates: &[
            // Thunderbird OfflineCache (never ImapMail / Mail stores)
            "$XDG_CACHE_HOME/thunderbird/*/OfflineCache",
            "~/.cache/thunderbird/*/OfflineCache",
            "~/Library/Caches/Thunderbird/Profiles/*/OfflineCache",
            "%LOCALAPPDATA%/Thunderbird/Profiles/*/OfflineCache",
        ],
    },
    MailClientSpec {
        app_label: "Geary",
        process_names: &["geary"],
        templates: &[
            // GNOME Geary attachment cache (preserves ~/.local/share/geary/geary.db)
            "$XDG_CACHE_HOME/geary",
            "~/.cache/geary",
            "~/.var/app/org.gnome.Geary/cache/geary",
        ],
    },
    MailClientSpec {
        app_label: "Evolution",
        process_names: &["evolution", "evolution-alarm-notify"],
        templates: &[
            // GNOME Evolution mail cache (preserves ~/.local/share/evolution)
            "$XDG_CACHE_HOME/evolution/mail",
            "~/.cache/evolution/mail",
            "~/.var/app/org.gnome.Evolution/cache/evolution/mail",
        ],
    },
];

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
    "ost",
    "pst",
    "cmeta",
    "ibex",
];

/// Cleaner for large, aged cached email attachments in Apple Mail, Outlook, Thunderbird, Geary, and Evolution.
///
/// Only targets attachment cache directories and strictly excludes mail databases, indices,
/// and mailbox stores (`.msf`, `.sqlite`, `.db`, `.ost`, `.pst`, extensionless folders, `From `
/// mbox files, `INBOX`, `Sent`, `Drafts`, `Trash`).
pub struct MailAttachmentsCleaner;

#[async_trait]
impl CleanerModule for MailAttachmentsCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.mail_attachments".to_string(),
            name: "Mail & Messaging Heavy Attachments".to_string(),
            description: "Large (>=10 MiB) aged (>=30 days) cached attachments in Apple Mail, Outlook, Thunderbird, Geary, and Evolution (preserves mail databases and mbox/pst/ost stores)"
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
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut seen_dirs = HashSet::new();
            let mut seen_files = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for spec in MAIL_CLIENT_SPECS {
                let proc_names: Vec<String> = spec
                    .process_names
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                let active_pids = matching_process_pids(&procs, &proc_names);

                for tmpl in spec.templates {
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
                            item.guard_app_label = Some(spec.app_label.to_string());
                            if !active_pids.is_empty() {
                                let guard_note = format!(
                                    "Active process guard: {} running {} process(es) detected",
                                    active_pids.len(),
                                    spec.app_label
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
    let allowed_root: PathBuf = dir.to_path_buf();

    let mut items = run_walk_with_serial_fallback(dir, |walker| {
        let mut items = Vec::new();
        for entry_res in walker {
            if cancel.is_cancelled() {
                break;
            }
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    if err.is_busy() {
                        return Err(jwalk_busy_to_timed_out(
                            dir,
                            "mail attachment scan",
                            &err,
                        ));
                    }
                    continue;
                }
            };

            let ft = entry.file_type();
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }

            let path = entry.path();
            if is_protected_cleaner_target(&path) || is_forbidden_mail_file(&path) {
                continue;
            }

            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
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
        Ok(items)
    })
    .unwrap_or_default();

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

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{
        LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
    };
    use tempfile::TempDir;

    #[allow(clippy::expect_used)]
    fn set_age_days(path: &Path, days: u64) {
        let target = SystemTime::now() - Duration::from_secs(days * 86_400);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open file for mtime");
        f.set_modified(target).expect("set modified time");
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn mail_attachments_covers_thunderbird_geary_evolution_outlook_and_guards_mailboxes() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());
        let cancel = CancellationToken::new();
        let big = vec![b'a'; (DEFAULT_MIN_ATTACHMENT_BYTES + 512) as usize];

        let mut valid_targets = vec![
            home.join(".cache/thunderbird/abc.default/OfflineCache/old_video.mp4"),
            home.join(".cache/geary/acct1/attachments/huge_deck.pdf"),
            home.join(".cache/evolution/mail/uid1/cache/archive.tar.gz"),
            home.join(
                "AppData/Local/Microsoft/Windows/INetCache/Content.Outlook/XYZ123/report.zip",
            ),
            home.join("AppData/Local/Microsoft/Olk/Attachments/big_image.png"),
            home.join(".cache/outlook-for-linux/Cache/att_payload.bin"),
        ];
        for p in &valid_targets {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, &big).expect("write valid");
            set_age_days(p, 45);
        }

        // Forbidden mailbox stores inside scanned cache trees must be excluded
        let forbidden = vec![
            home.join(".cache/evolution/mail/uid1/folders.db"),
            home.join(".cache/evolution/mail/uid1/summary"),
            home.join(".cache/evolution/mail/uid1/INBOX"),
            home.join("AppData/Local/Microsoft/Olk/Attachments/mailbox.ost"),
            home.join("AppData/Local/Microsoft/Olk/Attachments/archive.pst"),
            home.join(".thunderbird/abc.default/ImapMail/imap.test/big.zip"),
        ];
        for p in &forbidden {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir forbidden");
            std::fs::write(p, &big).expect("write forbidden");
            set_age_days(p, 60);
        }

        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };

        let items = MailAttachmentsCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("scan mail attachments");

        valid_targets.sort();
        for expected in &valid_targets {
            assert!(
                items.iter().any(|i| i.path == *expected),
                "missing mail cache target {}",
                expected.display()
            );
        }
        for bad in &forbidden {
            assert!(
                !items.iter().any(|i| i.path == *bad),
                "forbidden mailbox file {} must never be emitted",
                bad.display()
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn mail_attachments_scopes_active_pids_per_client() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());
        let big = vec![b'a'; (DEFAULT_MIN_ATTACHMENT_BYTES + 512) as usize];

        let tb_file = home.join(".cache/thunderbird/abc.default/OfflineCache/old_video.mp4");
        let geary_file = home.join(".cache/geary/acct1/attachments/huge_deck.pdf");
        for p in [&tb_file, &geary_file] {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, &big).expect("write");
            set_age_days(p, 45);
        }

        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = MockProcessBackend::new(
            vec![broomie_platform::ProcessInfo {
                pid: 9001,
                ppid: Some(1),
                pgid: Some(9001),
                name: "thunderbird".to_string(),
                cmd: vec!["thunderbird".to_string()],
                exe: None,
                cwd: None,
                status: broomie_platform::ProcessStatus::Running,
                cpu_percent: 0.0,
                memory_bytes: 0,
                written_bytes: 0,
                start_time_secs: 0,
                run_time_secs: 0,
                listening_ports: Vec::new(),
            }],
            9999,
        );
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };

        let items = MailAttachmentsCleaner
            .scan(&ctx, &CancellationToken::new())
            .await
            .expect("scan");
        let tb = items
            .iter()
            .find(|i| i.path == tb_file)
            .expect("thunderbird item");
        let geary = items
            .iter()
            .find(|i| i.path == geary_file)
            .expect("geary item");
        assert_eq!(tb.active_pids, vec![9001]);
        assert_eq!(tb.guard_app_label.as_deref(), Some("Thunderbird"));
        assert!(
            geary.active_pids.is_empty(),
            "running Thunderbird must not lock Geary"
        );
        assert_eq!(geary.guard_app_label.as_deref(), Some("Geary"));
    }
}
