//! Safety-tiered Messenger Temp-Cache Cleaner (Telegram Desktop, Slack, Discord, WeChat).
//!
//! Targets ONLY safe, regenerable temporary/media/Electron HTTP/GPU caches while hard-blocking
//! all databases, account keys, cookies, local storage, and chat archives (`*.db`, `*.sqlite`,
//! `*.sqlite3`, `*-wal`, `*-shm`, `MSG*`, `chat.db*`, `key_datas`, `Cookies`, `Local Storage`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use jwalk::WalkDir;
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    is_protected_messenger_artifact, is_real_dir, list_processes_blocking_safe, make_item_id,
    matching_process_pids, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

struct MessengerRootSpec {
    app_label: &'static str,
    guard_app_label: &'static str,
    process_names: &'static [&'static str],
    templates: &'static [&'static str],
    notes: &'static str,
}

const MESSENGER_CACHE_SPECS: &[MessengerRootSpec] = &[
    MessengerRootSpec {
        app_label: "Telegram Desktop Media Cache",
        guard_app_label: "Telegram Desktop",
        process_names: &["Telegram", "telegram-desktop", "Telegram.exe"],
        templates: &[
            "~/.local/share/TelegramDesktop/tdata/user_data/cache",
            "~/.local/share/TelegramDesktop/tdata/user_data/media_cache",
            "~/.local/share/TelegramDesktop/tdata/user_data/stickers_cache",
            "~/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata/user_data/cache",
            "~/.var/app/org.telegram.desktop/data/TelegramDesktop/tdata/user_data/media_cache",
            "~/snap/telegram-desktop/current/.local/share/TelegramDesktop/tdata/user_data/cache",
            "~/snap/telegram-desktop/current/.local/share/TelegramDesktop/tdata/user_data/media_cache",
            "~/Library/Application Support/Telegram Desktop/tdata/user_data/cache",
            "~/Library/Application Support/Telegram Desktop/tdata/user_data/media_cache",
            "~/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/appstore/cache",
            "~/Library/Caches/ru.keepcoder.Telegram",
            "%APPDATA%/Telegram Desktop/tdata/user_data/cache",
            "%APPDATA%/Telegram Desktop/tdata/user_data/media_cache",
            "%APPDATA%/Telegram Desktop/tdata/user_data/stickers_cache",
        ],
        notes: "Regenerable Telegram media/sticker cache only; tdata/key_datas and session files are preserved",
    },
    MessengerRootSpec {
        app_label: "Slack Temp & Electron Cache",
        guard_app_label: "Slack",
        process_names: &["slack", "Slack", "slack.exe"],
        templates: &[
            "$XDG_CONFIG_HOME/Slack/Cache",
            "$XDG_CONFIG_HOME/Slack/Code Cache",
            "$XDG_CONFIG_HOME/Slack/GPUCache",
            "$XDG_CONFIG_HOME/Slack/DawnGraphiteCache",
            "$XDG_CONFIG_HOME/Slack/DawnWebGPUCache",
            "$XDG_CONFIG_HOME/Slack/logs",
            "~/.config/Slack/Cache",
            "~/.config/Slack/Code Cache",
            "~/.config/Slack/GPUCache",
            "~/.config/Slack/logs",
            "~/.var/app/com.slack.Slack/config/Slack/Cache",
            "~/.var/app/com.slack.Slack/config/Slack/Code Cache",
            "~/.var/app/com.slack.Slack/config/Slack/GPUCache",
            "~/.var/app/com.slack.Slack/config/Slack/logs",
            "~/snap/slack/current/.config/Slack/Cache",
            "~/snap/slack/current/.config/Slack/Code Cache",
            "~/snap/slack/current/.config/Slack/GPUCache",
            "~/snap/slack/current/.config/Slack/logs",
            "~/Library/Application Support/Slack/Cache",
            "~/Library/Application Support/Slack/Code Cache",
            "~/Library/Application Support/Slack/GPUCache",
            "~/Library/Application Support/Slack/logs",
            "~/Library/Caches/com.tinyspeck.slackmacgap",
            "%APPDATA%/Slack/Cache",
            "%APPDATA%/Slack/Code Cache",
            "%APPDATA%/Slack/GPUCache",
            "%APPDATA%/Slack/logs",
        ],
        notes: "Regenerable Slack HTTP/GPU/Code cache and logs only; Cookies and Local Storage are hard-blocked",
    },
    MessengerRootSpec {
        app_label: "Discord Temp & Electron Cache",
        guard_app_label: "Discord",
        process_names: &[
            "Discord",
            "discord",
            "Discord.exe",
            "DiscordPTB",
            "DiscordCanary",
        ],
        templates: &[
            "$XDG_CONFIG_HOME/discord/Cache",
            "$XDG_CONFIG_HOME/discord/Code Cache",
            "$XDG_CONFIG_HOME/discord/GPUCache",
            "$XDG_CONFIG_HOME/discord/DawnGraphiteCache",
            "$XDG_CONFIG_HOME/discord/DawnWebGPUCache",
            "$XDG_CONFIG_HOME/discord/logs",
            "$XDG_CONFIG_HOME/discordptb/Cache",
            "$XDG_CONFIG_HOME/discordptb/Code Cache",
            "$XDG_CONFIG_HOME/discordptb/GPUCache",
            "$XDG_CONFIG_HOME/discordcanary/Cache",
            "$XDG_CONFIG_HOME/discordcanary/Code Cache",
            "$XDG_CONFIG_HOME/discordcanary/GPUCache",
            "~/.config/discord/Cache",
            "~/.config/discord/Code Cache",
            "~/.config/discord/GPUCache",
            "~/.config/discord/logs",
            "~/.var/app/com.discordapp.Discord/config/discord/Cache",
            "~/.var/app/com.discordapp.Discord/config/discord/Code Cache",
            "~/.var/app/com.discordapp.Discord/config/discord/GPUCache",
            "~/snap/discord/current/.config/discord/Cache",
            "~/snap/discord/current/.config/discord/Code Cache",
            "~/snap/discord/current/.config/discord/GPUCache",
            "~/Library/Application Support/discord/Cache",
            "~/Library/Application Support/discord/Code Cache",
            "~/Library/Application Support/discord/GPUCache",
            "~/Library/Caches/com.hnc.Discord",
            "%APPDATA%/discord/Cache",
            "%APPDATA%/discord/Code Cache",
            "%APPDATA%/discord/GPUCache",
            "%APPDATA%/discord/logs",
            "%APPDATA%/discordptb/Cache",
            "%APPDATA%/discordcanary/Cache",
        ],
        notes: "Regenerable Discord HTTP/GPU/Code cache and logs only; Cookies and Local Storage are hard-blocked",
    },
    MessengerRootSpec {
        app_label: "WeChat Temp & Mini-Program Cache",
        guard_app_label: "WeChat",
        process_names: &["WeChat", "WeChat.exe", "wechat", "xwechat"],
        templates: &[
            "~/Library/Containers/com.tencent.xinWeChat/Data/Library/Caches",
            "~/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/*/*/Message/MessageTemp",
            "~/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/*/*/Stickers/Cache",
            "~/Documents/WeChat Files/*/FileStorage/Cache",
            "~/Documents/WeChat Files/*/FileStorage/Temp",
            "%USERPROFILE%/Documents/WeChat Files/*/FileStorage/Cache",
            "%USERPROFILE%/Documents/WeChat Files/*/FileStorage/Temp",
            "~/.xwechat/xwechat_files/*/cache",
            "~/.xwechat/xwechat_files/*/temp",
            "~/.local/share/wechat/cache",
        ],
        notes: "Regenerable WeChat temp/mini-program/sticker caches only; MSG*.db and chat archives are hard-blocked",
    },
];

/// Hard denylist predicate for messenger databases, account keys, cookies, and web storage.
///
/// Rejects `*.db`, `*.sqlite`, `*.sqlite3`, `*-wal`, `*-shm`, `MSG*`, `chat.db*`, `key_datas`,
/// `Cookies`, `Local Storage`, `Session Storage`, `IndexedDB`, `MicroMsg.db*`, `FTS*.db*`,
/// `usertag`, `settingss`, and WeChat `Msg` archive directories.
#[must_use]
pub fn is_forbidden_messenger_artifact(path: &Path) -> bool {
    if is_protected_messenger_artifact(path) {
        return true;
    }

    for comp in path.components() {
        let std::path::Component::Normal(os) = comp else {
            continue;
        };
        let seg = os.to_string_lossy();
        let lower = seg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "key_datas"
                | "cookies"
                | "cookies-journal"
                | "local storage"
                | "session storage"
                | "indexeddb"
                | "usertag"
                | "settingss"
                | "msg"
        ) {
            return true;
        }
        if lower.starts_with("msg")
            || lower.starts_with("chat.db")
            || lower.starts_with("micromsg.db")
            || (lower.starts_with("fts") && lower.contains(".db"))
            || lower.ends_with(".db")
            || lower.ends_with(".sqlite")
            || lower.ends_with(".sqlite3")
            || lower.ends_with("-wal")
            || lower.ends_with("-shm")
            || lower.ends_with("-journal")
        {
            return true;
        }
    }
    false
}

struct MessengerCacheDirInspection {
    total_bytes: u64,
    file_count: u64,
    contains_forbidden: bool,
    safe_files: Vec<(PathBuf, u64)>,
}

/// Safely measures a candidate messenger cache directory without following symlinks and verifying
/// zero forbidden database/key/cookie artifacts exist anywhere inside.
fn inspect_messenger_cache_dir_safety(
    dir: &Path,
    cancel: &CancellationToken,
) -> Result<MessengerCacheDirInspection, CleanerError> {
    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    let mut contains_forbidden = false;
    let mut safe_files = Vec::new();

    for entry_res in WalkDir::new(dir)
        .parallelism(jwalk::Parallelism::Serial)
        .skip_hidden(false)
        .follow_links(false)
    {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.file_type().is_symlink() {
            continue;
        }
        let p = entry.path();
        if is_forbidden_messenger_artifact(&p) || is_protected_cleaner_target(&p) {
            contains_forbidden = true;
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let sz = meta.len();
        total_bytes = total_bytes.saturating_add(sz);
        file_count = file_count.saturating_add(1);
        safe_files.push((p, sz));
    }

    Ok(MessengerCacheDirInspection {
        total_bytes,
        file_count,
        contains_forbidden,
        safe_files,
    })
}

/// Safety-tiered cleaner for regenerable Telegram Desktop, Slack, Discord, and WeChat caches.
///
/// Databases, account keys (`key_datas`), `Cookies`, `Local Storage`, `MSG*`, and `chat.db*`
/// are unconditionally blocked both at scan time and in `SafetyGuard`.
pub struct MessengerCacheCleaner;

#[async_trait]
impl CleanerModule for MessengerCacheCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.messenger_cache".to_string(),
            name: "Messenger Temp & Media Caches".to_string(),
            description: "Regenerable temp/media caches for Telegram Desktop, Slack, Discord, and WeChat (hard-blocks databases, key_datas, Cookies, and Local Storage)"
                .to_string(),
            category: CleanerCategory::App,
            risk: RiskLevel::Safe,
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

        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let running = list_processes_blocking_safe(ctx.inspector)?;
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut items = Vec::new();
            let mut seen = HashSet::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for spec in MESSENGER_CACHE_SPECS {
                let proc_names: Vec<String> = spec
                    .process_names
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                let active_pids = matching_process_pids(&running, &proc_names);

                for tmpl in spec.templates {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }
                    let Some(expanded) = paths.expand_template(tmpl) else {
                        continue;
                    };
                    let dirs = expand_glob_path_with_cancel(&expanded, &cancel_bg)?;

                    for cand_dir in dirs {
                        if cancel_bg.is_cancelled() {
                            return Err(CleanerError::Cancelled);
                        }
                        if !is_real_dir(&cand_dir)
                            || is_excluded(&cand_dir, &excludes)
                            || is_forbidden_messenger_artifact(&cand_dir)
                            || is_protected_cleaner_target(&cand_dir)
                        {
                            continue;
                        }
                        let canon =
                            std::fs::canonicalize(&cand_dir).unwrap_or_else(|_| cand_dir.clone());
                        if !seen.insert(canon) {
                            continue;
                        }

                        let MessengerCacheDirInspection {
                            total_bytes: dir_bytes,
                            file_count,
                            contains_forbidden,
                            safe_files,
                        } = inspect_messenger_cache_dir_safety(&cand_dir, &cancel_bg)?;
                        if dir_bytes == 0 || file_count == 0 {
                            continue;
                        }

                        if !contains_forbidden {
                            let allowed_root = cand_dir.parent().map(Path::to_path_buf);
                            total_files = total_files.saturating_add(file_count);
                            total_bytes = total_bytes.saturating_add(dir_bytes);
                            items.push(CleanItem {
                                id: make_item_id(
                                    "system.messenger_cache",
                                    &cand_dir.to_string_lossy(),
                                ),
                                cleaner_id: "system.messenger_cache".to_string(),
                                label: spec.app_label.to_string(),
                                path: cand_dir,
                                allowed_root,
                                size_bytes: dir_bytes,
                                file_count,
                                category: CleanerCategory::App,
                                risk: RiskLevel::Safe,
                                method: CleanMethod::FileDelete,
                                selected_by_default: active_pids.is_empty(),
                                requires_elevation: None,
                                active_pids: active_pids.clone(),
                                activity: None,
                                guard_process_names: proc_names.clone(),
                                guard_app_label: Some(spec.guard_app_label.to_string()),
                                notes: Some(spec.notes.to_string()),
                            });
                        } else {
                            // Defense-in-depth: never target a directory containing a forbidden
                            // artifact; only surface individual verified-safe cache leaf files.
                            for (safe_file, sz) in safe_files {
                                if sz == 0
                                    || is_excluded(&safe_file, &excludes)
                                    || is_forbidden_messenger_artifact(&safe_file)
                                    || is_protected_cleaner_target(&safe_file)
                                {
                                    continue;
                                }
                                total_files = total_files.saturating_add(1);
                                total_bytes = total_bytes.saturating_add(sz);
                                items.push(CleanItem {
                                    id: make_item_id(
                                        "system.messenger_cache",
                                        &safe_file.to_string_lossy(),
                                    ),
                                    cleaner_id: "system.messenger_cache".to_string(),
                                    label: spec.app_label.to_string(),
                                    path: safe_file,
                                    allowed_root: Some(cand_dir.clone()),
                                    size_bytes: sz,
                                    file_count: 1,
                                    category: CleanerCategory::App,
                                    risk: RiskLevel::Safe,
                                    method: CleanMethod::FileDelete,
                                    selected_by_default: active_pids.is_empty(),
                                    requires_elevation: None,
                                    active_pids: active_pids.clone(),
                                    activity: None,
                                    guard_process_names: proc_names.clone(),
                                    guard_app_label: Some(spec.guard_app_label.to_string()),
                                    notes: Some(spec.notes.to_string()),
                                });
                            }
                        }
                    }
                }
            }

            items.sort_by(|a, b| {
                b.size_bytes
                    .cmp(&a.size_bytes)
                    .then_with(|| a.path.cmp(&b.path))
            });
            Ok((items, total_files, total_bytes))
        })
        .await?;

        emit_progress(ctx, "system.messenger_cache", total_files, total_bytes);
        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use broomie_platform::{
        LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
    };
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn denylist_blocks_all_messenger_databases_keys_cookies_and_local_storage() {
        let forbidden = [
            "/home/u/.local/share/TelegramDesktop/tdata/key_datas",
            "/home/u/.local/share/TelegramDesktop/tdata/user_data/cache/sneaky.db",
            "/home/u/.local/share/TelegramDesktop/tdata/user_data/cache/history.sqlite",
            "/home/u/.local/share/TelegramDesktop/tdata/user_data/cache/history.sqlite3",
            "/home/u/.local/share/TelegramDesktop/tdata/user_data/cache/state.db-wal",
            "/home/u/.local/share/TelegramDesktop/tdata/user_data/cache/state.db-shm",
            "/home/u/.config/Slack/Cookies",
            "/home/u/.config/Slack/Local Storage/leveldb/000003.log",
            "/home/u/.config/discord/Local Storage/leveldb/000005.ldb",
            "/Users/u/Library/Messages/chat.db",
            "/Users/u/Library/Messages/chat.db-wal",
            r"C:\Users\u\Documents\WeChat Files\wxid_1\Msg\MSG0.db",
            r"C:\Users\u\Documents\WeChat Files\wxid_1\Msg\MicroMsg.db",
        ];
        for raw in forbidden {
            assert!(
                is_forbidden_messenger_artifact(Path::new(raw)),
                "expected forbidden messenger artifact: {raw}"
            );
        }

        let safe = [
            "/home/u/.local/share/TelegramDesktop/tdata/user_data/cache/img_001.webp",
            "/home/u/.config/Slack/Cache/Cache_Data/f_000001",
            "/home/u/.config/discord/Code Cache/js/chunk_01",
            r"C:\Users\u\Documents\WeChat Files\wxid_1\FileStorage\Cache\thumb_1.jpg",
        ];
        for raw in safe {
            assert!(
                !is_forbidden_messenger_artifact(Path::new(raw)),
                "expected safe messenger cache path: {raw}"
            );
        }
    }

    #[tokio::test]
    async fn messenger_cleaner_selects_only_safe_caches_and_never_touches_dbs_or_keys() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Ubuntu),
            arch: "x86_64".into(),
            hostname: "test".into(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };

        // Telegram: safe cache + key_datas + sneaky .db inside cache
        let tg_cache = home.join(".local/share/TelegramDesktop/tdata/user_data/cache");
        let tg_tdata = home.join(".local/share/TelegramDesktop/tdata");
        std::fs::create_dir_all(&tg_cache).unwrap();
        std::fs::write(tg_cache.join("sticker.webp"), vec![1u8; 2048]).unwrap();
        std::fs::write(tg_cache.join("rogue.sqlite3"), vec![2u8; 4096]).unwrap();
        std::fs::write(tg_tdata.join("key_datas"), vec![3u8; 512]).unwrap();

        // Slack: safe Cache + forbidden Cookies & Local Storage
        let slack_cache = home.join(".config/Slack/Cache");
        let slack_ls = home.join(".config/Slack/Local Storage");
        std::fs::create_dir_all(&slack_cache).unwrap();
        std::fs::create_dir_all(&slack_ls).unwrap();
        std::fs::write(slack_cache.join("f_0001"), vec![4u8; 1024]).unwrap();
        std::fs::write(home.join(".config/Slack/Cookies"), vec![5u8; 1024]).unwrap();
        std::fs::write(slack_ls.join("db.sqlite"), vec![6u8; 1024]).unwrap();

        // WeChat: safe FileStorage/Cache + forbidden Msg/MSG0.db
        let wx_cache = home.join("Documents/WeChat Files/wxid_abc/FileStorage/Cache");
        let wx_msg = home.join("Documents/WeChat Files/wxid_abc/Msg");
        std::fs::create_dir_all(&wx_cache).unwrap();
        std::fs::create_dir_all(&wx_msg).unwrap();
        std::fs::write(wx_cache.join("preview.png"), vec![7u8; 1536]).unwrap();
        std::fs::write(wx_msg.join("MSG0.db"), vec![8u8; 8192]).unwrap();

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
        let cleaner = MessengerCacheCleaner;
        let items = cleaner.scan(&ctx, &CancellationToken::new()).await.unwrap();

        assert!(!items.is_empty());
        for item in &items {
            assert!(
                !is_forbidden_messenger_artifact(&item.path),
                "messenger cleaner emitted forbidden path: {}",
                item.path.display()
            );
            let s = item.path.to_string_lossy();
            assert!(!s.contains("key_datas"));
            assert!(!s.contains("Cookies"));
            assert!(!s.contains("Local Storage"));
            assert!(!s.contains("MSG0.db"));
            assert!(!s.contains("rogue.sqlite3"));
        }
        assert!(items.iter().any(|i| i.path.ends_with("sticker.webp")));
        assert!(items.iter().any(|i| i.path.ends_with("Slack/Cache")));
        assert!(items.iter().any(|i| i.path.ends_with("FileStorage/Cache")));
    }

    #[tokio::test]
    async fn messenger_cleaner_scopes_active_pids_per_app() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Ubuntu),
            arch: "x86_64".into(),
            hostname: "test".into(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };

        let slack_cache = home.join(".config/Slack/Cache");
        let discord_cache = home.join(".config/discord/Cache");
        std::fs::create_dir_all(&slack_cache).unwrap();
        std::fs::create_dir_all(&discord_cache).unwrap();
        std::fs::write(slack_cache.join("f1"), vec![1u8; 1024]).unwrap();
        std::fs::write(discord_cache.join("f2"), vec![2u8; 1024]).unwrap();

        let inspector = MockProcessBackend::new(
            vec![broomie_platform::ProcessInfo {
                pid: 4242,
                ppid: Some(1),
                pgid: Some(4242),
                name: "slack".to_string(),
                cmd: vec!["slack".to_string()],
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
        let items = MessengerCacheCleaner
            .scan(&ctx, &CancellationToken::new())
            .await
            .unwrap();

        let slack = items
            .iter()
            .find(|i| i.path.ends_with("Slack/Cache"))
            .unwrap();
        let discord = items
            .iter()
            .find(|i| i.path.ends_with("discord/Cache"))
            .unwrap();
        assert_eq!(slack.active_pids, vec![4242]);
        assert!(!slack.selected_by_default);
        assert!(
            discord.active_pids.is_empty(),
            "running Slack must not lock Discord"
        );
        assert!(discord.selected_by_default);
    }
}
