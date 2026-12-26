use std::env;
use std::path::{Path, PathBuf};

use directories::BaseDirs;
#[cfg(not(target_os = "linux"))]
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::error::PlatformError;

/// Returns `true` when `home` matches the host OS user home directory and is NOT an isolated
/// `BROOMIE_HOME` override (such as synthetic test homes or sandboxed runs).
#[must_use]
pub fn is_real_home_dir(home: &Path) -> bool {
    if env::var_os("BROOMIE_HOME")
        .map(PathBuf::from)
        .is_some_and(|p| p.is_absolute())
    {
        return false;
    }
    #[cfg(windows)]
    let real_home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"));
    #[cfg(not(windows))]
    let real_home = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE"));
    real_home
        .map(PathBuf::from)
        .is_some_and(|real| real == home)
}

/// Resolved OS-standard and user directories for `broomie` and path template expansion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandardPaths {
    /// User home directory (`~`, `$HOME`, `%USERPROFILE%`).
    pub home: PathBuf,
    /// `broomie` configuration directory (e.g. `~/.config/broomie`).
    pub config_dir: PathBuf,
    /// `broomie` persistent data directory (e.g. `~/.local/share/broomie`).
    pub data_dir: PathBuf,
    /// `broomie` cache directory (e.g. `~/.cache/broomie`).
    pub cache_dir: PathBuf,
    /// `broomie` runtime/log state directory (e.g. `~/.local/state/broomie`).
    pub state_dir: PathBuf,
    /// User/system temporary directory.
    pub temp_dir: PathBuf,
    /// User trash directories for inspection/cleaning.
    pub trash_dirs: Vec<PathBuf>,
}

impl StandardPaths {
    /// Returns `true` when `self.home` is the real host user home (not an isolated
    /// `BROOMIE_HOME` override or synthetic `StandardPaths::for_home(...)` test directory).
    #[must_use]
    pub fn is_real_home(&self) -> bool {
        is_real_home_dir(&self.home)
    }

    /// Resolves OS-standard paths: uses `~/.config/broomie/` (XDG) on Linux, and
    /// `directories::ProjectDirs` / `BaseDirs` on macOS/Windows while also checking
    /// `~/.config/broomie/` as a compatibility fallback if config/rules exist there.
    pub fn resolve() -> Result<Self, PlatformError> {
        if let Some(override_home) = env::var_os("BROOMIE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            return Ok(Self::for_home(override_home));
        }

        let base = BaseDirs::new().ok_or_else(|| {
            PlatformError::PathResolution("unable to locate user home directory".to_string())
        })?;
        let home = base.home_dir().to_path_buf();

        #[cfg(target_os = "linux")]
        {
            let xdg_config = env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".config"));
            let xdg_data = env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".local").join("share"));
            let xdg_cache = env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".cache"));
            let xdg_state = env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".local").join("state"));

            let temp_dir = env::temp_dir();
            let trash_dirs = vec![xdg_data.join("Trash")];

            Ok(Self {
                home,
                config_dir: xdg_config.join("broomie"),
                data_dir: xdg_data.join("broomie"),
                cache_dir: xdg_cache.join("broomie"),
                state_dir: xdg_state.join("broomie"),
                temp_dir,
                trash_dirs,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let proj = ProjectDirs::from("io", "broomie", "broomie");
            let compat_config = home.join(".config").join("broomie");
            let compat_exists =
                compat_config.join("config.toml").exists() || compat_config.join("rules").exists();

            let config_dir = if compat_exists {
                compat_config
            } else if let Some(ref p) = proj {
                p.config_dir().to_path_buf()
            } else {
                compat_config
            };

            let data_dir = proj
                .as_ref()
                .map(|p| p.data_local_dir().to_path_buf())
                .unwrap_or_else(|| home.join(".local").join("share").join("broomie"));
            let cache_dir = proj
                .as_ref()
                .map(|p| p.cache_dir().to_path_buf())
                .unwrap_or_else(|| home.join(".cache").join("broomie"));
            let state_dir = proj
                .as_ref()
                .and_then(|p| p.state_dir().map(Path::to_path_buf))
                .unwrap_or_else(|| data_dir.join("state"));
            let temp_dir = env::temp_dir();

            #[cfg(target_os = "macos")]
            let trash_dirs = {
                let uid = current_effective_uid();
                let volumes = crate::fs_probe::list_mounted_volumes();
                collect_macos_trash_dirs(&home, uid, &volumes)
            };
            #[cfg(target_os = "windows")]
            let trash_dirs = {
                let volumes = crate::fs_probe::list_mounted_volumes();
                collect_windows_recycle_bin_dirs(env::var_os("SystemDrive").as_deref(), &volumes)
            };
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            let trash_dirs = Vec::new();

            Ok(Self {
                home,
                config_dir,
                data_dir,
                cache_dir,
                state_dir,
                temp_dir,
                trash_dirs,
            })
        }
    }

    /// Deterministic test fixture constructor rooted entirely under `home`.
    pub fn for_home(home: PathBuf) -> Self {
        let config_dir = home.join(".config").join("broomie");
        let data_dir = home.join(".local").join("share").join("broomie");
        let cache_dir = home.join(".cache").join("broomie");
        let state_dir = home.join(".local").join("state").join("broomie");
        let temp_dir = home.join("tmp");
        let trash_dirs = vec![home.join(".local").join("share").join("Trash")];
        Self {
            home,
            config_dir,
            data_dir,
            cache_dir,
            state_dir,
            temp_dir,
            trash_dirs,
        }
    }

    /// Expands path templates (`~`, `$HOME`, `$XDG_*_HOME`, `%LOCALAPPDATA%`, `%APPDATA%`,
    /// `%USERPROFILE%`, `%TEMP%`, `$TMPDIR`) while preserving glob wildcards (`*`, `?`, `[...]`).
    pub fn expand_template(&self, template: &str) -> Option<PathBuf> {
        let trimmed = template.trim();
        if trimmed.is_empty() {
            return None;
        }

        let normalized = trimmed.replace('\\', "/");

        let xdg_config = self.resolve_xdg_base("XDG_CONFIG_HOME", &self.config_dir, ".config");
        let xdg_data = self.resolve_xdg_base("XDG_DATA_HOME", &self.data_dir, ".local/share");
        let xdg_cache = self.resolve_xdg_base("XDG_CACHE_HOME", &self.cache_dir, ".cache");
        let xdg_state = self.resolve_xdg_base("XDG_STATE_HOME", &self.state_dir, ".local/state");
        let appdata = self.windows_appdata_dir("APPDATA", "Roaming");
        let local_appdata = self.windows_appdata_dir("LOCALAPPDATA", "Local");

        let expanded = if normalized == "~" {
            return Some(self.home.clone());
        } else if let Some(rest) = normalized.strip_prefix("~/") {
            return join_relative(&self.home, rest);
        } else {
            let mut s = normalized;
            let replacements: [(&str, &Path); 6] = [
                ("HOME", &self.home),
                ("XDG_CONFIG_HOME", &xdg_config),
                ("XDG_DATA_HOME", &xdg_data),
                ("XDG_CACHE_HOME", &xdg_cache),
                ("XDG_STATE_HOME", &xdg_state),
                ("TMPDIR", &self.temp_dir),
            ];
            for (name, path) in replacements {
                let value = path.to_string_lossy();
                s = replace_shell_var(&s, name, &value);
            }

            let win_replacements: [(&str, &Path); 5] = [
                ("%USERPROFILE%", &self.home),
                ("%LOCALAPPDATA%", &local_appdata),
                ("%APPDATA%", &appdata),
                ("%TEMP%", &self.temp_dir),
                ("%TMP%", &self.temp_dir),
            ];
            for (token, path) in win_replacements {
                if s.contains(token) {
                    s = s.replace(token, &path.to_string_lossy());
                }
            }
            s
        };

        // Reject unresolved environment variable tokens like `$UNKNOWN/foo` or `%UNKNOWN%/foo`.
        if has_unresolved_var(&expanded) {
            return None;
        }

        Some(PathBuf::from(expanded))
    }

    /// Returns the path to `config.toml`.
    pub fn broomie_config_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// Returns the user rule override directory (`~/.config/broomie/rules`).
    pub fn broomie_user_rules_dir(&self) -> PathBuf {
        self.config_dir.join("rules")
    }

    /// Returns the Junk Radar and Audit Log SQLite database path (`telemetry.db`).
    pub fn broomie_telemetry_db(&self) -> PathBuf {
        self.data_dir.join("telemetry.db")
    }

    /// Returns the file path used for `broomie` file logging.
    pub fn broomie_log_file(&self) -> PathBuf {
        self.state_dir.join("broomie.log")
    }

    fn resolve_xdg_base(&self, env_key: &str, dir: &Path, fallback_rel: &str) -> PathBuf {
        if dir.ends_with("broomie")
            && let Some(parent) = dir.parent()
        {
            return parent.to_path_buf();
        }
        if let Some(real_home) = BaseDirs::new().map(|b| b.home_dir().to_path_buf())
            && real_home == self.home
            && let Some(val) = env::var_os(env_key)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        {
            return val;
        }
        self.home.join(fallback_rel)
    }

    fn windows_appdata_dir(&self, env_key: &str, appdata_sub: &str) -> PathBuf {
        if cfg!(target_os = "windows")
            && let Some(real_home) = BaseDirs::new().map(|b| b.home_dir().to_path_buf())
            && real_home == self.home
            && let Some(val) = env::var_os(env_key)
        {
            return PathBuf::from(val);
        }
        self.home.join("AppData").join(appdata_sub)
    }
}

fn join_relative(base: &Path, rest: &str) -> Option<PathBuf> {
    if has_unresolved_var(rest) {
        return None;
    }
    let mut out = base.to_path_buf();
    for seg in rest.split('/') {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    Some(out)
}

fn replace_shell_var(input: &str, name: &str, value: &str) -> String {
    if !input.contains('$') {
        return input.to_string();
    }
    let braced = format!("${{{name}}}");
    let out = if input.contains(&braced) {
        input.replace(&braced, value)
    } else {
        input.to_string()
    };
    let bare = format!("${name}");
    if !out.contains(&bare) {
        return out;
    }
    let mut result = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(pos) = rest.find(&bare) {
        result.push_str(&rest[..pos]);
        let after = &rest[pos + bare.len()..];
        let next_byte = after.as_bytes().first().copied();
        let is_word_boundary = next_byte.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_'));
        if is_word_boundary {
            result.push_str(value);
        } else {
            result.push_str(&bare);
        }
        rest = after;
    }
    result.push_str(rest);
    result
}

fn has_unresolved_var(s: &str) -> bool {
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'$' {
            let next = bytes.get(idx + 1).copied().unwrap_or(0);
            if next.is_ascii_alphabetic() || next == b'{' || next == b'_' {
                return true;
            }
        }
        if b == b'%'
            && let Some(end) = s[idx + 1..].find('%')
            && end > 0
        {
            let inner = &s[idx + 1..idx + 1 + end];
            if inner
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn current_effective_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

#[cfg(any(target_os = "macos", test))]
fn collect_macos_trash_dirs(
    home: &Path,
    uid: u32,
    volumes: &[crate::fs_probe::MountedVolumeInfo],
) -> Vec<PathBuf> {
    let mut dirs = vec![home.join(".Trash")];
    let uid_str = uid.to_string();
    let mut known_mounts = std::collections::HashSet::new();

    for vol in volumes {
        if !vol.mount_point.starts_with("/Volumes") || vol.mount_point == Path::new("/Volumes") {
            continue;
        }
        known_mounts.insert(vol.mount_point.clone());
        if vol.is_read_only || vol.is_disk_image {
            continue;
        }
        let vol_trashes = vol.mount_point.join(".Trashes");
        let per_user = vol_trashes.join(&uid_str);
        let chosen = if per_user.is_dir() {
            per_user
        } else {
            vol_trashes
        };
        if !dirs.contains(&chosen) {
            dirs.push(chosen);
        }
    }

    if let Ok(entries) = std::fs::read_dir("/Volumes") {
        for entry in entries.flatten() {
            let path = entry.path();
            if known_mounts.contains(&path) {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                let vol_trashes = path.join(".Trashes");
                let per_user = vol_trashes.join(&uid_str);
                let chosen = if per_user.is_dir() {
                    per_user
                } else {
                    vol_trashes
                };
                if !dirs.contains(&chosen) && (chosen.exists() || path.join(".Trashes").exists()) {
                    dirs.push(chosen);
                }
            }
        }
    }

    dirs
}

#[cfg(any(target_os = "windows", test))]
fn collect_windows_recycle_bin_dirs(
    system_drive: Option<&std::ffi::OsStr>,
    volumes: &[crate::fs_probe::MountedVolumeInfo],
) -> Vec<PathBuf> {
    let primary = windows_recycle_bin_dir(system_drive);
    let mut dirs = vec![primary.clone()];
    let mut seen_lower = std::collections::HashSet::new();
    seen_lower.insert(primary.to_string_lossy().to_ascii_lowercase());

    for vol in volumes {
        if vol.is_read_only || vol.is_disk_image {
            continue;
        }
        let candidate = join_windows_mount_recycle_bin(&vol.mount_point.to_string_lossy());
        let key = candidate.to_string_lossy().to_ascii_lowercase();
        if seen_lower.insert(key) {
            dirs.push(candidate);
        }
    }

    dirs
}

#[cfg(any(target_os = "windows", test))]
fn join_windows_mount_recycle_bin(mount_point: &str) -> PathBuf {
    let mut base = mount_point.trim().to_string();
    if base.is_empty() {
        base.push_str(r"C:\");
    }
    if !base.ends_with(['\\', '/']) {
        base.push('\\');
    }
    base.push_str("$Recycle.Bin");
    PathBuf::from(base)
}

#[cfg(any(target_os = "windows", test))]
fn windows_recycle_bin_dir(system_drive: Option<&std::ffi::OsStr>) -> PathBuf {
    let drive = system_drive
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    join_windows_mount_recycle_bin(&drive)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_home_and_derived_paths() {
        let home = PathBuf::from("/tmp/broomie-test-home");
        let paths = StandardPaths::for_home(home.clone());
        assert_eq!(paths.home, home);
        assert_eq!(
            paths.broomie_config_path(),
            home.join(".config/broomie/config.toml")
        );
        assert_eq!(
            paths.broomie_user_rules_dir(),
            home.join(".config/broomie/rules")
        );
        assert_eq!(
            paths.broomie_telemetry_db(),
            home.join(".local/share/broomie/telemetry.db")
        );
        assert_eq!(
            paths.broomie_log_file(),
            home.join(".local/state/broomie/broomie.log")
        );
    }

    #[test]
    fn expand_template_vars_and_globs() {
        let home = PathBuf::from("/tmp/test-user");
        let paths = StandardPaths::for_home(home.clone());

        assert_eq!(paths.expand_template("~"), Some(home.clone()));
        assert_eq!(
            paths.expand_template("~/Library/Caches/Foo/*"),
            Some(home.join("Library/Caches/Foo/*"))
        );
        assert_eq!(
            paths.expand_template("$XDG_CACHE_HOME/mozilla/firefox/*/cache2"),
            Some(home.join(".cache/mozilla/firefox/*/cache2"))
        );
        assert_eq!(
            paths.expand_template("${XDG_CONFIG_HOME}/Code/Cache"),
            Some(home.join(".config/Code/Cache"))
        );
        assert_eq!(
            paths.expand_template("$XDG_DATA_HOME/Trash"),
            Some(home.join(".local/share/Trash"))
        );
        assert_eq!(
            paths.expand_template("$HOME/.cargo/registry"),
            Some(home.join(".cargo/registry"))
        );
        assert_eq!(
            paths.expand_template("%LOCALAPPDATA%/Mozilla/Firefox/Profiles/*/cache2"),
            Some(home.join("AppData/Local/Mozilla/Firefox/Profiles/*/cache2"))
        );
        assert_eq!(
            paths.expand_template("%APPDATA%/Code/CachedData"),
            Some(home.join("AppData/Roaming/Code/CachedData"))
        );
        assert_eq!(
            paths.expand_template("%TEMP%/broomie"),
            Some(home.join("tmp/broomie"))
        );
        assert_eq!(paths.expand_template(""), None);
        assert_eq!(paths.expand_template("$UNRESOLVED_ENV_VAR/foo"), None);
        assert_eq!(paths.expand_template("%UNRESOLVED_VAR%/foo"), None);
    }

    #[test]
    fn resolve_returns_valid_paths() {
        let paths = StandardPaths::resolve().expect("StandardPaths::resolve should succeed");
        assert!(paths.home.is_absolute());
        #[cfg(target_os = "linux")]
        assert!(paths.config_dir.ends_with("broomie"));
        #[cfg(target_os = "macos")]
        assert!(
            paths.config_dir.ends_with("broomie")
                || paths.config_dir.ends_with("io.broomie.broomie")
        );
        #[cfg(target_os = "windows")]
        assert!(paths.config_dir.ends_with("broomie") || paths.config_dir.ends_with("config"));
        assert!(paths.broomie_telemetry_db().ends_with("telemetry.db"));
    }

    #[test]
    fn expand_template_xdg_vars_work_with_project_dirs_layout() {
        let home = PathBuf::from("/tmp/mac-user");
        let paths = StandardPaths {
            home: home.clone(),
            config_dir: home.join("Library/Application Support/io.broomie.broomie"),
            data_dir: home.join("Library/Application Support/io.broomie.broomie"),
            cache_dir: home.join("Library/Caches/io.broomie.broomie"),
            state_dir: home.join("Library/Application Support/io.broomie.broomie/state"),
            temp_dir: home.join("tmp"),
            trash_dirs: vec![home.join(".Trash")],
        };

        assert_eq!(
            paths.expand_template("$XDG_CONFIG_HOME/nvim"),
            Some(home.join(".config/nvim"))
        );
        assert_eq!(
            paths.expand_template("$XDG_DATA_HOME/containers"),
            Some(home.join(".local/share/containers"))
        );
        assert_eq!(
            paths.expand_template("$XDG_CACHE_HOME/huggingface"),
            Some(home.join(".cache/huggingface"))
        );
        assert_eq!(
            paths.expand_template("$XDG_STATE_HOME/nvim"),
            Some(home.join(".local/state/nvim"))
        );
    }

    #[test]
    fn windows_recycle_bin_dir_formats_drive_without_trailing_slash() {
        use std::ffi::OsStr;

        assert_eq!(
            windows_recycle_bin_dir(Some(OsStr::new("C:"))),
            PathBuf::from(r"C:\$Recycle.Bin")
        );
        assert_eq!(
            windows_recycle_bin_dir(Some(OsStr::new(r"C:\"))),
            PathBuf::from(r"C:\$Recycle.Bin")
        );
        assert_eq!(
            windows_recycle_bin_dir(Some(OsStr::new("D:"))),
            PathBuf::from(r"D:\$Recycle.Bin")
        );
        assert_eq!(
            windows_recycle_bin_dir(None),
            PathBuf::from(r"C:\$Recycle.Bin")
        );
    }

    #[test]
    fn collects_macos_volumes_trashes_and_windows_multi_volume_recycle_bins() {
        use crate::fs_probe::MountedVolumeInfo;

        let mac_home = PathBuf::from("/Users/alice");
        let mac_vols = vec![
            MountedVolumeInfo {
                mount_point: PathBuf::from("/"),
                name: "Macintosh HD".to_string(),
                filesystem: "apfs".to_string(),
                total_bytes: 1000,
                available_bytes: 500,
                used_bytes: 500,
                is_read_only: false,
                is_removable: false,
                is_disk_image: false,
            },
            MountedVolumeInfo {
                mount_point: PathBuf::from("/Volumes/BackupSSD"),
                name: "BackupSSD".to_string(),
                filesystem: "apfs".to_string(),
                total_bytes: 1000,
                available_bytes: 500,
                used_bytes: 500,
                is_read_only: false,
                is_removable: true,
                is_disk_image: false,
            },
            MountedVolumeInfo {
                mount_point: PathBuf::from("/Volumes/BroomieDMG"),
                name: "BroomieDMG".to_string(),
                filesystem: "hfs".to_string(),
                total_bytes: 1000,
                available_bytes: 0,
                used_bytes: 1000,
                is_read_only: true,
                is_removable: true,
                is_disk_image: true,
            },
        ];
        let mac_trashes = collect_macos_trash_dirs(&mac_home, 501, &mac_vols);
        assert!(mac_trashes.contains(&mac_home.join(".Trash")));
        assert!(mac_trashes.contains(&PathBuf::from("/Volumes/BackupSSD/.Trashes")));
        assert!(
            !mac_trashes
                .iter()
                .any(|p| p.to_string_lossy().contains("BroomieDMG"))
        );

        let paths = StandardPaths::for_home(PathBuf::from("/home/alice"));
        assert_eq!(
            paths.expand_template("$HOME/cache"),
            Some(PathBuf::from("/home/alice/cache"))
        );
        assert_eq!(
            paths.expand_template("${HOME}/cache"),
            Some(PathBuf::from("/home/alice/cache"))
        );
        assert_eq!(
            paths.expand_template("${HOME}_dir/cache"),
            Some(PathBuf::from("/home/alice_dir/cache"))
        );
        assert_eq!(
            paths.expand_template("$HOME_DIR/cache"),
            None,
            "$HOME must not corrupt longer variable names like $HOME_DIR"
        );

        let win_vols = vec![
            MountedVolumeInfo {
                mount_point: PathBuf::from(r"C:\"),
                name: "OS".to_string(),
                filesystem: "ntfs".to_string(),
                total_bytes: 1000,
                available_bytes: 500,
                used_bytes: 500,
                is_read_only: false,
                is_removable: false,
                is_disk_image: false,
            },
            MountedVolumeInfo {
                mount_point: PathBuf::from(r"D:\"),
                name: "Games".to_string(),
                filesystem: "ntfs".to_string(),
                total_bytes: 1000,
                available_bytes: 500,
                used_bytes: 500,
                is_read_only: false,
                is_removable: false,
                is_disk_image: false,
            },
            MountedVolumeInfo {
                mount_point: PathBuf::from(r"E:\"),
                name: "DVD".to_string(),
                filesystem: "udf".to_string(),
                total_bytes: 1000,
                available_bytes: 0,
                used_bytes: 1000,
                is_read_only: true,
                is_removable: true,
                is_disk_image: true,
            },
        ];
        let win_bins =
            collect_windows_recycle_bin_dirs(Some(std::ffi::OsStr::new("C:")), &win_vols);
        assert_eq!(
            win_bins,
            vec![
                PathBuf::from(r"C:\$Recycle.Bin"),
                PathBuf::from(r"D:\$Recycle.Bin"),
            ]
        );
    }
}
