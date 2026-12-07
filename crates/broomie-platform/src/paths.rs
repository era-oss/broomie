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

            let mut trash_dirs = Vec::new();
            if cfg!(target_os = "macos") {
                trash_dirs.push(home.join(".Trash"));
            } else if cfg!(target_os = "windows") {
                trash_dirs.push(windows_recycle_bin_dir(
                    env::var_os("SystemDrive").as_deref(),
                ));
            }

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
            let replacements: [(&str, &Path); 12] = [
                ("${HOME}", &self.home),
                ("$HOME", &self.home),
                ("${XDG_CONFIG_HOME}", &xdg_config),
                ("$XDG_CONFIG_HOME", &xdg_config),
                ("${XDG_DATA_HOME}", &xdg_data),
                ("$XDG_DATA_HOME", &xdg_data),
                ("${XDG_CACHE_HOME}", &xdg_cache),
                ("$XDG_CACHE_HOME", &xdg_cache),
                ("${XDG_STATE_HOME}", &xdg_state),
                ("$XDG_STATE_HOME", &xdg_state),
                ("${TMPDIR}", &self.temp_dir),
                ("$TMPDIR", &self.temp_dir),
            ];
            for (token, path) in replacements {
                if s.contains(token) {
                    s = s.replace(token, &path.to_string_lossy());
                }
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

#[cfg(any(not(target_os = "linux"), test))]
fn windows_recycle_bin_dir(system_drive: Option<&std::ffi::OsStr>) -> PathBuf {
    let mut base = system_drive
        .map(|s| s.to_string_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r"C:\".to_string());
    if !base.ends_with(['\\', '/']) {
        base.push('\\');
    }
    base.push_str("$Recycle.Bin");
    PathBuf::from(base)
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
}
