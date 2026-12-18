//! Strictly user-scope file-manager context menu registration and inspection.
//!
//! Zero root/administrator privileges are ever requested or required:
//! - **macOS:** `~/Library/Services/Broomie-*.workflow` Automator Quick Actions
//! - **Linux:** Dolphin KIO service menu (`~/.local/share/kio/servicemenus/broomie.desktop`)
//!   and Nautilus scripts (`~/.local/share/nautilus/scripts/Broomie-*`)
//! - **Windows:** Per-user `HKCU\Software\Classes\Directory\shell\Broomie*` and
//!   `HKCU\Software\Classes\*\shell\Broomie*` Explorer shell verbs

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::PlatformError;
use crate::paths::StandardPaths;

const DOLPHIN_DESKTOP_FILENAME: &str = "broomie.desktop";

/// Supported file-manager context menu actions exposed by Broomie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextMenuAction {
    /// Force-uninstall an app/bundle/target and inspect leftovers (`broomie uninstall --force`).
    DeepUninstall,
    /// Open Space Lens disk analysis for the selected folder (`broomie analyze`).
    InspectSpaceLens,
    /// Scan the selected folder for exact duplicate files (`broomie dupes`).
    DedupeFolder,
}

impl ContextMenuAction {
    /// All three user-scope context menu actions in display order.
    pub const ALL: [Self; 3] = [
        Self::DeepUninstall,
        Self::InspectSpaceLens,
        Self::DedupeFolder,
    ];

    /// Stable machine-readable identifier (`snake_case`).
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::DeepUninstall => "deep_uninstall",
            Self::InspectSpaceLens => "inspect_space_lens",
            Self::DedupeFolder => "dedupe_folder",
        }
    }

    /// Human-readable menu label shown in the OS file manager.
    #[must_use]
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::DeepUninstall => "Deep Uninstall with Broomie",
            Self::InspectSpaceLens => "Inspect in Space Lens",
            Self::DedupeFolder => "Dedupe Folder",
        }
    }

    /// macOS `~/Library/Services/` Automator Quick Action bundle directory name.
    #[must_use]
    pub const fn macos_workflow_dir_name(self) -> &'static str {
        match self {
            Self::DeepUninstall => "Broomie-Deep-Uninstall.workflow",
            Self::InspectSpaceLens => "Broomie-Inspect-Space-Lens.workflow",
            Self::DedupeFolder => "Broomie-Dedupe-Folder.workflow",
        }
    }

    /// Linux Nautilus script filename under `~/.local/share/nautilus/scripts/`.
    #[must_use]
    pub const fn linux_nautilus_script_name(self) -> &'static str {
        match self {
            Self::DeepUninstall => "Broomie-Deep-Uninstall",
            Self::InspectSpaceLens => "Broomie-Inspect-Space-Lens",
            Self::DedupeFolder => "Broomie-Dedupe-Folder",
        }
    }

    /// Linux KDE Dolphin `[Desktop Action <id>]` identifier.
    #[must_use]
    pub const fn linux_dolphin_action_id(self) -> &'static str {
        match self {
            Self::DeepUninstall => "broomie-deep-uninstall",
            Self::InspectSpaceLens => "broomie-space-lens",
            Self::DedupeFolder => "broomie-dedupe-folder",
        }
    }

    /// Windows Explorer `HKCU\Software\Classes\...\shell\<verb>` subkey name.
    #[must_use]
    pub const fn windows_verb_name(self) -> &'static str {
        match self {
            Self::DeepUninstall => "BroomieDeepUninstall",
            Self::InspectSpaceLens => "BroomieSpaceLens",
            Self::DedupeFolder => "BroomieDedupeFolder",
        }
    }

    /// CLI subcommand arguments inserted between the `broomie` binary and the target path.
    #[must_use]
    pub const fn cli_subcommand_args(self) -> &'static [&'static str] {
        match self {
            Self::DeepUninstall => &["uninstall", "--force"],
            Self::InspectSpaceLens => &["analyze"],
            Self::DedupeFolder => &["dupes"],
        }
    }

    /// Uniform Type Identifier accepted by macOS Finder Quick Actions (`NSSendFileTypes`).
    #[must_use]
    pub const fn macos_send_file_type(self) -> &'static str {
        match self {
            Self::DeepUninstall => "public.item",
            Self::InspectSpaceLens | Self::DedupeFolder => "public.folder",
        }
    }

    /// Whether this action applies to arbitrary files in addition to folders.
    #[must_use]
    pub const fn supports_files(self) -> bool {
        matches!(self, Self::DeepUninstall)
    }
}

/// Target operating system for user-scope file-manager context menus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextMenuOs {
    MacOs,
    Linux,
    Windows,
}

impl ContextMenuOs {
    /// Detects the active host OS for context menu registration.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            Self::Linux
        }
    }
}

/// Installation state for a single OS file-manager integration target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuTargetStatus {
    pub backend: String,
    pub action: String,
    pub location: String,
    pub installed: bool,
}

/// Aggregated status returned by context menu status/install/uninstall operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuStatus {
    pub os: ContextMenuOs,
    pub installed: bool,
    pub partially_installed: bool,
    pub dry_run: bool,
    pub broomie_exe: String,
    pub targets: Vec<ContextMenuTargetStatus>,
    pub detail: String,
}

/// Declarative per-user Windows Explorer shell verb registration plan (`HKCU` only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsShellVerbPlan {
    /// Registry subkey relative to `HKEY_CURRENT_USER` (never `HKLM`).
    pub hkcu_subkey: String,
    /// Action identifier.
    pub action_id: String,
    /// Menu label shown in Windows Explorer.
    pub label: String,
    /// Optional icon string (`"<exe>,0"`).
    pub icon: String,
    /// Command line written to `<subkey>\command` default `(REG_SZ)` value.
    pub command: String,
}

/// Abstraction over user-scope `HKCU\Software\Classes` shell verb persistence for testing.
pub trait WindowsShellMenuStore: Send + Sync {
    /// Returns `true` when `hkcu_subkey` and its `\command` subkey exist under `HKCU`.
    fn verb_exists(&self, hkcu_subkey: &str) -> Result<bool, PlatformError>;
    /// Creates or updates `hkcu_subkey` (`(Default)` label, `Icon`) and `<hkcu_subkey>\command`.
    fn write_verb(&self, verb: &WindowsShellVerbPlan) -> Result<(), PlatformError>;
    /// Deletes `hkcu_subkey` recursively under `HKCU` idempotently.
    fn delete_verb_tree(&self, hkcu_subkey: &str) -> Result<(), PlatformError>;
}

/// Live Windows Explorer per-user (`HKCU\Software\Classes`) shell verb store.
#[cfg(target_os = "windows")]
#[derive(Debug, Default)]
pub struct NativeWindowsShellMenuStore;

#[cfg(target_os = "windows")]
mod windows_native {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegSetValueExW,
    };

    use super::{NativeWindowsShellMenuStore, WindowsShellMenuStore, WindowsShellVerbPlan};
    use crate::error::PlatformError;

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid open registry key handle returned by
                // `RegOpenKeyExW` or `RegCreateKeyExW` and is closed once on drop.
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn encode_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn ensure_hkcu_prefix_safe(subkey: &str) -> Result<(), PlatformError> {
        if subkey.starts_with(r"Software\Classes\Directory\shell\Broomie")
            || subkey.starts_with(r"Software\Classes\*\shell\Broomie")
        {
            Ok(())
        } else {
            Err(PlatformError::Unsupported(format!(
                "refusing non-user-shell HKCU subkey: {subkey}"
            )))
        }
    }

    fn set_sz_value(hkey: HKEY, name: Option<&str>, val: &str) -> Result<(), PlatformError> {
        let wide_name = name.map(encode_wide_null);
        let name_ptr = wide_name
            .as_ref()
            .map_or(std::ptr::null(), |buf| buf.as_ptr());
        let wide_val = encode_wide_null(val);
        let byte_len = u32::try_from(wide_val.len().saturating_mul(std::mem::size_of::<u16>()))
            .map_err(|_| {
                PlatformError::System(
                    "Windows Explorer verb exceeds registry value size limit".to_string(),
                )
            })?;
        // SAFETY: `hkey` is open with `KEY_SET_VALUE`, `name_ptr` is either null (default value)
        // or null-terminated UTF-16, and `wide_val` is null-terminated UTF-16 of `byte_len` bytes.
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_ptr,
                0,
                REG_SZ,
                wide_val.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                rc as i32,
            )));
        }
        Ok(())
    }

    fn create_hkcu_key(subkey: &str) -> Result<RegKeyGuard, PlatformError> {
        let wide = encode_wide_null(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: `HKEY_CURRENT_USER` is a predefined root handle, `wide` is null-terminated
        // UTF-16, and `hkey` receives the newly created or opened handle.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                rc as i32,
            )));
        }
        Ok(RegKeyGuard(hkey))
    }

    impl WindowsShellMenuStore for NativeWindowsShellMenuStore {
        fn verb_exists(&self, hkcu_subkey: &str) -> Result<bool, PlatformError> {
            ensure_hkcu_prefix_safe(hkcu_subkey)?;
            let cmd_subkey = encode_wide_null(&format!(r"{hkcu_subkey}\command"));
            let mut hkey: HKEY = std::ptr::null_mut();
            // SAFETY: `HKEY_CURRENT_USER` is predefined, `cmd_subkey` is null-terminated UTF-16,
            // and `hkey` receives the opened handle on success.
            let rc = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    cmd_subkey.as_ptr(),
                    0,
                    KEY_READ,
                    &mut hkey,
                )
            };
            if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
                return Ok(false);
            }
            if rc != ERROR_SUCCESS {
                return Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                    rc as i32,
                )));
            }
            let _guard = RegKeyGuard(hkey);
            Ok(true)
        }

        fn write_verb(&self, verb: &WindowsShellVerbPlan) -> Result<(), PlatformError> {
            ensure_hkcu_prefix_safe(&verb.hkcu_subkey)?;
            let verb_key = create_hkcu_key(&verb.hkcu_subkey)?;
            set_sz_value(verb_key.0, None, &verb.label)?;
            set_sz_value(verb_key.0, Some("Icon"), &verb.icon)?;

            let cmd_key_path = format!(r"{}\command", verb.hkcu_subkey);
            let cmd_key = create_hkcu_key(&cmd_key_path)?;
            set_sz_value(cmd_key.0, None, &verb.command)?;
            Ok(())
        }

        fn delete_verb_tree(&self, hkcu_subkey: &str) -> Result<(), PlatformError> {
            ensure_hkcu_prefix_safe(hkcu_subkey)?;
            let wide = encode_wide_null(hkcu_subkey);
            // SAFETY: `HKEY_CURRENT_USER` is a predefined root handle and `wide` is a
            // null-terminated UTF-16 subkey restricted to Broomie's own shell verb subtree.
            let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
            if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
                Ok(())
            } else {
                Err(PlatformError::Io(std::io::Error::from_raw_os_error(
                    rc as i32,
                )))
            }
        }
    }
}

/// Resolves the sibling `broomie` CLI binary path from the current executable (`broomie` or `broomie-gui`).
#[must_use]
pub fn resolve_broomie_cli_exe(current_exe: &Path) -> PathBuf {
    let raw = current_exe.to_string_lossy();
    let is_windows_style =
        raw.to_ascii_lowercase().ends_with(".exe") || (raw.contains('\\') && !raw.contains('/'));
    let cli_name = if is_windows_style {
        "broomie.exe"
    } else {
        "broomie"
    };

    let (parent_opt, file_name) = match raw.rsplit_once(['/', '\\']) {
        Some((p, f)) => (Some(p), f),
        None => (None, raw.as_ref()),
    };
    let stem = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".EXE"))
        .unwrap_or(file_name);
    if stem.eq_ignore_ascii_case("broomie") {
        return current_exe.to_path_buf();
    }

    if let Some(parent) = parent_opt.filter(|p| !p.is_empty()) {
        let sep = if is_windows_style && raw.contains('\\') && !raw.contains('/') {
            '\\'
        } else {
            '/'
        };
        let trimmed = parent.trim_end_matches(['/', '\\']);
        return PathBuf::from(format!("{trimmed}{sep}{cli_name}"));
    }

    PathBuf::from(cli_name)
}

fn validate_exe_path(exe: &Path) -> Result<String, PlatformError> {
    let raw = exe.to_string_lossy().trim().to_string();
    if raw.is_empty() {
        return Err(PlatformError::PathResolution(
            "broomie executable path cannot be empty".to_string(),
        ));
    }
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(PlatformError::PathResolution(
            "broomie executable path contains forbidden control characters".to_string(),
        ));
    }
    Ok(raw)
}

/// Safely quotes a POSIX shell argument using single quotes (`'...'` with `'\''`).
pub fn quote_posix_shell_arg(arg: &str) -> Result<String, PlatformError> {
    if arg.contains('\0') {
        return Err(PlatformError::PathResolution(
            "shell argument contains NUL byte".to_string(),
        ));
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

/// Escapes special XML characters (`&`, `<`, `>`, `"`, `'`).
#[must_use]
pub fn escape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Quotes an executable or argument for freedesktop `.desktop` `Exec=` lines.
pub fn quote_desktop_exec_arg(arg: &str) -> Result<String, PlatformError> {
    if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
        return Err(PlatformError::PathResolution(
            "desktop Exec argument contains forbidden control characters".to_string(),
        ));
    }
    let needs_quotes = arg.is_empty()
        || arg.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '>'
                        | '<'
                        | '~'
                        | '|'
                        | '&'
                        | ';'
                        | '$'
                        | '*'
                        | '?'
                        | '#'
                        | '('
                        | ')'
                        | '`'
                )
        });
    let escaped_pct = arg.replace('%', "%%");
    if !needs_quotes {
        return Ok(escaped_pct);
    }
    let mut out = String::with_capacity(escaped_pct.len() + 4);
    out.push('"');
    for ch in escaped_pct.chars() {
        match ch {
            '"' | '`' | '$' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

/// Quotes a command-line argument according to Windows `CommandLineToArgvW` rules.
#[must_use]
pub fn quote_windows_shell_arg(arg: &str, force_quote: bool) -> String {
    let needs_quote =
        force_quote || arg.is_empty() || arg.chars().any(|c| c.is_whitespace() || c == '"');
    if !needs_quote {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds the XML `Contents/Info.plist` for a macOS Finder Quick Action `.workflow` bundle.
#[must_use]
pub fn build_macos_service_info_plist(action: ContextMenuAction) -> String {
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "\t<key>NSServices</key>\n",
            "\t<array>\n",
            "\t\t<dict>\n",
            "\t\t\t<key>NSMenuItem</key>\n",
            "\t\t\t<dict>\n",
            "\t\t\t\t<key>default</key>\n",
            "\t\t\t\t<string>{label}</string>\n",
            "\t\t\t</dict>\n",
            "\t\t\t<key>NSMessage</key>\n",
            "\t\t\t<string>runWorkflowAsService</string>\n",
            "\t\t\t<key>NSSendFileTypes</key>\n",
            "\t\t\t<array>\n",
            "\t\t\t\t<string>{send_type}</string>\n",
            "\t\t\t</array>\n",
            "\t\t</dict>\n",
            "\t</array>\n",
            "</dict>\n",
            "</plist>\n",
        ),
        label = escape_xml(action.display_label()),
        send_type = escape_xml(action.macos_send_file_type()),
    )
}

/// Builds the XML `Contents/document.wflow` Automator shell script payload with safely quoted paths.
pub fn build_macos_service_document_wflow(
    action: ContextMenuAction,
    broomie_exe: &Path,
) -> Result<String, PlatformError> {
    let exe_str = validate_exe_path(broomie_exe)?;
    let quoted_exe = quote_posix_shell_arg(&exe_str)?;
    let sub_args = action.cli_subcommand_args().join(" ");
    let shell_cmd = format!("for f in \"$@\"; do\n  {quoted_exe} {sub_args} -- \"$f\"\ndone");
    let input_type = "com.apple.cocoa.path";
    let uuid_action = match action {
        ContextMenuAction::DeepUninstall => "B1000001-4B2C-4D3E-8F10-000000000001",
        ContextMenuAction::InspectSpaceLens => "B1000001-4B2C-4D3E-8F10-000000000002",
        ContextMenuAction::DedupeFolder => "B1000001-4B2C-4D3E-8F10-000000000003",
    };

    Ok(format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "\t<key>AMApplicationBuild</key>\n",
            "\t<string>523</string>\n",
            "\t<key>AMApplicationVersion</key>\n",
            "\t<string>2.10</string>\n",
            "\t<key>AMDocumentVersion</key>\n",
            "\t<string>2</string>\n",
            "\t<key>actions</key>\n",
            "\t<array>\n",
            "\t\t<dict>\n",
            "\t\t\t<key>action</key>\n",
            "\t\t\t<dict>\n",
            "\t\t\t\t<key>AMActionVersion</key>\n",
            "\t\t\t\t<string>2.0.3</string>\n",
            "\t\t\t\t<key>AMApplication</key>\n",
            "\t\t\t\t<array>\n",
            "\t\t\t\t\t<string>Automator</string>\n",
            "\t\t\t\t</array>\n",
            "\t\t\t\t<key>AMParameterProperties</key>\n",
            "\t\t\t\t<dict>\n",
            "\t\t\t\t\t<key>COMMAND_STRING</key>\n",
            "\t\t\t\t\t<dict/>\n",
            "\t\t\t\t\t<key>CheckedForUserDefaultShell</key>\n",
            "\t\t\t\t\t<dict/>\n",
            "\t\t\t\t\t<key>inputMethod</key>\n",
            "\t\t\t\t\t<dict/>\n",
            "\t\t\t\t\t<key>shell</key>\n",
            "\t\t\t\t\t<dict/>\n",
            "\t\t\t\t</dict>\n",
            "\t\t\t\t<key>ActionBundlePath</key>\n",
            "\t\t\t\t<string>/System/Library/Automator/Run Shell Script.action</string>\n",
            "\t\t\t\t<key>ActionName</key>\n",
            "\t\t\t\t<string>Run Shell Script</string>\n",
            "\t\t\t\t<key>ActionParameters</key>\n",
            "\t\t\t\t<dict>\n",
            "\t\t\t\t\t<key>COMMAND_STRING</key>\n",
            "\t\t\t\t\t<string>{command_xml}</string>\n",
            "\t\t\t\t\t<key>CheckedForUserDefaultShell</key>\n",
            "\t\t\t\t\t<true/>\n",
            "\t\t\t\t\t<key>inputMethod</key>\n",
            "\t\t\t\t\t<integer>1</integer>\n",
            "\t\t\t\t\t<key>shell</key>\n",
            "\t\t\t\t\t<string>/bin/sh</string>\n",
            "\t\t\t\t</dict>\n",
            "\t\t\t\t<key>BundleIdentifier</key>\n",
            "\t\t\t\t<string>com.apple.RunShellScript</string>\n",
            "\t\t\t\t<key>UUID</key>\n",
            "\t\t\t\t<string>{uuid}</string>\n",
            "\t\t\t</dict>\n",
            "\t\t</dict>\n",
            "\t</array>\n",
            "\t<key>workflowMetaData</key>\n",
            "\t<dict>\n",
            "\t\t<key>serviceInputTypeIdentifier</key>\n",
            "\t\t<string>{input_type}</string>\n",
            "\t\t<key>workflowTypeIdentifier</key>\n",
            "\t\t<string>com.apple.Automator.servicesMenu</string>\n",
            "\t</dict>\n",
            "</dict>\n",
            "</plist>\n",
        ),
        command_xml = escape_xml(&shell_cmd),
        uuid = uuid_action,
        input_type = input_type,
    ))
}

/// Builds the KDE Dolphin KIO ServiceMenu `.desktop` file (`~/.local/share/kio/servicemenus/broomie.desktop`).
pub fn build_linux_dolphin_desktop(broomie_exe: &Path) -> Result<String, PlatformError> {
    let exe_str = validate_exe_path(broomie_exe)?;
    let quoted_exe = quote_desktop_exec_arg(&exe_str)?;

    let mut out = format!(
        concat!(
            "[Desktop Entry]\n",
            "Type=Service\n",
            "X-KDE-ServiceTypes=KonqPopupMenu/Plugin\n",
            "MimeType=inode/directory;all/allfiles;\n",
            "Actions={actions};\n",
            "X-KDE-Submenu=Broomie\n",
            "\n",
        ),
        actions = ContextMenuAction::ALL
            .iter()
            .map(|a| a.linux_dolphin_action_id())
            .collect::<Vec<_>>()
            .join(";"),
    );

    for (idx, action) in ContextMenuAction::ALL.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let sub_args = action.cli_subcommand_args().join(" ");
        out.push_str(&format!(
            "[Desktop Action {id}]\nName={name}\nIcon=broomie\nExec={quoted_exe} {sub_args} -- %f\n",
            id = action.linux_dolphin_action_id(),
            name = action.display_label(),
        ));
    }

    Ok(out)
}

/// Builds a user-scope GNOME Files / Nautilus script (`~/.local/share/nautilus/scripts/Broomie-*`).
pub fn build_linux_nautilus_script(
    action: ContextMenuAction,
    broomie_exe: &Path,
) -> Result<String, PlatformError> {
    let exe_str = validate_exe_path(broomie_exe)?;
    let quoted_exe = quote_posix_shell_arg(&exe_str)?;
    let sub_args = action.cli_subcommand_args().join(" ");
    let extra_safe = if matches!(action, ContextMenuAction::DeepUninstall) {
        // When launched headlessly without a terminal emulator, default to non-destructive preview.
        "--dry-run "
    } else {
        ""
    };

    Ok(format!(
        concat!(
            "#!/bin/sh\n",
            "# Broomie user-scope Nautilus script: {label}\n",
            "set -eu\n",
            "\n",
            "run_target() {{\n",
            "  target=\"$1\"\n",
            "  if [ -t 0 ]; then\n",
            "    {quoted_exe} {sub_args} -- \"$target\"\n",
            "  elif command -v x-terminal-emulator >/dev/null 2>&1; then\n",
            "    x-terminal-emulator -e {quoted_exe} {sub_args} -- \"$target\"\n",
            "  else\n",
            "    {quoted_exe} {sub_args} {extra_safe}-- \"$target\"\n",
            "  fi\n",
            "}}\n",
            "\n",
            "if [ -n \"${{NAUTILUS_SCRIPT_SELECTED_FILE_PATHS:-}}\" ]; then\n",
            "  printf '%s\\n' \"$NAUTILUS_SCRIPT_SELECTED_FILE_PATHS\" | while IFS= read -r line; do\n",
            "    [ -n \"$line\" ] && run_target \"$line\"\n",
            "  done\n",
            "else\n",
            "  for arg in \"$@\"; do\n",
            "    run_target \"$arg\"\n",
            "  done\n",
            "fi\n",
        ),
        label = action.display_label(),
        quoted_exe = quoted_exe,
        sub_args = sub_args,
        extra_safe = extra_safe,
    ))
}

/// Builds the unconditional Windows Explorer per-user (`HKCU\Software\Classes`) registration plan.
pub fn build_windows_context_menu_plan(
    broomie_exe: &Path,
) -> Result<Vec<WindowsShellVerbPlan>, PlatformError> {
    let exe_str = validate_exe_path(broomie_exe)?;
    let quoted_exe = quote_windows_shell_arg(&exe_str, true);
    let icon = format!("{exe_str},0");

    let mut plan = Vec::with_capacity(4);
    for action in ContextMenuAction::ALL {
        let sub_args = action.cli_subcommand_args().join(" ");
        let command = format!("{quoted_exe} {sub_args} \"%1\"");
        plan.push(WindowsShellVerbPlan {
            hkcu_subkey: format!(
                r"Software\Classes\Directory\shell\{}",
                action.windows_verb_name()
            ),
            action_id: action.id().to_string(),
            label: action.display_label().to_string(),
            icon: icon.clone(),
            command: command.clone(),
        });
        if action.supports_files() {
            plan.push(WindowsShellVerbPlan {
                hkcu_subkey: format!(r"Software\Classes\*\shell\{}", action.windows_verb_name()),
                action_id: action.id().to_string(),
                label: action.display_label().to_string(),
                icon: icon.clone(),
                command,
            });
        }
    }
    Ok(plan)
}

fn xdg_data_root(paths: &StandardPaths) -> PathBuf {
    if paths.data_dir.file_name().and_then(|n| n.to_str()) == Some("broomie")
        && let Some(parent) = paths.data_dir.parent()
    {
        return parent.to_path_buf();
    }
    paths.data_dir.clone()
}

fn macos_services_dir(paths: &StandardPaths) -> PathBuf {
    paths.home.join("Library").join("Services")
}

fn linux_dolphin_desktop_path(paths: &StandardPaths) -> PathBuf {
    xdg_data_root(paths)
        .join("kio")
        .join("servicemenus")
        .join(DOLPHIN_DESKTOP_FILENAME)
}

fn linux_nautilus_scripts_dir(paths: &StandardPaths) -> PathBuf {
    xdg_data_root(paths).join("nautilus").join("scripts")
}

fn ensure_no_symlink(path: &Path) -> Result<(), PlatformError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to write through symlink: {}", path.display()),
        )));
    }
    Ok(())
}

fn write_file_atomic(path: &Path, content: &[u8], executable: bool) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_no_symlink(parent)?;
        std::fs::create_dir_all(parent)?;
    }
    ensure_no_symlink(path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("broomie-ctx");
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{nanos}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        drop(std::fs::remove_file(&tmp_path));
        return Err(PlatformError::Io(err));
    }
    drop(file);

    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) =
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))
        {
            drop(std::fs::remove_file(&tmp_path));
            return Err(PlatformError::Io(err));
        }
    }
    #[cfg(not(unix))]
    let _ = executable;

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        drop(std::fs::remove_file(&tmp_path));
        return Err(PlatformError::Io(err));
    }
    Ok(())
}

fn remove_file_idempotent(path: &Path) -> Result<(), PlatformError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

fn remove_dir_all_idempotent(path: &Path) -> Result<(), PlatformError> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PlatformError::Io(err)),
    }
}

fn resolve_win_store(
    win_store: Option<&dyn WindowsShellMenuStore>,
) -> Result<&dyn WindowsShellMenuStore, PlatformError> {
    if let Some(store) = win_store {
        return Ok(store);
    }
    #[cfg(target_os = "windows")]
    {
        static NATIVE: NativeWindowsShellMenuStore = NativeWindowsShellMenuStore;
        Ok(&NATIVE)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(PlatformError::Unsupported(
            "Windows Explorer HKCU shell store is unavailable on non-Windows hosts".to_string(),
        ))
    }
}

fn summarize_status(
    os: ContextMenuOs,
    dry_run: bool,
    broomie_exe: &Path,
    targets: Vec<ContextMenuTargetStatus>,
    action_label: &str,
) -> ContextMenuStatus {
    let total = targets.len();
    let installed_count = targets.iter().filter(|t| t.installed).count();
    let installed = total > 0 && installed_count == total;
    let partially_installed = installed_count > 0 && installed_count < total;
    let detail = format!(
        "{action_label}: {installed_count}/{total} user-scope context menu targets installed"
    );
    ContextMenuStatus {
        os,
        installed,
        partially_installed,
        dry_run,
        broomie_exe: broomie_exe.display().to_string(),
        targets,
        detail,
    }
}

/// Inspects user-scope file-manager context menu installation status on the active host OS.
pub fn context_menu_status(
    paths: &StandardPaths,
    broomie_exe: &Path,
) -> Result<ContextMenuStatus, PlatformError> {
    context_menu_status_for_os(ContextMenuOs::current(), paths, broomie_exe, None)
}

/// Inspects user-scope file-manager context menu status for a specified target OS.
pub fn context_menu_status_for_os(
    os: ContextMenuOs,
    paths: &StandardPaths,
    broomie_exe: &Path,
    win_store: Option<&dyn WindowsShellMenuStore>,
) -> Result<ContextMenuStatus, PlatformError> {
    let targets = collect_targets_status(os, paths, broomie_exe, win_store)?;
    Ok(summarize_status(os, false, broomie_exe, targets, "status"))
}

fn collect_targets_status(
    os: ContextMenuOs,
    paths: &StandardPaths,
    broomie_exe: &Path,
    win_store: Option<&dyn WindowsShellMenuStore>,
) -> Result<Vec<ContextMenuTargetStatus>, PlatformError> {
    match os {
        ContextMenuOs::MacOs => {
            let services_dir = macos_services_dir(paths);
            Ok(ContextMenuAction::ALL
                .iter()
                .map(|action| {
                    let bundle_dir = services_dir.join(action.macos_workflow_dir_name());
                    let info_ok = bundle_dir.join("Contents").join("Info.plist").is_file();
                    let wflow_ok = bundle_dir.join("Contents").join("document.wflow").is_file();
                    ContextMenuTargetStatus {
                        backend: "macos_quick_actions".to_string(),
                        action: action.id().to_string(),
                        location: bundle_dir.display().to_string(),
                        installed: info_ok && wflow_ok,
                    }
                })
                .collect())
        }
        ContextMenuOs::Linux => {
            let dolphin_path = linux_dolphin_desktop_path(paths);
            let mut out = vec![ContextMenuTargetStatus {
                backend: "linux_dolphin".to_string(),
                action: "all".to_string(),
                location: dolphin_path.display().to_string(),
                installed: dolphin_path.is_file(),
            }];
            let nautilus_dir = linux_nautilus_scripts_dir(paths);
            for action in ContextMenuAction::ALL {
                let script_path = nautilus_dir.join(action.linux_nautilus_script_name());
                out.push(ContextMenuTargetStatus {
                    backend: "linux_nautilus".to_string(),
                    action: action.id().to_string(),
                    location: script_path.display().to_string(),
                    installed: script_path.is_file(),
                });
            }
            Ok(out)
        }
        ContextMenuOs::Windows => {
            let store = resolve_win_store(win_store)?;
            let plan = build_windows_context_menu_plan(broomie_exe)?;
            let mut out = Vec::with_capacity(plan.len());
            for verb in plan {
                let installed = store.verb_exists(&verb.hkcu_subkey)?;
                out.push(ContextMenuTargetStatus {
                    backend: "windows_explorer_hkcu".to_string(),
                    action: verb.action_id,
                    location: format!(r"HKCU\{}", verb.hkcu_subkey),
                    installed,
                });
            }
            Ok(out)
        }
    }
}

/// Installs opt-in user-scope file-manager context menus on the active host OS.
pub fn install_context_menus(
    paths: &StandardPaths,
    broomie_exe: &Path,
    dry_run: bool,
) -> Result<ContextMenuStatus, PlatformError> {
    install_context_menus_for_os(ContextMenuOs::current(), paths, broomie_exe, dry_run, None)
}

/// Installs opt-in user-scope file-manager context menus for a specified target OS.
pub fn install_context_menus_for_os(
    os: ContextMenuOs,
    paths: &StandardPaths,
    broomie_exe: &Path,
    dry_run: bool,
    win_store: Option<&dyn WindowsShellMenuStore>,
) -> Result<ContextMenuStatus, PlatformError> {
    // Validate payloads upfront even on `--dry-run`.
    match os {
        ContextMenuOs::MacOs => {
            let services_dir = macos_services_dir(paths);
            for action in ContextMenuAction::ALL {
                let info = build_macos_service_info_plist(action);
                let wflow = build_macos_service_document_wflow(action, broomie_exe)?;
                if !dry_run {
                    let contents_dir = services_dir
                        .join(action.macos_workflow_dir_name())
                        .join("Contents");
                    write_file_atomic(&contents_dir.join("Info.plist"), info.as_bytes(), false)?;
                    write_file_atomic(
                        &contents_dir.join("document.wflow"),
                        wflow.as_bytes(),
                        false,
                    )?;
                }
            }
        }
        ContextMenuOs::Linux => {
            let dolphin = build_linux_dolphin_desktop(broomie_exe)?;
            let dolphin_path = linux_dolphin_desktop_path(paths);
            if !dry_run {
                write_file_atomic(&dolphin_path, dolphin.as_bytes(), false)?;
            }
            let nautilus_dir = linux_nautilus_scripts_dir(paths);
            for action in ContextMenuAction::ALL {
                let script = build_linux_nautilus_script(action, broomie_exe)?;
                if !dry_run {
                    write_file_atomic(
                        &nautilus_dir.join(action.linux_nautilus_script_name()),
                        script.as_bytes(),
                        true,
                    )?;
                }
            }
        }
        ContextMenuOs::Windows => {
            let plan = build_windows_context_menu_plan(broomie_exe)?;
            if !dry_run {
                let store = resolve_win_store(win_store)?;
                for verb in &plan {
                    store.write_verb(verb)?;
                }
            }
        }
    }

    let targets = if dry_run {
        match os {
            ContextMenuOs::Windows if win_store.is_none() => {
                build_windows_context_menu_plan(broomie_exe)?
                    .into_iter()
                    .map(|verb| ContextMenuTargetStatus {
                        backend: "windows_explorer_hkcu".to_string(),
                        action: verb.action_id,
                        location: format!(r"HKCU\{}", verb.hkcu_subkey),
                        installed: true,
                    })
                    .collect()
            }
            _ => collect_targets_status(os, paths, broomie_exe, win_store)?
                .into_iter()
                .map(|mut t| {
                    t.installed = true;
                    t
                })
                .collect(),
        }
    } else {
        collect_targets_status(os, paths, broomie_exe, win_store)?
    };
    Ok(summarize_status(
        os,
        dry_run,
        broomie_exe,
        targets,
        if dry_run {
            "dry-run install"
        } else {
            "installed"
        },
    ))
}

/// Uninstalls Broomie's user-scope file-manager context menus on the active host OS.
pub fn uninstall_context_menus(
    paths: &StandardPaths,
    broomie_exe: &Path,
    dry_run: bool,
) -> Result<ContextMenuStatus, PlatformError> {
    uninstall_context_menus_for_os(ContextMenuOs::current(), paths, broomie_exe, dry_run, None)
}

/// Uninstalls Broomie's user-scope file-manager context menus for a specified target OS.
pub fn uninstall_context_menus_for_os(
    os: ContextMenuOs,
    paths: &StandardPaths,
    broomie_exe: &Path,
    dry_run: bool,
    win_store: Option<&dyn WindowsShellMenuStore>,
) -> Result<ContextMenuStatus, PlatformError> {
    if !dry_run {
        match os {
            ContextMenuOs::MacOs => {
                let services_dir = macos_services_dir(paths);
                for action in ContextMenuAction::ALL {
                    remove_dir_all_idempotent(
                        &services_dir.join(action.macos_workflow_dir_name()),
                    )?;
                }
            }
            ContextMenuOs::Linux => {
                remove_file_idempotent(&linux_dolphin_desktop_path(paths))?;
                let nautilus_dir = linux_nautilus_scripts_dir(paths);
                for action in ContextMenuAction::ALL {
                    remove_file_idempotent(
                        &nautilus_dir.join(action.linux_nautilus_script_name()),
                    )?;
                }
            }
            ContextMenuOs::Windows => {
                let store = resolve_win_store(win_store)?;
                for verb in build_windows_context_menu_plan(broomie_exe)? {
                    store.delete_verb_tree(&verb.hkcu_subkey)?;
                }
            }
        }
    }

    let targets = if dry_run {
        match os {
            ContextMenuOs::Windows if win_store.is_none() => {
                build_windows_context_menu_plan(broomie_exe)?
                    .into_iter()
                    .map(|verb| ContextMenuTargetStatus {
                        backend: "windows_explorer_hkcu".to_string(),
                        action: verb.action_id,
                        location: format!(r"HKCU\{}", verb.hkcu_subkey),
                        installed: false,
                    })
                    .collect()
            }
            _ => collect_targets_status(os, paths, broomie_exe, win_store)?
                .into_iter()
                .map(|mut t| {
                    t.installed = false;
                    t
                })
                .collect(),
        }
    } else {
        collect_targets_status(os, paths, broomie_exe, win_store)?
    };
    Ok(summarize_status(
        os,
        dry_run,
        broomie_exe,
        targets,
        if dry_run {
            "dry-run uninstall"
        } else {
            "uninstalled"
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;
    use crate::plist::parse_plist_str;

    #[derive(Default)]
    struct MockWindowsShellMenuStore {
        verbs: Mutex<BTreeMap<String, WindowsShellVerbPlan>>,
    }

    impl WindowsShellMenuStore for MockWindowsShellMenuStore {
        fn verb_exists(&self, hkcu_subkey: &str) -> Result<bool, PlatformError> {
            let guard = self
                .verbs
                .lock()
                .map_err(|_| PlatformError::System("lock poisoned".to_string()))?;
            Ok(guard.contains_key(hkcu_subkey))
        }

        fn write_verb(&self, verb: &WindowsShellVerbPlan) -> Result<(), PlatformError> {
            let mut guard = self
                .verbs
                .lock()
                .map_err(|_| PlatformError::System("lock poisoned".to_string()))?;
            guard.insert(verb.hkcu_subkey.clone(), verb.clone());
            Ok(())
        }

        fn delete_verb_tree(&self, hkcu_subkey: &str) -> Result<(), PlatformError> {
            let mut guard = self
                .verbs
                .lock()
                .map_err(|_| PlatformError::System("lock poisoned".to_string()))?;
            guard.remove(hkcu_subkey);
            Ok(())
        }
    }

    #[test]
    fn resolve_broomie_cli_exe_handles_gui_siblings_and_windows_paths() {
        assert_eq!(
            resolve_broomie_cli_exe(Path::new("/usr/local/bin/broomie-gui")),
            PathBuf::from("/usr/local/bin/broomie")
        );
        assert_eq!(
            resolve_broomie_cli_exe(Path::new(
                "/Applications/Broomie.app/Contents/MacOS/broomie-gui"
            )),
            PathBuf::from("/Applications/Broomie.app/Contents/MacOS/broomie")
        );
        assert_eq!(
            resolve_broomie_cli_exe(Path::new(r"C:\Program Files\Broomie\broomie-gui.exe")),
            PathBuf::from(r"C:\Program Files\Broomie\broomie.exe")
        );
        assert_eq!(
            resolve_broomie_cli_exe(Path::new("/opt/broomie/broomie")),
            PathBuf::from("/opt/broomie/broomie")
        );
    }

    #[test]
    fn macos_plist_and_wflow_generation_handles_spaces_and_quotes() {
        let exe = Path::new("/Users/Test User/O'Malley Apps/Broomie & Co/broomie");
        for action in ContextMenuAction::ALL {
            let info_xml = build_macos_service_info_plist(action);
            let info_plist = parse_plist_str(&info_xml).expect("valid Info.plist XML");
            let services = info_plist
                .as_dict()
                .and_then(|d| d.get("NSServices"))
                .expect("NSServices key");
            assert!(services.as_array().is_some_and(|a| a.len() == 1));
            assert!(info_xml.contains(action.display_label()));

            let wflow_xml =
                build_macos_service_document_wflow(action, exe).expect("build document.wflow");
            let wflow_plist = parse_plist_str(&wflow_xml).expect("valid document.wflow XML");
            assert!(
                wflow_plist
                    .as_dict()
                    .and_then(|d| d.get("actions"))
                    .and_then(|a| a.as_array())
                    .is_some_and(|a| a.len() == 1)
            );
            assert!(wflow_xml.contains(r"&apos;\&apos;&apos;"));
            assert!(wflow_xml.contains("&amp;"));
            assert!(wflow_xml.contains("&quot;$f&quot;"));
            let cmd_str = wflow_plist
                .as_dict()
                .and_then(|d| d.get("actions"))
                .and_then(|a| a.as_array())
                .and_then(|a| a.first())
                .and_then(|a| a.as_dict())
                .and_then(|d| d.get("action"))
                .and_then(|a| a.as_dict())
                .and_then(|d| d.get("ActionParameters"))
                .and_then(|a| a.as_dict())
                .and_then(|d| d.get("COMMAND_STRING"))
                .and_then(|v| v.as_str())
                .expect("COMMAND_STRING in parsed plist");
            assert!(cmd_str.contains(r"'\''"));
            assert!(cmd_str.contains("Broomie & Co"));
            assert!(cmd_str.contains("\"$f\""));
        }
    }

    #[test]
    fn linux_dolphin_and_nautilus_generation_quotes_spaces_and_quotes() {
        let exe = Path::new(r#"/home/user/My "Tools"/O'Brien/100%clean/broomie"#);
        let dolphin = build_linux_dolphin_desktop(exe).expect("build dolphin desktop");
        assert!(dolphin.contains("[Desktop Entry]"));
        assert!(dolphin.contains("X-KDE-ServiceTypes=KonqPopupMenu/Plugin"));
        assert!(dolphin.contains("[Desktop Action broomie-deep-uninstall]"));
        assert!(dolphin.contains("[Desktop Action broomie-space-lens]"));
        assert!(dolphin.contains("[Desktop Action broomie-dedupe-folder]"));
        assert!(dolphin.contains("100%%clean"));
        assert!(dolphin.contains(r#"\"Tools\""#));
        assert!(dolphin.contains("-- %f"));

        for action in ContextMenuAction::ALL {
            let script = build_linux_nautilus_script(action, exe).expect("build nautilus script");
            assert!(script.starts_with("#!/bin/sh\n"));
            assert!(script.contains(r"O'\''Brien"));
            assert!(script.contains("NAUTILUS_SCRIPT_SELECTED_FILE_PATHS"));
            assert!(script.contains(r#"-- "$target""#));
        }
    }

    #[test]
    fn windows_plan_quotes_paths_with_spaces_quotes_and_stays_strictly_hkcu() {
        let exe = Path::new(r#"C:\Program Files\Broomie "Beta"\broomie.exe"#);
        let plan = build_windows_context_menu_plan(exe).expect("build windows plan");
        assert_eq!(plan.len(), 4);
        for verb in &plan {
            assert!(
                verb.hkcu_subkey
                    .starts_with(r"Software\Classes\Directory\shell\Broomie")
                    || verb
                        .hkcu_subkey
                        .starts_with(r"Software\Classes\*\shell\Broomie"),
                "must stay strictly in HKCU user shell classes: {}",
                verb.hkcu_subkey
            );
            assert!(verb.command.contains(r#"\"Beta\""#));
            assert!(verb.command.ends_with(r#""%1""#));
        }
    }

    #[test]
    fn install_status_uninstall_roundtrip_for_macos_linux_and_mock_windows() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let unix_exe = Path::new("/opt/broomie/broomie");

        // Linux round-trip
        let st0 = context_menu_status_for_os(ContextMenuOs::Linux, &paths, unix_exe, None)
            .expect("linux initial status");
        assert!(!st0.installed);
        assert_eq!(st0.targets.len(), 4);

        let st_dry =
            install_context_menus_for_os(ContextMenuOs::Linux, &paths, unix_exe, true, None)
                .expect("linux dry run");
        assert!(st_dry.dry_run);
        assert!(st_dry.installed);
        assert!(
            !linux_dolphin_desktop_path(&paths).exists(),
            "dry-run must not write files"
        );

        let st1 = install_context_menus_for_os(ContextMenuOs::Linux, &paths, unix_exe, false, None)
            .expect("linux install");
        assert!(st1.installed);
        assert!(linux_dolphin_desktop_path(&paths).is_file());
        for action in ContextMenuAction::ALL {
            let p = linux_nautilus_scripts_dir(&paths).join(action.linux_nautilus_script_name());
            assert!(p.is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&p).expect("meta").permissions().mode();
                assert_ne!(mode & 0o111, 0, "nautilus script must be executable");
            }
        }

        let st2 =
            uninstall_context_menus_for_os(ContextMenuOs::Linux, &paths, unix_exe, false, None)
                .expect("linux uninstall");
        assert!(!st2.installed);
        assert!(!linux_dolphin_desktop_path(&paths).exists());

        // macOS round-trip
        let mac1 =
            install_context_menus_for_os(ContextMenuOs::MacOs, &paths, unix_exe, false, None)
                .expect("macos install");
        assert!(mac1.installed);
        assert_eq!(mac1.targets.len(), 3);
        let mac2 =
            uninstall_context_menus_for_os(ContextMenuOs::MacOs, &paths, unix_exe, false, None)
                .expect("macos uninstall");
        assert!(!mac2.installed);

        // Windows round-trip via mock HKCU store
        let win_exe = Path::new(r"C:\Program Files\Broomie\broomie.exe");
        let store = MockWindowsShellMenuStore::default();
        let win0 =
            context_menu_status_for_os(ContextMenuOs::Windows, &paths, win_exe, Some(&store))
                .expect("win initial");
        assert!(!win0.installed);
        let win1 = install_context_menus_for_os(
            ContextMenuOs::Windows,
            &paths,
            win_exe,
            false,
            Some(&store),
        )
        .expect("win install");
        assert!(win1.installed);
        assert_eq!(win1.targets.len(), 4);
        let win2 = uninstall_context_menus_for_os(
            ContextMenuOs::Windows,
            &paths,
            win_exe,
            false,
            Some(&store),
        )
        .expect("win uninstall");
        assert!(!win2.installed);
    }
}
