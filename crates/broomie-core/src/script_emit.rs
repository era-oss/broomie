use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use broomie_cleaners::traits::CleanItem;

use crate::config::DeletionMode;
use crate::error::BroomieError;

fn fmt_err(err: std::fmt::Error) -> BroomieError {
    BroomieError::Other(err.to_string())
}

/// Bash helpers emitted once when a script contains `TrashMove` actions. `broomie_trash` uses
/// `gio trash` when available, else the macOS `~/.Trash`, else the FreeDesktop trash under
/// `${XDG_DATA_HOME:-$HOME/.local/share}/Trash` (creating `files/` + `info/` and writing a
/// `.trashinfo` record so the item stays restorable). It never overwrites existing trash entries.
const SH_TRASH_HELPERS: &str = r#"broomie_urlencode() {
  local LC_ALL=C s="$1" out="" c i
  for (( i=0; i<${#s}; i++ )); do
    c="${s:i:1}"
    case "$c" in
      [a-zA-Z0-9/._~-]) out+="$c" ;;
      *) printf -v c '%%%02X' "'$c"; out+="$c" ;;
    esac
  done
  printf '%s' "$out"
}

broomie_trash() {
  local src="$1" abs base name n dir info
  if [ ! -e "$src" ] && [ ! -L "$src" ]; then
    printf 'broomie_trash: missing %s\n' "$src" >&2
    return 1
  fi
  if command -v gio >/dev/null 2>&1; then
    gio trash -- "$src"
    return
  fi
  case "$src" in /*) abs="$src" ;; *) abs="$PWD/$src" ;; esac
  base="$(basename -- "$abs")"
  name="$base"
  n=1
  if [ "$(uname -s)" = "Darwin" ]; then
    dir="${HOME}/.Trash"
    mkdir -p -- "$dir" || return 1
    while [ -e "$dir/$name" ] || [ -L "$dir/$name" ]; do
      name="$base.$n"; n=$((n + 1))
    done
    mv -n -- "$src" "$dir/$name" || return 1
  else
    dir="${XDG_DATA_HOME:-${HOME}/.local/share}/Trash"
    mkdir -p -- "$dir/files" "$dir/info" || return 1
    while [ -e "$dir/files/$name" ] || [ -L "$dir/files/$name" ] || [ -e "$dir/info/$name.trashinfo" ]; do
      name="$base.$n"; n=$((n + 1))
    done
    info="$dir/info/$name.trashinfo"
    ( set -o noclobber
      printf '[Trash Info]\nPath=%s\nDeletionDate=%s\n' "$(broomie_urlencode "$abs")" "$(date +%Y-%m-%dT%H:%M:%S)" > "$info" ) || return 1
    if ! mv -n -- "$src" "$dir/files/$name"; then
      rm -f -- "$info"
      return 1
    fi
  fi
  if [ -e "$src" ] || [ -L "$src" ]; then
    printf 'broomie_trash: failed to move %s to trash\n' "$src" >&2
    return 1
  fi
}
"#;

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` (NTFS junctions, volume mount points, symlinks).
#[cfg_attr(not(windows), allow(dead_code))]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg_attr(not(windows), allow(dead_code))]
fn attrs_indicate_reparse_point(attrs: u32) -> bool {
    attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn metadata_is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || attrs_indicate_reparse_point(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// PowerShell helper emitted once when a script contains `RemoveFile` actions. Unlinks files and
/// file/directory reparse points (NTFS junctions/symlinks) non-recursively without touching targets.
const PS1_REMOVE_FILE_HELPER: &str = r#"function Invoke-BroomieRemoveFile([string]$LiteralPath) {
  try { $attrs = [System.IO.File]::GetAttributes($LiteralPath) }
  catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { return }
  $rp = [System.IO.FileAttributes]::ReparsePoint
  $dirAttr = [System.IO.FileAttributes]::Directory
  $ro = [System.IO.FileAttributes]::ReadOnly
  $isReparse = ($attrs -band $rp) -ne 0
  $isDir = ($attrs -band $dirAttr) -ne 0
  if ($isDir -and $isReparse) {
    [System.IO.Directory]::Delete($LiteralPath, $false)
  } elseif ($isDir) {
    throw "Refusing recursive deletion of non-reparse directory in RemoveFile: $LiteralPath"
  } else {
    if (-not $isReparse -and (($attrs -band $ro) -ne 0)) {
      [System.IO.File]::SetAttributes($LiteralPath, [System.IO.FileAttributes]::Normal)
    }
    [System.IO.File]::Delete($LiteralPath)
  }
}
"#;

/// PowerShell helper emitted once when a script contains `RemoveDir` actions. Never calls
/// `Remove-Item -Recurse` (which follows NTFS junctions in Windows PowerShell 5.1); traverses
/// directories iteratively and unlinks any reparse point non-recursively without touching targets.
const PS1_REMOVE_DIR_HELPER: &str = r#"function Invoke-BroomieRemoveDir([string]$LiteralPath) {
  try { $rootAttrs = [System.IO.File]::GetAttributes($LiteralPath) }
  catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { return }
  $rp = [System.IO.FileAttributes]::ReparsePoint
  $dirAttr = [System.IO.FileAttributes]::Directory
  $ro = [System.IO.FileAttributes]::ReadOnly
  if (($rootAttrs -band $rp) -ne 0) {
    if (($rootAttrs -band $dirAttr) -ne 0) {
      [System.IO.Directory]::Delete($LiteralPath, $false)
    } else {
      [System.IO.File]::Delete($LiteralPath)
    }
    return
  }
  if (($rootAttrs -band $dirAttr) -eq 0) {
    if (($rootAttrs -band $ro) -ne 0) { [System.IO.File]::SetAttributes($LiteralPath, [System.IO.FileAttributes]::Normal) }
    [System.IO.File]::Delete($LiteralPath)
    return
  }
  $stk = New-Object System.Collections.Generic.Stack[string]
  $post = New-Object System.Collections.Generic.Stack[string]
  $stk.Push($LiteralPath)
  while ($stk.Count -gt 0) {
    $cur = $stk.Pop()
    $curAttrs = [System.IO.File]::GetAttributes($cur)
    if (($curAttrs -band $rp) -ne 0) {
      if (($curAttrs -band $dirAttr) -ne 0) { [System.IO.Directory]::Delete($cur, $false) }
      else { [System.IO.File]::Delete($cur) }
      continue
    }
    $post.Push($cur)
    $di = New-Object System.IO.DirectoryInfo($cur)
    foreach ($e in $di.GetFileSystemInfos()) {
      $ea = $e.Attributes
      if (($ea -band $rp) -ne 0) {
        if (($ea -band $dirAttr) -ne 0) { [System.IO.Directory]::Delete($e.FullName, $false) }
        else { [System.IO.File]::Delete($e.FullName) }
        continue
      }
      if (($ea -band $dirAttr) -ne 0) {
        $stk.Push($e.FullName)
      } else {
        if (($ea -band $ro) -ne 0) { [System.IO.File]::SetAttributes($e.FullName, [System.IO.FileAttributes]::Normal) }
        [System.IO.File]::Delete($e.FullName)
      }
    }
  }
  while ($post.Count -gt 0) {
    $dp = $post.Pop()
    $da = [System.IO.File]::GetAttributes($dp)
    if (($da -band $rp) -eq 0 -and (($da -band $ro) -ne 0)) {
      [System.IO.File]::SetAttributes($dp, [System.IO.FileAttributes]::Directory)
    }
    [System.IO.Directory]::Delete($dp, $false)
  }
}
"#;

/// PowerShell helper emitted once when a script contains `TrashMove` actions. Sends files and
/// real directories to the Recycle Bin via `Microsoft.VisualBasic.FileIO.FileSystem` (never a
/// permanent `Remove-Item`). Directory reparse points (junctions / symlinks) are unlinked
/// without recursing into, or touching, their target.
const PS1_RECYCLE_HELPER: &str = r#"function Invoke-BroomieRecycle([string]$LiteralPath) {
  Add-Type -AssemblyName Microsoft.VisualBasic
  $item = Get-Item -LiteralPath $LiteralPath -Force
  $ui = [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs
  $recycle = [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin
  $isReparse = [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
  if ($item.PSIsContainer -and $isReparse) {
    [System.IO.Directory]::Delete($item.FullName, $false)
  } elseif ($item.PSIsContainer) {
    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($item.FullName, $ui, $recycle)
  } else {
    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($item.FullName, $ui, $recycle)
  }
}
"#;

/// Output script language for `--emit-script` auditable dry-run script emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptFormat {
    Sh,
    Ps1,
}

/// Discrete filesystem action encoded into an emitted script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptAction {
    RemoveFile {
        path: PathBuf,
        reason: Option<String>,
    },
    RemoveDir {
        path: PathBuf,
        reason: Option<String>,
    },
    TrashMove {
        path: PathBuf,
        reason: Option<String>,
    },
    RenamePath {
        from: PathBuf,
        to: PathBuf,
        reason: Option<String>,
    },
    Note(String),
}

/// Escapes an argument safely for POSIX shells (`'...'` with internal `'` replaced by `'\''`,
/// or `$'...'` if ASCII control characters such as newlines are present). Refuses NUL bytes.
pub fn escape_posix_arg(raw: &str) -> Result<String, BroomieError> {
    if raw.contains('\0') {
        return Err(BroomieError::Other(
            "cannot emit shell script argument containing NUL byte".to_string(),
        ));
    }
    if !raw.chars().any(|c| c.is_control()) {
        let mut out = String::with_capacity(raw.len() + 2);
        out.push('\'');
        for ch in raw.chars() {
            if ch == '\'' {
                out.push_str("'\\''");
            } else {
                out.push(ch);
            }
        }
        out.push('\'');
        return Ok(out);
    }

    let mut out = String::from("$'");
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                write!(out, "\\x{:02x}", c as u32).map_err(fmt_err)?;
            }
            c if c.is_control() => {
                let code = c as u32;
                if code <= 0xFFFF {
                    write!(out, "\\u{code:04x}").map_err(fmt_err)?;
                } else {
                    write!(out, "\\U{code:08x}").map_err(fmt_err)?;
                }
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    Ok(out)
}

/// PowerShell's tokenizer treats these code points as single-quote string delimiters, exactly
/// like ASCII `'` (U+2018 LEFT, U+2019 RIGHT, U+201A LOW-9, U+201B HIGH-REVERSED-9).
fn is_powershell_single_quote(ch: char) -> bool {
    matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}')
}

/// PowerShell's tokenizer treats these code points as double-quote string delimiters, exactly
/// like ASCII `"` (U+201C LEFT, U+201D RIGHT, U+201E LOW-9).
fn is_powershell_double_quote(ch: char) -> bool {
    matches!(ch, '"' | '\u{201C}' | '\u{201D}' | '\u{201E}')
}

/// Escapes an argument safely for PowerShell single-quoted literals (every single-quote
/// delimiter, including the Unicode smart quotes U+2018..=U+201B that PowerShell treats like
/// `'`, is doubled), switching to safe double-quoted backtick form only if control characters
/// appear (where `"`, U+201C..=U+201E, `` ` `` and `$` are backtick-escaped). Refuses NUL bytes.
pub fn escape_powershell_arg(raw: &str) -> Result<String, BroomieError> {
    if raw.contains('\0') {
        return Err(BroomieError::Other(
            "cannot emit PowerShell argument containing NUL byte".to_string(),
        ));
    }
    if !raw.chars().any(|c| c.is_control()) {
        let mut out = String::with_capacity(raw.len() + 2);
        out.push('\'');
        for ch in raw.chars() {
            if is_powershell_single_quote(ch) {
                // Doubling a quote character escapes it; PowerShell keeps one literal copy.
                out.push(ch);
            }
            out.push(ch);
        }
        out.push('\'');
        return Ok(out);
    }

    let mut out = String::from("\"");
    for ch in raw.chars() {
        match ch {
            '`' => out.push_str("``"),
            c if is_powershell_double_quote(c) => {
                out.push('`');
                out.push(c);
            }
            '$' => out.push_str("`$"),
            '\n' => out.push_str("`n"),
            '\r' => out.push_str("`r"),
            '\t' => out.push_str("`t"),
            c if c.is_control() => {
                write!(out, "$([char]{})", c as u32).map_err(fmt_err)?;
            }
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn sanitize_comment(text: &str) -> String {
    text.replace(['\r', '\n', '\0'], " ")
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Converts planned `CleanItem` entries into auditable `ScriptAction` entries.
pub fn clean_items_to_script_actions(items: &[CleanItem], mode: DeletionMode) -> Vec<ScriptAction> {
    items
        .iter()
        .map(|item| {
            let reason = Some(format!(
                "cleaner={} size={}B",
                item.cleaner_id, item.size_bytes
            ));
            match mode {
                DeletionMode::DryRun | DeletionMode::Trash => ScriptAction::TrashMove {
                    path: item.path.clone(),
                    reason,
                },
                DeletionMode::Permanent | DeletionMode::Shred => {
                    // Never follow symlinks or Windows reparse points (NTFS junctions / mount
                    // points): treat them as non-recursive unlinks, never `RemoveDir`.
                    let is_real_dir = std::fs::symlink_metadata(&item.path)
                        .map(|meta| !metadata_is_symlink_or_reparse_point(&meta) && meta.is_dir())
                        .unwrap_or(false);
                    if is_real_dir {
                        ScriptAction::RemoveDir {
                            path: item.path.clone(),
                            reason,
                        }
                    } else {
                        ScriptAction::RemoveFile {
                            path: item.path.clone(),
                            reason,
                        }
                    }
                }
            }
        })
        .collect()
}

/// Renders an auditable `.sh` or `.ps1` script for `actions`. Never executes any command.
pub fn emit_script(
    format: ScriptFormat,
    title: &str,
    actions: &[ScriptAction],
) -> Result<String, BroomieError> {
    match format {
        ScriptFormat::Sh => emit_sh(title, actions),
        ScriptFormat::Ps1 => emit_ps1(title, actions),
    }
}

fn emit_sh(title: &str, actions: &[ScriptAction]) -> Result<String, BroomieError> {
    let mut out = String::new();
    writeln!(out, "#!/usr/bin/env bash").map_err(fmt_err)?;
    writeln!(out, "set -euo pipefail").map_err(fmt_err)?;
    writeln!(
        out,
        "# Broomie Auditable Action Script: {}",
        sanitize_comment(title)
    )
    .map_err(fmt_err)?;
    writeln!(out, "# Generated at: {}", Utc::now().to_rfc3339()).map_err(fmt_err)?;
    writeln!(
        out,
        "# Default mode is DRY_RUN=1 (no mutations). Run DRY_RUN=0 bash <script> to apply."
    )
    .map_err(fmt_err)?;
    writeln!(out, "DRY_RUN=\"${{DRY_RUN:-1}}\"").map_err(fmt_err)?;
    writeln!(out).map_err(fmt_err)?;
    writeln!(out, "run_step() {{").map_err(fmt_err)?;
    writeln!(out, "  if [ \"$DRY_RUN\" = \"1\" ]; then").map_err(fmt_err)?;
    writeln!(out, "    printf '[DRY-RUN]'").map_err(fmt_err)?;
    writeln!(out, "    for arg in \"$@\"; do printf ' %q' \"$arg\"; done").map_err(fmt_err)?;
    writeln!(out, "    printf '\\n'").map_err(fmt_err)?;
    writeln!(out, "  else").map_err(fmt_err)?;
    writeln!(out, "    \"$@\"").map_err(fmt_err)?;
    writeln!(out, "  fi").map_err(fmt_err)?;
    writeln!(out, "}}").map_err(fmt_err)?;
    writeln!(out).map_err(fmt_err)?;
    if actions
        .iter()
        .any(|a| matches!(a, ScriptAction::TrashMove { .. }))
    {
        out.push_str(SH_TRASH_HELPERS);
        writeln!(out).map_err(fmt_err)?;
    }

    for action in actions {
        match action {
            ScriptAction::RemoveFile { path, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let q = escape_posix_arg(&path_str(path))?;
                writeln!(out, "run_step rm -f -- {q}").map_err(fmt_err)?;
            }
            ScriptAction::RemoveDir { path, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let q = escape_posix_arg(&path_str(path))?;
                writeln!(out, "run_step rm -rf -- {q}").map_err(fmt_err)?;
            }
            ScriptAction::TrashMove { path, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let q = escape_posix_arg(&path_str(path))?;
                writeln!(out, "run_step broomie_trash {q}").map_err(fmt_err)?;
            }
            ScriptAction::RenamePath { from, to, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let qf = escape_posix_arg(&path_str(from))?;
                let qt = escape_posix_arg(&path_str(to))?;
                writeln!(out, "run_step mv -n -- {qf} {qt}").map_err(fmt_err)?;
            }
            ScriptAction::Note(note) => {
                writeln!(out, "# {}", sanitize_comment(note)).map_err(fmt_err)?;
            }
        }
    }

    Ok(out)
}

fn emit_ps1(title: &str, actions: &[ScriptAction]) -> Result<String, BroomieError> {
    let mut out = String::new();
    writeln!(
        out,
        "# Broomie Auditable PowerShell Script: {}",
        sanitize_comment(title)
    )
    .map_err(fmt_err)?;
    writeln!(out, "# Generated at: {}", Utc::now().to_rfc3339()).map_err(fmt_err)?;
    writeln!(
        out,
        "param([switch]$Execute)\n$ErrorActionPreference = 'Stop'\n$DryRun = -not $Execute"
    )
    .map_err(fmt_err)?;
    writeln!(out).map_err(fmt_err)?;
    if actions
        .iter()
        .any(|a| matches!(a, ScriptAction::RemoveFile { .. }))
    {
        out.push_str(PS1_REMOVE_FILE_HELPER);
        writeln!(out).map_err(fmt_err)?;
    }
    if actions
        .iter()
        .any(|a| matches!(a, ScriptAction::RemoveDir { .. }))
    {
        out.push_str(PS1_REMOVE_DIR_HELPER);
        writeln!(out).map_err(fmt_err)?;
    }
    if actions
        .iter()
        .any(|a| matches!(a, ScriptAction::TrashMove { .. }))
    {
        out.push_str(PS1_RECYCLE_HELPER);
        writeln!(out).map_err(fmt_err)?;
    }

    for action in actions {
        match action {
            ScriptAction::RemoveFile { path, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let raw_p = path_str(path);
                let q = escape_powershell_arg(&raw_p)?;
                let dry_msg =
                    escape_powershell_arg(&format!("[DRY-RUN] Remove-Item -LiteralPath {raw_p}"))?;
                writeln!(
                    out,
                    "if ($DryRun) {{ Write-Host {dry_msg} }} else {{ Invoke-BroomieRemoveFile -LiteralPath {q} }}"
                )
                .map_err(fmt_err)?;
            }
            ScriptAction::RemoveDir { path, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let raw_p = path_str(path);
                let q = escape_powershell_arg(&raw_p)?;
                let dry_msg = escape_powershell_arg(&format!(
                    "[DRY-RUN] Remove-Item -Recurse -LiteralPath {raw_p}"
                ))?;
                writeln!(
                    out,
                    "if ($DryRun) {{ Write-Host {dry_msg} }} else {{ Invoke-BroomieRemoveDir -LiteralPath {q} }}"
                )
                .map_err(fmt_err)?;
            }
            ScriptAction::TrashMove { path, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let raw_p = path_str(path);
                let q = escape_powershell_arg(&raw_p)?;
                let dry_msg = escape_powershell_arg(&format!("[DRY-RUN] Recycle/Trash {raw_p}"))?;
                writeln!(
                    out,
                    "if ($DryRun) {{ Write-Host {dry_msg} }} else {{ Invoke-BroomieRecycle -LiteralPath {q} }}"
                )
                .map_err(fmt_err)?;
            }
            ScriptAction::RenamePath { from, to, reason } => {
                if let Some(r) = reason {
                    writeln!(out, "# {}", sanitize_comment(r)).map_err(fmt_err)?;
                }
                let raw_from = path_str(from);
                let raw_to = path_str(to);
                let qf = escape_powershell_arg(&raw_from)?;
                let qt = escape_powershell_arg(&raw_to)?;
                let dry_msg = escape_powershell_arg(&format!(
                    "[DRY-RUN] Rename-Item -LiteralPath {raw_from} -> {raw_to}"
                ))?;
                writeln!(
                    out,
                    "if ($DryRun) {{ Write-Host {dry_msg} }} else {{ Move-Item -LiteralPath {qf} -Destination {qt} }}"
                )
                .map_err(fmt_err)?;
            }
            ScriptAction::Note(note) => {
                writeln!(out, "# {}", sanitize_comment(note)).map_err(fmt_err)?;
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_emit_ps1_uses_reparse_safe_helpers_and_detects_reparse_attr() {
        assert!(attrs_indicate_reparse_point(FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(attrs_indicate_reparse_point(0x0410)); // DIRECTORY | REPARSE_POINT
        assert!(!attrs_indicate_reparse_point(0x0010)); // plain DIRECTORY

        let ps1 = emit_script(
            ScriptFormat::Ps1,
            "Reparse check",
            &[
                ScriptAction::RemoveFile {
                    path: PathBuf::from(r"C:\Temp\junction_or_file"),
                    reason: None,
                },
                ScriptAction::RemoveDir {
                    path: PathBuf::from(r"C:\Temp\cache_dir"),
                    reason: None,
                },
            ],
        )
        .expect("emit ps1");
        assert!(ps1.contains("function Invoke-BroomieRemoveFile"));
        assert!(ps1.contains("function Invoke-BroomieRemoveDir"));
        assert!(ps1.contains("[System.IO.FileAttributes]::ReparsePoint"));
        assert!(ps1.contains("[System.IO.Directory]::Delete("));
        assert!(ps1.contains("Invoke-BroomieRemoveFile -LiteralPath 'C:\\Temp\\junction_or_file'"));
        assert!(ps1.contains("Invoke-BroomieRemoveDir -LiteralPath 'C:\\Temp\\cache_dir'"));
        assert!(!ps1.contains("Remove-Item -LiteralPath 'C:\\Temp\\cache_dir' -Recurse"));
        for line in ps1.lines() {
            if !line.trim_start().starts_with("if ($DryRun)") {
                assert!(
                    !line.contains("Remove-Item"),
                    "executable PowerShell body must never call Remove-Item: {line}"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_ntfs_junction_emits_remove_file_not_remove_dir() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let target = tmp.path().join("victim_target");
        let junction = tmp.path().join("junction_dir");
        let real_dir = tmp.path().join("real_dir");
        std::fs::create_dir_all(&target).expect("mkdir target");
        std::fs::create_dir_all(&real_dir).expect("mkdir real_dir");
        std::fs::write(target.join("keep.txt"), b"keep").expect("write keep");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .status()
            .expect("run mklink /J");
        assert!(status.success(), "mklink /J failed: {status}");

        let mk = |id: &str, p: &Path| CleanItem {
            id: id.to_string(),
            cleaner_id: "test".to_string(),
            label: id.to_string(),
            path: p.to_path_buf(),
            allowed_root: Some(tmp.path().to_path_buf()),
            size_bytes: 0,
            file_count: 1,
            category: broomie_cleaners::traits::CleanerCategory::System,
            risk: broomie_cleaners::traits::RiskLevel::Safe,
            method: broomie_cleaners::traits::CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

        for mode in [DeletionMode::Permanent, DeletionMode::Shred] {
            let actions = clean_items_to_script_actions(
                &[mk("real", &real_dir), mk("junc", &junction)],
                mode,
            );
            assert!(matches!(actions[0], ScriptAction::RemoveDir { .. }));
            assert!(
                matches!(actions[1], ScriptAction::RemoveFile { .. }),
                "NTFS junction must emit RemoveFile, not RemoveDir ({mode:?}): {:?}",
                actions[1]
            );
        }
    }
}
