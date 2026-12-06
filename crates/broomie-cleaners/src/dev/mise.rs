use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, ProcessInfo, StandardPaths, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, resolve_env_override_paths, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_program_in_path, is_protected_cleaner_target, is_real_dir,
    list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const MISE_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;
const MAX_TRACKED_CONFIGS: usize = 256;

/// Global `mise` (mise-en-place) download cache and unused tool version cleaner.
pub struct MiseDevCleaner;

/// A prunable `mise` tool installation directory discovered under `installs/<tool>/<version>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MisePrunableInstall {
    pub tool: String,
    pub version: String,
    pub tool_spec: String,
    pub install_path: PathBuf,
}

#[async_trait]
impl CleanerModule for MiseDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.mise".to_string(),
            name: "mise Tool & Download Caches".to_string(),
            description: "mise download archives, caches, and unused tool versions".to_string(),
            category: CleanerCategory::DevGlobal,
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

        let specs = [
            DevTargetSpec {
                label: "mise Downloads Cache",
                env_overrides: &[("MISE_DATA_DIR", "downloads")],
                templates: &[
                    "$XDG_DATA_HOME/mise/downloads",
                    "~/.local/share/mise/downloads",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Downloaded toolchain archives only; installed tools are kept"),
            },
            DevTargetSpec {
                label: "mise HTTP & Metadata Cache",
                env_overrides: &[("MISE_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/mise",
                    "~/.cache/mise",
                    "~/Library/Caches/mise",
                    "%LOCALAPPDATA%/mise",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        let mut items = scan_dev_targets(
            "dev.mise",
            CleanerCategory::DevGlobal,
            &["mise"],
            &specs,
            ctx,
            cancel,
        )
        .await?;

        let procs = list_processes_blocking_safe(ctx.inspector)?;
        let active_pids = matching_process_pids(&procs, &["mise".to_string()]);
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();
        let mise_in_path = is_program_in_path("mise");

        let (version_items, extra_files, extra_bytes) = run_blocking_scan(move || {
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }

            let installs_dirs = collect_mise_installs_dirs(&paths);
            if installs_dirs.is_empty() {
                return Ok((Vec::new(), 0u64, 0u64));
            }

            let mut use_heuristic = !(mise_in_path && paths.is_real_home());
            let mut authoritative_targets = Vec::new();
            if !use_heuristic {
                match probe_mise_prunable_via_cli(&paths, &installs_dirs, &cancel_bg)? {
                    Some(found) => authoritative_targets = found,
                    None => use_heuristic = true,
                }
            }

            let (targets, is_authoritative) = if use_heuristic {
                (
                    collect_heuristic_prunable_mise_installs(&paths, &installs_dirs, &procs),
                    false,
                )
            } else {
                (authoritative_targets, true)
            };

            build_mise_version_items(
                targets,
                is_authoritative,
                &procs,
                &active_pids,
                &excludes,
                &cancel_bg,
            )
        })
        .await?;

        if extra_files > 0 || extra_bytes > 0 {
            emit_progress(ctx, "dev.mise", extra_files, extra_bytes);
        }
        items.extend(version_items);

        Ok(items)
    }
}

fn build_mise_version_items(
    targets: Vec<MisePrunableInstall>,
    is_authoritative: bool,
    procs: &[ProcessInfo],
    mise_active_pids: &[u32],
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<(Vec<CleanItem>, u64, u64), CleanerError> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;

    for target in targets {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&target.install_path)
            || !seen.insert(target.install_path.clone())
            || is_excluded(&target.install_path, excludes)
            || is_protected_cleaner_target(&target.install_path)
        {
            continue;
        }

        let (size_bytes, file_count) = measure_path(&target.install_path, cancel)?;
        if size_bytes == 0 && file_count == 0 {
            continue;
        }

        let mut item_pids = mise_active_pids.to_vec();
        for pid in find_pids_using_install_dir(procs, &target.install_path) {
            if !item_pids.contains(&pid) {
                item_pids.push(pid);
            }
        }
        item_pids.sort_unstable();

        total_files = total_files.saturating_add(file_count);
        total_bytes = total_bytes.saturating_add(size_bytes);

        let (risk, method, allowed_root, selected_by_default, mut notes) = if is_authoritative {
            (
                RiskLevel::Safe,
                CleanMethod::CliCommand {
                    program: "mise".to_string(),
                    args: vec![
                        "uninstall".to_string(),
                        "--yes".to_string(),
                        target.tool_spec.clone(),
                    ],
                },
                None,
                item_pids.is_empty(),
                format!(
                    "Reported prunable by `mise prune --dry-run` (active and tracked versions preserved); runs `mise uninstall --yes {}`",
                    target.tool_spec
                ),
            )
        } else {
            (
                RiskLevel::Moderate,
                CleanMethod::FileDelete,
                target.install_path.parent().map(Path::to_path_buf),
                false,
                "Heuristic check: older unreferenced mise version (active, symlinked, configured, and latest versions preserved)"
                    .to_string(),
            )
        };

        if !item_pids.is_empty() {
            notes.push_str(&format!(
                "; Active process guard: {} running process(es) detected",
                item_pids.len()
            ));
        }

        items.push(CleanItem {
            id: make_item_id(
                "dev.mise",
                &format!("install:{}", target.install_path.to_string_lossy()),
            ),
            cleaner_id: "dev.mise".to_string(),
            label: format!("mise Unused Tool Version ({})", target.tool_spec),
            path: target.install_path,
            allowed_root,
            size_bytes,
            file_count,
            category: CleanerCategory::DevGlobal,
            risk,
            method,
            selected_by_default,
            requires_elevation: None,
            active_pids: item_pids,
            activity: None,
            guard_process_names: vec!["mise".to_string()],
            guard_app_label: Some("mise".to_string()),
            notes: Some(notes),
        });
    }

    Ok((items, total_files, total_bytes))
}

fn collect_mise_installs_dirs(paths: &StandardPaths) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    dirs.extend(resolve_env_override_paths(
        "MISE_DATA_DIR",
        "installs",
        &paths.home,
    ));
    for tmpl in [
        "$XDG_DATA_HOME/mise/installs",
        "~/.local/share/mise/installs",
    ] {
        if let Some(p) = paths.expand_template(tmpl) {
            dirs.push(p);
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in dirs {
        if is_real_dir(&dir)
            && let Ok(canon) = std::fs::canonicalize(&dir)
            && seen.insert(canon)
        {
            out.push(dir);
        }
    }
    out
}

fn probe_mise_prunable_via_cli(
    paths: &StandardPaths,
    installs_dirs: &[PathBuf],
    cancel: &CancellationToken,
) -> Result<Option<Vec<MisePrunableInstall>>, CleanerError> {
    let Some(dry_run_out) = run_mise_cmd(&["prune", "--tools", "--dry-run"], cancel)? else {
        return Ok(None);
    };
    let mut targets = parse_mise_prune_dry_run_output(&dry_run_out, &paths.home, installs_dirs);

    if let Some(json_out) = run_mise_cmd(&["ls", "--prunable", "--json"], cancel)? {
        let mut seen: HashSet<PathBuf> = targets.iter().map(|t| t.install_path.clone()).collect();
        for entry in parse_mise_ls_prunable_json(&json_out, installs_dirs) {
            if seen.insert(entry.install_path.clone()) {
                targets.push(entry);
            }
        }
    }

    Ok(Some(targets))
}

fn kill_and_reap(child: &mut std::process::Child) {
    if let Err(err) = child.kill() {
        tracing::debug!(error = %err, "failed to kill mise probe child");
    }
    if let Err(err) = child.wait() {
        tracing::debug!(error = %err, "failed to reap mise probe child");
    }
}

fn run_mise_cmd(args: &[&str], cancel: &CancellationToken) -> Result<Option<String>, CleanerError> {
    let Ok(mut child) = Command::new("mise")
        .args(args)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return Ok(None);
    };

    let start = Instant::now();
    let status = loop {
        if cancel.is_cancelled() {
            kill_and_reap(&mut child);
            return Err(CleanerError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= MISE_PROBE_TIMEOUT {
                    kill_and_reap(&mut child);
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                kill_and_reap(&mut child);
                return Ok(None);
            }
        }
    };

    if !status.success() {
        return Ok(None);
    }

    let mut combined = String::new();
    if let Some(mut stdout) = child.stdout.take()
        && let Err(err) = stdout.read_to_string(&mut combined)
    {
        tracing::debug!(error = %err, "failed reading mise stdout");
    }
    if let Some(mut stderr) = child.stderr.take() {
        let mut err_buf = String::new();
        if stderr.read_to_string(&mut err_buf).is_ok() && !err_buf.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&err_buf);
        }
    }
    Ok(Some(combined))
}

/// Parses `mise prune --dry-run` output into prunable `installs/<tool>/<version>` targets.
pub fn parse_mise_prune_dry_run_output(
    output: &str,
    home: &Path,
    installs_dirs: &[PathBuf],
) -> Vec<MisePrunableInstall> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some((before_tag, after_tag)) = line.split_once("[dryrun]") else {
            continue;
        };
        let Some((_, paths_part)) = after_tag.split_once("remove ") else {
            continue;
        };

        let tool_spec = before_tag
            .trim()
            .strip_prefix("mise ")
            .unwrap_or(before_tag)
            .trim();
        let Some((tool, version)) = tool_spec.rsplit_once('@') else {
            continue;
        };
        if tool.is_empty() || version.is_empty() {
            continue;
        }

        for raw_path in paths_part.split(',') {
            let trimmed = raw_path.trim();
            if trimmed.is_empty() {
                continue;
            }
            let expanded = expand_tilde_path(trimmed, home);
            if !is_under_mise_installs(&expanded, installs_dirs) {
                continue;
            }
            if seen.insert(expanded.clone()) {
                out.push(MisePrunableInstall {
                    tool: tool.to_string(),
                    version: version.to_string(),
                    tool_spec: format!("{tool}@{version}"),
                    install_path: expanded,
                });
            }
        }
    }

    out
}

/// Parses `mise ls --prunable --json` output into prunable `installs/<tool>/<version>` targets.
pub fn parse_mise_ls_prunable_json(
    json_str: &str,
    installs_dirs: &[PathBuf],
) -> Vec<MisePrunableInstall> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(json_str)
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for (tool, val) in map {
        let Some(entries) = val.as_array() else {
            continue;
        };
        for entry in entries {
            let installed = entry
                .get("installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let active = entry
                .get("active")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let Some(version) = entry.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(raw_path) = entry.get("install_path").and_then(|v| v.as_str()) else {
                continue;
            };
            if !installed || active || version.is_empty() || raw_path.is_empty() {
                continue;
            }
            let install_path = PathBuf::from(raw_path);
            if !is_under_mise_installs(&install_path, installs_dirs) {
                continue;
            }
            if seen.insert(install_path.clone()) {
                out.push(MisePrunableInstall {
                    tool: tool.clone(),
                    version: version.to_string(),
                    tool_spec: format!("{tool}@{version}"),
                    install_path,
                });
            }
        }
    }

    out
}

fn expand_tilde_path(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        home.join(rest)
    } else if raw == "~" {
        home.to_path_buf()
    } else {
        PathBuf::from(raw)
    }
}

fn is_under_mise_installs(path: &Path, installs_dirs: &[PathBuf]) -> bool {
    if installs_dirs.is_empty() {
        let norm = path.to_string_lossy().replace('\\', "/");
        let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        let len = segs.len();
        return len >= 3 && segs[len - 3] == "installs" && !segs[len - 2].is_empty();
    }
    let Some(tool_parent) = path.parent().and_then(Path::parent) else {
        return false;
    };
    let canon_parent = std::fs::canonicalize(tool_parent).ok();
    installs_dirs.iter().any(|dir| {
        tool_parent == dir.as_path()
            || canon_parent
                .as_ref()
                .zip(std::fs::canonicalize(dir).ok())
                .is_some_and(|(a, b)| a == &b)
    })
}

/// Conservatively discovers older unreferenced `mise` versions under `installs_dirs` when the
/// `mise` CLI is unavailable or cannot be trusted for an isolated home root.
///
/// Always preserves:
/// - Single-version tools
/// - Every version referenced by a symlink inside `<tool>/` (`latest`, `global`, `20`, etc.)
/// - The highest/newest installed version directory
/// - Any version pinned by global or tracked `mise.toml` / `.tool-versions` files
/// - Any version currently running in `procs`
pub fn collect_heuristic_prunable_mise_installs(
    paths: &StandardPaths,
    installs_dirs: &[PathBuf],
    procs: &[ProcessInfo],
) -> Vec<MisePrunableInstall> {
    let pinned_versions = collect_pinned_mise_versions(paths);
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for installs_dir in installs_dirs {
        if !is_real_dir(installs_dir) {
            continue;
        }
        let Ok(tool_entries) = std::fs::read_dir(installs_dir) else {
            continue;
        };
        let mut tool_dirs: Vec<PathBuf> = tool_entries.flatten().map(|e| e.path()).collect();
        tool_dirs.sort();

        for tool_dir in tool_dirs {
            if !is_real_dir(&tool_dir) {
                continue;
            }
            let Some(tool_name) = tool_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if tool_name.starts_with('.') {
                continue;
            }

            let mut symlink_targets = HashSet::new();
            let mut candidates = Vec::new();
            let Ok(ver_entries) = std::fs::read_dir(&tool_dir) else {
                continue;
            };
            for entry in ver_entries.flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    if let Ok(target) = std::fs::read_link(&p) {
                        let resolved = if target.is_absolute() {
                            target
                        } else {
                            tool_dir.join(target)
                        };
                        if let Some(name) = resolved.file_name().and_then(|n| n.to_str()) {
                            symlink_targets.insert(name.to_string());
                        }
                        if let Ok(canon) = std::fs::canonicalize(&resolved) {
                            symlink_targets.insert(canon.to_string_lossy().into_owned());
                        }
                    }
                    continue;
                }
                if !meta.is_dir() {
                    continue;
                }
                let ver_name = entry.file_name().to_string_lossy().into_owned();
                if ver_name.starts_with('.') {
                    continue;
                }
                candidates.push(MiseVersionCandidate {
                    name: ver_name,
                    path: p,
                    mtime: meta.modified().ok(),
                });
            }

            if candidates.len() <= 1 {
                continue;
            }

            candidates.sort_by(|a, b| {
                compare_mise_versions(&b.name, &a.name).then_with(|| b.mtime.cmp(&a.mtime))
            });

            let tool_pins = collect_pins_for_tool(&pinned_versions, tool_name);

            // Index 0 is always the highest/newest version: unconditionally preserved.
            for cand in candidates.into_iter().skip(1) {
                let is_symlink_target = symlink_targets.contains(&cand.name)
                    || std::fs::canonicalize(&cand.path).ok().is_some_and(|c| {
                        symlink_targets.contains(&c.to_string_lossy().into_owned())
                    });
                if is_symlink_target {
                    continue;
                }
                if version_matches_any_pin(&cand.name, &tool_pins) {
                    continue;
                }
                if !find_pids_using_install_dir(procs, &cand.path).is_empty() {
                    continue;
                }
                if seen.insert(cand.path.clone()) {
                    out.push(MisePrunableInstall {
                        tool: tool_name.to_string(),
                        version: cand.name.clone(),
                        tool_spec: format!("{tool_name}@{}", cand.name),
                        install_path: cand.path,
                    });
                }
            }
        }
    }

    out
}

struct MiseVersionCandidate {
    name: String,
    path: PathBuf,
    mtime: Option<SystemTime>,
}

fn find_pids_using_install_dir(procs: &[ProcessInfo], install_dir: &Path) -> Vec<u32> {
    let mut pids = Vec::new();
    for proc_info in procs {
        let exe_match = proc_info
            .exe
            .as_deref()
            .is_some_and(|exe| exe.starts_with(install_dir));
        let cmd_match = proc_info
            .cmd
            .first()
            .is_some_and(|cmd0| Path::new(cmd0).starts_with(install_dir));
        if exe_match || cmd_match {
            pids.push(proc_info.pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn compare_mise_versions(a: &str, b: &str) -> Ordering {
    let parse_parts = |s: &str| -> Vec<u64> {
        s.trim_start_matches('v')
            .split(['.', '-', '_'])
            .map_while(|p| p.parse::<u64>().ok())
            .collect()
    };
    let pa = parse_parts(a);
    let pb = parse_parts(b);
    if !pa.is_empty() && !pb.is_empty() {
        pa.cmp(&pb).then_with(|| a.cmp(b))
    } else {
        a.cmp(b)
    }
}

fn collect_pins_for_tool(
    pinned: &HashMap<String, Vec<String>>,
    tool_dir_name: &str,
) -> Vec<String> {
    let norm_dir = normalize_tool_key(tool_dir_name);
    let mut out = Vec::new();
    for (tool_key, versions) in pinned {
        if normalize_tool_key(tool_key) == norm_dir {
            out.extend(versions.iter().cloned());
        }
    }
    out
}

fn normalize_tool_key(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len());
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}

fn version_matches_any_pin(version: &str, pins: &[String]) -> bool {
    for pin in pins {
        let p = pin.trim().trim_start_matches("prefix:");
        if p.is_empty() {
            continue;
        }
        if p == version {
            return true;
        }
        if let Some(rest) = version.strip_prefix(p)
            && (rest.is_empty() || rest.starts_with('.'))
        {
            return true;
        }
    }
    false
}

fn collect_pinned_mise_versions(paths: &StandardPaths) -> HashMap<String, Vec<String>> {
    let mut pinned: HashMap<String, Vec<String>> = HashMap::new();
    let mut config_files = Vec::new();

    for tmpl in [
        "$XDG_CONFIG_HOME/mise/config.toml",
        "~/.config/mise/config.toml",
        "~/.mise.toml",
        "~/.tool-versions",
    ] {
        if let Some(p) = paths.expand_template(tmpl)
            && !config_files.contains(&p)
        {
            config_files.push(p);
        }
    }

    for tracked_tmpl in [
        "$XDG_STATE_HOME/mise/tracked-configs",
        "~/.local/state/mise/tracked-configs",
    ] {
        if let Some(tracked_dir) = paths.expand_template(tracked_tmpl)
            && is_real_dir(&tracked_dir)
            && let Ok(entries) = std::fs::read_dir(&tracked_dir)
        {
            for entry in entries.flatten().take(MAX_TRACKED_CONFIGS) {
                config_files.push(entry.path());
            }
        }
    }

    for cfg in config_files {
        let Ok(meta) = std::fs::metadata(&cfg) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_CONFIG_FILE_BYTES {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&cfg) else {
            continue;
        };
        let is_tool_versions = cfg
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("tool-versions"))
            || std::fs::read_link(&cfg)
                .ok()
                .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()))
                .is_some_and(|n| n.contains("tool-versions"));
        if is_tool_versions {
            parse_tool_versions_pins(&content, &mut pinned);
        } else {
            parse_mise_toml_pins(&content, &mut pinned);
        }
    }

    pinned
}

fn parse_tool_versions_pins(content: &str, out: &mut HashMap<String, Vec<String>>) {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(tool) = parts.next() else {
            continue;
        };
        let versions = out.entry(tool.to_string()).or_default();
        for ver in parts {
            versions.push(ver.to_string());
        }
    }
}

fn parse_mise_toml_pins(content: &str, out: &mut HashMap<String, Vec<String>>) {
    let Ok(val) = toml::from_str::<toml::Value>(content) else {
        return;
    };
    let Some(tools) = val.get("tools").and_then(|t| t.as_table()) else {
        return;
    };
    for (tool, spec) in tools {
        let entry = out.entry(tool.clone()).or_default();
        collect_toml_tool_versions(spec, entry);
    }
}

fn collect_toml_tool_versions(spec: &toml::Value, out: &mut Vec<String>) {
    match spec {
        toml::Value::String(s) => out.push(s.clone()),
        toml::Value::Integer(n) => out.push(n.to_string()),
        toml::Value::Float(f) => out.push(f.to_string()),
        toml::Value::Array(arr) => {
            for item in arr {
                collect_toml_tool_versions(item, out);
            }
        }
        toml::Value::Table(tbl) => {
            if let Some(v) = tbl.get("version") {
                collect_toml_tool_versions(v, out);
            }
        }
        _ => {}
    }
}
