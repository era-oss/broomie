//! Pure-Rust `Winapp2.ini` parser, transpiler, strict safety linter, and SHA-256 pack installer.
//!
//! Converts community `Winapp2.ini` `FileKey#` / `ExcludeKey#` / `DetectFile` rules into
//! Broomie [`RuleDefinition`]s while enforcing strict anti-scope and blast-radius invariants:
//! - `RegKey#` entries are NEVER converted into Windows Registry cleaners.
//! - Broad, unanchored, root, system, or user personal-folder patterns are strictly rejected.
//! - Every accepted rule passes [`lint_rule_definition`] and downgrades broad globs to
//!   [`RiskLevel::Caution`].

use std::collections::{BTreeMap, BTreeSet};

use broomie_platform::{StandardPaths, sha256_hex};
use serde::{Deserialize, Serialize};

use crate::cleanerml::{
    apply_high_blast_radius_downgrade, detect_shell_command_injection, is_high_blast_radius_glob,
    lint_rule_definition, normalize_template_curdir_and_slashes, validate_rule_path_template,
    verify_sha256_bytes, write_file_atomic,
};
use crate::error::CleanerError;
use crate::fs_util::has_glob_meta;
use crate::rule_engine::{RuleDefinition, RuleTarget};
use crate::traits::{CleanerCategory, RiskLevel};

/// Options controlling `Winapp2.ini` transpilation and `winapp2ool`-style auto-trimming.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Winapp2ImportOptions {
    /// When `true`, keep only sections whose `DetectFile#` or `FileKey#` app paths exist on the
    /// host (`winapp2ool`-style auto-trimming) while preserving the zero-`RegKey#` invariant.
    #[serde(default)]
    pub trim_installed: bool,
}

/// Result of parsing, transpiling, and statically linting a `Winapp2.ini` rule pack.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Winapp2ImportReport {
    pub source_label: String,
    pub sha256: String,
    pub imported_rules: Vec<RuleDefinition>,
    pub skipped_regkeys_count: usize,
    #[serde(default)]
    pub trimmed_not_installed_count: usize,
    pub warnings: Vec<String>,
    pub rejected_entries: Vec<String>,
}

#[derive(Debug, Clone)]
struct ParsedFileKey {
    normalized_base: String,
    patterns: Vec<String>,
    recurse: bool,
    removeself: bool,
}

#[derive(Debug, Clone)]
struct ParsedExclude {
    kind: String,
    base: String,
    patterns: Vec<String>,
}

#[derive(Debug, Default)]
struct IniSection {
    name: String,
    lang_sec_ref: Option<String>,
    section_label: Option<String>,
    detect_os: Option<String>,
    warning: Option<String>,
    detects: Vec<String>,
    detect_files: Vec<String>,
    file_keys: Vec<(String, String)>,
    exclude_keys: Vec<(String, String)>,
    reg_keys: Vec<(String, String)>,
}

/// Validates a raw `Winapp2.ini` `FileKey#` value or path pattern against strict user-folder,
/// root, system, and unanchored-pattern prohibitions.
///
/// Rejects broad/unanchored patterns (`C:\Users\*`, `C:\Users\*.*`, `%UserProfile%\*`,
/// `%UserProfile%\*.*`, `$HOME\*`, `~/*`, `/*`, `%SystemDrive%\*`, `%WinDir%\*`,
/// `%ProgramFiles%\*`, `%UserProfile%\Documents\*`, `%UserProfile%\Desktop\*`,
/// `%UserProfile%\Downloads\*`, `*|*.*`, `RECURSE` directly on `%UserProfile%`/`$HOME`/root,
/// or patterns lacking a specific app/cache subfolder).
pub fn validate_winapp2_target_pattern(raw_pattern: &str) -> Result<(), String> {
    validate_and_parse_file_key(raw_pattern).map(|_| ())
}

/// Pure-Rust `Winapp2.ini` parser and transpiler converting safe `FileKey#` sections into
/// Broomie [`RuleDefinition`]s while rejecting unsafe targets and skipping all `RegKey#` entries.
pub fn transpile_winapp2_ini(source_label: &str, ini_content: &str) -> Winapp2ImportReport {
    transpile_winapp2_ini_with_options(
        source_label,
        ini_content,
        None,
        &Winapp2ImportOptions::default(),
    )
}

/// Pure-Rust `Winapp2.ini` parser and transpiler with optional `winapp2ool`-style
/// `--trim-installed` filtering against `paths`.
pub fn transpile_winapp2_ini_with_options(
    source_label: &str,
    ini_content: &str,
    paths: Option<&StandardPaths>,
    options: &Winapp2ImportOptions,
) -> Winapp2ImportReport {
    let sha256 = sha256_hex(ini_content.as_bytes());
    let mut report = Winapp2ImportReport {
        source_label: source_label.to_string(),
        sha256,
        ..Default::default()
    };

    let sections = parse_winapp2_sections(ini_content);
    let mut used_ids = BTreeSet::new();

    for section in sections {
        transpile_single_section(&section, paths, options, &mut used_ids, &mut report);
    }

    report
}

/// Verifies optional pinned SHA-256 via `broomie_platform::sha256_hex`, transpiles and lints
/// `ini_content`, and persists to `paths.data_dir.join("data/Winapp2.ini")` ONLY when `dry_run`
/// is `false`.
pub fn verify_and_install_winapp2_pack(
    paths: &StandardPaths,
    ini_content: &str,
    expected_sha256: Option<&str>,
    dry_run: bool,
) -> Result<Winapp2ImportReport, CleanerError> {
    verify_and_install_winapp2_pack_with_options(
        paths,
        ini_content,
        expected_sha256,
        dry_run,
        &Winapp2ImportOptions::default(),
    )
}

/// Option-aware variant of [`verify_and_install_winapp2_pack`] supporting `winapp2ool`-style
/// `trim_installed` filtering while preserving the strict zero-`RegKey#` invariant.
pub fn verify_and_install_winapp2_pack_with_options(
    paths: &StandardPaths,
    ini_content: &str,
    expected_sha256: Option<&str>,
    dry_run: bool,
    options: &Winapp2ImportOptions,
) -> Result<Winapp2ImportReport, CleanerError> {
    if let Some(expected) = expected_sha256 {
        verify_sha256_bytes(ini_content.as_bytes(), expected)?;
    }

    let report =
        transpile_winapp2_ini_with_options("Winapp2.ini", ini_content, Some(paths), options);
    if dry_run {
        return Ok(report);
    }

    let data_subdir = paths.data_dir.join("data");
    if let Ok(meta) = std::fs::symlink_metadata(&data_subdir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CleanerError::InvalidTarget(format!(
                "data directory '{}' is a symlink or non-directory",
                data_subdir.display()
            )));
        }
    } else {
        std::fs::create_dir_all(&data_subdir)?;
    }

    let dest_path = data_subdir.join("Winapp2.ini");
    if let Ok(meta) = std::fs::symlink_metadata(&dest_path)
        && meta.file_type().is_symlink()
    {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to overwrite symlinked Winapp2 pack '{}'",
            dest_path.display()
        )));
    }

    write_file_atomic(&data_subdir, &dest_path, ini_content.as_bytes())?;
    Ok(report)
}

fn parse_winapp2_sections(ini_content: &str) -> Vec<IniSection> {
    let trimmed = ini_content.strip_prefix('\u{feff}').unwrap_or(ini_content);
    let mut sections: Vec<IniSection> = Vec::new();
    let mut current: Option<IniSection> = None;

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[')
            && let Some(end_idx) = line.rfind(']')
        {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            let raw_name = line[1..end_idx].trim();
            let clean_name = raw_name
                .strip_suffix(" *")
                .or_else(|| raw_name.strip_suffix('*'))
                .unwrap_or(raw_name)
                .trim();
            current = Some(IniSection {
                name: clean_name.to_string(),
                ..Default::default()
            });
            continue;
        }

        let Some(sec) = current.as_mut() else {
            continue;
        };
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        let key_lower = key.to_ascii_lowercase();

        if key_lower == "langsecref" {
            sec.lang_sec_ref = Some(val.to_string());
        } else if key_lower == "section" {
            sec.section_label = Some(val.to_string());
        } else if key_lower == "detectos" {
            sec.detect_os = Some(val.to_string());
        } else if key_lower == "warning" {
            sec.warning = Some(val.to_string());
        } else if key_lower == "detect" || is_numbered_key(&key_lower, "detect") {
            if !val.is_empty() {
                sec.detects.push(val.to_string());
            }
        } else if key_lower == "detectfile" || is_numbered_key(&key_lower, "detectfile") {
            if !val.is_empty() {
                sec.detect_files.push(val.to_string());
            }
        } else if is_numbered_key(&key_lower, "filekey") || key_lower == "filekey" {
            sec.file_keys.push((key.to_string(), val.to_string()));
        } else if is_numbered_key(&key_lower, "excludekey") || key_lower == "excludekey" {
            sec.exclude_keys.push((key.to_string(), val.to_string()));
        } else if is_numbered_key(&key_lower, "regkey") || key_lower == "regkey" {
            sec.reg_keys.push((key.to_string(), val.to_string()));
        }
    }

    if let Some(sec) = current.take() {
        sections.push(sec);
    }

    sections
}

fn is_numbered_key(key_lower: &str, prefix: &str) -> bool {
    key_lower
        .strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn transpile_single_section(
    section: &IniSection,
    paths: Option<&StandardPaths>,
    options: &Winapp2ImportOptions,
    used_ids: &mut BTreeSet<String>,
    report: &mut Winapp2ImportReport,
) {
    let sec_name = if section.name.is_empty() {
        "Unnamed"
    } else {
        section.name.as_str()
    };

    // Anti-Scope: RegKey# entries MUST NEVER generate Windows Registry cleaners.
    for (reg_key_name, reg_val) in &section.reg_keys {
        report.skipped_regkeys_count += 1;
        report.warnings.push(format!(
            "[{sec_name}] skipped {reg_key_name} ({reg_val}): Broomie never generates Windows Registry cleaners (anti-scope)"
        ));
    }

    if options.trim_installed
        && let Some(host_paths) = paths
        && !is_winapp2_section_installed(section, host_paths)
    {
        report.trimmed_not_installed_count += 1;
        report.warnings.push(format!(
            "[{sec_name}] trimmed (--trim-installed): no matching installed paths detected"
        ));
        return;
    }

    if let Some(reason) = detect_shell_command_injection(sec_name) {
        report.rejected_entries.push(format!(
            "[{sec_name}]: rejected section name containing forbidden shell command ({reason})"
        ));
        return;
    }
    if let Some(warn) = &section.warning
        && let Some(reason) = detect_shell_command_injection(warn)
    {
        report.rejected_entries.push(format!(
            "[{sec_name}]: rejected Warning containing forbidden shell command ({reason})"
        ));
        return;
    }

    let excludes = parse_exclude_keys(&section.exclude_keys, sec_name, report);

    let mut file_only_paths: Vec<String> = Vec::new();
    let mut recursive_paths: Vec<String> = Vec::new();
    let mut file_only_risk = if section.warning.is_some() {
        RiskLevel::Moderate
    } else {
        RiskLevel::Safe
    };
    let mut recursive_risk = file_only_risk;

    for (fk_name, fk_val) in &section.file_keys {
        let parsed = match validate_and_parse_file_key(fk_val) {
            Ok(p) => p,
            Err(reason) => {
                report.rejected_entries.push(format!(
                    "[{sec_name}] {fk_name}='{fk_val}': rejected ({reason})"
                ));
                continue;
            }
        };

        let is_file_only = !parsed.removeself;
        let expanded_templates = expand_parsed_file_key_to_templates(&parsed);
        let mut accepted_for_key = Vec::new();

        for template in expanded_templates {
            if let Err(reason) = validate_rule_path_template(&template) {
                report.rejected_entries.push(format!(
                    "[{sec_name}] {fk_name}='{fk_val}' -> '{template}': rejected ({reason})"
                ));
                continue;
            }

            if is_excluded_by_winapp2_excludes(&parsed, &template, &excludes) {
                report.warnings.push(format!(
                    "[{sec_name}] {fk_name}: omitted '{template}' due to matching ExcludeKey"
                ));
                continue;
            }

            let target_list = if is_file_only {
                &mut file_only_paths
            } else {
                &mut recursive_paths
            };
            let target_risk = if is_file_only {
                &mut file_only_risk
            } else {
                &mut recursive_risk
            };

            if parsed.recurse || parsed.removeself || is_high_blast_radius_glob(&template) {
                *target_risk = RiskLevel::Caution;
                report.warnings.push(format!(
                    "[{sec_name}] {fk_name}: broad/recursive target '{template}' downgraded to RiskLevel::Caution"
                ));
            } else if has_glob_meta(&template) && *target_risk < RiskLevel::Moderate {
                // Specific extension glob like *.log / *.tmp inside an app cache subfolder stays Safe
                // unless it matches all files or uses wildcards in directory segments.
                let segs: Vec<&str> = template.split('/').filter(|s| !s.is_empty()).collect();
                let dir_has_glob =
                    segs.len() > 1 && segs[..segs.len() - 1].iter().any(|s| has_glob_meta(s));
                if dir_has_glob {
                    *target_risk = RiskLevel::Moderate;
                }
            }

            if !target_list.contains(&template) {
                accepted_for_key.push(template.clone());
                target_list.push(template);
            }
        }

        if accepted_for_key.is_empty() && !parsed.patterns.is_empty() {
            tracing::debug!(section = sec_name, key = %fk_name, "no templates retained for FileKey");
        }
    }

    if file_only_paths.is_empty() && recursive_paths.is_empty() {
        return;
    }

    let mut notes_parts: Vec<String> = Vec::new();
    if let Some(warn) = &section.warning {
        notes_parts.push(format!("Warning: {warn}"));
    }
    if let Some(os_ver) = &section.detect_os {
        notes_parts.push(format!("DetectOS: {os_ver}"));
    }
    let mut detect_files = Vec::new();
    for df in &section.detect_files {
        let norm_df = normalize_template_curdir_and_slashes(df)
            .map(|norm| normalize_winapp2_vars(&norm))
            .unwrap_or_else(|_| normalize_winapp2_vars(&df.replace('\\', "/")));
        if detect_shell_command_injection(&norm_df).is_none() {
            notes_parts.push(format!("DetectFile: {norm_df}"));
            if validate_rule_path_template(&norm_df).is_ok() && !detect_files.contains(&norm_df) {
                detect_files.push(norm_df);
            }
        }
    }
    let mut detect_registry = Vec::new();
    for d in &section.detects {
        if detect_shell_command_injection(d).is_none() {
            notes_parts.push(format!("Detect: {d}"));
            if !detect_registry.contains(d) {
                detect_registry.push(d.clone());
            }
        }
    }
    let mut target_excludes = Vec::new();
    for ex in &excludes {
        notes_parts.push(format!(
            "ExcludeKey({}): {}|{}",
            ex.kind,
            ex.base,
            ex.patterns.join(";")
        ));
        for pat in &ex.patterns {
            let clean_pat = if pat == "*.*" { "*" } else { pat.as_str() };
            let ex_tmpl = format!("{}/{clean_pat}", ex.base.trim_end_matches('/'));
            if !target_excludes.contains(&ex_tmpl) {
                target_excludes.push(ex_tmpl);
            }
        }
        if ex.kind == "PATH" {
            let dir_tmpl = ex.base.trim_end_matches('/').to_string();
            if !dir_tmpl.is_empty() && !target_excludes.contains(&dir_tmpl) {
                target_excludes.push(dir_tmpl);
            }
        }
    }

    let notes_opt = (!notes_parts.is_empty()).then(|| notes_parts.join("; "));
    let mut targets = Vec::new();
    if !file_only_paths.is_empty() {
        targets.push(RuleTarget {
            label: sec_name.to_string(),
            paths: file_only_paths,
            risk: Some(file_only_risk),
            notes: notes_opt.clone(),
            excludes: target_excludes.clone(),
            process_names: Vec::new(),
            files_only: true,
            ..RuleTarget::default()
        });
    }
    if !recursive_paths.is_empty() {
        targets.push(RuleTarget {
            label: sec_name.to_string(),
            paths: recursive_paths,
            risk: Some(recursive_risk),
            notes: notes_opt,
            excludes: target_excludes,
            process_names: Vec::new(),
            files_only: false,
            ..RuleTarget::default()
        });
    }

    let overall_risk = targets
        .iter()
        .filter_map(|t| t.risk)
        .max()
        .unwrap_or(RiskLevel::Safe);
    let detect_os = section
        .detect_os
        .as_deref()
        .filter(|s| detect_shell_command_injection(s).is_none())
        .map(str::to_string);

    let base_id = make_unique_winapp2_id(sec_name, used_ids);
    let category = infer_winapp2_category(section);
    let mut candidate = RuleDefinition {
        id: base_id.clone(),
        name: sec_name.to_string(),
        description: format!(
            "Imported Winapp2.ini rule for {sec_name}{}",
            section
                .section_label
                .as_deref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default()
        ),
        category,
        risk: overall_risk,
        os: vec!["windows".to_string()],
        process_names: Vec::new(),
        disabled: false,
        targets,
        detect_files,
        detect_os,
        detect_registry,
    };

    apply_high_blast_radius_downgrade(&mut candidate);

    match lint_rule_definition(&candidate) {
        Ok(lint_warnings) => {
            for w in lint_warnings {
                report.warnings.push(format!("[{sec_name}] {w}"));
            }
            report.imported_rules.push(candidate);
        }
        Err(reason) => {
            report
                .rejected_entries
                .push(format!("[{sec_name}] ({base_id}): failed lint ({reason})"));
        }
    }
}

fn parse_exclude_keys(
    raw_excludes: &[(String, String)],
    sec_name: &str,
    report: &mut Winapp2ImportReport,
) -> Vec<ParsedExclude> {
    let mut out = Vec::new();
    for (key_name, val) in raw_excludes {
        if let Some(reason) = detect_shell_command_injection(val) {
            report.warnings.push(format!(
                "[{sec_name}] ignored {key_name} with shell token ({reason})"
            ));
            continue;
        }
        let parts: Vec<&str> = val.split('|').map(str::trim).collect();
        if parts.len() < 2 {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        if kind == "REG" {
            // Never generate registry cleaners or registry rules.
            continue;
        }
        let base = match normalize_template_curdir_and_slashes(parts[1]) {
            Ok(norm) => normalize_winapp2_vars(&norm),
            Err(_) => continue,
        };
        let patterns: Vec<String> = if parts.len() >= 3 && !parts[2].is_empty() {
            parts[2]
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.replace('\\', "/"))
                .collect()
        } else {
            vec!["*".to_string()]
        };
        out.push(ParsedExclude {
            kind,
            base,
            patterns,
        });
    }
    out
}

fn is_excluded_by_winapp2_excludes(
    parsed: &ParsedFileKey,
    template: &str,
    excludes: &[ParsedExclude],
) -> bool {
    let template_lower = template.to_ascii_lowercase();
    let base_lower = parsed.normalized_base.to_ascii_lowercase();
    for ex in excludes {
        let ex_base_lower = ex.base.to_ascii_lowercase();
        if ex.kind == "PATH"
            && (base_lower == ex_base_lower
                || base_lower
                    .strip_prefix(&ex_base_lower)
                    .is_some_and(|rest| rest.starts_with('/')))
            && ex.patterns.iter().any(|p| p == "*" || p == "*.*")
        {
            return true;
        }
        for pat in &ex.patterns {
            let ex_pat = if pat == "*.*" { "*" } else { pat.as_str() };
            let ex_full = format!("{ex_base_lower}/{}", ex_pat.to_ascii_lowercase());
            if template_lower == ex_full {
                return true;
            }
        }
    }
    false
}

fn expand_parsed_file_key_to_templates(parsed: &ParsedFileKey) -> Vec<String> {
    let base = parsed.normalized_base.trim_end_matches('/');
    let mut out = Vec::new();
    if parsed.removeself
        && (parsed.patterns.is_empty()
            || parsed
                .patterns
                .iter()
                .any(|p| matches!(p.trim(), "*" | "*.*")))
    {
        out.push(base.to_string());
        return out;
    }
    for raw_pat in &parsed.patterns {
        let pat = raw_pat.trim().replace('\\', "/");
        if pat.is_empty() {
            continue;
        }
        let template = if parsed.recurse || parsed.removeself {
            if pat == "*.*" || pat == "*" {
                format!("{base}/**/*")
            } else {
                format!("{base}/**/{pat}")
            }
        } else if pat == "*.*" {
            format!("{base}/*")
        } else {
            format!("{base}/{pat}")
        };
        if !out.contains(&template) {
            out.push(template);
        }
    }
    out
}

fn validate_and_parse_file_key(raw: &str) -> Result<ParsedFileKey, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Winapp2 FileKey cannot be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("Winapp2 pattern contains NUL byte".to_string());
    }
    if let Some(reason) = detect_shell_command_injection(trimmed) {
        return Err(format!(
            "Winapp2 pattern contains forbidden shell command ({reason})"
        ));
    }

    let parts: Vec<&str> = trimmed.split('|').map(str::trim).collect();
    let raw_base = parts[0];
    if raw_base.is_empty() {
        return Err(format!(
            "unanchored or empty base path in Winapp2 pattern '{trimmed}'"
        ));
    }

    // Reject unanchored wildcards like `*|*.*` immediately.
    if has_glob_meta(raw_base) && !raw_base.contains('/') && !raw_base.contains('\\') {
        return Err(format!(
            "unanchored wildcard base '{raw_base}' in Winapp2 pattern '{trimmed}' is forbidden"
        ));
    }

    let mut patterns: Vec<String> = Vec::new();
    let mut recurse = false;
    let mut removeself = false;

    if parts.len() >= 2 && !parts[1].is_empty() {
        for p in parts[1].split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if p.split(['/', '\\']).any(|seg| seg == "." || seg == "..") || p.contains("..") {
                return Err(format!(
                    "traversal segment '.' or '..' in Winapp2 pattern '{trimmed}' is forbidden"
                ));
            }
            patterns.push(p.to_string());
        }
    }

    for flag in parts.iter().skip(2) {
        for tok in flag.split([';', ',', ' ']).map(str::trim) {
            if tok.eq_ignore_ascii_case("RECURSE") {
                recurse = true;
            } else if tok.eq_ignore_ascii_case("REMOVESELF") {
                removeself = true;
            }
        }
    }

    // Reject UNC / Win32 device-namespace prefixes and collapse any CurDir (`.`) segments
    // BEFORE running specificity, depth, or personal-folder checks.
    let pre_norm = normalize_template_curdir_and_slashes(raw_base)?;
    let norm_vars = normalize_winapp2_vars(&pre_norm);
    let norm_base = normalize_template_curdir_and_slashes(&norm_vars)?;

    if norm_base.is_empty() || norm_base == "/" {
        return Err(format!(
            "targeting root directory in Winapp2 pattern '{trimmed}' is forbidden"
        ));
    }

    let segs: Vec<&str> = norm_base.split('/').filter(|s| !s.is_empty()).collect();
    if segs.contains(&"..") || segs.contains(&".") {
        return Err(format!(
            "relative '.' or '..' traversal in Winapp2 pattern '{trimmed}' is forbidden"
        ));
    }

    // Check specific Winapp2 anchor & app/cache subfolder requirement.
    validate_winapp2_base_specificity(&norm_base, &segs, trimmed, recurse, &patterns)?;

    // Also verify every resulting path template passes `validate_rule_path_template`.
    let parsed = ParsedFileKey {
        normalized_base: norm_base,
        patterns: if patterns.is_empty() {
            // Raw path pattern without `|`: validate the base itself as a template.
            Vec::new()
        } else {
            patterns
        },
        recurse,
        removeself,
    };

    if parsed.patterns.is_empty() {
        validate_rule_path_template(&parsed.normalized_base)?;
    } else {
        for template in expand_parsed_file_key_to_templates(&parsed) {
            validate_rule_path_template(&template)?;
        }
    }

    Ok(parsed)
}

fn validate_winapp2_base_specificity(
    norm_base: &str,
    segs: &[&str],
    raw: &str,
    recurse: bool,
    patterns: &[String],
) -> Result<(), String> {
    if segs.is_empty() {
        return Err(format!("root target '{raw}' is forbidden"));
    }

    // Reject broad Windows drive roots (`C:`, `C:/`, `C:/*`, `C:/Users`, `C:/Users/*`, etc.).
    let first_upper = segs[0].to_ascii_uppercase();
    if first_upper.len() == 2
        && first_upper.as_bytes()[0].is_ascii_alphabetic()
        && first_upper.as_bytes()[1] == b':'
    {
        return validate_windows_drive_base(segs, raw, recurse, patterns);
    }

    // Reject Unix root and top-level /home, /Users, /etc, etc.
    if norm_base.starts_with('/') {
        return validate_unix_abs_base(segs, raw, recurse, patterns);
    }

    // Handle anchored home & Windows environment variables.
    match first_upper.as_str() {
        "~" | "$HOME" | "${HOME}" | "%USERPROFILE%" => {
            validate_user_home_subpath(&segs[1..], raw, recurse, patterns)
        }
        "%LOCALAPPDATA%" | "%APPDATA%" => validate_appdata_subpath(&segs[1..], raw),
        "$XDG_CACHE_HOME" | "${XDG_CACHE_HOME}" | "$XDG_CONFIG_HOME" | "${XDG_CONFIG_HOME}"
        | "$XDG_DATA_HOME" | "${XDG_DATA_HOME}" | "$XDG_STATE_HOME" | "${XDG_STATE_HOME}" => {
            validate_appdata_subpath(&segs[1..], raw)
        }
        "%TEMP%" | "%TMP%" | "$TMPDIR" | "${TMPDIR}" => validate_temp_subpath(&segs[1..], raw),
        "%SYSTEMDRIVE%" => Err(format!(
            "broad %SystemDrive% target '{raw}' is forbidden by Winapp2 strict linter"
        )),
        "%WINDIR%" | "%SYSTEMROOT%" => Err(format!(
            "system %WinDir% target '{raw}' is forbidden by Winapp2 strict linter"
        )),
        "%PROGRAMFILES%" | "%PROGRAMFILES(X86)%" | "%COMMONPROGRAMFILES%" | "%PROGRAMW6432%" => {
            Err(format!(
                "broad %ProgramFiles% target '{raw}' is forbidden by Winapp2 strict linter"
            ))
        }
        "%PROGRAMDATA%" => validate_appdata_subpath(&segs[1..], raw),
        _ => Err(format!(
            "unanchored Winapp2 target '{raw}' is forbidden; must anchor at a user/app cache directory"
        )),
    }
}

fn validate_windows_drive_base(
    segs: &[&str],
    raw: &str,
    recurse: bool,
    patterns: &[String],
) -> Result<(), String> {
    if segs.len() < 2 {
        return Err(format!("drive root target '{raw}' is forbidden"));
    }
    let s1 = segs[1].trim_end_matches(['.', ' ']).to_ascii_lowercase();
    if has_glob_meta(&s1) {
        return Err(format!("broad drive root glob '{raw}' is forbidden"));
    }
    if matches!(
        s1.as_str(),
        "windows" | "program files" | "program files (x86)"
    ) {
        return Err(format!(
            "critical Windows directory target '{raw}' is forbidden"
        ));
    }
    if s1 == "users" {
        if segs.len() < 3 || has_glob_meta(segs[2]) {
            return Err(format!(
                "broad C:\\Users target '{raw}' without specific user/app subfolder is forbidden"
            ));
        }
        // `segs[2]` is `<username>` -> remaining segments are beneath user's home!
        return validate_user_home_subpath(&segs[3..], raw, recurse, patterns);
    }
    if s1 == "programdata" {
        return validate_appdata_subpath(&segs[2..], raw);
    }
    // Any other drive path must have at least 2 concrete non-wildcard subfolders (e.g. C:/Vendor/App/Cache).
    if segs.len() < 3 || segs[1..3].iter().any(|s| has_glob_meta(s)) {
        return Err(format!(
            "Winapp2 target '{raw}' lacks a specific app/cache subfolder"
        ));
    }
    Ok(())
}

fn validate_unix_abs_base(
    segs: &[&str],
    raw: &str,
    recurse: bool,
    patterns: &[String],
) -> Result<(), String> {
    if segs.is_empty() {
        return Err(format!("root directory '/' in '{raw}' is forbidden"));
    }
    let s0 = segs[0].to_ascii_lowercase();
    if has_glob_meta(&s0) {
        return Err(format!("unbounded root glob '{raw}' is forbidden"));
    }
    if matches!(s0.as_str(), "users" | "home") {
        if segs.len() < 2 || has_glob_meta(segs[1]) {
            return Err(format!("broad user directory target '{raw}' is forbidden"));
        }
        return validate_user_home_subpath(&segs[2..], raw, recurse, patterns);
    }
    if s0 == "tmp" || (s0 == "var" && segs.get(1).is_some_and(|s| *s == "tmp")) {
        let rest = if s0 == "tmp" { &segs[1..] } else { &segs[2..] };
        return validate_temp_subpath(rest, raw);
    }
    // Require concrete non-wildcard app/cache subfolder depth >= 3 for arbitrary Unix absolute paths.
    if segs.len() < 3 || segs.iter().take(3).any(|s| has_glob_meta(s)) {
        return Err(format!(
            "Winapp2 target '{raw}' lacks a specific app/cache subfolder"
        ));
    }
    Ok(())
}

fn validate_user_home_subpath(
    sub: &[&str],
    raw: &str,
    recurse: bool,
    _patterns: &[String],
) -> Result<(), String> {
    if sub.is_empty() {
        return Err(format!(
            "targeting user home directory directly in '{raw}'{} is forbidden",
            if recurse { " (with RECURSE)" } else { "" }
        ));
    }
    let first_lower = sub[0].trim_end_matches(['.', ' ']).to_ascii_lowercase();
    if has_glob_meta(&first_lower) {
        return Err(format!(
            "wildcard directly inside user home directory '{raw}' is forbidden"
        ));
    }

    // Reject personal user data folders and cloud sync roots unconditionally.
    const PERSONAL_USER_DIRS: &[&str] = &[
        "documents",
        "my documents",
        "desktop",
        "downloads",
        "pictures",
        "my pictures",
        "music",
        "my music",
        "videos",
        "my videos",
        "favorites",
        "contacts",
        "links",
        "saved games",
        "searches",
        "onedrive",
        "dropbox",
        "google drive",
        "icloud drive",
        "iclouddrive",
    ];
    if PERSONAL_USER_DIRS.contains(&first_lower.as_str()) {
        return Err(format!(
            "Winapp2 target '{raw}' targets protected user personal folder '{}'",
            sub[0]
        ));
    }

    // `AppData/{Local,Roaming,LocalLow}` and `Library/{Caches,Application Support,Logs}` and
    // `.cache` / `.config` / `.local/share` are OS base containers, not app subfolders themselves.
    if first_lower == "appdata" {
        let second = sub.get(1).map(|s| s.to_ascii_lowercase());
        if matches!(second.as_deref(), Some("local" | "roaming" | "locallow")) {
            return validate_appdata_subpath(&sub[2..], raw);
        }
        return Err(format!(
            "Winapp2 target '{raw}' under AppData must specify Local/Roaming/<App>"
        ));
    }
    if first_lower == "library" {
        let second = sub.get(1).map(|s| s.to_ascii_lowercase());
        if matches!(
            second.as_deref(),
            Some("caches" | "application support" | "logs" | "containers")
        ) {
            return validate_appdata_subpath(&sub[2..], raw);
        }
        return Err(format!(
            "Winapp2 target '{raw}' under Library must target a specific app cache subfolder"
        ));
    }
    if matches!(first_lower.as_str(), ".cache" | ".config") {
        return validate_appdata_subpath(&sub[1..], raw);
    }
    if first_lower == ".local" {
        let second = sub.get(1).map(|s| s.to_ascii_lowercase());
        if matches!(second.as_deref(), Some("share" | "state")) {
            return validate_appdata_subpath(&sub[2..], raw);
        }
        return Err(format!(
            "Winapp2 target '{raw}' under .local must target a specific app subfolder"
        ));
    }

    // Otherwise require at least 2 concrete non-wildcard segments beneath user home
    // (e.g. `~/.acme_app/cache` or `%UserProfile%/.acme/logs`) so bare files or top-level
    // user folders directly in `$HOME` are never matched.
    if sub.len() < 2 || sub[0..2].iter().any(|s| has_glob_meta(s)) {
        return Err(format!(
            "Winapp2 target '{raw}' must target a specific app/cache subfolder beneath user home"
        ));
    }
    Ok(())
}

fn validate_appdata_subpath(sub: &[&str], raw: &str) -> Result<(), String> {
    if sub.is_empty() || has_glob_meta(sub[0]) {
        return Err(format!(
            "Winapp2 target '{raw}' lacks a specific vendor/app subfolder"
        ));
    }
    let first_lower = sub[0].trim_end_matches(['.', ' ']).to_ascii_lowercase();
    if first_lower == "temp" {
        return validate_temp_subpath(&sub[1..], raw);
    }
    Ok(())
}

fn validate_temp_subpath(sub: &[&str], raw: &str) -> Result<(), String> {
    if sub.is_empty() || has_glob_meta(sub[0]) {
        return Err(format!(
            "broad temp root target '{raw}' without specific app/cache subfolder is forbidden"
        ));
    }
    Ok(())
}

fn normalize_winapp2_vars(raw: &str) -> String {
    let mut out = raw.to_string();
    // Case-insensitive replacement for common Windows/Winapp2 environment variables.
    const VARS: &[(&str, &str)] = &[
        ("%userprofile%", "%USERPROFILE%"),
        ("%localappdata%", "%LOCALAPPDATA%"),
        ("%appdata%", "%APPDATA%"),
        ("%temp%", "%TEMP%"),
        ("%tmp%", "%TMP%"),
        ("%windir%", "%WINDIR%"),
        ("%systemroot%", "%SYSTEMROOT%"),
        ("%systemdrive%", "%SYSTEMDRIVE%"),
        ("%programfiles%", "%PROGRAMFILES%"),
        ("%programfiles(x86)%", "%PROGRAMFILES(X86)%"),
        ("%commonprogramfiles%", "%COMMONPROGRAMFILES%"),
        ("%programw6432%", "%PROGRAMW6432%"),
        ("%commonappdata%", "%PROGRAMDATA%"),
        ("%programdata%", "%PROGRAMDATA%"),
        ("%locallowappdata%", "%USERPROFILE%/AppData/LocalLow"),
    ];
    for (needle_lower, replacement) in VARS {
        out = replace_ascii_case_insensitive(&out, needle_lower, replacement);
    }
    out
}

fn replace_ascii_case_insensitive(input: &str, needle_lower: &str, replacement: &str) -> String {
    let input_lower = input.to_ascii_lowercase();
    if !input_lower.contains(needle_lower) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    while let Some(rel) = input_lower[idx..].find(needle_lower) {
        out.push_str(&input[idx..idx + rel]);
        out.push_str(replacement);
        idx += rel + needle_lower.len();
    }
    out.push_str(&input[idx..]);
    out
}

fn make_unique_winapp2_id(section_name: &str, used_ids: &mut BTreeSet<String>) -> String {
    let mut slug: String = section_name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    while slug.contains("__") {
        slug = slug.replace("__", "_");
    }
    let slug = slug.trim_matches('_');
    let base = if slug.is_empty() {
        "winapp2.entry".to_string()
    } else {
        format!("winapp2.{slug}")
    };
    if used_ids.insert(base.clone()) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}_{n}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn infer_winapp2_category(section: &IniSection) -> CleanerCategory {
    if let Some(code) = section.lang_sec_ref.as_deref().map(str::trim) {
        match code {
            "3025" => return CleanerCategory::System,
            "3026" | "3027" | "3028" | "3029" | "3030" | "3006" => {
                return CleanerCategory::Browser;
            }
            _ => {}
        }
    }
    let combined = format!(
        "{} {}",
        section.name.to_ascii_lowercase(),
        section
            .section_label
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
    );
    if combined.contains("chrome")
        || combined.contains("edge")
        || combined.contains("firefox")
        || combined.contains("brave")
        || combined.contains("opera")
        || combined.contains("safari")
        || combined.contains("vivaldi")
        || combined.contains("browser")
    {
        CleanerCategory::Browser
    } else if combined.contains("windows") || combined.contains("system") {
        CleanerCategory::System
    } else {
        CleanerCategory::App
    }
}

/// Convenience map grouping imported rules by ID for quick lookups.
#[must_use]
pub fn index_winapp2_rules(report: &Winapp2ImportReport) -> BTreeMap<String, RuleDefinition> {
    report
        .imported_rules
        .iter()
        .cloned()
        .map(|r| (r.id.clone(), r))
        .collect()
}

fn expand_winapp2_probe_path(
    paths: &StandardPaths,
    raw_template: &str,
) -> Option<std::path::PathBuf> {
    let norm = normalize_template_curdir_and_slashes(raw_template)
        .map(|n| normalize_winapp2_vars(&n))
        .unwrap_or_else(|_| normalize_winapp2_vars(&raw_template.replace('\\', "/")));
    if detect_shell_command_injection(&norm).is_some() {
        return None;
    }
    if let Some(expanded) = paths.expand_template(&norm) {
        return Some(expanded);
    }
    if broomie_platform::is_real_home_dir(&paths.home) {
        let upper = norm.to_ascii_uppercase();
        for (token, env_key, default_sub) in [
            ("%PROGRAMFILES%", "ProgramFiles", "Program Files"),
            (
                "%PROGRAMFILES(X86)%",
                "ProgramFiles(x86)",
                "Program Files (x86)",
            ),
            ("%PROGRAMDATA%", "ProgramData", "ProgramData"),
        ] {
            if upper == token || upper.starts_with(&format!("{token}/")) {
                let base = std::env::var_os(env_key)
                    .filter(|v| !v.is_empty())
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| std::path::PathBuf::from(format!("C:\\{default_sub}")));
                let rest = norm[token.len()..].trim_start_matches('/');
                return Some(if rest.is_empty() {
                    base
                } else {
                    base.join(rest)
                });
            }
        }
    }
    None
}

fn winapp2_probe_exists(paths: &StandardPaths, raw_template: &str) -> bool {
    let Some(expanded) = expand_winapp2_probe_path(paths, raw_template) else {
        return false;
    };
    let s = expanded.to_string_lossy();
    if !s.contains('*') && !s.contains('?') {
        return std::fs::symlink_metadata(&expanded).is_ok();
    }
    let Some(parent) = expanded.parent() else {
        return false;
    };
    let Some(pat) = expanded.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if parent.to_string_lossy().contains('*') || !parent.is_dir() {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(parent) else {
        return false;
    };
    let pat_lower = pat.to_ascii_lowercase();
    rd.flatten().any(|entry| {
        let name = entry.file_name();
        let name_lower = name.to_string_lossy().to_ascii_lowercase();
        if let Some((pre, suf)) = pat_lower.split_once('*') {
            !suf.contains('*')
                && name_lower.len() >= pre.len() + suf.len()
                && name_lower.starts_with(pre)
                && name_lower.ends_with(suf)
        } else {
            name_lower == pat_lower
        }
    })
}

fn is_winapp2_section_installed(section: &IniSection, paths: &StandardPaths) -> bool {
    if !section.detect_files.is_empty() {
        return section
            .detect_files
            .iter()
            .any(|df| winapp2_probe_exists(paths, df));
    }
    section.file_keys.iter().any(|(_, fk_val)| {
        validate_and_parse_file_key(fk_val)
            .is_ok_and(|parsed| winapp2_probe_exists(paths, &parsed.normalized_base))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn auto_trim_keeps_installed_sections_trims_uninstalled_and_preserves_zero_regkeys() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let installed_cache = paths.home.join("AppData/Local/InstalledApp/Cache");
        std::fs::create_dir_all(&installed_cache).unwrap();
        let detect_marker = paths.home.join("AppData/Local/InstalledApp/app.exe");
        std::fs::write(&detect_marker, b"bin").unwrap();

        let ini = r#"
[InstalledApp *]
DetectFile=%LocalAppData%\InstalledApp\app.exe
FileKey1=%LocalAppData%\InstalledApp\Cache|*.tmp
RegKey1=HKCU\Software\InstalledApp\History

[MissingApp *]
DetectFile=%LocalAppData%\MissingApp\missing.exe
FileKey1=%LocalAppData%\MissingApp\Cache|*.tmp
RegKey1=HKCU\Software\MissingApp\MRU

[NoDetectFileInstalled *]
FileKey1=%LocalAppData%\InstalledApp\Cache|*.log
"#;
        let opts = Winapp2ImportOptions {
            trim_installed: true,
        };
        let report = transpile_winapp2_ini_with_options("Winapp2.ini", ini, Some(&paths), &opts);
        assert_eq!(report.trimmed_not_installed_count, 1);
        assert_eq!(report.skipped_regkeys_count, 2);
        let names: Vec<&str> = report
            .imported_rules
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(names, vec!["InstalledApp", "NoDetectFileInstalled"]);
        for rule in &report.imported_rules {
            assert!(
                rule.targets.iter().all(|t| !t
                    .paths
                    .iter()
                    .any(|p| p.contains("HKCU") || p.contains("HKLM"))),
                "Winapp2 RegKey# invariant must never be violated"
            );
        }
    }
}
