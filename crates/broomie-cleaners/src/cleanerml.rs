//! Community Rule Packs & Static-Linter `CleanerML` Importer (`F22b`).
//!
//! Pure-Rust XML parser converting BleachBit-compatible `CleanerML` definitions into
//! Broomie [`RuleDefinition`]s with strict static safety linting before import or installation.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use broomie_platform::crypto_sign::{
    Ed25519PublicKey, Ed25519Signature, MinisignPublicKey, verify_bytes, verify_minisign_signature,
};
use serde::{Deserialize, Serialize};

use crate::error::CleanerError;
use crate::fs_util::{has_glob_meta, is_protected_cleaner_target};
use crate::rule_engine::{RuleCleanMethod, RuleDefinition, RuleTarget};
use crate::simple_regex::SimpleRegex;
use crate::traits::{CleanerCategory, RiskLevel};

/// Metadata manifest describing a signed or checksum-verified community rule pack.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityRulePackManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub license: String,
    pub rules_count: usize,
    pub sha256: String,
}

/// Verified community rule pack returned by [`CommunityRulePackManifest::verify_signed_community_rule_pack`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedCommunityRulePack {
    pub manifest: CommunityRulePackManifest,
    pub rules: Vec<RuleDefinition>,
    pub warnings: Vec<String>,
    pub minisign_trusted_comment: Option<String>,
}

impl CommunityRulePackManifest {
    /// Verifies SHA-256 integrity and Ed25519 / Minisign signature of `pack_bytes` fail-closed
    /// against `root_public_key`, parses and lints every rule through Broomie's path-safety
    /// linter, rejects any `HighRisk` or forbidden-root rule, and hard-caps every imported rule
    /// and target at [`RiskLevel::Caution`].
    pub fn verify_signed_community_rule_pack(
        &self,
        pack_bytes: &[u8],
        signature: &str,
        root_public_key: &str,
    ) -> Result<VerifiedCommunityRulePack, CleanerError> {
        if self.id.trim().is_empty() {
            return Err(CleanerError::InvalidRule(
                "community rule pack manifest id cannot be empty".to_string(),
            ));
        }
        if pack_bytes.is_empty() {
            return Err(CleanerError::InvalidRule(
                "community rule pack payload is empty".to_string(),
            ));
        }
        let sig_trimmed = signature.trim();
        if sig_trimmed.is_empty() {
            return Err(CleanerError::InvalidRule(
                "community rule pack signature is empty".to_string(),
            ));
        }
        let pk_trimmed = root_public_key.trim();
        if pk_trimmed.is_empty() {
            return Err(CleanerError::InvalidRule(
                "community rule pack root public key is empty".to_string(),
            ));
        }

        // 1. Fail-closed SHA-256 verification.
        verify_sha256_bytes(pack_bytes, &self.sha256)?;

        // 2. Fail-closed Ed25519 or Minisign signature verification over raw `pack_bytes`.
        let minisign_trusted_comment =
            if pk_trimmed.starts_with("RW") || pk_trimmed.contains("untrusted comment:") {
                let pubkey = MinisignPublicKey::parse(pk_trimmed).map_err(|err| {
                    CleanerError::InvalidRule(format!(
                        "invalid community pack Minisign root public key: {err}"
                    ))
                })?;
                let verified = verify_minisign_signature(&pubkey, pack_bytes, sig_trimmed)
                    .map_err(|err| {
                        CleanerError::InvalidRule(format!(
                            "community rule pack Minisign signature verification failed: {err}"
                        ))
                    })?;
                Some(verified.trusted_comment)
            } else {
                let pubkey = Ed25519PublicKey::from_hex(pk_trimmed)
                    .or_else(|_| Ed25519PublicKey::from_base64(pk_trimmed))
                    .map_err(|err| {
                        CleanerError::InvalidRule(format!(
                            "invalid community pack Ed25519 root public key: {err}"
                        ))
                    })?;
                let sig = Ed25519Signature::from_hex(sig_trimmed)
                    .or_else(|_| Ed25519Signature::from_base64(sig_trimmed))
                    .map_err(|err| {
                        CleanerError::InvalidRule(format!(
                            "invalid community pack Ed25519 signature: {err}"
                        ))
                    })?;
                verify_bytes(&pubkey, pack_bytes, &sig).map_err(|err| {
                    CleanerError::InvalidRule(format!(
                        "community rule pack Ed25519 signature verification failed: {err}"
                    ))
                })?;
                None
            };

        // 3. Parse pack payload (CleanerML XML or TOML single-rule / `[[rules]]` bundle).
        let text = std::str::from_utf8(pack_bytes).map_err(|err| {
            CleanerError::InvalidRule(format!("community rule pack is not valid UTF-8: {err}"))
        })?;
        let trimmed = text.trim_start();
        let mut warnings = Vec::new();

        let mut rules = if trimmed.starts_with('<') {
            let report = import_cleanerml_xml(&self.id, text);
            if !report.rejected_entries.is_empty() {
                return Err(CleanerError::InvalidRule(format!(
                    "community CleanerML pack '{}' contained rejected unsafe entries: {}",
                    self.id,
                    report.rejected_entries.join("; ")
                )));
            }
            if report.imported_rules.is_empty() {
                return Err(CleanerError::InvalidRule(format!(
                    "community CleanerML pack '{}' produced zero rules",
                    self.id
                )));
            }
            warnings.extend(report.warnings);
            report.imported_rules
        } else {
            parse_community_pack_toml_rules(&self.id, text)?
        };

        if rules.len() != self.rules_count {
            return Err(CleanerError::InvalidRule(format!(
                "community rule pack '{}' manifest rules_count {} does not match parsed count {}",
                self.id,
                self.rules_count,
                rules.len()
            )));
        }

        // 4. Static safety lint + hard-cap at RiskLevel::Caution.
        for rule in &mut rules {
            let mut rule_warnings =
                lint_rule_definition(rule).map_err(CleanerError::InvalidRule)?;
            warnings.append(&mut rule_warnings);
            apply_high_blast_radius_downgrade(rule);

            if rule.risk != RiskLevel::Caution {
                warnings.push(format!(
                    "community rule '{}' risk {:?} hard-capped to RiskLevel::Caution",
                    rule.id, rule.risk
                ));
                rule.risk = RiskLevel::Caution;
            }
            for target in &mut rule.targets {
                let prev = target.risk.unwrap_or(rule.risk);
                if prev != RiskLevel::Caution {
                    warnings.push(format!(
                        "community rule '{}' target '{}' risk {:?} hard-capped to RiskLevel::Caution",
                        rule.id, target.label, prev
                    ));
                }
                target.risk = Some(RiskLevel::Caution);
            }
        }

        Ok(VerifiedCommunityRulePack {
            manifest: self.clone(),
            rules,
            warnings,
            minisign_trusted_comment,
        })
    }
}

fn parse_community_pack_toml_rules(
    pack_id: &str,
    raw_toml: &str,
) -> Result<Vec<RuleDefinition>, CleanerError> {
    let value: toml::Value = toml::from_str(raw_toml)?;
    reject_elevated_risk_strings_in_toml(&value)?;

    if let Some(rules_val) = value.get("rules") {
        let arr = rules_val.as_array().ok_or_else(|| {
            CleanerError::InvalidRule(format!(
                "community pack '{pack_id}' field 'rules' must be an array of tables"
            ))
        })?;
        if arr.is_empty() {
            return Err(CleanerError::InvalidRule(format!(
                "community pack '{pack_id}' contains empty [[rules]] array"
            )));
        }
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            let serialized =
                toml::to_string(entry).map_err(|err| CleanerError::InvalidRule(err.to_string()))?;
            out.push(RuleDefinition::from_toml_str(&serialized)?);
        }
        Ok(out)
    } else {
        Ok(vec![RuleDefinition::from_toml_str(raw_toml)?])
    }
}

fn reject_elevated_risk_strings_in_toml(val: &toml::Value) -> Result<(), CleanerError> {
    match val {
        toml::Value::Table(tbl) => {
            if let Some(risk_val) = tbl.get("risk") {
                let risk_str = risk_val.as_str().ok_or_else(|| {
                    CleanerError::InvalidRule("rule 'risk' must be a string".to_string())
                })?;
                if !matches!(risk_str, "Safe" | "Moderate" | "Caution") {
                    return Err(CleanerError::InvalidRule(format!(
                        "community rule pack rejected unsupported or excessive risk level '{risk_str}' (max allowed: Caution)"
                    )));
                }
            }
            for child in tbl.values() {
                reject_elevated_risk_strings_in_toml(child)?;
            }
        }
        toml::Value::Array(arr) => {
            for child in arr {
                reject_elevated_risk_strings_in_toml(child)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Result of importing a BleachBit-compatible `CleanerML` XML document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanerMlImportReport {
    pub source_label: String,
    pub imported_rules: Vec<RuleDefinition>,
    pub warnings: Vec<String>,
    pub rejected_entries: Vec<String>,
}

/// Validates a [`RuleDefinition`] against static safety rules before allowing import or execution.
///
/// Rejects dangerous root/home/credential/protected paths, path traversal (`..`), unbounded root
/// globs (`/*`, `~/*`), and embedded shell command patterns (`command="exec"`, `sh -c`, etc.).
/// Returns non-fatal lint warnings (e.g. for high-blast-radius globs) on `Ok`.
pub fn lint_rule_definition(rule: &RuleDefinition) -> Result<Vec<String>, String> {
    if rule.id.trim().is_empty() {
        return Err("rule id cannot be empty".to_string());
    }
    if rule.name.trim().is_empty() {
        return Err(format!("rule '{}' name cannot be empty", rule.id));
    }
    if rule.targets.is_empty() && !rule.disabled {
        return Err(format!(
            "rule '{}' must define at least one target",
            rule.id
        ));
    }

    for proc_name in &rule.process_names {
        if let Some(reason) = detect_shell_command_injection(proc_name) {
            return Err(format!(
                "rule '{}' process_names contains forbidden shell command ({reason})",
                rule.id
            ));
        }
    }

    if let Some(reason) = detect_shell_command_injection(&rule.description) {
        return Err(format!(
            "rule '{}' description contains forbidden shell command ({reason})",
            rule.id
        ));
    }

    let mut warnings = Vec::new();
    for target in &rule.targets {
        if target.label.trim().is_empty() {
            return Err(format!(
                "rule '{}' has a target with an empty label",
                rule.id
            ));
        }
        if target.paths.is_empty() {
            return Err(format!(
                "rule '{}' target '{}' must define at least one path",
                rule.id, target.label
            ));
        }
        if let Some(notes) = &target.notes
            && let Some(reason) = detect_shell_command_injection(notes)
        {
            return Err(format!(
                "rule '{}' target '{}' notes contain forbidden shell command ({reason})",
                rule.id, target.label
            ));
        }

        if let Some(pat) = target.include_regex.as_deref() {
            SimpleRegex::compile(pat).map_err(|err| {
                format!(
                    "rule '{}' target '{}' invalid include_regex '{pat}': {err}",
                    rule.id, target.label
                )
            })?;
        }
        if let Some(pat) = target.exclude_regex.as_deref() {
            SimpleRegex::compile(pat).map_err(|err| {
                format!(
                    "rule '{}' target '{}' invalid exclude_regex '{pat}': {err}",
                    rule.id, target.label
                )
            })?;
        }

        for raw_path in &target.paths {
            let trimmed = raw_path.trim();
            validate_rule_path_template(trimmed)?;

            if is_high_blast_radius_glob(trimmed) {
                let effective_risk = target.risk.unwrap_or(rule.risk);
                if effective_risk != RiskLevel::Caution {
                    warnings.push(format!(
                        "High-blast-radius glob/walk pattern '{trimmed}' in target '{}' should be downgraded to RiskLevel::Caution",
                        target.label
                    ));
                } else {
                    warnings.push(format!(
                        "High-blast-radius glob/walk pattern '{trimmed}' in target '{}' requires Caution review",
                        target.label
                    ));
                }
            }
        }
    }

    Ok(warnings)
}

/// Parses raw TOML into a [`RuleDefinition`], runs [`lint_rule_definition`], and downgrades
/// high-blast-radius glob/walk targets and rules to [`RiskLevel::Caution`].
pub fn validate_community_rule_toml(
    raw_toml: &str,
) -> Result<(RuleDefinition, Vec<String>), CleanerError> {
    let mut rule = RuleDefinition::from_toml_str(raw_toml)?;
    let warnings = lint_rule_definition(&rule).map_err(CleanerError::InvalidRule)?;
    apply_high_blast_radius_downgrade(&mut rule);
    Ok((rule, warnings))
}

/// Validates a community rule filename (`[a-z0-9_-]+\.toml`, excluding `signatures.toml`) and
/// TOML content, runs the static safety linter, and writes atomically into
/// `paths.broomie_user_rules_dir()` unless `dry_run` is `true`.
pub fn install_validated_rule_toml(
    paths: &StandardPaths,
    filename: &str,
    raw_toml: &str,
    dry_run: bool,
) -> Result<(PathBuf, RuleDefinition, Vec<String>), CleanerError> {
    validate_rule_filename(filename)?;
    let original_parsed = RuleDefinition::from_toml_str(raw_toml)?;
    let (rule, warnings) = validate_community_rule_toml(raw_toml)?;

    let rules_dir = paths.broomie_user_rules_dir();
    let dest_path = rules_dir.join(filename);

    if dry_run {
        return Ok((dest_path, rule, warnings));
    }

    if let Ok(meta) = std::fs::symlink_metadata(&rules_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CleanerError::InvalidTarget(format!(
                "user rules directory '{}' is a symlink or non-directory",
                rules_dir.display()
            )));
        }
    } else {
        std::fs::create_dir_all(&rules_dir)?;
    }

    if let Ok(meta) = std::fs::symlink_metadata(&dest_path)
        && meta.file_type().is_symlink()
    {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to overwrite symlinked rule file '{}'",
            dest_path.display()
        )));
    }

    let was_downgraded = rule.risk != original_parsed.risk
        || rule
            .targets
            .iter()
            .zip(original_parsed.targets.iter())
            .any(|(a, b)| a.risk != b.risk);

    let persisted_toml = if was_downgraded {
        toml::to_string_pretty(&rule).map_err(|e| CleanerError::InvalidRule(e.to_string()))?
    } else {
        raw_toml.to_string()
    };

    write_file_atomic(&rules_dir, &dest_path, persisted_toml.as_bytes())?;
    Ok((dest_path, rule, warnings))
}

/// Verifies `bytes` against a 64-hex-character SHA-256 digest using `broomie_platform::sha256_hex`.
pub fn verify_sha256_bytes(bytes: &[u8], expected_sha256: &str) -> Result<String, CleanerError> {
    let expected = expected_sha256.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CleanerError::InvalidRule(format!(
            "invalid expected SHA-256 digest '{}': must be 64 hexadecimal characters",
            expected_sha256.trim()
        )));
    }
    let actual = broomie_platform::sha256_hex(bytes);
    if actual != expected {
        return Err(CleanerError::InvalidRule(format!(
            "SHA-256 verification failed: expected {expected}, got {actual}"
        )));
    }
    Ok(actual)
}

/// Verifies optional SHA-256 pinning, transpiles and strictly lints a `Winapp2.ini` pack, and
/// persists it to `paths.data_dir.join("data/Winapp2.ini")` when `dry_run` is `false`.
pub fn install_validated_winapp2_pack(
    paths: &StandardPaths,
    ini_content: &str,
    expected_sha256: Option<&str>,
    dry_run: bool,
) -> Result<crate::winapp2::Winapp2ImportReport, CleanerError> {
    crate::winapp2::verify_and_install_winapp2_pack(paths, ini_content, expected_sha256, dry_run)
}

/// Parses a BleachBit-compatible `CleanerML` XML document into Broomie [`RuleDefinition`]s,
/// validating every `<action>` through the static safety linter.
pub fn import_cleanerml_xml(source_label: &str, xml: &str) -> CleanerMlImportReport {
    let mut report = CleanerMlImportReport {
        source_label: source_label.to_string(),
        ..Default::default()
    };

    let nodes = match parse_xml_elements(xml) {
        Ok(nodes) => nodes,
        Err(err) => {
            report
                .rejected_entries
                .push(format!("XML parse error: {err}"));
            return report;
        }
    };

    let cleaners: Vec<&XmlElement> = nodes
        .iter()
        .filter(|n| n.name.eq_ignore_ascii_case("cleaner"))
        .collect();
    if cleaners.is_empty() {
        report
            .rejected_entries
            .push("No <cleaner> root element found in XML".to_string());
        return report;
    }

    for cleaner in cleaners {
        import_single_cleaner(cleaner, &mut report);
    }

    report
}

fn import_single_cleaner(cleaner: &XmlElement, report: &mut CleanerMlImportReport) {
    let raw_id = cleaner
        .attr("id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("imported");
    let rule_id = normalize_cleaner_id(raw_id);

    let label = cleaner
        .first_child_text("label")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| raw_id.to_string());
    let description = cleaner
        .first_child_text("description")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Imported CleanerML rule for {label}"));

    if let Some(reason) = detect_shell_command_injection(&description) {
        report.rejected_entries.push(format!(
            "cleaner '{raw_id}': rejected description containing shell command ({reason})"
        ));
        return;
    }

    let os = parse_cleanerml_os(cleaner.attr("os"));
    let mut process_names = Vec::new();
    for child in &cleaner.children {
        if child.name.eq_ignore_ascii_case("running") {
            let proc_name = child.text.trim();
            if !proc_name.is_empty() && detect_shell_command_injection(proc_name).is_none() {
                process_names.push(proc_name.to_string());
            }
        }
    }

    let mut targets = Vec::new();
    let mut rule_risk = RiskLevel::Safe;

    for option in cleaner
        .children
        .iter()
        .filter(|c| c.name.eq_ignore_ascii_case("option"))
    {
        let opt_id = option.attr("id").unwrap_or("option");
        let opt_label = option
            .first_child_text("label")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| opt_id.to_string());
        let opt_desc = option.first_child_text("description");
        let opt_warning = option.first_child_text("warning");

        let mut safe_paths_by_method: Vec<(RuleCleanMethod, Vec<String>)> = Vec::new();
        let mut target_risk = if opt_warning.is_some() {
            RiskLevel::Moderate
        } else {
            RiskLevel::Safe
        };
        let mut action_notes: Vec<String> = Vec::new();
        if let Some(desc) = opt_desc {
            action_notes.push(desc);
        }
        if let Some(warn) = opt_warning {
            action_notes.push(format!("Warning: {warn}"));
        }

        for action in option
            .children
            .iter()
            .filter(|c| c.name.eq_ignore_ascii_case("action"))
        {
            let command = action
                .attr("command")
                .map(str::trim)
                .unwrap_or("")
                .to_ascii_lowercase();
            let search = action
                .attr("search")
                .map(str::trim)
                .unwrap_or("file")
                .to_ascii_lowercase();
            let raw_path = action.attr("path").map(str::trim).unwrap_or("");

            let action_method = match command.as_str() {
                "delete" => RuleCleanMethod::FileDelete,
                "vacuum" => RuleCleanMethod::SqliteVacuum,
                "truncate" => RuleCleanMethod::Truncate,
                "" => {
                    report
                        .rejected_entries
                        .push(format!("{rule_id}/{opt_id}: missing <action command=...>"));
                    continue;
                }
                other => {
                    report.rejected_entries.push(format!(
                        "{rule_id}/{opt_id}: rejected unsupported/unsafe action command='{other}' (path='{raw_path}')"
                    ));
                    continue;
                }
            };

            if raw_path.is_empty() {
                report.rejected_entries.push(format!(
                    "{rule_id}/{opt_id}: action command='{command}' has empty path"
                ));
                continue;
            }

            let converted_path = match convert_cleanerml_search_path(raw_path, &search) {
                Ok(p) => p,
                Err(reason) => {
                    report.rejected_entries.push(format!(
                        "{rule_id}/{opt_id}: rejected path '{raw_path}' ({reason})"
                    ));
                    continue;
                }
            };

            if let Err(reason) = validate_rule_path_template(&converted_path) {
                report.rejected_entries.push(format!(
                    "{rule_id}/{opt_id}: rejected path '{raw_path}' ({reason})"
                ));
                continue;
            }

            let is_walk_or_broad_glob = matches!(search.as_str(), "walk.all" | "walk.files")
                || is_high_blast_radius_glob(&converted_path);

            if is_walk_or_broad_glob {
                target_risk = RiskLevel::Caution;
                report.warnings.push(format!(
                    "{rule_id}/{opt_id}: downgraded high-blast-radius {search} path '{converted_path}' to RiskLevel::Caution"
                ));
            } else if search == "glob" && target_risk < RiskLevel::Moderate {
                target_risk = RiskLevel::Moderate;
                report.warnings.push(format!(
                    "{rule_id}/{opt_id}: glob path '{converted_path}' marked RiskLevel::Moderate"
                ));
            }

            if action_method == RuleCleanMethod::Truncate {
                if target_risk < RiskLevel::Moderate {
                    target_risk = RiskLevel::Moderate;
                }
                let note = format!(
                    "CleanerML command=truncate (safe file truncation metadata) for '{converted_path}'"
                );
                if !action_notes.contains(&note) {
                    action_notes.push(note);
                }
            } else if action_method == RuleCleanMethod::SqliteVacuum {
                if target_risk < RiskLevel::Moderate {
                    target_risk = RiskLevel::Moderate;
                }
                let note =
                    format!("CleanerML command=vacuum (SqliteVacuum) for '{converted_path}'");
                if !action_notes.contains(&note) {
                    action_notes.push(note);
                }
            }

            if let Some((_, paths)) = safe_paths_by_method
                .iter_mut()
                .find(|(m, _)| *m == action_method)
            {
                paths.push(converted_path);
            } else {
                safe_paths_by_method.push((action_method, vec![converted_path]));
            }
        }

        if safe_paths_by_method.is_empty() {
            continue;
        }

        if target_risk > rule_risk {
            rule_risk = target_risk;
        }

        for (method, safe_paths) in safe_paths_by_method {
            let files_only = matches!(
                method,
                RuleCleanMethod::SqliteVacuum | RuleCleanMethod::Truncate
            );
            targets.push(RuleTarget {
                label: opt_label.clone(),
                paths: safe_paths,
                risk: Some(target_risk),
                notes: (!action_notes.is_empty()).then(|| action_notes.join("; ")),
                excludes: Vec::new(),
                process_names: Vec::new(),
                files_only,
                clean_method: (method != RuleCleanMethod::FileDelete).then_some(method),
                ..RuleTarget::default()
            });
        }
    }

    if targets.is_empty() {
        return;
    }

    let candidate = RuleDefinition {
        id: rule_id.clone(),
        name: label,
        description,
        category: infer_cleanerml_category(&rule_id),
        risk: rule_risk,
        os,
        process_names,
        disabled: false,
        targets,
        detect_files: Vec::new(),
        detect_os: None,
        detect_registry: Vec::new(),
    };

    match lint_rule_definition(&candidate) {
        Ok(_) => report.imported_rules.push(candidate),
        Err(reason) => report
            .rejected_entries
            .push(format!("{rule_id}: failed final lint check ({reason})")),
    }
}

fn convert_cleanerml_search_path(raw_path: &str, search: &str) -> Result<String, String> {
    let normalized = normalize_cleanerml_vars(raw_path.trim());
    match search {
        "file" | "glob" => Ok(normalized),
        "walk.all" | "walk.files" => {
            if let Some(reason) = validate_walk_base(&normalized) {
                return Err(reason);
            }
            let base = normalized.trim_end_matches(['/', '\\']);
            Ok(format!("{base}/*"))
        }
        other => Err(format!("unsupported search mode '{other}'")),
    }
}

fn validate_walk_base(path: &str) -> Option<String> {
    let trimmed = path.trim().trim_end_matches(['/', '\\']);
    if is_root_or_home_anchor(trimmed) {
        return Some(format!(
            "walk on root or home directory '{path}' is forbidden"
        ));
    }
    None
}

fn normalize_cleanerml_vars(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    for (from, to) in [
        ("$$HOME$$", "$HOME"),
        ("$USERPROFILE", "%USERPROFILE%"),
        ("%UserProfile%", "%USERPROFILE%"),
        ("%LocalAppData%", "%LOCALAPPDATA%"),
        ("%AppData%", "%APPDATA%"),
        ("%Temp%", "%TEMP%"),
    ] {
        if s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

fn normalize_cleaner_id(raw_id: &str) -> String {
    let sanitized: String = raw_id
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.contains('.') {
        sanitized
    } else {
        format!("community.{sanitized}")
    }
}

fn parse_cleanerml_os(raw: Option<&str>) -> Vec<String> {
    let Some(val) = raw else {
        return Vec::new();
    };
    let mut out = BTreeSet::new();
    for tok in val.split([',', ' ', ';']).map(str::trim) {
        if tok.is_empty() {
            continue;
        }
        match tok.to_ascii_lowercase().as_str() {
            "linux" => {
                out.insert("linux".to_string());
            }
            "macos" | "darwin" | "osx" => {
                out.insert("macos".to_string());
            }
            "windows" | "win32" | "win" => {
                out.insert("windows".to_string());
            }
            _ => {}
        }
    }
    out.into_iter().collect()
}

fn infer_cleanerml_category(rule_id: &str) -> CleanerCategory {
    let lower = rule_id.to_ascii_lowercase();
    if lower.starts_with("browser.") {
        CleanerCategory::Browser
    } else if lower.starts_with("agent.") || lower.starts_with("ai.") {
        CleanerCategory::AiAgent
    } else if lower.starts_with("system.") {
        CleanerCategory::System
    } else {
        CleanerCategory::App
    }
}

pub(crate) fn apply_high_blast_radius_downgrade(rule: &mut RuleDefinition) {
    let mut any_caution = false;
    for target in &mut rule.targets {
        let has_high_blast = target
            .paths
            .iter()
            .any(|p| is_high_blast_radius_glob(p.trim()));
        if has_high_blast {
            target.risk = Some(RiskLevel::Caution);
            any_caution = true;
        }
    }
    if any_caution {
        rule.risk = RiskLevel::Caution;
    }
}

pub(crate) fn is_high_blast_radius_glob(template: &str) -> bool {
    let norm = template.trim().replace('\\', "/");
    if !has_glob_meta(&norm) {
        return false;
    }
    if norm.contains("**") {
        return true;
    }
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let wildcard_segs = segs.iter().filter(|s| has_glob_meta(s)).count();
    if wildcard_segs >= 2 {
        return true;
    }
    if segs.last().is_some_and(|last| *last == "*") {
        return true;
    }
    false
}

pub(crate) fn normalize_template_curdir_and_slashes(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("path template cannot be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("path contains NUL byte".to_string());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(format!("UNC or device-namespace path '{raw}' is forbidden"));
    }
    if trimmed.contains("://") {
        return Err(format!("URI path '{raw}' is forbidden"));
    }

    let replaced = trimmed.replace('\\', "/");
    let is_unix_abs = replaced.starts_with('/');
    let mut out_segs: Vec<&str> = Vec::new();

    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!(
                "relative '..' path traversal is forbidden in '{raw}'"
            ));
        }
        out_segs.push(seg);
    }

    if is_unix_abs {
        if out_segs.is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", out_segs.join("/")))
        }
    } else if out_segs.is_empty() {
        Err(format!(
            "path '{raw}' collapses to an empty relative target"
        ))
    } else {
        Ok(out_segs.join("/"))
    }
}

pub(crate) fn validate_rule_path_template(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        return Err("path template cannot be empty".to_string());
    }
    if raw.contains('\0') {
        return Err("path contains NUL byte".to_string());
    }
    if let Some(reason) = detect_shell_command_injection(raw) {
        return Err(format!("path contains forbidden shell command ({reason})"));
    }

    let norm = normalize_template_curdir_and_slashes(raw)?;
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();

    // Must be anchored at an absolute prefix or supported Broomie path variable.
    if !has_anchored_root(&norm) {
        return Err(format!(
            "unanchored relative path '{raw}' is forbidden; use ~/, $XDG_*_HOME/, %LOCALAPPDATA%/, etc."
        ));
    }

    // Reject OS root, Windows drive root, $HOME, ~, XDG/APPDATA roots, or unbounded top-level globs.
    let trimmed_no_trail = norm.trim_end_matches('/');
    if is_root_or_home_anchor(trimmed_no_trail) {
        return Err(format!(
            "targeting root or home directory '{raw}' is forbidden"
        ));
    }
    if is_unbounded_root_glob(&norm) {
        return Err(format!("unbounded root/home glob '{raw}' is forbidden"));
    }

    // Reject sensitive credential & system segments anywhere in the path (including trailing-dot/space
    // Windows equivalence and glob wildcards like `.ss?` or `.aws.`).
    const FORBIDDEN_SEGMENTS: &[&str] = &[
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".claude.json",
        ".credentials.json",
    ];
    const PROTECTED_AGENT_SUBSEGS: &[&str] = &[
        "projects",
        "plans",
        "tasks",
        "plugins",
        "skills",
        "commands",
        "agents",
        "hooks",
        "auth.json",
        "config.toml",
        "sessions",
        "sqlite",
        "memories",
        "brain",
        "antigravity",
        "antigravity-cli",
        "cli",
        "oauth_creds.json",
        "google_accounts.json",
    ];
    for (idx, seg) in segs.iter().enumerate() {
        let stripped = seg.trim_end_matches(['.', ' ']);
        if segment_matches_any_exact_or_obfuscated_glob(stripped, FORBIDDEN_SEGMENTS) {
            return Err(format!(
                "path '{raw}' targets forbidden sensitive segment '{seg}'"
            ));
        }
        if idx > 0
            && segment_matches_any_exact_or_obfuscated_glob(
                segs[idx - 1].trim_end_matches(['.', ' ']),
                &[".claude", ".codex", ".gemini", "devin"],
            )
            && has_glob_meta(stripped)
            && segment_matches_any_exact_or_glob(stripped, PROTECTED_AGENT_SUBSEGS)
        {
            return Err(format!(
                "path '{raw}' uses wildcard matching protected agent state segment '{seg}'"
            ));
        }
    }

    // Check synthetic expanded path against `is_protected_cleaner_target`.
    let synthetic = synthetic_expand_for_lint(&norm);
    if is_protected_cleaner_target(Path::new(&synthetic)) {
        return Err(format!(
            "path '{raw}' matches a protected cleaner target (credentials/memory/config/state)"
        ));
    }

    // Reject core OS system roots (and wildcard segments matching them) when targeted directly or underneath.
    if is_critical_system_path(&norm) {
        return Err(format!("path '{raw}' targets critical OS directory"));
    }

    Ok(())
}

fn is_generic_wildcard_or_ext_glob(seg_stripped: &str) -> bool {
    if matches!(seg_stripped, "*" | "**" | "*.*") {
        return true;
    }
    if let Some(ext) = seg_stripped.strip_prefix("*.") {
        return !has_glob_meta(ext) && !ext.is_empty();
    }
    false
}

fn segment_matches_any_exact_or_obfuscated_glob(seg_stripped: &str, targets: &[&str]) -> bool {
    if has_glob_meta(seg_stripped) && is_generic_wildcard_or_ext_glob(seg_stripped) {
        return false;
    }
    segment_matches_any_exact_or_glob(seg_stripped, targets)
}

fn segment_matches_any_exact_or_glob(seg_stripped: &str, targets: &[&str]) -> bool {
    if seg_stripped.is_empty() {
        return false;
    }
    if !has_glob_meta(seg_stripped) {
        return targets.iter().any(|t| seg_stripped.eq_ignore_ascii_case(t));
    }
    static LINT_GLOB_CACHE: std::sync::OnceLock<
        std::sync::RwLock<std::collections::HashMap<String, Option<globset::GlobMatcher>>>,
    > = std::sync::OnceLock::new();
    const MAX_LINT_GLOB_CACHE: usize = 512;

    let cache =
        LINT_GLOB_CACHE.get_or_init(|| std::sync::RwLock::new(std::collections::HashMap::new()));
    let cached_matcher = cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(seg_stripped)
        .cloned();
    let matcher_opt = match cached_matcher {
        Some(m) => m,
        None => {
            let compiled = globset::GlobBuilder::new(seg_stripped)
                .case_insensitive(true)
                .build()
                .ok()
                .map(|g| g.compile_matcher());
            let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_LINT_GLOB_CACHE {
                guard.clear();
            }
            guard.insert(seg_stripped.to_string(), compiled.clone());
            compiled
        }
    };
    let Some(matcher) = matcher_opt else {
        return true;
    };
    targets.iter().any(|t| matcher.is_match(t))
}

fn has_anchored_root(norm: &str) -> bool {
    if norm.starts_with('/') || norm == "~" || norm.starts_with("~/") {
        return true;
    }
    if norm.len() >= 2 {
        let bytes = norm.as_bytes();
        if bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (norm.len() == 2 || bytes[2] == b'/')
        {
            return true;
        }
    }
    for prefix in [
        "$HOME",
        "${HOME}",
        "$XDG_CONFIG_HOME",
        "${XDG_CONFIG_HOME}",
        "$XDG_DATA_HOME",
        "${XDG_DATA_HOME}",
        "$XDG_CACHE_HOME",
        "${XDG_CACHE_HOME}",
        "$XDG_STATE_HOME",
        "${XDG_STATE_HOME}",
        "$TMPDIR",
        "${TMPDIR}",
        "%USERPROFILE%",
        "%LOCALAPPDATA%",
        "%APPDATA%",
        "%PROGRAMDATA%",
        "%TEMP%",
        "%TMP%",
    ] {
        if norm == prefix
            || (norm
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
                && norm.as_bytes().get(prefix.len()) == Some(&b'/'))
        {
            return true;
        }
    }
    false
}

fn is_root_or_home_anchor(trimmed_no_trail: &str) -> bool {
    if trimmed_no_trail.is_empty() {
        return true;
    }
    let upper = trimmed_no_trail.to_ascii_uppercase();
    if upper.len() == 2 && upper.as_bytes()[0].is_ascii_alphabetic() && upper.as_bytes()[1] == b':'
    {
        return true;
    }
    matches!(
        trimmed_no_trail,
        "/" | "~"
            | "$HOME"
            | "${HOME}"
            | "$XDG_CONFIG_HOME"
            | "${XDG_CONFIG_HOME}"
            | "$XDG_DATA_HOME"
            | "${XDG_DATA_HOME}"
            | "$XDG_CACHE_HOME"
            | "${XDG_CACHE_HOME}"
            | "$XDG_STATE_HOME"
            | "${XDG_STATE_HOME}"
            | "$TMPDIR"
            | "${TMPDIR}"
    ) || matches!(
        upper.as_str(),
        "%USERPROFILE%" | "%LOCALAPPDATA%" | "%APPDATA%" | "%PROGRAMDATA%" | "%TEMP%" | "%TMP%"
    )
}

fn is_unbounded_root_glob(norm: &str) -> bool {
    let trimmed = norm.trim_end_matches('/');
    // Root-level globs like `/*`, `/**`, `/*/*`, `C:/*`, `C:/**`
    if let Some(rest) = trimmed.strip_prefix('/') {
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() || parts.iter().all(|p| has_glob_meta(p)) {
            return true;
        }
    }
    if trimmed.len() >= 3 && trimmed.as_bytes()[0].is_ascii_alphabetic() && &trimmed[1..3] == ":/" {
        let rest = &trimmed[3..];
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() || parts.iter().all(|p| has_glob_meta(p)) {
            return true;
        }
        let first_clean = parts[0].trim_end_matches(['.', ' ']);
        if first_clean.eq_ignore_ascii_case("programdata")
            && (parts.len() < 2 || parts[1..].iter().all(|p| has_glob_meta(p)))
        {
            return true;
        }
        if first_clean.eq_ignore_ascii_case("users")
            && (parts.len() < 2
                || has_glob_meta(parts[1])
                || parts[1..].iter().all(|p| has_glob_meta(p)))
        {
            return true;
        }
    }

    for anchor in [
        "~",
        "$HOME",
        "${HOME}",
        "$XDG_CONFIG_HOME",
        "${XDG_CONFIG_HOME}",
        "$XDG_DATA_HOME",
        "${XDG_DATA_HOME}",
        "$XDG_CACHE_HOME",
        "${XDG_CACHE_HOME}",
        "$XDG_STATE_HOME",
        "${XDG_STATE_HOME}",
        "%USERPROFILE%",
        "%LOCALAPPDATA%",
        "%APPDATA%",
        "%PROGRAMDATA%",
    ] {
        let prefix = format!("{anchor}/");
        if norm
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
        {
            let rest = norm[prefix.len()..].trim_end_matches('/');
            let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
            if parts.is_empty() || parts.iter().all(|p| has_glob_meta(p)) {
                return true;
            }
        }
    }

    false
}

fn synthetic_expand_for_lint(norm: &str) -> String {
    let mut s = norm.to_string();
    if s == "~" {
        return "/home/broomie-lint".to_string();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        s = format!("/home/broomie-lint/{rest}");
    }
    for (var, rep) in [
        ("${HOME}", "/home/broomie-lint"),
        ("$HOME", "/home/broomie-lint"),
        ("${XDG_CONFIG_HOME}", "/home/broomie-lint/.config"),
        ("$XDG_CONFIG_HOME", "/home/broomie-lint/.config"),
        ("${XDG_DATA_HOME}", "/home/broomie-lint/.local/share"),
        ("$XDG_DATA_HOME", "/home/broomie-lint/.local/share"),
        ("${XDG_CACHE_HOME}", "/home/broomie-lint/.cache"),
        ("$XDG_CACHE_HOME", "/home/broomie-lint/.cache"),
        ("${XDG_STATE_HOME}", "/home/broomie-lint/.local/state"),
        ("$XDG_STATE_HOME", "/home/broomie-lint/.local/state"),
        ("%USERPROFILE%", "/home/broomie-lint"),
        ("%APPDATA%", "/home/broomie-lint/AppData/Roaming"),
        ("%LOCALAPPDATA%", "/home/broomie-lint/AppData/Local"),
        ("%PROGRAMDATA%", "C:/ProgramData"),
    ] {
        if s.contains(var) {
            s = s.replace(var, rep);
        }
    }
    s
}

fn is_critical_system_path(norm: &str) -> bool {
    let trimmed = norm.trim_end_matches('/');
    let segs: Vec<&str> = trimmed
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches(['.', ' ']))
        .collect();
    if segs.is_empty() {
        return false;
    }

    if trimmed.starts_with('/') {
        const CRITICAL_UNIX_ROOTS: &[&str] = &[
            "etc", "bin", "sbin", "usr", "boot", "dev", "proc", "sys", "lib", "lib64", "system",
        ];
        if segment_matches_any_exact_or_glob(segs[0], CRITICAL_UNIX_ROOTS) {
            return true;
        }
        if segment_matches_any_exact_or_glob(segs[0], &["var"])
            && (segs.len() == 1
                || segs
                    .get(1)
                    .is_some_and(|s| segment_matches_any_exact_or_glob(s, &["lib"])))
        {
            return true;
        }
        if segment_matches_any_exact_or_glob(segs[0], &["library"])
            && segs
                .get(1)
                .is_some_and(|s| segment_matches_any_exact_or_glob(s, &["keychains"]))
        {
            return true;
        }
        return false;
    }

    // Any Windows drive letter `<drive>:/...`
    if segs[0].len() == 2
        && segs[0].as_bytes()[0].is_ascii_alphabetic()
        && segs[0].as_bytes()[1] == b':'
    {
        if segs.len() == 1 {
            return true;
        }
        if segment_matches_any_exact_or_glob(
            segs[1],
            &["windows", "program files", "program files (x86)"],
        ) {
            return true;
        }
        if segs.len() == 2 && segment_matches_any_exact_or_glob(segs[1], &["users", "programdata"])
        {
            return true;
        }
    }
    false
}

pub(crate) fn detect_shell_command_injection(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for (needle, label) in [
        ("command=\"exec\"", "command=\"exec\""),
        ("command='exec'", "command='exec'"),
        ("sh -c", "sh -c"),
        ("bash -c", "bash -c"),
        ("zsh -c", "zsh -c"),
        ("cmd /c", "cmd /c"),
        ("powershell -c", "powershell -c"),
        ("$(", "command substitution"),
        ("`", "backtick command substitution"),
        ("&&", "shell command chaining"),
        ("||", "shell command chaining"),
        ("; rm ", "chained shell command"),
        ("| sh", "piped shell execution"),
        ("| bash", "piped shell execution"),
    ] {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    None
}

fn validate_rule_filename(filename: &str) -> Result<(), CleanerError> {
    if matches!(
        filename,
        "signatures.toml"
            | "pricing.toml"
            | "mcp_poisoning.toml"
            | "app_blueprints.toml"
            | "explainer.toml"
            | "pup_signatures.toml"
            | "triggers.toml"
            | "carving_rules.toml"
    ) {
        return Err(CleanerError::InvalidTarget(format!(
            "filename '{filename}' is reserved for internal datasets"
        )));
    }
    let Some(stem) = filename.strip_suffix(".toml") else {
        return Err(CleanerError::InvalidTarget(format!(
            "rule filename '{filename}' must match [a-z0-9_-]+\\.toml"
        )));
    };
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(CleanerError::InvalidTarget(format!(
            "rule filename '{filename}' must match [a-z0-9_-]+\\.toml"
        )));
    }
    Ok(())
}

pub(crate) fn write_file_atomic(dir: &Path, dest: &Path, bytes: &[u8]) -> Result<(), CleanerError> {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rule.toml");
    let tmp_path = dir.join(format!(".tmp-{file_name}-{pid}-{nanos}"));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        if let Err(rm_err) = std::fs::remove_file(&tmp_path) {
            tracing::debug!(error = %rm_err, path = %tmp_path.display(), "failed removing temp rule file");
        }
        return Err(err.into());
    }
    drop(file);

    if let Err(err) = std::fs::rename(&tmp_path, dest) {
        if let Err(rm_err) = std::fs::remove_file(&tmp_path) {
            tracing::debug!(error = %rm_err, path = %tmp_path.display(), "failed removing temp rule file");
        }
        return Err(err.into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust XML Parser for BleachBit-compatible CleanerML
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct XmlElement {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<XmlElement>,
}

impl XmlElement {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    fn first_child_text(&self, name: &str) -> Option<String> {
        self.children
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
            .map(|c| c.text.trim().to_string())
    }
}

const MAX_XML_DEPTH: usize = 64;

fn parse_xml_elements(input: &str) -> Result<Vec<XmlElement>, String> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = XmlParser {
        src: trimmed,
        pos: 0,
    };
    parser.parse_children(None, 0)
}

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn parse_children(
        &mut self,
        closing_tag: Option<&str>,
        depth: usize,
    ) -> Result<Vec<XmlElement>, String> {
        if depth > MAX_XML_DEPTH {
            return Err(format!(
                "XML nesting depth exceeds maximum limit ({MAX_XML_DEPTH})"
            ));
        }
        let mut elements = Vec::new();
        while self.pos < self.src.len() {
            let Some(lt_rel) = self.rest().find('<') else {
                break;
            };
            self.pos += lt_rel;

            if self.rest().starts_with("<!--") {
                let end = self
                    .rest()
                    .find("-->")
                    .ok_or_else(|| "unterminated XML comment".to_string())?;
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with("<?") {
                let end = self
                    .rest()
                    .find("?>")
                    .ok_or_else(|| "unterminated XML processing instruction".to_string())?;
                self.pos += end + 2;
                continue;
            }
            if self.rest().starts_with("<![CDATA[") {
                let end = self
                    .rest()
                    .find("]]>")
                    .ok_or_else(|| "unterminated CDATA section".to_string())?;
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with("<!") {
                let end = self
                    .rest()
                    .find('>')
                    .ok_or_else(|| "unterminated XML declaration".to_string())?;
                self.pos += end + 1;
                continue;
            }

            if self.rest().starts_with("</") {
                self.pos += 2;
                let tag = self.read_name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return Err(format!("expected '>' after closing tag </{tag}"));
                }
                self.pos += 1;
                if let Some(expected) = closing_tag
                    && !tag.eq_ignore_ascii_case(expected)
                {
                    return Err(format!(
                        "mismatched closing tag </{tag}>, expected </{expected}>"
                    ));
                }
                return Ok(elements);
            }

            let elem = self.parse_element(depth)?;
            elements.push(elem);
        }

        if let Some(expected) = closing_tag {
            return Err(format!("missing closing tag </{expected}>"));
        }
        Ok(elements)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlElement, String> {
        if depth > MAX_XML_DEPTH {
            return Err(format!(
                "XML nesting depth exceeds maximum limit ({MAX_XML_DEPTH})"
            ));
        }
        if !self.rest().starts_with('<') {
            return Err("expected '<'".to_string());
        }
        self.pos += 1;
        let name = self.read_name()?;
        let mut attrs = Vec::new();

        loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Ok(XmlElement {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break;
            }
            if self.pos >= self.src.len() {
                return Err(format!("unterminated opening tag <{name}>"));
            }

            let attr_name = self.read_name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(format!("expected '=' after attribute '{attr_name}'"));
            }
            self.pos += 1;
            self.skip_ws();
            let attr_val = self.read_quoted_value()?;
            attrs.push((attr_name, decode_xml_entities(&attr_val)));
        }

        let mut text = String::new();
        let mut children = Vec::new();
        loop {
            if self.pos >= self.src.len() {
                return Err(format!("unterminated element <{name}>"));
            }
            if self.rest().starts_with('<') {
                if self.rest().starts_with("<!--") {
                    let end = self
                        .rest()
                        .find("-->")
                        .ok_or_else(|| "unterminated XML comment".to_string())?;
                    self.pos += end + 3;
                } else if self.rest().starts_with("<![CDATA[") {
                    let end = self
                        .rest()
                        .find("]]>")
                        .ok_or_else(|| "unterminated CDATA section".to_string())?;
                    text.push_str(&self.rest()[9..end]);
                    self.pos += end + 3;
                } else if self.rest().starts_with("</") {
                    self.pos += 2;
                    let close_name = self.read_name()?;
                    self.skip_ws();
                    if !self.rest().starts_with('>') {
                        return Err(format!("expected '>' in </{close_name}>"));
                    }
                    self.pos += 1;
                    if !close_name.eq_ignore_ascii_case(&name) {
                        return Err(format!(
                            "mismatched closing tag </{close_name}> for <{name}>"
                        ));
                    }
                    break;
                } else {
                    children.push(self.parse_element(depth + 1)?);
                }
            } else {
                let next_lt = self.rest().find('<').unwrap_or(self.rest().len());
                let raw_text = &self.rest()[..next_lt];
                text.push_str(&decode_xml_entities(raw_text));
                self.pos += next_lt;
            }
        }

        Ok(XmlElement {
            name,
            attrs,
            text,
            children,
        })
    }

    fn read_name(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err("expected XML identifier".to_string());
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn read_quoted_value(&mut self) -> Result<String, String> {
        let quote = self
            .rest()
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .ok_or_else(|| "expected quoted XML attribute value".to_string())?;
        self.pos += 1;
        let Some(end_rel) = self.rest().find(quote) else {
            return Err("unterminated XML attribute value".to_string());
        };
        let val = self.rest()[..end_rel].to_string();
        self.pos += end_rel + 1;
        Ok(val)
    }
}

fn decode_xml_entities(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        if let Some(semi) = after_amp.find(';') {
            let entity = &after_amp[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after_amp[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}
