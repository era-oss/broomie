use super::*;

impl RealCoreBackend {
    pub(in crate::engine) async fn cmd_audit_persistence(
        &self,
        hide_verified_os: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let report =
            tokio::task::spawn_blocking(move || audit_persistence(&paths, hide_verified_os))
                .await
                .map_err(|e| BroomieError::Other(format!("audit persistence join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::PersistenceAuditReady(Box::new(report))).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_lookup_virustotal_hash(
        &self,
        sha256: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let api_key = validate_virustotal_opt_in(cfg.virustotal_api_key.as_deref())?;
        let normalized_sha = normalize_virustotal_sha256(&sha256)?;
        #[cfg(not(feature = "http-client"))]
        {
            let _ = (&api_key, &normalized_sha, &events, &cancel);
            Err(BroomieError::Other(
                "VirusTotal lookup requires the `http-client` feature".to_string(),
            ))
        }
        #[cfg(feature = "http-client")]
        {
            let url = format!("https://www.virustotal.com/api/v3/files/{normalized_sha}");
            let cancel_bg = cancel.clone();

            let verdict = tokio::task::spawn_blocking(
                move || -> Result<VirusTotalHashVerdict, BroomieError> {
                    let mut opts = broomie_platform::http::HttpRequestOptions::get(url);
                    opts.headers = vec![("x-apikey".to_string(), api_key)];
                    opts.timeout = Duration::from_secs(15);
                    opts.connect_timeout = Some(Duration::from_secs(10));
                    opts.max_redirects = 0;
                    opts.https_only = true;
                    opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
                    opts.max_response_bytes = 2 * 1024 * 1024;

                    let resp = broomie_platform::http::execute(&opts, &cancel_bg).map_err(
                        |err| match err {
                            broomie_platform::http::HttpClientError::Cancelled => {
                                BroomieError::Cancelled
                            }
                            broomie_platform::http::HttpClientError::Io(io_err) => {
                                BroomieError::Io(io_err)
                            }
                            other => BroomieError::CommandFailed {
                                program: "http".to_string(),
                                reason: other.to_string(),
                            },
                        },
                    )?;
                    if !(200..300).contains(&resp.status) {
                        return Err(BroomieError::CommandFailed {
                            program: "http".to_string(),
                            reason: format!("VirusTotal API returned HTTP {}", resp.status),
                        });
                    }
                    parse_virustotal_file_json(&normalized_sha, &resp.text_lossy())
                },
            )
            .await
            .map_err(|e| BroomieError::Other(format!("VirusTotal lookup join error: {e}")))??;

            Self::emit(&events, CoreEvent::VirusTotalHashReady(verdict)).await;
            Ok(())
        }
    }

    pub(in crate::engine) async fn cmd_audit_secret_hygiene(
        &self,
        max_files: usize,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || audit_secret_hygiene(&paths, max_files))
            .await
            .map_err(|e| BroomieError::Other(format!("audit secret hygiene join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::SecretHygieneReady(Box::new(report))).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_fix_ssh_key_permissions(
        &self,
        path: PathBuf,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let paths = self.paths.clone();
        let storage = self.storage_arc();
        let path_bg = path.clone();
        let (previous_mode, new_mode, detail) = tokio::task::spawn_blocking(
            move || -> Result<(Option<u32>, Option<u32>, String), BroomieError> {
                let meta = validate_ssh_key_target(&paths.home, &path_bg)?;

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let prev = meta.permissions().mode() & 0o7777;
                    let target_mode = 0o600_u32;

                    if dry_run {
                        return Ok((
                            Some(prev),
                            Some(target_mode),
                            format!(
                                "Dry-run: would set permissions {:04o} -> 0600 on {}",
                                prev,
                                path_bg.display()
                            ),
                        ));
                    }

                    if prev == target_mode {
                        if let Some(db) = storage.as_deref() {
                            let record = AuditRecord {
                                id: None,
                                session_id: format!("ssh-perm-{}", Utc::now().timestamp_millis()),
                                timestamp: Utc::now(),
                                cleaner_id: "privacy.ssh_permissions".to_string(),
                                path: path_bg.to_string_lossy().into_owned(),
                                size_bytes: meta.len(),
                                deletion_mode: "Chmod0600".to_string(),
                                risk_level: "Safe".to_string(),
                                outcome: "Skipped".to_string(),
                                error_msg: Some("permissions already 0600".to_string()),
                            };
                            db.record_audit(&record)?;
                        }
                        return Ok((
                            Some(prev),
                            Some(target_mode),
                            format!("Permissions already 0600 on {}", path_bg.display()),
                        ));
                    }

                    let mut perms = meta.permissions();
                    perms.set_mode(target_mode);
                    std::fs::set_permissions(&path_bg, perms).map_err(|source| {
                        SafetyError::Io {
                            path: path_bg.clone(),
                            source,
                        }
                    })?;

                    if let Some(db) = storage.as_deref() {
                        let now_ms = Utc::now().timestamp_millis();
                        let path_str = path_bg.to_string_lossy().into_owned();
                        let record = AuditRecord {
                            id: None,
                            session_id: format!("ssh-perm-{now_ms}"),
                            timestamp: Utc::now(),
                            cleaner_id: "privacy.ssh_permissions".to_string(),
                            path: path_str.clone(),
                            size_bytes: meta.len(),
                            deletion_mode: "Chmod0600".to_string(),
                            risk_level: "Safe".to_string(),
                            outcome: "Fixed".to_string(),
                            error_msg: None,
                        };
                        db.record_audit(&record)?;

                        let rollback = PrivacyRollbackRecord {
                            id: None,
                            rule_id: "privacy.ssh_permissions".to_string(),
                            target_key: path_str,
                            previous_value: format!("{prev:04o}"),
                            applied_value: "0600".to_string(),
                            applied_at_ms: now_ms,
                            reverted_at_ms: None,
                        };
                        db.record_privacy_rollback(&rollback)?;
                    }

                    Ok((
                        Some(prev),
                        Some(target_mode),
                        format!(
                            "Updated permissions from {:04o} to 0600 on {}",
                            prev,
                            path_bg.display()
                        ),
                    ))
                }

                #[cfg(not(unix))]
                {
                    let _ = (&meta, &storage);
                    Ok((
                        None,
                        None,
                        "SSH Unix chmod 0600 is only applicable on Unix platforms".to_string(),
                    ))
                }
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("fix ssh permissions join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::SshKeyPermissionsFixed {
                path,
                previous_mode,
                new_mode,
                dry_run,
                detail,
            },
        )
        .await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_audit_privacy_permissions(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || audit_privacy_permissions(&paths))
            .await
            .map_err(|e| {
                BroomieError::Other(format!("audit privacy permissions join error: {e}"))
            })?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::PrivacyPermissionsReady(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_export_machine_bundle(
        &self,
        out_path: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let app_dirs = machine_bundle_app_dirs(&self.profile, &self.paths);
        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();
        let saved_path_ret = out_path.clone();

        let bundle = tokio::task::spawn_blocking(move || -> Result<MachineBundle, BroomieError> {
            if let Some(ref out_bg) = out_path {
                guard.validate_recovery_target(out_bg)?;
                if let Ok(meta) = std::fs::symlink_metadata(out_bg)
                    && meta.file_type().is_symlink()
                {
                    return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
                        path: out_bg.clone(),
                        target: std::fs::read_link(out_bg).unwrap_or_else(|_| out_bg.clone()),
                        allowed_root: out_bg.parent().unwrap_or(out_bg).to_path_buf(),
                    }));
                }
            }
            let bundle = export_machine_bundle(&profile, &app_dirs, &cancel_bg);
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            if let Some(ref out_bg) = out_path {
                use std::io::Write;
                let parent = out_bg
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                std::fs::create_dir_all(parent)?;
                let json = serde_json::to_vec_pretty(&bundle).map_err(|e| {
                    BroomieError::Other(format!("failed to serialize machine bundle: {e}"))
                })?;
                let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
                tmp.write_all(&json)?;
                tmp.as_file().sync_all()?;
                tmp.persist(out_bg).map_err(|e| e.error)?;
            }
            Ok(bundle)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("export machine bundle join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::MachineBundleReady {
                bundle: Box::new(bundle),
                saved_path: saved_path_ret,
            },
        )
        .await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_diff_machine_bundles(
        &self,
        baseline_path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let profile = self.profile.clone();
        let app_dirs = machine_bundle_app_dirs(&self.profile, &self.paths);
        let cancel_bg = cancel.clone();

        let diff = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let raw = std::fs::read_to_string(&baseline_path)?;
            let baseline: MachineBundle = serde_json::from_str(&raw).map_err(|e| {
                BroomieError::Other(format!(
                    "failed to parse baseline machine bundle {}: {e}",
                    baseline_path.display()
                ))
            })?;
            let current = export_machine_bundle(&profile, &app_dirs, &cancel_bg);
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            Ok(diff_machine_bundles(&baseline, &current))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("diff machine bundles join error: {e}")))??;

        Self::emit(&events, CoreEvent::MachineBundleDiffReady(Box::new(diff))).await;
        Ok(())
    }
}

pub(super) fn machine_bundle_app_dirs(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Vec<PathBuf> {
    if matches!(profile.os, OsKind::MacOs { .. }) {
        vec![
            PathBuf::from("/Applications"),
            paths.home.join("Applications"),
        ]
    } else {
        Vec::new()
    }
}

pub(crate) fn validate_virustotal_opt_in(api_key: Option<&str>) -> Result<String, BroomieError> {
    let trimmed = api_key.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return Err(BroomieError::Other(
            "VirusTotal lookup is opt-in and disabled: configure `virustotal_api_key` in BroomieConfig before querying file hashes"
                .to_string(),
        ));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) || trimmed.contains(['"', '\\']) {
        return Err(BroomieError::Other(
            "configured `virustotal_api_key` contains invalid characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn normalize_virustotal_sha256(sha256: &str) -> Result<String, BroomieError> {
    let trimmed = sha256.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BroomieError::Other(format!(
            "invalid SHA-256 digest `{sha256}`: expected exactly 64 hexadecimal characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Parses a VirusTotal API v3 `/api/v3/files/{sha256}` JSON response into [`VirusTotalHashVerdict`].
pub fn parse_virustotal_file_json(
    sha256: &str,
    json_str: &str,
) -> Result<VirusTotalHashVerdict, BroomieError> {
    let normalized_sha = normalize_virustotal_sha256(sha256)?;
    let root: serde_json::Value = serde_json::from_str(json_str).map_err(|err| {
        BroomieError::Other(format!("failed to parse VirusTotal JSON response: {err}"))
    })?;

    let attributes = root
        .pointer("/data/attributes")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            BroomieError::Other(
                "missing `data.attributes` object in VirusTotal JSON response".to_string(),
            )
        })?;

    let stats = attributes
        .get("last_analysis_stats")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            BroomieError::Other(
                "missing `data.attributes.last_analysis_stats` in VirusTotal JSON response"
                    .to_string(),
            )
        })?;

    let malicious = stats
        .get("malicious")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let suspicious = stats
        .get("suspicious")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let harmless = stats
        .get("harmless")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let undetected = stats
        .get("undetected")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);

    let meaningful_name = attributes
        .get("meaningful_name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let stats_summary = format!(
        "malicious={malicious}, suspicious={suspicious}, harmless={harmless}, undetected={undetected}"
    );
    let detail = match meaningful_name {
        Some(name) => format!("{name}: {stats_summary}"),
        None => stats_summary,
    };

    Ok(VirusTotalHashVerdict {
        sha256: normalized_sha.clone(),
        malicious,
        suspicious,
        harmless,
        undetected,
        permalink: format!("https://www.virustotal.com/gui/file/{normalized_sha}"),
        detail,
    })
}

pub(crate) fn validate_ssh_key_target(
    home: &Path,
    path: &Path,
) -> Result<std::fs::Metadata, BroomieError> {
    if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "SSH key path is empty or contains NUL bytes".to_string(),
        }));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "parent traversal '..' is not permitted in SSH key path".to_string(),
        }));
    }

    let ssh_dir = home.join(".ssh");
    let ssh_meta = std::fs::symlink_metadata(&ssh_dir).map_err(|source| SafetyError::Io {
        path: ssh_dir.clone(),
        source,
    })?;
    if ssh_meta.file_type().is_symlink() || !ssh_meta.is_dir() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: ssh_dir,
            reason: "~/.ssh must be a real non-symlink directory".to_string(),
        }));
    }
    let canon_ssh = std::fs::canonicalize(&ssh_dir).map_err(|source| SafetyError::Io {
        path: ssh_dir.clone(),
        source,
    })?;

    let target_meta = std::fs::symlink_metadata(path).map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if target_meta.file_type().is_symlink() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "symlinks inside ~/.ssh are rejected".to_string(),
        }));
    }
    if !target_meta.is_file() {
        return Err(BroomieError::SafetyViolation(SafetyError::InvalidPath {
            path: path.to_path_buf(),
            reason: "SSH permission fix only applies to regular files".to_string(),
        }));
    }

    let canon_target = std::fs::canonicalize(path).map_err(|source| SafetyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !canon_target.starts_with(&canon_ssh) || canon_target == canon_ssh {
        return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
            path: path.to_path_buf(),
            target: canon_target,
            allowed_root: canon_ssh,
        }));
    }

    Ok(target_meta)
}

impl RealCoreBackend {
    pub(in crate::engine) async fn cmd_audit_mcp_security(
        &self,
        probe_live_schemas: bool,
        project_roots: Vec<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();

        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let baselines = match open_storage_or_read_only(existing_storage, &db_path, &blocked)? {
                Some(db) => db
                    .list_mcp_baselines()
                    .unwrap_or_default()
                    .iter()
                    .map(baseline_record_to_pinned)
                    .collect(),
                None => Vec::new(),
            };
            let opts = McpSecurityAuditOptions {
                probe_live_schemas,
                project_roots,
                baselines,
                ..Default::default()
            };
            Ok(audit_mcp_security(&paths, &opts))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("audit mcp security join error: {e}")))??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::McpSecurityAuditReady(Box::new(report))).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_audit_secret_hygiene_advanced(
        &self,
        max_files: usize,
        cel_filter: Option<String>,
        verify_live: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }

        let paths = self.paths.clone();
        let options = SecretAuditOptions {
            max_files,
            cel_filter,
            verify_live,
        };
        let adv = tokio::task::spawn_blocking(move || {
            audit_secret_hygiene_advanced(&paths, &[], &options)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("audit secret hygiene adv join error: {e}")))?
        .map_err(BroomieError::from)?;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::SecretHygieneReady(Box::new(adv.report))).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_pin_mcp_baseline(
        &self,
        server_id: String,
        approve: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let storage = self.storage_arc();

        let (resolved_id, pinned) =
            tokio::task::spawn_blocking(move || -> Result<(String, bool), BroomieError> {
                let db = storage.as_deref().ok_or_else(|| {
                    BroomieError::Other(
                        "telemetry storage unavailable for mcp baseline pinning".to_string(),
                    )
                })?;

                if !approve {
                    let _ = db.delete_mcp_baseline(&server_id)?;
                    return Ok((server_id, false));
                }

                let existing_baselines: Vec<_> = db
                    .list_mcp_baselines()
                    .unwrap_or_default()
                    .iter()
                    .map(baseline_record_to_pinned)
                    .collect();
                let mut report = audit_mcp_security(
                    &paths,
                    &McpSecurityAuditOptions {
                        probe_live_schemas: false,
                        project_roots: Vec::new(),
                        baselines: existing_baselines.clone(),
                        ..Default::default()
                    },
                );
                let matched = report
                    .servers
                    .iter()
                    .find(|s| s.server_id == server_id || s.server_name == server_id)
                    .cloned();
                let srv = match matched {
                    Some(s)
                        if s.schema_blake3
                            .as_deref()
                            .is_some_and(|h| !h.trim().is_empty()) =>
                    {
                        s
                    }
                    _ => {
                        report = audit_mcp_security(
                            &paths,
                            &McpSecurityAuditOptions {
                                probe_live_schemas: true,
                                project_roots: Vec::new(),
                                baselines: existing_baselines,
                                ..Default::default()
                            },
                        );
                        report
                            .servers
                            .into_iter()
                            .find(|s| s.server_id == server_id || s.server_name == server_id)
                            .ok_or_else(|| {
                                BroomieError::NotFound(format!(
                                    "MCP server '{server_id}' was not found in discovered agent configs"
                                ))
                            })?
                    }
                };

                let Some(real_schema_blake3) = srv
                    .schema_blake3
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                else {
                    return Err(BroomieError::Other(format!(
                        "MCP server '{}' has no probed schema hash; enable live schema probing before pinning a baseline",
                        srv.server_name
                    )));
                };
                let now = Utc::now();
                let rec = McpBaselineRecord {
                    server_id: srv.server_id.clone(),
                    config_path: srv.config_path.to_string_lossy().into_owned(),
                    server_name: srv.server_name,
                    entrypoint_cmd: srv.entrypoint_cmd,
                    entrypoint_blake3: srv.entrypoint_blake3,
                    lockfile_blake3: srv.lockfile_blake3,
                    schema_blake3: real_schema_blake3,
                    tools_count: srv.tools_count,
                    resources_count: srv.resources_count,
                    prompts_count: srv.prompts_count,
                    canonical_manifest: srv.canonical_manifest.unwrap_or_else(|| "{}".to_string()),
                    approved_at: now,
                    updated_at: now,
                };
                db.upsert_mcp_baseline(&rec)?;
                Ok((rec.server_id, true))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("pin mcp baseline join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::McpBaselineUpdated {
                server_id: resolved_id,
                pinned,
            },
        )
        .await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_migrate_mcp_secret_to_keychain(
        &self,
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let storage = self.storage_arc();

        let result = tokio::task::spawn_blocking(
            move || -> Result<broomie_analyzer::McpSecretMigrationResult, BroomieError> {
                if dry_run {
                    return migrate_mcp_secrets_to_keychain(
                        &config_path,
                        &server_name,
                        &env_var,
                        &OsKeychainBackend,
                        None,
                        true,
                    )
                    .map_err(BroomieError::from);
                }

                let db = storage.as_deref().ok_or_else(|| {
                    BroomieError::Other(
                        "telemetry storage unavailable to persist pre-migration Vault backup"
                            .to_string(),
                    )
                })?;

                let watched_root = config_path
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| paths.home.clone());
                let mut vault_cfg: VaultConfig = cfg.vault_config;
                vault_cfg.enabled = true;
                if vault_cfg.vault_root.as_os_str().is_empty() {
                    vault_cfg.vault_root = paths.data_dir.join("vault");
                }
                if !vault_cfg.watched_dirs.iter().any(|d| d == &watched_root) {
                    vault_cfg.watched_dirs.push(watched_root.clone());
                }

                let existing_total_bytes = db.sum_vault_bytes()?;
                let src_size = std::fs::symlink_metadata(&config_path)
                    .map(|m| m.len())
                    .unwrap_or(0);
                let eviction_candidates: Vec<VaultSnapshotItem> =
                    if existing_total_bytes.saturating_add(src_size) > vault_cfg.max_total_bytes {
                        let excess = existing_total_bytes
                            .saturating_add(src_size)
                            .saturating_sub(vault_cfg.max_total_bytes);
                        let mut limit = 256usize;
                        loop {
                            let recs = db.list_vault_eviction_candidates(limit)?;
                            let fetched_len = recs.len();
                            let cand_sum: u64 = recs
                                .iter()
                                .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                            if cand_sum >= excess || fetched_len < limit {
                                break recs.iter().map(vault_record_to_item_local).collect();
                            }
                            limit = limit.saturating_mul(4);
                        }
                    } else {
                        Vec::new()
                    };

                // Mandatory Safety Sequence: CoW Recovery Vault backup + SQLite insert BEFORE rewrite.
                let protected = vault_protect_file_with_total(
                    &config_path,
                    &watched_root,
                    &vault_cfg,
                    existing_total_bytes,
                    &eviction_candidates,
                )?;
                for evicted_id in &protected.evicted_ids {
                    db.delete_vault_entry(evicted_id)?;
                }
                db.insert_vault_entry(&vault_item_to_record_local(&protected.outcome.entry))?;

                let mut res = migrate_mcp_secrets_to_keychain(
                    &config_path,
                    &server_name,
                    &env_var,
                    &OsKeychainBackend,
                    None,
                    false,
                )?;
                res.backup_path = Some(protected.outcome.entry.vault_path);
                res.used_cow_backup = protected.outcome.entry.used_cow_clone;
                Ok(res)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("migrate mcp secret join error: {e}")))??;

        Self::emit(&events, CoreEvent::McpSecretMigrated(Box::new(result))).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_detect_mcp_client_targets(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let os = self.profile.os.clone();
        let targets = tokio::task::spawn_blocking(move || {
            crate::mcp_install::detect_mcp_client_targets(&paths, &os)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("detect mcp client targets join error: {e}")))?;
        Self::emit(&events, CoreEvent::McpClientTargetsReady(targets)).await;
        Ok(())
    }

    pub(in crate::engine) async fn cmd_install_mcp_client_configs(
        &self,
        request: crate::mcp_install::McpInstallRequest,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let os = self.profile.os.clone();
        let report = tokio::task::spawn_blocking(move || {
            crate::mcp_install::install_mcp_client_configs(&paths, &os, &request)
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("install mcp client configs join error: {e}"))
        })??;
        Self::emit(
            &events,
            CoreEvent::McpClientConfigsInstalled(Box::new(report)),
        )
        .await;
        Ok(())
    }
}
