//! macOS code-signing inspection, local persistent signing-identity management, and inside-out
//! bundle signing so macOS TCC permissions (`Full Disk Access`, `Files & Folders`,
//! `App Management`) survive Broomie updates without weakening local security.
//!
//! Security model:
//! - Never stores a private signing key or passphrase in a plaintext file on disk.
//! - Stores the local `"Broomie Local Code Signing"` identity strictly inside the user's standard
//!   `login.keychain-db`, imported **without** `-A` so macOS Keychain ACLs govern access.
//! - Refuses to downgrade an `AppleDeveloperId`-signed installation to an ad-hoc or local cert.
//! - Fails closed if a local-certificate installation is updated with an ad-hoc build while the
//!   matching local certificate is missing from the keychain.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::BroomieError;
use crate::update_install::BROOMIE_BUNDLE_ID;

/// Explicit code-signing identifier used for the bundled CLI/daemon binary.
pub const BROOMIE_CLI_IDENTIFIER: &str = "dev.broomie.cli";

/// Explicit code-signing identifier used for the bundled opt-in minimal-privilege helper.
pub const BROOMIE_HELPER_IDENTIFIER: &str = "dev.broomie.helper";

/// Common Name (`CN`) of the per-user persistent local code-signing certificate.
pub const BROOMIE_LOCAL_SIGNING_CN: &str = "Broomie Local Code Signing";

/// Environment variable disabling automatic local signing stabilization on ad-hoc macOS updates.
pub const BROOMIE_DISABLE_LOCAL_SIGNING_ENV: &str = "BROOMIE_DISABLE_LOCAL_SIGNING";

/// Classification of a macOS Mach-O binary or `.app` bundle's code signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MacosSigningKind {
    /// Signed with an Apple-issued Developer ID / Apple Distribution certificate.
    AppleDeveloperId {
        authority: String,
        team_id: Option<String>,
    },
    /// Signed with a persistent non-Apple certificate (CI self-signed or local login-keychain cert).
    LocalCertificate {
        authority: String,
        cert_sha1: Option<String>,
    },
    /// Ad-hoc signed (`codesign -s -`), pinning the Designated Requirement to a single build `cdhash`.
    AdHoc { cdhash: Option<String> },
    /// Completely unsigned or unreadable code signature.
    Unsigned,
}

/// Inspected macOS code-signature metadata for a bundle or binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosSignatureInfo {
    pub kind: MacosSigningKind,
    pub identifier: Option<String>,
    pub designated_requirement: Option<String>,
    pub preserves_tcc_across_updates: bool,
}

/// Code-signing outcome reported by an applied macOS update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateSigningOutcome {
    /// Preserved upstream Apple Developer ID signature untouched.
    PreservedDeveloperId,
    /// Preserved upstream CI persistent certificate signature untouched.
    PreservedUpstreamCertificate,
    /// Incoming ad-hoc bundle was re-signed with the SAME local certificate already on disk.
    PreservedLocalCertificate,
    /// Transitioned from ad-hoc to a persistent certificate (requires 1 final TCC re-grant).
    StabilizedFromAdHoc,
    /// Transitioned from ad-hoc/local to Apple Developer ID (requires 1 final TCC re-grant).
    UpgradedToDeveloperId,
    /// Remained ad-hoc (local signing disabled or unavailable); TCC will reset on launch.
    RemainedAdHoc,
}

/// Existing local code-signing identity located in `login.keychain-db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSigningIdentity {
    pub sha1: String,
    pub common_name: String,
}

/// Outcome report returned by [`stabilize_installed_app_bundle`] / [`stabilize_installed_target`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StabilizeSigningReport {
    pub target_path: PathBuf,
    pub previous: MacosSignatureInfo,
    pub current: MacosSignatureInfo,
    pub identity_sha1: String,
    pub trusted_for_codesign: bool,
    pub tcc_reset_executed: bool,
    pub tcc_regrant_required: bool,
    pub used_privileged_swap: bool,
}

/// Planned signature action during a macOS update before swapping the staged bundle into place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateSigningPlan {
    /// Keep the staged upstream signature as-is (after strict `codesign --verify`).
    KeepIncoming {
        outcome: UpdateSigningOutcome,
        tcc_regrant_hint: Option<String>,
    },
    /// Re-sign the staged copy using an already-present local persistent identity.
    ResignWithLocalIdentity {
        identity: LocalSigningIdentity,
        outcome: UpdateSigningOutcome,
        tcc_regrant_hint: Option<String>,
    },
    /// Provision `"Broomie Local Code Signing"` once in `login.keychain-db`, then re-sign.
    ProvisionAndResign {
        outcome: UpdateSigningOutcome,
        tcc_regrant_hint: Option<String>,
    },
}

/// Returns `true` when `BROOMIE_DISABLE_LOCAL_SIGNING` opts out of automatic local re-signing.
#[must_use]
pub fn local_signing_disabled_by_env() -> bool {
    std::env::var(BROOMIE_DISABLE_LOCAL_SIGNING_ENV)
        .ok()
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Validates that `identifier` is a safe reverse-DNS code-signing identifier.
#[must_use]
pub fn is_valid_bundle_identifier(identifier: &str) -> bool {
    !identifier.is_empty()
        && identifier.len() <= 128
        && identifier.contains('.')
        && !identifier.contains("..")
        && identifier
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && identifier
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && identifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Validates that `sha1` is strictly a 40-character ASCII hexadecimal digest.
#[must_use]
pub fn is_valid_sha1_hex(sha1: &str) -> bool {
    sha1.len() == 40 && sha1.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Constructs a deterministic Designated Requirement pinning `identifier` to `cert_sha1`.
pub fn build_local_designated_requirement(
    identifier: &str,
    cert_sha1: &str,
) -> Result<String, BroomieError> {
    if !is_valid_bundle_identifier(identifier) {
        return Err(BroomieError::Other(format!(
            "invalid macOS code-signing identifier `{identifier}`"
        )));
    }
    let normalized_sha1 = cert_sha1.trim();
    if !is_valid_sha1_hex(normalized_sha1) {
        return Err(BroomieError::Other(format!(
            "invalid certificate SHA-1 fingerprint `{cert_sha1}` (expected 40 hex chars)"
        )));
    }
    Ok(format!(
        "=designated => identifier \"{identifier}\" and certificate root = H\"{}\"",
        normalized_sha1.to_ascii_lowercase()
    ))
}

/// Minimal LibreSSL- and OpenSSL-3-compatible config used to mint a non-CA `codeSigning`-only
/// local certificate (never `CA:TRUE`, never `serverAuth`).
#[must_use]
pub const fn openssl_codesign_config_contents() -> &'static str {
    concat!(
        "[req]\n",
        "distinguished_name = dn\n",
        "x509_extensions = v3_codesign\n",
        "prompt = no\n\n",
        "[dn]\n",
        "CN = Broomie Local Code Signing\n\n",
        "[v3_codesign]\n",
        "basicConstraints = critical,CA:FALSE\n",
        "keyUsage = critical,digitalSignature\n",
        "extendedKeyUsage = critical,codeSigning\n",
        "subjectKeyIdentifier = hash\n",
    )
}

/// Parses `openssl x509 -noout -fingerprint -sha1` output into a 40-character lowercase SHA-1 hex string.
#[must_use]
pub fn parse_openssl_sha1_fingerprint(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let hex_source = trimmed
            .split_once('=')
            .map(|(_, rhs)| rhs)
            .unwrap_or(trimmed);
        let hex: String = hex_source.chars().filter(char::is_ascii_hexdigit).collect();
        if hex.len() == 40 {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

fn extract_dr_cert_sha1(dr_line: &str) -> Option<String> {
    for marker in [
        "certificate root = H\"",
        "certificate leaf = H\"",
        "certificate root=H\"",
        "certificate leaf=H\"",
    ] {
        if let Some(idx) = dr_line.find(marker) {
            let after = &dr_line[idx + marker.len()..];
            if let Some(end) = after.find('"') {
                let candidate = after[..end].trim();
                if is_valid_sha1_hex(candidate) {
                    return Some(candidate.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

fn extract_dr_line(dr_output: &str) -> Option<String> {
    for raw in dr_output.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cleaned = trimmed
            .strip_prefix('#')
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if cleaned.starts_with("designated =>") {
            return Some(cleaned.to_string());
        }
    }
    None
}

fn dr_uses_cdhash(dr_line: Option<&str>) -> bool {
    dr_line.is_some_and(|line| {
        let lower = line.to_ascii_lowercase();
        lower.contains("cdhash h\"") || lower.contains("cdhash ")
    })
}

/// Parses the combined outputs of `codesign -dv --verbose=4` (stderr) and `codesign -d -r-`
/// (stdout) into a [`MacosSignatureInfo`].
#[must_use]
pub fn parse_codesign_display_output(dv_stderr: &str, dr_stdout: &str) -> MacosSignatureInfo {
    let designated_requirement = extract_dr_line(dr_stdout);

    if dv_stderr.contains("code object is not signed at all") && designated_requirement.is_none() {
        return MacosSignatureInfo {
            kind: MacosSigningKind::Unsigned,
            identifier: None,
            designated_requirement: None,
            preserves_tcc_across_updates: false,
        };
    }

    let mut identifier: Option<String> = None;
    let mut team_id: Option<String> = None;
    let mut cdhash: Option<String> = None;
    let mut is_adhoc_signature = false;
    let mut authorities: Vec<String> = Vec::new();

    for line in dv_stderr.lines().map(str::trim) {
        if let Some(val) = line.strip_prefix("Identifier=") {
            let val = val.trim();
            if !val.is_empty() {
                identifier = Some(val.to_string());
            }
        } else if let Some(val) = line.strip_prefix("TeamIdentifier=") {
            let val = val.trim();
            if !val.is_empty() && !val.eq_ignore_ascii_case("not set") {
                team_id = Some(val.to_string());
            }
        } else if let Some(val) = line.strip_prefix("CDHash=") {
            let val = val.trim();
            if !val.is_empty() {
                cdhash = Some(val.to_ascii_lowercase());
            }
        } else if let Some(val) = line.strip_prefix("Signature=") {
            if val.trim().eq_ignore_ascii_case("adhoc") {
                is_adhoc_signature = true;
            }
        } else if let Some(val) = line.strip_prefix("Authority=") {
            let val = val.trim();
            if !val.is_empty() {
                authorities.push(val.to_string());
            }
        }
    }

    let dr_is_cdhash = dr_uses_cdhash(designated_requirement.as_deref());

    if authorities.is_empty() {
        if is_adhoc_signature || dr_is_cdhash || cdhash.is_some() || identifier.is_some() {
            return MacosSignatureInfo {
                kind: MacosSigningKind::AdHoc { cdhash },
                identifier,
                designated_requirement,
                preserves_tcc_across_updates: false,
            };
        }
        return MacosSignatureInfo {
            kind: MacosSigningKind::Unsigned,
            identifier: None,
            designated_requirement,
            preserves_tcc_across_updates: false,
        };
    }

    let top_authority = authorities[0].clone();
    let is_apple_dev_id = top_authority.starts_with("Developer ID Application:")
        || top_authority.starts_with("Apple Distribution:")
        || authorities
            .iter()
            .any(|a| a == "Developer ID Certification Authority");

    if is_apple_dev_id {
        let stable_dr = designated_requirement
            .as_deref()
            .is_none_or(|dr| !dr_uses_cdhash(Some(dr)));
        return MacosSignatureInfo {
            kind: MacosSigningKind::AppleDeveloperId {
                authority: top_authority,
                team_id,
            },
            identifier,
            designated_requirement,
            preserves_tcc_across_updates: stable_dr,
        };
    }

    let cert_sha1 = designated_requirement
        .as_deref()
        .and_then(extract_dr_cert_sha1);
    let preserves_tcc_across_updates = cert_sha1.is_some() && !dr_is_cdhash;

    MacosSignatureInfo {
        kind: MacosSigningKind::LocalCertificate {
            authority: top_authority,
            cert_sha1,
        },
        identifier,
        designated_requirement,
        preserves_tcc_across_updates,
    }
}

fn parse_security_find_identity_entries(stdout: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        let Some((_, after_paren)) = line.split_once(')') else {
            continue;
        };
        let rest = after_paren.trim_start();
        let Some((sha1_token, after_sha)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        if !is_valid_sha1_hex(sha1_token) {
            continue;
        }
        let after_sha = after_sha.trim_start();
        let Some(after_open_quote) = after_sha.strip_prefix('"') else {
            continue;
        };
        let Some((cn, trailing)) = after_open_quote.split_once('"') else {
            continue;
        };
        let trailing_upper = trailing.to_ascii_uppercase();
        if trailing_upper.contains("REVOKED") || trailing_upper.contains("EXPIRED") {
            continue;
        }
        entries.push((sha1_token.to_ascii_lowercase(), cn.to_string()));
    }
    entries
}

/// Parses `/usr/bin/security find-identity -p codesigning` output for an exact Common Name match,
/// ignoring revoked/expired certificates while still matching untrusted self-signed certs.
#[must_use]
pub fn parse_security_find_identity_output(
    stdout: &str,
    target_cn: &str,
) -> Option<(String, String)> {
    parse_security_find_identity_entries(stdout)
        .into_iter()
        .find(|(_, cn)| cn == target_cn)
}

/// Parses `/usr/bin/security find-identity -p codesigning` output, matching:
/// 1. exact `preferred_sha1` across all non-revoked/non-expired identities first,
/// 2. then `preferred_cn`,
/// 3. then [`BROOMIE_LOCAL_SIGNING_CN`].
#[must_use]
pub fn parse_security_find_identity_matching(
    stdout: &str,
    preferred_sha1: Option<&str>,
    preferred_cn: Option<&str>,
) -> Option<LocalSigningIdentity> {
    let entries = parse_security_find_identity_entries(stdout);
    let to_identity =
        |(sha1, common_name): (String, String)| LocalSigningIdentity { sha1, common_name };

    if let Some(sha1) = preferred_sha1
        .map(str::trim)
        .filter(|s| is_valid_sha1_hex(s))
        && let Some(found) = entries
            .iter()
            .find(|(entry_sha1, _)| entry_sha1.eq_ignore_ascii_case(sha1))
            .cloned()
    {
        return Some(to_identity(found));
    }

    if let Some(cn) = preferred_cn.map(str::trim).filter(|s| !s.is_empty())
        && let Some(found) = entries.iter().find(|(_, entry_cn)| entry_cn == cn).cloned()
    {
        return Some(to_identity(found));
    }

    entries
        .into_iter()
        .find(|(_, entry_cn)| entry_cn == BROOMIE_LOCAL_SIGNING_CN)
        .map(to_identity)
}

/// Returns the user-facing TCC re-grant guidance message for an [`UpdateSigningOutcome`], if any.
#[must_use]
pub fn tcc_regrant_hint_for_outcome(outcome: UpdateSigningOutcome) -> Option<String> {
    match outcome {
        UpdateSigningOutcome::PreservedDeveloperId
        | UpdateSigningOutcome::PreservedUpstreamCertificate
        | UpdateSigningOutcome::PreservedLocalCertificate => None,
        UpdateSigningOutcome::StabilizedFromAdHoc
        | UpdateSigningOutcome::UpgradedToDeveloperId => Some(
            "One-time signing transition complete — please re-confirm macOS permissions once after restart; future updates will preserve them automatically."
                .to_string(),
        ),
        UpdateSigningOutcome::RemainedAdHoc => Some(
            "This update is ad-hoc signed, so macOS may require re-confirming Full Disk Access & Folder permissions after restart. Run `broomie permissions stabilize-signing` to keep permissions across future in-app updates."
                .to_string(),
        ),
    }
}

/// Plans how `install_macos_dmg` (or standalone macOS binary swap) should handle code signing.
pub fn plan_update_signing_action(
    current: &MacosSignatureInfo,
    incoming: &MacosSignatureInfo,
    available_local_identity: Option<&LocalSigningIdentity>,
    auto_stabilize: bool,
) -> Result<UpdateSigningPlan, BroomieError> {
    match &incoming.kind {
        MacosSigningKind::AppleDeveloperId { .. } => {
            let (outcome, hint) = match &current.kind {
                MacosSigningKind::AppleDeveloperId { .. }
                    if current.preserves_tcc_across_updates =>
                {
                    (UpdateSigningOutcome::PreservedDeveloperId, None)
                }
                _ => (
                    UpdateSigningOutcome::UpgradedToDeveloperId,
                    tcc_regrant_hint_for_outcome(UpdateSigningOutcome::UpgradedToDeveloperId),
                ),
            };
            Ok(UpdateSigningPlan::KeepIncoming {
                outcome,
                tcc_regrant_hint: hint,
            })
        }
        MacosSigningKind::LocalCertificate {
            cert_sha1: inc_sha1,
            ..
        } => match &current.kind {
            MacosSigningKind::AppleDeveloperId { .. } => Err(BroomieError::Other(
                "refusing to overwrite an Apple Developer ID signed installation with a self-signed build (signature downgrade blocked)"
                    .to_string(),
            )),
            MacosSigningKind::LocalCertificate {
                authority: cur_auth,
                cert_sha1: cur_sha1,
            } => {
                if cur_sha1.is_some() && cur_sha1 == inc_sha1 && current.preserves_tcc_across_updates
                {
                    return Ok(UpdateSigningPlan::KeepIncoming {
                        outcome: UpdateSigningOutcome::PreservedUpstreamCertificate,
                        tcc_regrant_hint: None,
                    });
                }
                if cur_auth == BROOMIE_LOCAL_SIGNING_CN
                    && let Some(local_id) = available_local_identity
                    && cur_sha1
                        .as_deref()
                        .is_none_or(|sha| sha.eq_ignore_ascii_case(&local_id.sha1))
                {
                    return Ok(UpdateSigningPlan::ResignWithLocalIdentity {
                        identity: local_id.clone(),
                        outcome: UpdateSigningOutcome::PreservedLocalCertificate,
                        tcc_regrant_hint: None,
                    });
                }
                Ok(UpdateSigningPlan::KeepIncoming {
                    outcome: UpdateSigningOutcome::PreservedUpstreamCertificate,
                    tcc_regrant_hint: Some(
                        "The release signing certificate changed — please re-confirm macOS permissions once after restart; future updates with this certificate will preserve them automatically."
                            .to_string(),
                    ),
                })
            }
            MacosSigningKind::AdHoc { .. } | MacosSigningKind::Unsigned => {
                Ok(UpdateSigningPlan::KeepIncoming {
                    outcome: UpdateSigningOutcome::PreservedUpstreamCertificate,
                    tcc_regrant_hint: tcc_regrant_hint_for_outcome(
                        UpdateSigningOutcome::StabilizedFromAdHoc,
                    ),
                })
            }
        },
        MacosSigningKind::AdHoc { .. } | MacosSigningKind::Unsigned => match &current.kind {
            MacosSigningKind::AppleDeveloperId { .. } => Err(BroomieError::Other(
                "refusing to overwrite an Apple Developer ID signed installation with an ad-hoc build (signature downgrade blocked)"
                    .to_string(),
            )),
            MacosSigningKind::LocalCertificate {
                authority: cur_auth,
                cert_sha1: cur_sha1,
            } => {
                let matched = available_local_identity.filter(|id| {
                    cur_sha1
                        .as_deref()
                        .map(|sha| sha.eq_ignore_ascii_case(&id.sha1))
                        .unwrap_or_else(|| id.common_name == *cur_auth)
                });
                let Some(identity) = matched else {
                    return Err(BroomieError::Other(format!(
                        "current installation uses persistent local certificate `{cur_auth}`{}, which was not found in login.keychain-db; refusing to replace with an ad-hoc build that would reset macOS permissions",
                        cur_sha1
                            .as_deref()
                            .map(|s| format!(" ({s})"))
                            .unwrap_or_default()
                    )));
                };
                Ok(UpdateSigningPlan::ResignWithLocalIdentity {
                    identity: identity.clone(),
                    outcome: UpdateSigningOutcome::PreservedLocalCertificate,
                    tcc_regrant_hint: None,
                })
            }
            MacosSigningKind::AdHoc { .. } | MacosSigningKind::Unsigned => {
                if !auto_stabilize {
                    Ok(UpdateSigningPlan::KeepIncoming {
                        outcome: UpdateSigningOutcome::RemainedAdHoc,
                        tcc_regrant_hint: tcc_regrant_hint_for_outcome(
                            UpdateSigningOutcome::RemainedAdHoc,
                        ),
                    })
                } else if let Some(identity) = available_local_identity {
                    Ok(UpdateSigningPlan::ResignWithLocalIdentity {
                        identity: identity.clone(),
                        outcome: UpdateSigningOutcome::StabilizedFromAdHoc,
                        tcc_regrant_hint: tcc_regrant_hint_for_outcome(
                            UpdateSigningOutcome::StabilizedFromAdHoc,
                        ),
                    })
                } else {
                    Ok(UpdateSigningPlan::ProvisionAndResign {
                        outcome: UpdateSigningOutcome::StabilizedFromAdHoc,
                        tcc_regrant_hint: tcc_regrant_hint_for_outcome(
                            UpdateSigningOutcome::StabilizedFromAdHoc,
                        ),
                    })
                }
            }
        },
    }
}

/// Infers the canonical reverse-DNS macOS signing identifier for a standalone binary path.
#[must_use]
pub fn infer_macos_identifier_for_binary(path: &Path) -> &'static str {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name == "broomie-gui" {
        BROOMIE_BUNDLE_ID
    } else if name == "broomie-helper" || name == BROOMIE_HELPER_IDENTIFIER {
        BROOMIE_HELPER_IDENTIFIER
    } else {
        BROOMIE_CLI_IDENTIFIER
    }
}

#[cfg(target_os = "macos")]
mod platform_macos {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    use broomie_platform::StandardPaths;

    use super::*;
    use crate::update::{atomic_swap_file_from_path, read_bounded_bytes};
    use crate::update_install::{
        read_bundle_identifier, swap_staged_app_bundle,
        swap_standalone_binary_with_privileged_fallback, validate_app_bundle,
    };

    const SIGNING_CMD_TIMEOUT: Duration = Duration::from_secs(60);
    const LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

    struct CmdOutput {
        status: ExitStatus,
        stdout: String,
        stderr: String,
    }

    fn run_command_capture(
        program: &str,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<CmdOutput, BroomieError> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| BroomieError::CommandFailed {
            program: program.to_string(),
            reason: e.to_string(),
        })?;

        if let Some(bytes) = stdin_bytes
            && let Some(mut stdin) = child.stdin.take()
        {
            stdin.write_all(bytes)?;
            stdin.flush()?;
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let started = Instant::now();

        let (wait_res, out_bytes, err_bytes) = std::thread::scope(|scope| {
            let out_h = scope.spawn(move || read_bounded_bytes(stdout_pipe, 512 * 1024));
            let err_h = scope.spawn(move || read_bounded_bytes(stderr_pipe, 512 * 1024));
            let wait_res = loop {
                if started.elapsed() >= timeout {
                    if let Err(err) = child.kill() {
                        tracing::debug!(%err, program, "failed killing timed-out signing command");
                    }
                    if let Err(err) = child.wait() {
                        tracing::debug!(%err, program, "failed reaping timed-out signing command");
                    }
                    break Err(BroomieError::CommandFailed {
                        program: program.to_string(),
                        reason: format!("timed out after {}s", timeout.as_secs()),
                    });
                }
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                    Err(e) => {
                        break Err(BroomieError::CommandFailed {
                            program: program.to_string(),
                            reason: e.to_string(),
                        });
                    }
                }
            };
            let (out, _) = out_h.join().unwrap_or_default();
            let (err, _) = err_h.join().unwrap_or_default();
            (wait_res, out, err)
        });

        let status = wait_res?;
        Ok(CmdOutput {
            status,
            stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        })
    }

    fn run_command_checked(
        program: &str,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<CmdOutput, BroomieError> {
        let out = run_command_capture(program, args, stdin_bytes, timeout)?;
        if !out.status.success() {
            let detail = if !out.stderr.trim().is_empty() {
                out.stderr.trim().to_string()
            } else if !out.stdout.trim().is_empty() {
                out.stdout.trim().to_string()
            } else {
                format!("exited with status {}", out.status)
            };
            return Err(BroomieError::CommandFailed {
                program: program.to_string(),
                reason: detail,
            });
        }
        Ok(out)
    }

    fn resolve_login_keychain_path(paths: &StandardPaths) -> PathBuf {
        let db = paths.home.join("Library/Keychains/login.keychain-db");
        if db.exists() {
            return db;
        }
        let legacy = paths.home.join("Library/Keychains/login.keychain");
        if legacy.exists() {
            return legacy;
        }
        db
    }

    fn public_cert_storage_path(paths: &StandardPaths) -> PathBuf {
        paths
            .data_dir
            .join("signing")
            .join("broomie-local-signing.cer")
    }

    fn random_hex_secret_24bytes() -> Result<String, BroomieError> {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")?;
        let mut buf = [0u8; 24];
        f.read_exact(&mut buf)?;
        let mut out = String::with_capacity(48);
        for b in buf {
            out.push_str(&format!("{b:02x}"));
        }
        Ok(out)
    }

    pub fn inspect_bundle_signature(path: &Path) -> Result<MacosSignatureInfo, BroomieError> {
        let path_str = path.to_string_lossy().into_owned();
        let dv = run_command_capture(
            "/usr/bin/codesign",
            &["-dv", "--verbose=4", path_str.as_str()],
            None,
            SIGNING_CMD_TIMEOUT,
        )?;
        let dr = run_command_capture(
            "/usr/bin/codesign",
            &["-d", "-r-", path_str.as_str()],
            None,
            SIGNING_CMD_TIMEOUT,
        )?;
        let dr_combined = if dr.stdout.trim().is_empty() {
            dr.stderr
        } else {
            format!("{}\n{}", dr.stdout, dr.stderr)
        };
        Ok(parse_codesign_display_output(&dv.stderr, &dr_combined))
    }

    pub fn inspect_current_app_signature() -> Option<MacosSignatureInfo> {
        let exe = std::env::current_exe().ok()?;
        let target = crate::update_install::enclosing_app_bundle(&exe).unwrap_or(exe);
        inspect_bundle_signature(&target).ok()
    }

    pub fn verify_bundle_signature(bundle: &Path) -> Result<(), BroomieError> {
        let bundle_str = bundle.to_string_lossy().into_owned();
        run_command_checked(
            "/usr/bin/codesign",
            &[
                "--verify",
                "--deep",
                "--strict",
                "--verbose=2",
                bundle_str.as_str(),
            ],
            None,
            SIGNING_CMD_TIMEOUT,
        )
        .map(|_| ())
    }

    pub fn verify_standalone_signature(bin: &Path) -> Result<(), BroomieError> {
        let bin_str = bin.to_string_lossy().into_owned();
        run_command_checked(
            "/usr/bin/codesign",
            &["--verify", "--strict", "--verbose=2", bin_str.as_str()],
            None,
            SIGNING_CMD_TIMEOUT,
        )
        .map(|_| ())
    }

    pub fn find_local_signing_identity_matching(
        preferred_sha1: Option<&str>,
        preferred_cn: Option<&str>,
    ) -> Result<Option<LocalSigningIdentity>, BroomieError> {
        // Omit `-v` so untrusted self-signed certificates in login.keychain-db are still listed.
        let out = run_command_checked(
            "/usr/bin/security",
            &["find-identity", "-p", "codesigning"],
            None,
            SIGNING_CMD_TIMEOUT,
        )?;
        Ok(parse_security_find_identity_matching(
            &out.stdout,
            preferred_sha1,
            preferred_cn,
        ))
    }

    pub fn find_local_signing_identity() -> Result<Option<LocalSigningIdentity>, BroomieError> {
        find_local_signing_identity_matching(None, None)
    }

    pub fn ensure_local_signing_identity() -> Result<LocalSigningIdentity, BroomieError> {
        if let Some(existing) = find_local_signing_identity()? {
            return Ok(existing);
        }

        let paths = StandardPaths::resolve().map_err(|e| BroomieError::Other(e.to_string()))?;
        let login_kc = resolve_login_keychain_path(&paths);
        if !login_kc.exists() {
            return Err(BroomieError::NotFound(format!(
                "macOS login keychain not found at `{}`",
                login_kc.display()
            )));
        }

        let work_dir = tempfile::Builder::new()
            .prefix("broomie-local-sign-")
            .tempdir()?;
        std::fs::set_permissions(work_dir.path(), std::fs::Permissions::from_mode(0o700))?;

        let cnf_path = work_dir.path().join("openssl.cnf");
        let key_path = work_dir.path().join("local.key");
        let crt_path = work_dir.path().join("local.crt");
        let p12_path = work_dir.path().join("local.p12");

        std::fs::write(&cnf_path, openssl_codesign_config_contents())?;
        std::fs::set_permissions(&cnf_path, std::fs::Permissions::from_mode(0o600))?;

        let cnf_s = cnf_path.to_string_lossy().into_owned();
        let key_s = key_path.to_string_lossy().into_owned();
        let crt_s = crt_path.to_string_lossy().into_owned();
        let p12_s = p12_path.to_string_lossy().into_owned();

        run_command_checked(
            "/usr/bin/openssl",
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "3650",
                "-config",
                cnf_s.as_str(),
                "-keyout",
                key_s.as_str(),
                "-out",
                crt_s.as_str(),
            ],
            None,
            SIGNING_CMD_TIMEOUT,
        )?;

        let fp_out = run_command_checked(
            "/usr/bin/openssl",
            &[
                "x509",
                "-in",
                crt_s.as_str(),
                "-noout",
                "-fingerprint",
                "-sha1",
            ],
            None,
            SIGNING_CMD_TIMEOUT,
        )?;
        let expected_sha1 = parse_openssl_sha1_fingerprint(&fp_out.stdout).ok_or_else(|| {
            BroomieError::Other(
                "failed to parse SHA-1 fingerprint from generated local certificate".to_string(),
            )
        })?;

        // Ephemeral import passphrase kept strictly in memory and fed via stdin pipe to openssl
        // (never written to any file on disk).
        let import_pass = random_hex_secret_24bytes()?;
        let pass_stdin = format!("{import_pass}\n");

        let base_p12_args = [
            "pkcs12",
            "-export",
            "-in",
            crt_s.as_str(),
            "-inkey",
            key_s.as_str(),
            "-out",
            p12_s.as_str(),
            "-name",
            BROOMIE_LOCAL_SIGNING_CN,
            "-keypbe",
            "PBE-SHA1-3DES",
            "-certpbe",
            "PBE-SHA1-3DES",
            "-macalg",
            "sha1",
            "-passout",
            "stdin",
        ];
        if let Err(first_err) = run_command_checked(
            "/usr/bin/openssl",
            &base_p12_args,
            Some(pass_stdin.as_bytes()),
            SIGNING_CMD_TIMEOUT,
        ) {
            let mut legacy_args = base_p12_args.to_vec();
            legacy_args.push("-legacy");
            run_command_checked(
                "/usr/bin/openssl",
                &legacy_args,
                Some(pass_stdin.as_bytes()),
                SIGNING_CMD_TIMEOUT,
            )
            .map_err(|_| first_err)?;
        }

        // CRITICAL SECURITY INVARIANT: NEVER pass `-A` ("allow all applications") to `security import`.
        // Importing without `-A` keeps macOS Keychain ACL control protecting the private key.
        let kc_s = login_kc.to_string_lossy().into_owned();
        let import_cmd = build_security_import_stdin_command(&p12_s, &kc_s, &import_pass)?;
        run_command_checked(
            "/usr/bin/security",
            &["-i"],
            Some(import_cmd.as_bytes()),
            SIGNING_CMD_TIMEOUT,
        )?;

        // Save public-only certificate (never private key) for optional trust setup / diagnostics.
        let public_cer = public_cert_storage_path(&paths);
        if let Some(parent) = public_cer.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            tracing::debug!(%err, path = %parent.display(), "failed creating signing dir");
        }
        if let Err(err) = std::fs::copy(&crt_path, &public_cer) {
            tracing::debug!(%err, path = %public_cer.display(), "failed saving public cert copy");
        }

        drop(work_dir);

        if let Some(found) = find_local_signing_identity()? {
            Ok(found)
        } else {
            Ok(LocalSigningIdentity {
                sha1: expected_sha1,
                common_name: BROOMIE_LOCAL_SIGNING_CN.to_string(),
            })
        }
    }

    pub fn trust_local_signing_certificate_for_codesign(
        cert_path: Option<&Path>,
    ) -> Result<(), BroomieError> {
        let paths = StandardPaths::resolve().map_err(|e| BroomieError::Other(e.to_string()))?;
        let login_kc = resolve_login_keychain_path(&paths);
        let fallback_path = public_cert_storage_path(&paths);
        let cer = cert_path.unwrap_or(&fallback_path);
        if !cer.is_file() {
            return Err(BroomieError::NotFound(format!(
                "public certificate not found at `{}`",
                cer.display()
            )));
        }
        let kc_s = login_kc.to_string_lossy().into_owned();
        let cer_s = cer.to_string_lossy().into_owned();
        run_command_checked(
            "/usr/bin/security",
            &[
                "add-trusted-cert",
                "-p",
                "codeSign",
                "-k",
                kc_s.as_str(),
                cer_s.as_str(),
            ],
            None,
            SIGNING_CMD_TIMEOUT,
        )
        .map(|_| ())
    }

    pub fn reset_macos_tcc_for_bundle(bundle_id: &str) -> Result<(), BroomieError> {
        if !is_valid_bundle_identifier(bundle_id) {
            return Err(BroomieError::Other(format!(
                "invalid bundle identifier `{bundle_id}`"
            )));
        }
        run_command_checked(
            "/usr/bin/tccutil",
            &["reset", "All", bundle_id],
            None,
            SIGNING_CMD_TIMEOUT,
        )
        .map(|_| ())
    }

    pub fn clear_macos_quarantine(target: &Path) {
        let target_s = target.to_string_lossy().into_owned();
        if let Err(err) = run_command_capture(
            "/usr/bin/xattr",
            &["-dr", "com.apple.quarantine", target_s.as_str()],
            None,
            SIGNING_CMD_TIMEOUT,
        ) {
            tracing::debug!(%err, path = %target.display(), "xattr quarantine clear skipped");
        }
    }

    pub fn refresh_launch_services(bundle: &Path) {
        if !Path::new(LSREGISTER_PATH).is_file() {
            return;
        }
        let bundle_s = bundle.to_string_lossy().into_owned();
        if let Err(err) = run_command_capture(
            LSREGISTER_PATH,
            &["-f", bundle_s.as_str()],
            None,
            SIGNING_CMD_TIMEOUT,
        ) {
            tracing::debug!(%err, path = %bundle.display(), "lsregister refresh failed");
        }
    }

    fn sign_single_target(
        target: &Path,
        identifier: &str,
        identity: &LocalSigningIdentity,
    ) -> Result<(), BroomieError> {
        if !is_valid_sha1_hex(&identity.sha1) {
            return Err(BroomieError::Other(format!(
                "invalid local signing identity SHA-1 `{}`",
                identity.sha1
            )));
        }
        let dr = build_local_designated_requirement(identifier, &identity.sha1)?;
        let target_s = target.to_string_lossy().into_owned();
        run_command_checked(
            "/usr/bin/codesign",
            &[
                "--force",
                "--timestamp=none",
                "--sign",
                identity.sha1.as_str(),
                "--identifier",
                identifier,
                "--requirements",
                dr.as_str(),
                target_s.as_str(),
            ],
            None,
            SIGNING_CMD_TIMEOUT,
        )?;
        Ok(())
    }

    pub fn sign_app_bundle_inside_out(
        bundle: &Path,
        identity: &LocalSigningIdentity,
    ) -> Result<(), BroomieError> {
        clear_macos_quarantine(bundle);

        // Strictly inside-out signing: nested binaries first with explicit stable reverse-DNS
        // identifiers, then outer .app bundle last (without deprecated `--deep`).
        let nested_targets = [
            (
                bundle.join("Contents/Library/LaunchServices/dev.broomie.helper"),
                BROOMIE_HELPER_IDENTIFIER,
            ),
            (
                bundle.join("Contents/MacOS/broomie-helper"),
                BROOMIE_HELPER_IDENTIFIER,
            ),
            (
                bundle.join("Contents/MacOS/broomie"),
                BROOMIE_CLI_IDENTIFIER,
            ),
        ];
        for (bin, ident) in nested_targets {
            if let Ok(meta) = std::fs::symlink_metadata(&bin)
                && meta.file_type().is_file()
            {
                sign_single_target(&bin, ident, identity)?;
            }
        }

        let outer_id =
            read_bundle_identifier(bundle).unwrap_or_else(|| BROOMIE_BUNDLE_ID.to_string());
        sign_single_target(bundle, &outer_id, identity)?;

        verify_bundle_signature(bundle)?;
        let verified = inspect_bundle_signature(bundle)?;
        let cert_matches = matches!(
            &verified.kind,
            MacosSigningKind::LocalCertificate {
                cert_sha1: Some(sha),
                ..
            } if sha.eq_ignore_ascii_case(&identity.sha1)
        );
        if !verified.preserves_tcc_across_updates || !cert_matches {
            return Err(BroomieError::Other(format!(
                "post-sign verification failed for `{}`: unexpected signature kind {:?} / DR {:?}",
                bundle.display(),
                verified.kind,
                verified.designated_requirement
            )));
        }
        Ok(())
    }

    pub fn sign_standalone_binary_locally(
        bin: &Path,
        identifier: &str,
        identity: &LocalSigningIdentity,
    ) -> Result<(), BroomieError> {
        clear_macos_quarantine(bin);
        sign_single_target(bin, identifier, identity)?;
        verify_standalone_signature(bin)?;
        let verified = inspect_bundle_signature(bin)?;
        let cert_matches = matches!(
            &verified.kind,
            MacosSigningKind::LocalCertificate {
                cert_sha1: Some(sha),
                ..
            } if sha.eq_ignore_ascii_case(&identity.sha1)
        );
        if !verified.preserves_tcc_across_updates || !cert_matches {
            return Err(BroomieError::Other(format!(
                "post-sign verification failed for `{}`: unexpected signature {:?}",
                bin.display(),
                verified.kind
            )));
        }
        Ok(())
    }

    pub fn stabilize_installed_app_bundle(
        bundle: &Path,
        trust_for_codesign: bool,
    ) -> Result<StabilizeSigningReport, BroomieError> {
        stabilize_installed_target(bundle, trust_for_codesign, false)
    }

    pub fn stabilize_installed_target(
        target: &Path,
        trust_for_codesign: bool,
        reset_tcc: bool,
    ) -> Result<StabilizeSigningReport, BroomieError> {
        let meta = std::fs::symlink_metadata(target)?;
        if meta.file_type().is_symlink() {
            return Err(BroomieError::Other(format!(
                "refusing to re-sign symlink `{}`",
                target.display()
            )));
        }

        let previous = inspect_bundle_signature(target)?;
        if matches!(previous.kind, MacosSigningKind::AppleDeveloperId { .. }) {
            return Err(BroomieError::Other(format!(
                "`{}` is already signed with Apple Developer ID, which preserves macOS permissions automatically",
                target.display()
            )));
        }

        let identity = ensure_local_signing_identity()?;
        if trust_for_codesign {
            trust_local_signing_certificate_for_codesign(None)?;
        }

        let is_bundle = meta.file_type().is_dir()
            && target
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("app"));

        let used_privileged_swap = if is_bundle {
            let expected_id =
                read_bundle_identifier(target).unwrap_or_else(|| BROOMIE_BUNDLE_ID.to_string());
            validate_app_bundle(target, "broomie-gui", &expected_id)?;

            let paths = StandardPaths::resolve().map_err(|e| BroomieError::Other(e.to_string()))?;
            let stage_parent = paths.cache_dir.join("updates");
            std::fs::create_dir_all(&stage_parent)?;
            let stage_dir = tempfile::Builder::new()
                .prefix("broomie-stabilize-")
                .tempdir_in(&stage_parent)?;
            let staged_app = stage_dir.path().join("Broomie.app");
            let src_s = target.to_string_lossy().into_owned();
            let dst_s = staged_app.to_string_lossy().into_owned();
            run_command_checked(
                "/usr/bin/ditto",
                &["--", src_s.as_str(), dst_s.as_str()],
                None,
                Duration::from_secs(300),
            )?;
            sign_app_bundle_inside_out(&staged_app, &identity)?;
            let (_backup, used_priv) =
                swap_staged_app_bundle(&staged_app, target, "broomie-gui", &expected_id)?;
            clear_macos_quarantine(target);
            refresh_launch_services(target);
            verify_bundle_signature(target)?;
            used_priv
        } else if meta.file_type().is_file() {
            let ident = previous
                .identifier
                .as_deref()
                .filter(|id| is_valid_bundle_identifier(id))
                .unwrap_or_else(|| infer_macos_identifier_for_binary(target))
                .to_string();
            let work_dir = tempfile::Builder::new()
                .prefix("broomie-stabilize-bin-")
                .tempdir()?;
            let staged_bin = work_dir.path().join(
                target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("broomie"),
            );
            std::fs::copy(target, &staged_bin)?;
            std::fs::set_permissions(&staged_bin, std::fs::Permissions::from_mode(0o755))?;
            sign_standalone_binary_locally(&staged_bin, &ident, &identity)?;
            let (backup, used_priv) =
                swap_standalone_binary_with_privileged_fallback(&staged_bin, target)?;
            if let Some(backup) = backup
                && let Err(err) = std::fs::remove_file(&backup)
            {
                tracing::debug!(%err, path = %backup.display(), "failed removing backup after stabilization");
            }
            verify_standalone_signature(target)?;
            used_priv
        } else {
            return Err(BroomieError::Other(format!(
                "`{}` is neither a .app bundle nor a regular executable",
                target.display()
            )));
        };

        let current = inspect_bundle_signature(target)?;
        let bundle_id = current
            .identifier
            .as_deref()
            .filter(|id| is_valid_bundle_identifier(id))
            .unwrap_or(BROOMIE_BUNDLE_ID);
        let tcc_reset_executed = if reset_tcc {
            reset_macos_tcc_for_bundle(bundle_id)?;
            true
        } else {
            false
        };
        let tcc_regrant_required = previous != current
            || matches!(
                previous.kind,
                MacosSigningKind::AdHoc { .. } | MacosSigningKind::Unsigned
            );

        Ok(StabilizeSigningReport {
            target_path: target.to_path_buf(),
            previous,
            current,
            identity_sha1: identity.sha1,
            trusted_for_codesign: trust_for_codesign,
            tcc_reset_executed,
            tcc_regrant_required,
            used_privileged_swap,
        })
    }
}

#[cfg(not(target_os = "macos"))]
mod platform_non_macos {
    use super::*;

    fn unsupported() -> BroomieError {
        BroomieError::Other("macOS code signing is only supported on macOS".to_string())
    }

    pub fn inspect_bundle_signature(_path: &Path) -> Result<MacosSignatureInfo, BroomieError> {
        Err(unsupported())
    }

    pub fn inspect_current_app_signature() -> Option<MacosSignatureInfo> {
        None
    }

    pub fn verify_bundle_signature(_bundle: &Path) -> Result<(), BroomieError> {
        Err(unsupported())
    }

    pub fn verify_standalone_signature(_bin: &Path) -> Result<(), BroomieError> {
        Err(unsupported())
    }

    pub fn find_local_signing_identity_matching(
        _preferred_sha1: Option<&str>,
        _preferred_cn: Option<&str>,
    ) -> Result<Option<LocalSigningIdentity>, BroomieError> {
        Ok(None)
    }

    pub fn find_local_signing_identity() -> Result<Option<LocalSigningIdentity>, BroomieError> {
        Ok(None)
    }

    pub fn ensure_local_signing_identity() -> Result<LocalSigningIdentity, BroomieError> {
        Err(unsupported())
    }

    pub fn trust_local_signing_certificate_for_codesign(
        _cert_path: Option<&Path>,
    ) -> Result<(), BroomieError> {
        Err(unsupported())
    }

    pub fn reset_macos_tcc_for_bundle(_bundle_id: &str) -> Result<(), BroomieError> {
        Err(unsupported())
    }

    pub fn clear_macos_quarantine(_target: &Path) {}

    pub fn refresh_launch_services(_bundle: &Path) {}

    pub fn sign_app_bundle_inside_out(
        _bundle: &Path,
        _identity: &LocalSigningIdentity,
    ) -> Result<(), BroomieError> {
        Err(unsupported())
    }

    pub fn sign_standalone_binary_locally(
        _bin: &Path,
        _identifier: &str,
        _identity: &LocalSigningIdentity,
    ) -> Result<(), BroomieError> {
        Err(unsupported())
    }

    pub fn stabilize_installed_app_bundle(
        _bundle: &Path,
        _trust_for_codesign: bool,
    ) -> Result<StabilizeSigningReport, BroomieError> {
        Err(unsupported())
    }

    pub fn stabilize_installed_target(
        _target: &Path,
        _trust_for_codesign: bool,
        _reset_tcc: bool,
    ) -> Result<StabilizeSigningReport, BroomieError> {
        Err(unsupported())
    }
}

#[cfg(target_os = "macos")]
pub use platform_macos::{
    clear_macos_quarantine, ensure_local_signing_identity, find_local_signing_identity,
    find_local_signing_identity_matching, inspect_bundle_signature, inspect_current_app_signature,
    refresh_launch_services, reset_macos_tcc_for_bundle, sign_app_bundle_inside_out,
    sign_standalone_binary_locally, stabilize_installed_app_bundle, stabilize_installed_target,
    trust_local_signing_certificate_for_codesign, verify_bundle_signature,
    verify_standalone_signature,
};

#[cfg(not(target_os = "macos"))]
pub use platform_non_macos::{
    clear_macos_quarantine, ensure_local_signing_identity, find_local_signing_identity,
    find_local_signing_identity_matching, inspect_bundle_signature, inspect_current_app_signature,
    refresh_launch_services, reset_macos_tcc_for_bundle, sign_app_bundle_inside_out,
    sign_standalone_binary_locally, stabilize_installed_app_bundle, stabilize_installed_target,
    trust_local_signing_certificate_for_codesign, verify_bundle_signature,
    verify_standalone_signature,
};

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn build_security_import_stdin_command(
    p12_path: &str,
    keychain_path: &str,
    passphrase: &str,
) -> Result<zeroize::Zeroizing<String>, BroomieError> {
    for field in [p12_path, keychain_path, passphrase] {
        if field.is_empty() || field.contains(['\0', '\r', '\n', '"', '\\']) {
            return Err(BroomieError::Other(
                "invalid character in macOS keychain import parameter".to_string(),
            ));
        }
    }
    Ok(zeroize::Zeroizing::new(format!(
        "import \"{p12_path}\" -k \"{keychain_path}\" -P \"{passphrase}\" -f pkcs12\n"
    )))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_codesign_display_output_for_all_signing_modes() {
        let dev_id_dv = "\
Executable=/Applications/Broomie.app/Contents/MacOS/broomie-gui
Identifier=dev.broomie.app
Format=app bundle with Mach-O thin (arm64)
CDHash=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Signature size=8969
Authority=Developer ID Application: Era OSS (ABCDE12345)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=ABCDE12345
";
        let dev_id_dr = "designated => identifier \"dev.broomie.app\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = ABCDE12345\n";
        let dev = parse_codesign_display_output(dev_id_dv, dev_id_dr);
        assert!(dev.preserves_tcc_across_updates);
        assert_eq!(dev.identifier.as_deref(), Some("dev.broomie.app"));
        assert_eq!(
            dev.kind,
            MacosSigningKind::AppleDeveloperId {
                authority: "Developer ID Application: Era OSS (ABCDE12345)".to_string(),
                team_id: Some("ABCDE12345".to_string()),
            }
        );

        let local_sha1 = "0123456789abcdef0123456789abcdef01234567";
        let local_dv = "\
Executable=/Applications/Broomie.app/Contents/MacOS/broomie-gui
Identifier=dev.broomie.app
CDHash=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
Authority=Broomie Local Code Signing
TeamIdentifier=not set
";
        let local_dr = format!(
            "designated => identifier \"dev.broomie.app\" and certificate root = H\"{local_sha1}\"\n"
        );
        let local = parse_codesign_display_output(local_dv, &local_dr);
        assert!(local.preserves_tcc_across_updates);
        assert_eq!(
            local.kind,
            MacosSigningKind::LocalCertificate {
                authority: BROOMIE_LOCAL_SIGNING_CN.to_string(),
                cert_sha1: Some(local_sha1.to_string()),
            }
        );

        // Self-signed cert whose DR degraded to cdhash must NOT report TCC persistence.
        let bad_local = parse_codesign_display_output(
            local_dv,
            "# designated => cdhash H\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n",
        );
        assert!(!bad_local.preserves_tcc_across_updates);

        let adhoc_dv = "\
Executable=/Applications/Broomie.app/Contents/MacOS/broomie-gui
Identifier=dev.broomie.app
CDHash=cccccccccccccccccccccccccccccccccccccccc
Signature=adhoc
TeamIdentifier=not set
";
        let adhoc_dr = "# designated => cdhash H\"cccccccccccccccccccccccccccccccccccccccc\"\n";
        let adhoc = parse_codesign_display_output(adhoc_dv, adhoc_dr);
        assert!(!adhoc.preserves_tcc_across_updates);
        assert_eq!(
            adhoc.kind,
            MacosSigningKind::AdHoc {
                cdhash: Some("cccccccccccccccccccccccccccccccccccccccc".to_string()),
            }
        );

        let unsigned =
            parse_codesign_display_output("/tmp/Broomie.app: code object is not signed at all", "");
        assert!(!unsigned.preserves_tcc_across_updates);
        assert_eq!(unsigned.kind, MacosSigningKind::Unsigned);

        let corrupted = parse_codesign_display_output("", "");
        assert!(!corrupted.preserves_tcc_across_updates);
        assert_eq!(corrupted.kind, MacosSigningKind::Unsigned);
    }

    #[test]
    fn parses_security_find_identity_and_ignores_revoked_or_other_certs() {
        let output = "\
  1) 1111111111111111111111111111111111111111 \"Developer ID Application: Someone Else\"
  2) 2222222222222222222222222222222222222222 \"Broomie Local Code Signing\" (CSSMERR_TP_CERT_REVOKED)
  3) 3333333333333333333333333333333333333333 \"Broomie Local Code Signing\" (CSSMERR_TP_CERT_EXPIRED)
  4) A1B2C3D4E5F60708090A0B0C0D0E0F1011121314 \"Broomie Local Code Signing\" (CSSMERR_TP_NOT_TRUSTED)
  5) FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF \"Broomie Local Code Signing\"
     5 identities found
";
        assert_eq!(
            parse_security_find_identity_output(output, BROOMIE_LOCAL_SIGNING_CN),
            Some((
                "a1b2c3d4e5f60708090a0b0c0d0e0f1011121314".to_string(),
                BROOMIE_LOCAL_SIGNING_CN.to_string(),
            ))
        );
        assert_eq!(
            parse_security_find_identity_output(output, "Missing Identity"),
            None
        );
    }

    #[test]
    fn parses_security_find_identity_matching_prefers_sha1_then_cn_then_default_cn() {
        let output = "\
  1) 1111111111111111111111111111111111111111 \"Broomie Local Code Signing\"
  2) 2222222222222222222222222222222222222222 \"Broomie Local Code Signing\" (CSSMERR_TP_CERT_REVOKED)
  3) A1B2C3D4E5F60708090A0B0C0D0E0F1011121314 \"Custom Local Cert\" (CSSMERR_TP_NOT_TRUSTED)
  4) FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF \"Broomie Local Code Signing\"
     4 identities found
";
        // Exact preferred SHA-1 wins even when another cert with BROOMIE_LOCAL_SIGNING_CN appears first.
        assert_eq!(
            parse_security_find_identity_matching(
                output,
                Some("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
                Some(BROOMIE_LOCAL_SIGNING_CN),
            ),
            Some(LocalSigningIdentity {
                sha1: "ffffffffffffffffffffffffffffffffffffffff".to_string(),
                common_name: BROOMIE_LOCAL_SIGNING_CN.to_string(),
            })
        );

        // Exact preferred SHA-1 wins across custom CNs regardless of CN string.
        assert_eq!(
            parse_security_find_identity_matching(
                output,
                Some("a1b2c3d4e5f60708090a0b0c0d0e0f1011121314"),
                Some("Unrelated CN"),
            ),
            Some(LocalSigningIdentity {
                sha1: "a1b2c3d4e5f60708090a0b0c0d0e0f1011121314".to_string(),
                common_name: "Custom Local Cert".to_string(),
            })
        );

        // When preferred SHA-1 is absent/unmatched, falls back to preferred CN.
        assert_eq!(
            parse_security_find_identity_matching(
                output,
                Some("0000000000000000000000000000000000000000"),
                Some("Custom Local Cert"),
            ),
            Some(LocalSigningIdentity {
                sha1: "a1b2c3d4e5f60708090a0b0c0d0e0f1011121314".to_string(),
                common_name: "Custom Local Cert".to_string(),
            })
        );

        // When neither SHA-1 nor preferred CN matches, falls back to BROOMIE_LOCAL_SIGNING_CN.
        assert_eq!(
            parse_security_find_identity_matching(output, None, Some("Missing CN")),
            Some(LocalSigningIdentity {
                sha1: "1111111111111111111111111111111111111111".to_string(),
                common_name: BROOMIE_LOCAL_SIGNING_CN.to_string(),
            })
        );

        // Revoked SHA-1 is never matched.
        assert_eq!(
            parse_security_find_identity_matching(
                output,
                Some("2222222222222222222222222222222222222222"),
                Some("Missing CN"),
            ),
            Some(LocalSigningIdentity {
                sha1: "1111111111111111111111111111111111111111".to_string(),
                common_name: BROOMIE_LOCAL_SIGNING_CN.to_string(),
            })
        );
    }

    #[test]
    fn builds_and_validates_designated_requirement_and_openssl_config() {
        let sha1 = "A1B2C3D4E5F60708090A0B0C0D0E0F1011121314";
        let dr = build_local_designated_requirement(BROOMIE_BUNDLE_ID, sha1)
            .expect("valid designated requirement");
        assert_eq!(
            dr,
            "=designated => identifier \"dev.broomie.app\" and certificate root = H\"a1b2c3d4e5f60708090a0b0c0d0e0f1011121314\""
        );

        // Injection / invalid input rejection
        assert!(build_local_designated_requirement("dev.broomie.\"evil", sha1).is_err());
        assert!(build_local_designated_requirement("not_reverse_dns", sha1).is_err());
        assert!(build_local_designated_requirement("../dev.broomie.app", sha1).is_err());
        assert!(build_local_designated_requirement(BROOMIE_BUNDLE_ID, "deadbeef").is_err());
        assert!(
            build_local_designated_requirement(
                BROOMIE_BUNDLE_ID,
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            )
            .is_err()
        );

        let parsed_fp = parse_openssl_sha1_fingerprint(
            "SHA1 Fingerprint=AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD\n",
        );
        assert_eq!(
            parsed_fp.as_deref(),
            Some("aabbccddeeff00112233445566778899aabbccdd")
        );

        let cnf = openssl_codesign_config_contents();
        assert!(cnf.contains("basicConstraints = critical,CA:FALSE"));
        assert!(cnf.contains("extendedKeyUsage = critical,codeSigning"));
        assert!(!cnf.contains("CA:TRUE"));
        assert!(!cnf.contains("serverAuth"));
    }

    #[test]
    fn plan_update_signing_action_covers_full_security_matrix() {
        let local_id = LocalSigningIdentity {
            sha1: "1111222233334444555566667777888899990000".to_string(),
            common_name: BROOMIE_LOCAL_SIGNING_CN.to_string(),
        };
        let dev_id = MacosSignatureInfo {
            kind: MacosSigningKind::AppleDeveloperId {
                authority: "Developer ID Application: Era OSS (ABCDE12345)".to_string(),
                team_id: Some("ABCDE12345".to_string()),
            },
            identifier: Some(BROOMIE_BUNDLE_ID.to_string()),
            designated_requirement: Some(
                "designated => identifier \"dev.broomie.app\" and anchor apple generic".to_string(),
            ),
            preserves_tcc_across_updates: true,
        };
        let local_sig = MacosSignatureInfo {
            kind: MacosSigningKind::LocalCertificate {
                authority: BROOMIE_LOCAL_SIGNING_CN.to_string(),
                cert_sha1: Some(local_id.sha1.clone()),
            },
            identifier: Some(BROOMIE_BUNDLE_ID.to_string()),
            designated_requirement: Some(format!(
                "designated => identifier \"dev.broomie.app\" and certificate root = H\"{}\"",
                local_id.sha1
            )),
            preserves_tcc_across_updates: true,
        };
        let ci_self_signed = MacosSignatureInfo {
            kind: MacosSigningKind::LocalCertificate {
                authority: "Broomie Release Signing".to_string(),
                cert_sha1: Some("aaaaaabbbbbbccccccddddddeeeeeeffffff0000".to_string()),
            },
            identifier: Some(BROOMIE_BUNDLE_ID.to_string()),
            designated_requirement: Some(
                "designated => identifier \"dev.broomie.app\" and certificate root = H\"aaaaaabbbbbbccccccddddddeeeeeeffffff0000\""
                    .to_string(),
            ),
            preserves_tcc_across_updates: true,
        };
        let adhoc_sig = MacosSignatureInfo {
            kind: MacosSigningKind::AdHoc {
                cdhash: Some("deadbeef".to_string()),
            },
            identifier: Some(BROOMIE_BUNDLE_ID.to_string()),
            designated_requirement: Some("designated => cdhash H\"deadbeef\"".to_string()),
            preserves_tcc_across_updates: false,
        };

        // 1. AdHoc -> DeveloperId => KeepIncoming + UpgradedToDeveloperId
        assert!(matches!(
            plan_update_signing_action(&adhoc_sig, &dev_id, None, true).expect("upgrade"),
            UpdateSigningPlan::KeepIncoming {
                outcome: UpdateSigningOutcome::UpgradedToDeveloperId,
                tcc_regrant_hint: Some(_),
            }
        ));

        // 2. DeveloperId -> DeveloperId => KeepIncoming + PreservedDeveloperId
        assert!(matches!(
            plan_update_signing_action(&dev_id, &dev_id, None, true).expect("preserve dev"),
            UpdateSigningPlan::KeepIncoming {
                outcome: UpdateSigningOutcome::PreservedDeveloperId,
                tcc_regrant_hint: None,
            }
        ));

        // 3. DeveloperId -> AdHoc => Err (refuses downgrade!)
        assert!(plan_update_signing_action(&dev_id, &adhoc_sig, Some(&local_id), true).is_err());
        // DeveloperId -> CI SelfSigned => Err (refuses downgrade!)
        assert!(plan_update_signing_action(&dev_id, &ci_self_signed, None, true).is_err());

        // 4. LocalCert -> AdHoc (with matching cert) => ResignWithLocalIdentity + PreservedLocalCertificate
        assert!(matches!(
            plan_update_signing_action(&local_sig, &adhoc_sig, Some(&local_id), true)
                .expect("preserve local"),
            UpdateSigningPlan::ResignWithLocalIdentity {
                outcome: UpdateSigningOutcome::PreservedLocalCertificate,
                tcc_regrant_hint: None,
                ..
            }
        ));

        // 5. LocalCert -> AdHoc (missing cert in keychain) => Err (fail-closed!)
        assert!(plan_update_signing_action(&local_sig, &adhoc_sig, None, true).is_err());
        let wrong_local = LocalSigningIdentity {
            sha1: "9999999999999999999999999999999999999999".to_string(),
            common_name: BROOMIE_LOCAL_SIGNING_CN.to_string(),
        };
        assert!(
            plan_update_signing_action(&local_sig, &adhoc_sig, Some(&wrong_local), true).is_err()
        );

        // 6. AdHoc -> AdHoc (auto_stabilize=true, cert already exists) => ResignWithLocalIdentity + StabilizedFromAdHoc
        assert!(matches!(
            plan_update_signing_action(&adhoc_sig, &adhoc_sig, Some(&local_id), true)
                .expect("stabilize existing"),
            UpdateSigningPlan::ResignWithLocalIdentity {
                outcome: UpdateSigningOutcome::StabilizedFromAdHoc,
                tcc_regrant_hint: Some(_),
                ..
            }
        ));

        // 7. AdHoc -> AdHoc (auto_stabilize=true, no cert yet) => ProvisionAndResign + StabilizedFromAdHoc
        assert!(matches!(
            plan_update_signing_action(&adhoc_sig, &adhoc_sig, None, true)
                .expect("provision & stabilize"),
            UpdateSigningPlan::ProvisionAndResign {
                outcome: UpdateSigningOutcome::StabilizedFromAdHoc,
                tcc_regrant_hint: Some(_),
            }
        ));

        // 8. AdHoc -> AdHoc (auto_stabilize=false, no cert) => KeepIncoming + RemainedAdHoc
        assert!(matches!(
            plan_update_signing_action(&adhoc_sig, &adhoc_sig, None, false).expect("remain adhoc"),
            UpdateSigningPlan::KeepIncoming {
                outcome: UpdateSigningOutcome::RemainedAdHoc,
                tcc_regrant_hint: Some(_),
            }
        ));

        // 8b. AdHoc/Unsigned -> AdHoc (auto_stabilize=false, even WITH available local identity) => KeepIncoming + RemainedAdHoc
        assert!(matches!(
            plan_update_signing_action(&adhoc_sig, &adhoc_sig, Some(&local_id), false)
                .expect("auto_stabilize=false must stay adhoc even when local identity exists"),
            UpdateSigningPlan::KeepIncoming {
                outcome: UpdateSigningOutcome::RemainedAdHoc,
                tcc_regrant_hint: Some(_),
            }
        ));
        let unsigned_sig = MacosSignatureInfo {
            kind: MacosSigningKind::Unsigned,
            identifier: None,
            designated_requirement: None,
            preserves_tcc_across_updates: false,
        };
        assert!(matches!(
            plan_update_signing_action(&unsigned_sig, &adhoc_sig, Some(&local_id), false)
                .expect("unsigned + auto_stabilize=false must stay adhoc"),
            UpdateSigningPlan::KeepIncoming {
                outcome: UpdateSigningOutcome::RemainedAdHoc,
                tcc_regrant_hint: Some(_),
            }
        ));

        // 9. CI SelfSigned -> CI SelfSigned (same cert) => KeepIncoming + PreservedUpstreamCertificate
        assert!(matches!(
            plan_update_signing_action(&ci_self_signed, &ci_self_signed, None, true)
                .expect("preserve upstream"),
            UpdateSigningPlan::KeepIncoming {
                outcome: UpdateSigningOutcome::PreservedUpstreamCertificate,
                tcc_regrant_hint: None,
            }
        ));

        // 10. LocalCert -> CI SelfSigned (preserves existing local cert when available)
        assert!(matches!(
            plan_update_signing_action(&local_sig, &ci_self_signed, Some(&local_id), true)
                .expect("keep existing local cert"),
            UpdateSigningPlan::ResignWithLocalIdentity {
                outcome: UpdateSigningOutcome::PreservedLocalCertificate,
                tcc_regrant_hint: None,
                ..
            }
        ));
    }

    #[test]
    fn security_import_stdin_command_never_exposes_passphrase_and_rejects_unsafe_chars() {
        let cmd = build_security_import_stdin_command(
            "/tmp/cert.p12",
            "/Users/alice/Library/Keychains/login.keychain-db",
            "deadbeef01234567",
        )
        .expect("valid security import stdin command");
        assert!(cmd.starts_with("import \"/tmp/cert.p12\""));
        assert!(cmd.contains("-P \"deadbeef01234567\""));
        assert!(cmd.ends_with("-f pkcs12\n"));

        assert!(
            build_security_import_stdin_command("/tmp/bad\"path.p12", "/tmp/k", "abc").is_err()
        );
        assert!(
            build_security_import_stdin_command("/tmp/cert.p12", "/tmp/k", "bad\npass").is_err()
        );
    }
}
