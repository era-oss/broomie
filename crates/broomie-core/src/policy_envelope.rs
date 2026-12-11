//! Two-Tier Local Policy Envelope Runner (Decision #9).
//!
//! By default, Broomie's headless daemon operates strictly in **"Propose & Notify"** mode:
//! it generates signed review proposals and pushes notifications without deleting a single byte.
//!
//! Bounded autonomous execution is permitted **ONLY** when a locally human-signed
//! [`SignedPolicyEnvelope`] exists, is enabled, and passes ALL 6 fail-closed hard invariants:
//! 1. Valid local Ed25519 signature verified against the user's trusted envelope pubkey + not
//!    expired (`expires_at_utc`) + not revoked.
//! 2. Target risk ceiling strictly [`RiskLevel::Safe`] ONLY (rejects `Moderate` and `Caution`
//!    unconditionally) AND strictly within `allowed_categories`.
//! 3. Reversibility guarantee: `CleanAction` MUST use `Trash` OR a verified
//!    [`PreMutationGuard`] snapshot/vault (never bare permanent deletion).
//! 4. Daily reclaimed budget cap: `reclaimed_today_bytes + item_bytes <= max_bytes_per_day`.
//! 5. Absolute runtime safety guards: refuse any target with active PIDs holding open
//!    files/CWD OR inside a dirty/unpushed Git worktree.
//! 6. Full accountability: EVERY autonomous action appends a BLAKE3 hash-chained audit
//!    ledger entry tagged with `policy_envelope_id` + `snapshot_ref`, and triggers a
//!    post-run summary notification (`alert_sinks` / event).

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel};
use broomie_platform::crypto_sign::{
    Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, sign_bytes, verify_bytes,
};
use broomie_platform::locks::inspect_file_locks_userspace;
use broomie_platform::{ProcessInspector, StandardPaths, run_command_bounded_os};
use broomie_recovery::{PreMutationSnapshotProvider, SnapshotRef};
use broomie_storage::{AuditLogFilter, StorageDb};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::config::DeletionMode;
use crate::error::BroomieError;
use crate::pre_mutation::{
    PreMutationGuard, PreMutationMode, PreMutationPlan, PreMutationSnapshotPolicy,
};
use crate::process_quit::inspect_active_clean_blockers;
use crate::proposal::constant_time_eq_bytes;
use crate::safety::SafetyGuard;

/// Current schema version for [`PolicyEnvelopePayload`].
pub const POLICY_ENVELOPE_VERSION: u32 = 1;

/// Subdirectory under `paths.config_dir` storing human-signed policy envelopes.
pub const POLICY_ENVELOPE_DIR_NAME: &str = "envelopes";

/// Filename inside `paths.state_dir` holding the 32-byte Ed25519 envelope signing seed.
pub const ENVELOPE_ED25519_KEY_FILENAME: &str = "envelope_ed25519.key";

/// Filename inside `paths.state_dir` holding the trusted Ed25519 envelope public key hex.
pub const ENVELOPE_ED25519_PUB_FILENAME: &str = "envelope_ed25519.pub";

/// Filename inside `paths.state_dir` recording revoked envelope IDs.
pub const REVOKED_ENVELOPES_FILENAME: &str = "revoked_envelopes.json";

/// Maximum accepted byte length for a serialized policy envelope JSON file (256 KiB).
pub const MAX_POLICY_ENVELOPE_BYTES: usize = 256 * 1024;

/// Default envelope validity window in days when `--expires-days` is omitted.
pub const DEFAULT_ENVELOPE_EXPIRES_DAYS: u32 = 30;

/// Maximum envelope validity window in days (1 year).
pub const MAX_ENVELOPE_EXPIRES_DAYS: u32 = 365;

const ENVELOPE_KEY_SEED_LEN: usize = 32;
const ED25519_ENVELOPE_DOMAIN_PREFIX: &[u8] = b"broomie-policy-envelope-v1\0";

fn default_true() -> bool {
    true
}

/// Human-authored draft parameters used to sign a [`SignedPolicyEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEnvelopeDraft {
    pub envelope_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub allowed_categories: Vec<String>,
    pub max_bytes_per_day: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_days: Option<u32>,
    #[serde(default)]
    pub require_snapshot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Canonical signed payload inside a [`SignedPolicyEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEnvelopePayload {
    pub version: u32,
    pub envelope_id: String,
    pub enabled: bool,
    pub risk_ceiling: RiskLevel,
    pub allowed_categories: Vec<String>,
    pub max_bytes_per_day: u64,
    pub require_snapshot: bool,
    pub reversible_only: bool,
    pub created_at_utc: DateTime<Utc>,
    pub expires_at_utc: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Locally human-signed policy envelope authorizing bounded autonomous execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyEnvelope {
    pub payload: PolicyEnvelopePayload,
    pub payload_blake3_hex: String,
    pub signer_public_key_hex: String,
    pub ed25519_signature_hex: String,
}

/// Deterministic status of a [`SignedPolicyEnvelope`] under fail-closed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEnvelopeStatus {
    Active,
    Disabled,
    Expired,
    Revoked,
    SignatureInvalid,
    PolicyViolation,
}

/// Summary of a persisted policy envelope returned by [`CoreCommand::InspectPolicyEnvelopes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEnvelopeSummary {
    pub envelope_id: String,
    pub enabled: bool,
    pub status: PolicyEnvelopeStatus,
    pub signature_valid: bool,
    pub expired: bool,
    pub revoked: bool,
    pub risk_ceiling: RiskLevel,
    pub allowed_categories: Vec<String>,
    pub max_bytes_per_day: u64,
    pub require_snapshot: bool,
    pub reversible_only: bool,
    pub created_at_utc: DateTime<Utc>,
    pub expires_at_utc: DateTime<Utc>,
    pub signer_public_key_hex: String,
    pub payload_blake3_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<PathBuf>,
    #[serde(default)]
    pub validation_errors: Vec<String>,
}

/// Report returned by [`CoreCommand::InspectPolicyEnvelopes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEnvelopeListReport {
    pub generated_at_utc: DateTime<Utc>,
    pub default_mode: String,
    pub active_autonomous_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_pubkey_hex: Option<String>,
    pub reclaimed_today_bytes: u64,
    pub envelopes: Vec<PolicyEnvelopeSummary>,
}

/// Per-item evaluation verdict for a candidate evaluated against a [`SignedPolicyEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeItemEvaluation {
    pub item_id: String,
    pub cleaner_id: String,
    pub category: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub risk: RiskLevel,
    pub eligible: bool,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_ref_id: Option<String>,
}

/// Full evaluation / execution report returned by dry-run or live policy envelope runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEnvelopeEvalReport {
    pub evaluated_at_utc: DateTime<Utc>,
    pub envelope_id: String,
    pub dry_run: bool,
    pub envelope_status: PolicyEnvelopeStatus,
    pub all_invariants_passed: bool,
    #[serde(default)]
    pub invariant_failures: Vec<String>,
    pub daily_budget_bytes: u64,
    pub reclaimed_today_before_bytes: u64,
    pub reclaimed_this_run_bytes: u64,
    pub remaining_budget_bytes: u64,
    pub candidate_count: usize,
    pub eligible_count: usize,
    pub applied_count: usize,
    pub rejected_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_ref_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_session_id: Option<String>,
    pub notification_sent: bool,
    pub items: Vec<EnvelopeItemEvaluation>,
}

/// Outcome of a headless daemon policy-envelope tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PolicyEnvelopeTickOutcome {
    /// Default Decision #9 behavior: no active signed envelope -> 0 automatic deletions.
    ProposeAndNotifyOnly {
        candidate_count: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proposal_uri: Option<String>,
    },
    /// Bounded autonomous execution completed under an active verified envelope.
    AutonomousExecuted {
        reports: Vec<PolicyEnvelopeEvalReport>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RevokedEnvelopesRegistry {
    #[serde(default)]
    revoked_ids: Vec<String>,
}

/// Returns the canonical directory holding signed policy envelopes (`config_dir/envelopes`).
#[must_use]
pub fn policy_envelopes_dir(paths: &StandardPaths) -> PathBuf {
    paths.config_dir.join(POLICY_ENVELOPE_DIR_NAME)
}

/// Returns the canonical file path for a named policy envelope.
pub fn policy_envelope_file_path(
    paths: &StandardPaths,
    envelope_id: &str,
) -> Result<PathBuf, BroomieError> {
    let valid_id = validate_envelope_id(envelope_id)?;
    Ok(policy_envelopes_dir(paths).join(format!("{valid_id}.json")))
}

/// Returns the path to `envelope_ed25519.key` under `paths.state_dir`.
#[must_use]
pub fn envelope_signing_key_path(paths: &StandardPaths) -> PathBuf {
    paths.state_dir.join(ENVELOPE_ED25519_KEY_FILENAME)
}

/// Returns the path to `envelope_ed25519.pub` under `paths.state_dir`.
#[must_use]
pub fn envelope_trusted_pubkey_path(paths: &StandardPaths) -> PathBuf {
    paths.state_dir.join(ENVELOPE_ED25519_PUB_FILENAME)
}

/// Returns the path to `revoked_envelopes.json` under `paths.state_dir`.
#[must_use]
pub fn revoked_envelopes_path(paths: &StandardPaths) -> PathBuf {
    paths.state_dir.join(REVOKED_ENVELOPES_FILENAME)
}

/// Validates an envelope identifier (`1..=64` chars, ASCII `[A-Za-z0-9_-]`).
pub fn validate_envelope_id(raw: &str) -> Result<String, BroomieError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(BroomieError::Other(
            "policy envelope id must be 1..=64 characters".to_string(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(BroomieError::Other(format!(
            "invalid policy envelope id '{trimmed}': only ASCII alphanumeric, '-', and '_' are allowed"
        )));
    }
    Ok(trimmed.to_string())
}

/// Canonicalizes a [`CleanerCategory`] into its policy-envelope string key.
#[must_use]
pub const fn cleaner_category_key(cat: CleanerCategory) -> &'static str {
    match cat {
        CleanerCategory::System => "system",
        CleanerCategory::Browser => "browser",
        CleanerCategory::App => "app",
        CleanerCategory::DevGlobal => "dev_global",
        CleanerCategory::DevProject => "dev_project",
        CleanerCategory::Privacy => "privacy",
        CleanerCategory::AiAgent => "ai_agent",
        CleanerCategory::Remnant => "remnant",
        CleanerCategory::Duplicate => "duplicate",
        CleanerCategory::Disk => "disk",
    }
}

/// Normalizes a category string into a canonical [`CleanerCategory`] key, rejecting wildcards/unknowns.
pub fn normalize_allowed_category(raw: &str) -> Result<&'static str, BroomieError> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "system" => Ok("system"),
        "browser" => Ok("browser"),
        "app" => Ok("app"),
        "dev_global" | "devglobal" => Ok("dev_global"),
        "dev_project" | "devproject" => Ok("dev_project"),
        "privacy" => Ok("privacy"),
        "ai_agent" | "aiagent" => Ok("ai_agent"),
        "remnant" => Ok("remnant"),
        "duplicate" => Ok("duplicate"),
        "disk" => Ok("disk"),
        _ => Err(BroomieError::Other(format!(
            "unsupported or unsafe policy envelope category '{raw}' (expected explicit CleanerCategory such as system, browser, app, dev_global, dev_project, privacy, ai_agent, remnant, duplicate, disk)"
        ))),
    }
}

fn read_nofollow_bounded_bytes(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, BroomieError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(BroomieError::Other(format!(
                "failed to stat {}: {err}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(BroomieError::Other(format!(
            "refusing symlinked path {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(BroomieError::Other(format!(
            "path {} is not a regular file",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(BroomieError::Other(format!(
                "failed to open {}: {err}",
                path.display()
            )));
        }
    };
    let fd_meta = file.metadata().map_err(|err| {
        BroomieError::Other(format!("failed to inspect {}: {err}", path.display()))
    })?;
    if !fd_meta.is_file() {
        return Err(BroomieError::Other(format!(
            "opened path {} is not a regular file",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| BroomieError::Other(format!("failed to read {}: {err}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(BroomieError::Other(format!(
            "file {} exceeds maximum size ({} bytes)",
            path.display(),
            max_bytes
        )));
    }
    Ok(Some(buf))
}

fn read_seed_nofollow(
    path: &Path,
) -> Result<Option<Zeroizing<[u8; ENVELOPE_KEY_SEED_LEN]>>, BroomieError> {
    let Some(raw) = read_nofollow_bounded_bytes(path, ENVELOPE_KEY_SEED_LEN)? else {
        return Ok(None);
    };
    let raw = Zeroizing::new(raw);
    if raw.len() != ENVELOPE_KEY_SEED_LEN {
        return Err(BroomieError::Other(format!(
            "corrupted envelope signing key {} (expected {} bytes, got {})",
            path.display(),
            ENVELOPE_KEY_SEED_LEN,
            raw.len()
        )));
    }
    let mut seed = Zeroizing::new([0u8; ENVELOPE_KEY_SEED_LEN]);
    seed.copy_from_slice(&raw);
    Ok(Some(seed))
}

fn write_file_atomic_nofollow(
    path: &Path,
    bytes: &[u8],
    mode_0600: bool,
) -> Result<(), BroomieError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(BroomieError::Other(format!(
            "refusing to write through symlink '{}'",
            path.display()
        )));
    }
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("envelope"),
        std::process::id()
    );
    let tmp_path = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    // Windows has no POSIX mode bits; the ACL the file inherits is what protects it.
    #[cfg(not(unix))]
    let _ = mode_0600;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if mode_0600 { 0o600 } else { 0o644 })
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let mut file = opts.open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        drop(fs::set_permissions(
            &tmp_path,
            fs::Permissions::from_mode(0o600),
        ));
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Loads the local envelope Ed25519 trusted public key without creating any files.
pub fn load_trusted_envelope_pubkey(
    paths: &StandardPaths,
) -> Result<Option<Ed25519PublicKey>, BroomieError> {
    let pub_path = envelope_trusted_pubkey_path(paths);
    if let Some(bytes) = read_nofollow_bounded_bytes(&pub_path, 256)? {
        let hex_str = String::from_utf8(bytes).map_err(|err| {
            BroomieError::Other(format!("invalid UTF-8 in {}: {err}", pub_path.display()))
        })?;
        let pk = Ed25519PublicKey::from_hex(hex_str.trim()).map_err(|err| {
            BroomieError::Other(format!(
                "invalid Ed25519 public key in {}: {err}",
                pub_path.display()
            ))
        })?;
        return Ok(Some(pk));
    }

    let key_path = envelope_signing_key_path(paths);
    if let Some(seed) = read_seed_nofollow(&key_path)? {
        let kp = Ed25519Keypair::from_seed_slice(&*seed)
            .map_err(|err| BroomieError::Other(format!("invalid envelope signing key: {err}")))?;
        return Ok(Some(kp.public_key()));
    }
    Ok(None)
}

/// Generates or loads the persistent Ed25519 envelope signing keypair under
/// `paths.state_dir/envelope_ed25519.key` (`0o600` permissions on Unix, `Zeroizing` seed),
/// and ensures `envelope_ed25519.pub` is recorded alongside it.
pub fn generate_or_load_envelope_signing_key(
    paths: &StandardPaths,
) -> Result<Ed25519Keypair, BroomieError> {
    fs::create_dir_all(&paths.state_dir)?;
    let key_path = envelope_signing_key_path(paths);
    let pub_path = envelope_trusted_pubkey_path(paths);

    let keypair = match fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BroomieError::Other(format!(
                    "refusing symlinked envelope signing key {}",
                    key_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(BroomieError::Other(format!(
                    "envelope signing key {} is not a regular file",
                    key_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if (meta.permissions().mode() & 0o777) != 0o600 {
                    drop(fs::set_permissions(
                        &key_path,
                        fs::Permissions::from_mode(0o600),
                    ));
                }
            }
            let seed = read_seed_nofollow(&key_path)?.ok_or_else(|| {
                BroomieError::Other(format!(
                    "envelope signing key {} vanished during read",
                    key_path.display()
                ))
            })?;
            Ed25519Keypair::from_seed_slice(&*seed).map_err(|err| {
                BroomieError::Other(format!("invalid envelope signing key seed: {err}"))
            })?
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let generated = Ed25519Keypair::generate().map_err(|err| {
                BroomieError::Other(format!("failed to generate envelope Ed25519 key: {err}"))
            })?;
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600)
                    .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
            }
            match opts.open(&key_path) {
                Ok(mut file) => {
                    file.write_all(&**generated.seed_bytes())?;
                    file.sync_all()?;
                    generated
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                    let seed = read_seed_nofollow(&key_path)?.ok_or_else(|| {
                        BroomieError::Other("envelope signing key disappeared".to_string())
                    })?;
                    Ed25519Keypair::from_seed_slice(&*seed).map_err(|e| {
                        BroomieError::Other(format!("invalid envelope signing key seed: {e}"))
                    })?
                }
                Err(err) => return Err(BroomieError::Io(err)),
            }
        }
        Err(err) => return Err(BroomieError::Io(err)),
    };

    if !pub_path.exists() {
        write_file_atomic_nofollow(
            &pub_path,
            format!("{}\n", keypair.public_key().to_hex()).as_bytes(),
            false,
        )?;
    }

    Ok(keypair)
}

fn canonical_envelope_payload_bytes(
    payload: &PolicyEnvelopePayload,
) -> Result<Vec<u8>, BroomieError> {
    serde_json::to_vec(payload).map_err(|err| {
        BroomieError::Other(format!(
            "failed to serialize policy envelope payload: {err}"
        ))
    })
}

fn ed25519_envelope_signing_message(canonical_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ED25519_ENVELOPE_DOMAIN_PREFIX.len() + canonical_bytes.len());
    msg.extend_from_slice(ED25519_ENVELOPE_DOMAIN_PREFIX);
    msg.extend_from_slice(canonical_bytes);
    msg
}

/// Signs a [`PolicyEnvelopeDraft`] with the local Ed25519 signing key and persists it
/// under `paths.config_dir/envelopes/<id>.json`.
pub fn sign_and_save_policy_envelope(
    paths: &StandardPaths,
    draft: &PolicyEnvelopeDraft,
) -> Result<SignedPolicyEnvelope, BroomieError> {
    let signed = sign_policy_envelope_at(paths, draft, Utc::now())?;
    let out_path = policy_envelope_file_path(paths, &signed.payload.envelope_id)?;
    let json_bytes = serde_json::to_vec_pretty(&signed).map_err(|err| {
        BroomieError::Other(format!("failed to serialize signed policy envelope: {err}"))
    })?;
    write_file_atomic_nofollow(&out_path, &json_bytes, true)?;
    Ok(signed)
}

/// Signs a [`PolicyEnvelopeDraft`] at explicit timestamp `now` without writing the envelope file yet.
pub fn sign_policy_envelope_at(
    paths: &StandardPaths,
    draft: &PolicyEnvelopeDraft,
    now: DateTime<Utc>,
) -> Result<SignedPolicyEnvelope, BroomieError> {
    let envelope_id = validate_envelope_id(&draft.envelope_id)?;
    if draft.allowed_categories.is_empty() {
        return Err(BroomieError::Other(
            "policy envelope must specify at least one allowed category".to_string(),
        ));
    }
    let mut canonical_categories = Vec::with_capacity(draft.allowed_categories.len());
    for cat in &draft.allowed_categories {
        let norm = normalize_allowed_category(cat)?;
        if !canonical_categories.iter().any(|existing| existing == norm) {
            canonical_categories.push(norm.to_string());
        }
    }
    if draft.max_bytes_per_day == 0 {
        return Err(BroomieError::Other(
            "policy envelope max_bytes_per_day must be greater than 0".to_string(),
        ));
    }

    let created_ms = now.timestamp_millis();
    let created_at_utc = DateTime::from_timestamp_millis(created_ms).unwrap_or(now);
    let expires_at_utc = if let Some(explicit_exp) = draft.expires_at_utc {
        if explicit_exp <= created_at_utc {
            return Err(BroomieError::Other(
                "policy envelope expires_at_utc must be in the future".to_string(),
            ));
        }
        explicit_exp
    } else {
        let days = draft
            .expires_days
            .unwrap_or(DEFAULT_ENVELOPE_EXPIRES_DAYS)
            .clamp(1, MAX_ENVELOPE_EXPIRES_DAYS);
        created_at_utc + ChronoDuration::days(i64::from(days))
    };

    let keypair = generate_or_load_envelope_signing_key(paths)?;
    sign_policy_envelope_with_keypair(
        &keypair,
        PolicyEnvelopePayload {
            version: POLICY_ENVELOPE_VERSION,
            envelope_id,
            enabled: draft.enabled,
            risk_ceiling: RiskLevel::Safe,
            allowed_categories: canonical_categories,
            max_bytes_per_day: draft.max_bytes_per_day,
            require_snapshot: draft.require_snapshot,
            reversible_only: true,
            created_at_utc,
            expires_at_utc,
            description: draft.description.clone(),
        },
    )
}

/// Signs a [`PolicyEnvelopePayload`] using an explicit [`Ed25519Keypair`].
pub fn sign_policy_envelope_with_keypair(
    keypair: &Ed25519Keypair,
    payload: PolicyEnvelopePayload,
) -> Result<SignedPolicyEnvelope, BroomieError> {
    if payload.risk_ceiling != RiskLevel::Safe {
        return Err(BroomieError::Other(
            "Decision #9 hard invariant: policy envelope risk_ceiling MUST be Safe".to_string(),
        ));
    }
    if !payload.reversible_only {
        return Err(BroomieError::Other(
            "Decision #9 hard invariant: policy envelope reversible_only MUST be true".to_string(),
        ));
    }
    let canonical_bytes = canonical_envelope_payload_bytes(&payload)?;
    let payload_blake3_hex = blake3::hash(&canonical_bytes).to_hex().to_string();
    let msg = ed25519_envelope_signing_message(&canonical_bytes);
    let sig = sign_bytes(keypair, &msg);
    Ok(SignedPolicyEnvelope {
        payload,
        payload_blake3_hex,
        signer_public_key_hex: keypair.public_key().to_hex(),
        ed25519_signature_hex: sig.to_hex(),
    })
}

/// Loads the set of revoked policy envelope IDs (read-only; returns empty if absent).
pub fn load_revoked_envelope_ids(paths: &StandardPaths) -> Result<Vec<String>, BroomieError> {
    let rev_path = revoked_envelopes_path(paths);
    let Some(bytes) = read_nofollow_bounded_bytes(&rev_path, MAX_POLICY_ENVELOPE_BYTES)? else {
        return Ok(Vec::new());
    };
    let reg: RevokedEnvelopesRegistry = serde_json::from_slice(&bytes).map_err(|err| {
        BroomieError::Other(format!(
            "corrupted revoked_envelopes.json at {}: {err}",
            rev_path.display()
        ))
    })?;
    Ok(reg.revoked_ids)
}

/// Revokes a policy envelope ID persistently in `paths.state_dir/revoked_envelopes.json`.
pub fn revoke_policy_envelope(
    paths: &StandardPaths,
    envelope_id: &str,
) -> Result<String, BroomieError> {
    let valid_id = validate_envelope_id(envelope_id)?;
    let mut ids = load_revoked_envelope_ids(paths)?;
    if !ids.iter().any(|existing| existing == &valid_id) {
        ids.push(valid_id.clone());
        ids.sort();
    }
    let reg = RevokedEnvelopesRegistry { revoked_ids: ids };
    let bytes = serde_json::to_vec_pretty(&reg).map_err(|err| {
        BroomieError::Other(format!("failed to serialize revoked_envelopes.json: {err}"))
    })?;
    write_file_atomic_nofollow(&revoked_envelopes_path(paths), &bytes, true)?;
    Ok(valid_id)
}

/// Loads and parses a [`SignedPolicyEnvelope`] from `path` with symlink and size guards.
pub fn load_policy_envelope_file(path: &Path) -> Result<SignedPolicyEnvelope, BroomieError> {
    let bytes = read_nofollow_bounded_bytes(path, MAX_POLICY_ENVELOPE_BYTES)?.ok_or_else(|| {
        BroomieError::NotFound(format!("policy envelope not found: {}", path.display()))
    })?;
    serde_json::from_slice(&bytes).map_err(|err| {
        BroomieError::Other(format!(
            "invalid policy envelope JSON at {}: {err}",
            path.display()
        ))
    })
}

/// Verifies a [`SignedPolicyEnvelope`] against `trusted_pubkey`, `revoked_ids`, and `now`
/// enforcing Invariant 1 (Ed25519 signature + expiry + revocation) and static policy invariants.
#[must_use]
pub fn verify_policy_envelope(
    envelope: &SignedPolicyEnvelope,
    trusted_pubkey: Option<&Ed25519PublicKey>,
    revoked_ids: &[String],
    now: DateTime<Utc>,
    file_path: Option<PathBuf>,
) -> PolicyEnvelopeSummary {
    let mut errors = Vec::new();
    let revoked = revoked_ids
        .iter()
        .any(|id| id == &envelope.payload.envelope_id);
    let expired = now >= envelope.payload.expires_at_utc;

    let mut signature_valid = false;
    match canonical_envelope_payload_bytes(&envelope.payload) {
        Ok(canonical_bytes) => {
            let computed_hash = blake3::hash(&canonical_bytes).to_hex().to_string();
            let hash_ok = constant_time_eq_bytes(
                envelope
                    .payload_blake3_hex
                    .trim()
                    .to_ascii_lowercase()
                    .as_bytes(),
                computed_hash.as_bytes(),
            );
            if !hash_ok {
                errors.push("payload_blake3_hex mismatch".to_string());
            }
            match trusted_pubkey {
                None => {
                    errors.push(
                        "trusted envelope Ed25519 public key is absent; failing closed".to_string(),
                    );
                }
                Some(pk) => {
                    let pk_matches = constant_time_eq_bytes(
                        envelope
                            .signer_public_key_hex
                            .trim()
                            .to_ascii_lowercase()
                            .as_bytes(),
                        pk.to_hex().as_bytes(),
                    );
                    let sig = Ed25519Signature::from_hex(&envelope.ed25519_signature_hex).ok();
                    match (hash_ok, pk_matches, sig) {
                        (true, true, Some(s)) => {
                            let msg = ed25519_envelope_signing_message(&canonical_bytes);
                            if verify_bytes(pk, &msg, &s).is_ok() {
                                signature_valid = true;
                            } else {
                                errors.push("Ed25519 signature verification failed".to_string());
                            }
                        }
                        (_, false, _) => {
                            errors.push(
                                "envelope signer_public_key_hex does not match trusted public key"
                                    .to_string(),
                            );
                        }
                        (_, _, None) => {
                            errors.push("malformed Ed25519 signature hex".to_string());
                        }
                        (false, _, _) => {}
                    }
                }
            }
        }
        Err(err) => errors.push(err.to_string()),
    }

    if let Err(err) = validate_envelope_id(&envelope.payload.envelope_id) {
        errors.push(err.to_string());
    }
    if envelope.payload.version != POLICY_ENVELOPE_VERSION {
        errors.push(format!(
            "unsupported envelope version {}",
            envelope.payload.version
        ));
    }
    if envelope.payload.risk_ceiling != RiskLevel::Safe {
        errors.push(format!(
            "policy violation: risk_ceiling {:?} is forbidden (must be Safe)",
            envelope.payload.risk_ceiling
        ));
    }
    if !envelope.payload.reversible_only {
        errors.push("policy violation: reversible_only must be true".to_string());
    }
    if envelope.payload.allowed_categories.is_empty() {
        errors.push("policy violation: allowed_categories must be non-empty".to_string());
    } else {
        for cat in &envelope.payload.allowed_categories {
            if normalize_allowed_category(cat).is_err() {
                errors.push(format!("policy violation: unsupported category '{cat}'"));
            }
        }
    }
    if envelope.payload.max_bytes_per_day == 0 {
        errors.push("policy violation: max_bytes_per_day must be > 0".to_string());
    }
    if revoked {
        errors.push("envelope has been revoked".to_string());
    }
    if expired {
        errors.push("envelope has expired".to_string());
    }
    if !envelope.payload.enabled {
        errors.push("envelope is disabled".to_string());
    }

    let status = if !signature_valid {
        PolicyEnvelopeStatus::SignatureInvalid
    } else if revoked {
        PolicyEnvelopeStatus::Revoked
    } else if expired {
        PolicyEnvelopeStatus::Expired
    } else if envelope.payload.risk_ceiling != RiskLevel::Safe
        || !envelope.payload.reversible_only
        || envelope.payload.allowed_categories.is_empty()
        || envelope
            .payload
            .allowed_categories
            .iter()
            .any(|c| normalize_allowed_category(c).is_err())
        || envelope.payload.max_bytes_per_day == 0
        || envelope.payload.version != POLICY_ENVELOPE_VERSION
    {
        PolicyEnvelopeStatus::PolicyViolation
    } else if !envelope.payload.enabled {
        PolicyEnvelopeStatus::Disabled
    } else {
        PolicyEnvelopeStatus::Active
    };

    PolicyEnvelopeSummary {
        envelope_id: envelope.payload.envelope_id.clone(),
        enabled: envelope.payload.enabled,
        status,
        signature_valid,
        expired,
        revoked,
        risk_ceiling: envelope.payload.risk_ceiling,
        allowed_categories: envelope.payload.allowed_categories.clone(),
        max_bytes_per_day: envelope.payload.max_bytes_per_day,
        require_snapshot: envelope.payload.require_snapshot,
        reversible_only: envelope.payload.reversible_only,
        created_at_utc: envelope.payload.created_at_utc,
        expires_at_utc: envelope.payload.expires_at_utc,
        signer_public_key_hex: envelope.signer_public_key_hex.clone(),
        payload_blake3_hex: envelope.payload_blake3_hex.clone(),
        file_path,
        validation_errors: errors,
    }
}

/// Verifies a policy envelope file at `path` against local trusted state (read-only).
pub fn verify_policy_envelope_file(
    paths: &StandardPaths,
    path: &Path,
) -> Result<PolicyEnvelopeSummary, BroomieError> {
    let envelope = load_policy_envelope_file(path)?;
    let pubkey = load_trusted_envelope_pubkey(paths)?;
    let revoked_ids = load_revoked_envelope_ids(paths)?;
    Ok(verify_policy_envelope(
        &envelope,
        pubkey.as_ref(),
        &revoked_ids,
        Utc::now(),
        Some(path.to_path_buf()),
    ))
}

/// Queries `StorageDb` for total bytes reclaimed today (UTC day) across non-dry-run deletions.
pub fn query_reclaimed_today_bytes(
    storage: Option<&StorageDb>,
    now: DateTime<Utc>,
) -> Result<u64, BroomieError> {
    let Some(db) = storage else {
        return Ok(0);
    };
    let start_of_day = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
        .unwrap_or(now);
    let filter = AuditLogFilter {
        since: Some(start_of_day),
        until: Some(now),
        ..Default::default()
    };
    let mut offset = 0usize;
    let page_size = 1000usize;
    let mut total = 0u64;
    loop {
        let rows = db.list_audit_logs_filtered(&filter, page_size, offset)?;
        if rows.is_empty() {
            break;
        }
        let fetched = rows.len();
        for rec in rows {
            if rec.deletion_mode != "DryRun"
                && matches!(rec.outcome.as_str(), "Trashed" | "Deleted" | "Shredded")
            {
                total = total.saturating_add(rec.size_bytes);
            }
        }
        if fetched < page_size {
            break;
        }
        offset = offset.saturating_add(fetched);
    }
    Ok(total)
}

/// Lists all locally persisted policy envelopes and verifies them read-only without disk writes.
pub fn inspect_policy_envelopes(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
) -> Result<PolicyEnvelopeListReport, BroomieError> {
    inspect_policy_envelopes_at(paths, storage, Utc::now())
}

/// Deterministic timestamp variant of [`inspect_policy_envelopes`].
pub fn inspect_policy_envelopes_at(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    now: DateTime<Utc>,
) -> Result<PolicyEnvelopeListReport, BroomieError> {
    let pubkey = load_trusted_envelope_pubkey(paths)?;
    let revoked_ids = load_revoked_envelope_ids(paths)?;
    let reclaimed_today_bytes = query_reclaimed_today_bytes(storage, now)?;
    let dir = policy_envelopes_dir(paths);

    let mut envelopes = Vec::new();
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BroomieError::Other(format!(
                    "refusing symlinked envelopes directory {}",
                    dir.display()
                )));
            }
            if meta.is_dir() {
                let mut paths_list = Vec::new();
                for entry in fs::read_dir(&dir)? {
                    let entry = entry?;
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("json") {
                        paths_list.push(p);
                    }
                }
                paths_list.sort();
                for path in paths_list {
                    match load_policy_envelope_file(&path) {
                        Ok(env) => {
                            let summary = verify_policy_envelope(
                                &env,
                                pubkey.as_ref(),
                                &revoked_ids,
                                now,
                                Some(path),
                            );
                            envelopes.push(summary);
                        }
                        Err(err) => {
                            let stem = path
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("unknown")
                                .to_string();
                            envelopes.push(PolicyEnvelopeSummary {
                                envelope_id: stem,
                                enabled: false,
                                status: PolicyEnvelopeStatus::SignatureInvalid,
                                signature_valid: false,
                                expired: false,
                                revoked: false,
                                risk_ceiling: RiskLevel::Safe,
                                allowed_categories: Vec::new(),
                                max_bytes_per_day: 0,
                                require_snapshot: false,
                                reversible_only: true,
                                created_at_utc: now,
                                expires_at_utc: now,
                                signer_public_key_hex: String::new(),
                                payload_blake3_hex: String::new(),
                                file_path: Some(path),
                                validation_errors: vec![err.to_string()],
                            });
                        }
                    }
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(BroomieError::Io(err)),
    }

    let active_autonomous_enabled = envelopes
        .iter()
        .any(|e| e.status == PolicyEnvelopeStatus::Active);

    Ok(PolicyEnvelopeListReport {
        generated_at_utc: now,
        default_mode: "propose_and_notify".to_string(),
        active_autonomous_enabled,
        trusted_pubkey_hex: pubkey.map(|pk| pk.to_hex()),
        reclaimed_today_bytes,
        envelopes,
    })
}

/// Loads all verified-active [`SignedPolicyEnvelope`]s sorted deterministically by `envelope_id`.
pub fn load_active_signed_envelopes(
    paths: &StandardPaths,
    now: DateTime<Utc>,
) -> Result<Vec<SignedPolicyEnvelope>, BroomieError> {
    let pubkey = load_trusted_envelope_pubkey(paths)?;
    let revoked_ids = load_revoked_envelope_ids(paths)?;
    let dir = policy_envelopes_dir(paths);
    let mut active = Vec::new();
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return Ok(active);
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(active);
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let p = entry?.path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            files.push(p);
        }
    }
    files.sort();
    for path in files {
        let Ok(env) = load_policy_envelope_file(&path) else {
            continue;
        };
        let summary = verify_policy_envelope(&env, pubkey.as_ref(), &revoked_ids, now, Some(path));
        if summary.status == PolicyEnvelopeStatus::Active {
            active.push(env);
        }
    }
    active.sort_by(|a, b| a.payload.envelope_id.cmp(&b.payload.envelope_id));
    Ok(active)
}

/// Checks whether `target_path` resides inside a Git repository/worktree that is dirty, has
/// local stashes, or has unpushed commits ahead of upstream (or unpushed local branches).
///
/// Fails closed if a `.git` root is detected and `git` returns an error.
pub fn is_path_in_dirty_or_unpushed_git_worktree(target_path: &Path) -> Option<String> {
    let start_dir = if target_path.is_dir() {
        target_path
    } else {
        target_path.parent()?
    };

    let mut cur = Some(start_dir);
    let mut found_repo_root: Option<PathBuf> = None;
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.file_type().is_symlink() {
                return Some(format!(
                    "refusing target under symlinked .git root {}",
                    dir.display()
                ));
            }
            found_repo_root = Some(dir.to_path_buf());
            break;
        }
        if dir.parent().is_none()
            || matches!(dir.components().next_back(), Some(Component::RootDir))
        {
            break;
        }
        cur = dir.parent();
    }

    let repo_root = found_repo_root?;
    let envs = [("GIT_OPTIONAL_LOCKS", "0")];
    let timeout = Duration::from_secs(3);

    let status_args = [
        std::ffi::OsStr::new("-C"),
        repo_root.as_os_str(),
        std::ffi::OsStr::new("status"),
        std::ffi::OsStr::new("--porcelain"),
        std::ffi::OsStr::new("--untracked-files=normal"),
    ];
    let status_out = match run_command_bounded_os("git", &status_args, &envs, timeout, 64 * 1024) {
        Ok(out) => out,
        Err(err) => {
            return Some(format!(
                "git status probe failed fail-closed for {}: {err}",
                repo_root.display()
            ));
        }
    };
    if !status_out.status.success() {
        return Some(format!(
            "git status exited non-zero for {}",
            repo_root.display()
        ));
    }
    if !status_out.stdout.is_empty() {
        return Some(format!(
            "target lies inside dirty Git worktree {}",
            repo_root.display()
        ));
    }

    let stash_args = [
        std::ffi::OsStr::new("-C"),
        repo_root.as_os_str(),
        std::ffi::OsStr::new("stash"),
        std::ffi::OsStr::new("list"),
    ];
    if let Ok(stash_out) = run_command_bounded_os("git", &stash_args, &envs, timeout, 16 * 1024)
        && stash_out.status.success()
        && !stash_out.stdout.is_empty()
    {
        return Some(format!(
            "target lies inside Git worktree with local stashes {}",
            repo_root.display()
        ));
    }

    let upstream_args = [
        std::ffi::OsStr::new("-C"),
        repo_root.as_os_str(),
        std::ffi::OsStr::new("rev-parse"),
        std::ffi::OsStr::new("--abbrev-ref"),
        std::ffi::OsStr::new("--symbolic-full-name"),
        std::ffi::OsStr::new("@{u}"),
    ];
    if let Ok(up_out) = run_command_bounded_os("git", &upstream_args, &envs, timeout, 4096)
        && up_out.status.success()
    {
        let ahead_args = [
            std::ffi::OsStr::new("-C"),
            repo_root.as_os_str(),
            std::ffi::OsStr::new("rev-list"),
            std::ffi::OsStr::new("--count"),
            std::ffi::OsStr::new("@{u}..HEAD"),
        ];
        match run_command_bounded_os("git", &ahead_args, &envs, timeout, 4096) {
            Ok(ahead_out) if ahead_out.status.success() => {
                let count_str = String::from_utf8_lossy(&ahead_out.stdout);
                let count: u64 = count_str.trim().parse().unwrap_or(1);
                if count > 0 {
                    return Some(format!(
                        "target lies inside Git worktree {} with {count} unpushed commit(s)",
                        repo_root.display()
                    ));
                }
            }
            _ => {
                return Some(format!(
                    "failed to verify ahead commits in Git worktree {}",
                    repo_root.display()
                ));
            }
        }
    } else {
        // No upstream tracking branch configured; check if there are unpushed local commits.
        let unpushed_args = [
            std::ffi::OsStr::new("-C"),
            repo_root.as_os_str(),
            std::ffi::OsStr::new("log"),
            std::ffi::OsStr::new("--branches"),
            std::ffi::OsStr::new("--not"),
            std::ffi::OsStr::new("--remotes"),
            std::ffi::OsStr::new("-n"),
            std::ffi::OsStr::new("1"),
            std::ffi::OsStr::new("--oneline"),
        ];
        if let Ok(unpushed_out) =
            run_command_bounded_os("git", &unpushed_args, &envs, timeout, 4096)
            && unpushed_out.status.success()
            && !unpushed_out.stdout.is_empty()
        {
            return Some(format!(
                "target lies inside Git worktree {} with unpushed local commits",
                repo_root.display()
            ));
        }
    }

    None
}

fn path_or_descendant_matches(candidate: &Path, target: &Path) -> bool {
    candidate == target || candidate.starts_with(target) || target.starts_with(candidate)
}

fn active_pid_or_open_handle_reason(
    item: &CleanItem,
    inspector: &dyn ProcessInspector,
) -> Option<String> {
    let blockers = inspect_active_clean_blockers(std::slice::from_ref(item), inspector);
    if let Some(err) = blockers.probe_error {
        return Some(format!("process blocker probe failed fail-closed: {err}"));
    }
    if !blockers.groups.is_empty() || !blockers.affected_item_ids.is_empty() {
        return Some("active blocking process detected for target".to_string());
    }
    if !item.active_pids.is_empty() {
        return Some(format!(
            "target has {} active PID(s)",
            item.active_pids.len()
        ));
    }
    if matches!(item.activity, Some(ProjectActivityStatus::Active { .. })) {
        return Some("target project activity is Active".to_string());
    }

    if let Ok(procs) = inspector.list_processes_light() {
        for p in &procs {
            if let Some(ref cwd) = p.cwd
                && path_or_descendant_matches(cwd, &item.path)
            {
                return Some(format!(
                    "process {} (pid {}) has CWD in target {}",
                    p.name,
                    p.pid,
                    cwd.display()
                ));
            }
        }
    }

    if item.path.exists() {
        match inspect_file_locks_userspace(std::slice::from_ref(&item.path), inspector) {
            Ok(report) if !report.holders.is_empty() => {
                let first = &report.holders[0];
                return Some(format!(
                    "open handle/lock held by {} (pid {}, {})",
                    first.process_name, first.pid, first.fd_or_handle
                ));
            }
            Ok(_) => {}
            Err(err) => {
                return Some(format!("file lock probe failed fail-closed: {err}"));
            }
        }
    }

    None
}

fn category_allowed(item: &CleanItem, allowed_categories: &[String]) -> bool {
    let item_cat = cleaner_category_key(item.category);
    allowed_categories
        .iter()
        .filter_map(|raw| normalize_allowed_category(raw).ok())
        .any(|allowed| allowed == item_cat)
}

/// Evaluates candidate items against `envelope` under ALL 6 Decision #9 invariants,
/// and when `dry_run == false`, executes eligible deletions via `Trash` (+ optional/required
/// [`PreMutationGuard`] snapshot/vault) and records BLAKE3 hash-chained `audit_logs` tagged
/// with `policy_envelope_id` and `snapshot_ref`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_and_apply_policy_envelope_with(
    paths: &StandardPaths,
    guard: &SafetyGuard,
    pre_mutation_guard: &PreMutationGuard,
    inspector: &dyn ProcessInspector,
    storage: Option<&StorageDb>,
    envelope: &SignedPolicyEnvelope,
    candidates: &[CleanItem],
    dry_run: bool,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> Result<PolicyEnvelopeEvalReport, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let pubkey = load_trusted_envelope_pubkey(paths)?;
    let revoked_ids = load_revoked_envelope_ids(paths)?;
    let summary = verify_policy_envelope(envelope, pubkey.as_ref(), &revoked_ids, now, None);
    let reclaimed_before = query_reclaimed_today_bytes(storage, now)?;
    let mut invariant_failures = summary.validation_errors.clone();

    if !dry_run && storage.is_none() {
        invariant_failures.push(
            "Invariant 6 failed closed: telemetry audit ledger StorageDb is unavailable"
                .to_string(),
        );
    }

    if summary.status != PolicyEnvelopeStatus::Active || !invariant_failures.is_empty() {
        return Ok(PolicyEnvelopeEvalReport {
            evaluated_at_utc: now,
            envelope_id: envelope.payload.envelope_id.clone(),
            dry_run,
            envelope_status: summary.status,
            all_invariants_passed: false,
            invariant_failures,
            daily_budget_bytes: envelope.payload.max_bytes_per_day,
            reclaimed_today_before_bytes: reclaimed_before,
            reclaimed_this_run_bytes: 0,
            remaining_budget_bytes: envelope
                .payload
                .max_bytes_per_day
                .saturating_sub(reclaimed_before),
            candidate_count: candidates.len(),
            eligible_count: 0,
            applied_count: 0,
            rejected_count: candidates.len(),
            snapshot_ref_json: None,
            audit_session_id: None,
            notification_sent: false,
            items: candidates
                .iter()
                .map(|item| EnvelopeItemEvaluation {
                    item_id: item.id.clone(),
                    cleaner_id: item.cleaner_id.clone(),
                    category: cleaner_category_key(item.category).to_string(),
                    path: item.path.clone(),
                    size_bytes: item.size_bytes,
                    risk: item.risk,
                    eligible: false,
                    applied: false,
                    rejection_reason: Some(format!(
                        "envelope status is {:?} (failed Invariant 1/2)",
                        summary.status
                    )),
                    snapshot_ref_id: None,
                })
                .collect(),
        });
    }

    let mut running_reclaimed = reclaimed_before;
    let mut evaluations = Vec::with_capacity(candidates.len());
    let mut eligible_items = Vec::new();

    for item in candidates {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cat_key = cleaner_category_key(item.category).to_string();
        let rejection: Option<String> = if item.risk != RiskLevel::Safe {
            // Invariant 2: strictly RiskLevel::Safe ONLY.
            Some(format!(
                "Invariant 2: risk {:?} exceeds Safe ceiling",
                item.risk
            ))
        } else if !category_allowed(item, &envelope.payload.allowed_categories) {
            // Invariant 2: strictly within allowed_categories.
            Some(format!(
                "Invariant 2: category '{cat_key}' not in allowed_categories"
            ))
        } else if item.requires_elevation.is_some() {
            // Headless autonomous runner never elevates.
            Some("target requires elevation (forbidden in autonomous envelope)".to_string())
        } else if !matches!(item.method, CleanMethod::FileDelete) {
            // Invariant 3: must be reversible via Trash (+ snapshot).
            Some(format!(
                "Invariant 3: method {:?} is not Trash-reversible",
                item.method
            ))
        } else if let Err(err) = guard.validate_path(&item.path, item.allowed_root.as_deref()) {
            Some(format!("SafetyGuard path validation failed: {err}"))
        } else if let Some(pid_reason) = active_pid_or_open_handle_reason(item, inspector) {
            // Invariant 5: active PID / open FD / CWD guard.
            Some(format!("Invariant 5: {pid_reason}"))
        } else if let Some(git_reason) = is_path_in_dirty_or_unpushed_git_worktree(&item.path) {
            // Invariant 5: dirty or unpushed Git worktree guard.
            Some(format!("Invariant 5: {git_reason}"))
        } else {
            // Invariant 4: daily reclaimed budget cap.
            match running_reclaimed.checked_add(item.size_bytes) {
                Some(next_total) if next_total <= envelope.payload.max_bytes_per_day => {
                    running_reclaimed = next_total;
                    None
                }
                _ => Some(format!(
                    "Invariant 4: daily budget cap exceeded ({} + {} > {})",
                    running_reclaimed, item.size_bytes, envelope.payload.max_bytes_per_day
                )),
            }
        };

        let eligible = rejection.is_none();
        if eligible {
            eligible_items.push(item.clone());
        }
        evaluations.push(EnvelopeItemEvaluation {
            item_id: item.id.clone(),
            cleaner_id: item.cleaner_id.clone(),
            category: cat_key,
            path: item.path.clone(),
            size_bytes: item.size_bytes,
            risk: item.risk,
            eligible,
            applied: false,
            rejection_reason: rejection,
            snapshot_ref_id: None,
        });
    }

    let eligible_count = eligible_items.len();
    let rejected_count = evaluations.len().saturating_sub(eligible_count);

    if dry_run || eligible_items.is_empty() {
        return Ok(PolicyEnvelopeEvalReport {
            evaluated_at_utc: now,
            envelope_id: envelope.payload.envelope_id.clone(),
            dry_run,
            envelope_status: summary.status,
            all_invariants_passed: true,
            invariant_failures: Vec::new(),
            daily_budget_bytes: envelope.payload.max_bytes_per_day,
            reclaimed_today_before_bytes: reclaimed_before,
            reclaimed_this_run_bytes: 0,
            remaining_budget_bytes: envelope
                .payload
                .max_bytes_per_day
                .saturating_sub(reclaimed_before),
            candidate_count: candidates.len(),
            eligible_count,
            applied_count: 0,
            rejected_count,
            snapshot_ref_json: None,
            audit_session_id: None,
            notification_sent: false,
            items: evaluations,
        });
    }

    // Invariant 3: Enforce reversible PreMutationGuard snapshot/vault when required (or configured).
    let effective_pm_guard = if envelope.payload.require_snapshot {
        let mut forced_policy = pre_mutation_guard.policy().clone();
        forced_policy.mode = PreMutationMode::ForceSnapshot;
        forced_policy.allow_cow_vault_fallback = true;
        PreMutationGuard::new(paths, forced_policy)
    } else {
        let mut policy = pre_mutation_guard.policy().clone();
        if policy.mode == PreMutationMode::NoSnapshot {
            policy.mode = PreMutationMode::SmartDefault;
        }
        PreMutationGuard::new(paths, policy)
    };

    let mut pm_plan = PreMutationPlan::for_clean_items(&eligible_items, DeletionMode::Trash);
    pm_plan.label = format!("envelope:{}", envelope.payload.envelope_id);
    let snap_outcome = effective_pm_guard.protect(&pm_plan)?;

    if envelope.payload.require_snapshot && snap_outcome.snapshot_ref.is_none() {
        return Err(BroomieError::Other(format!(
            "Invariant 3 failed closed: policy envelope '{}' requires a verified PreMutationGuard snapshot, but none was created ({})",
            envelope.payload.envelope_id, snap_outcome.detail
        )));
    }

    let snapshot_ref_id = snap_outcome.snapshot_ref.as_ref().map(|s| s.id.clone());
    let snapshot_ref_json = match snap_outcome.snapshot_ref_json {
        Some(json) => json,
        None => {
            let fallback_root = eligible_items
                .first()
                .map(|i| i.path.clone())
                .unwrap_or_else(|| paths.home.clone());
            let trash_ref = SnapshotRef {
                provider: PreMutationSnapshotProvider::CowVault,
                id: format!(
                    "trash-reversible:{}:{}",
                    envelope.payload.envelope_id,
                    now.timestamp_millis()
                ),
                created_at_ms: now.timestamp_millis(),
                label: format!("envelope:{}", envelope.payload.envelope_id),
                target_root: fallback_root,
                rollback_supported: false,
            };
            trash_ref.to_json()?
        }
    };

    // Invariant 6: Session ID and snapshot_ref tag every BLAKE3 hash-chained audit entry.
    let audit_session_id = format!(
        "envelope:{}:{}",
        envelope.payload.envelope_id,
        now.timestamp_millis()
    );

    // Execute strictly with DeletionMode::Trash (Invariant 3: never permanent/shred).
    let clean_summary = guard.execute_clean_with_session_and_snapshot(
        &eligible_items,
        DeletionMode::Trash,
        false,
        inspector,
        storage,
        cancel,
        None,
        Some(snapshot_ref_json.as_str()),
        Some(audit_session_id.as_str()),
    )?;

    let mut applied_count = 0usize;
    let mut reclaimed_this_run = 0u64;
    for eval in &mut evaluations {
        if !eval.eligible {
            continue;
        }
        if let Some(outcome) = clean_summary
            .outcomes
            .iter()
            .find(|o| o.item_id == eval.item_id && o.path == eval.path)
        {
            let succeeded = matches!(outcome.outcome.as_str(), "Trashed" | "Deleted" | "Cleaned");
            if succeeded {
                eval.applied = true;
                eval.snapshot_ref_id = snapshot_ref_id.clone();
                applied_count = applied_count.saturating_add(1);
                reclaimed_this_run = reclaimed_this_run.saturating_add(outcome.size_bytes);
            } else {
                eval.rejection_reason = outcome
                    .error
                    .clone()
                    .or_else(|| Some(outcome.outcome.clone()));
            }
        }
    }

    let final_reclaimed = reclaimed_before.saturating_add(reclaimed_this_run);
    Ok(PolicyEnvelopeEvalReport {
        evaluated_at_utc: now,
        envelope_id: envelope.payload.envelope_id.clone(),
        dry_run: false,
        envelope_status: summary.status,
        all_invariants_passed: true,
        invariant_failures: Vec::new(),
        daily_budget_bytes: envelope.payload.max_bytes_per_day,
        reclaimed_today_before_bytes: reclaimed_before,
        reclaimed_this_run_bytes: reclaimed_this_run,
        remaining_budget_bytes: envelope
            .payload
            .max_bytes_per_day
            .saturating_sub(final_reclaimed),
        candidate_count: candidates.len(),
        eligible_count,
        applied_count,
        rejected_count,
        snapshot_ref_json: Some(snapshot_ref_json),
        audit_session_id: Some(audit_session_id),
        notification_sent: false,
        items: evaluations,
    })
}

/// Convenience helper constructing a default [`PreMutationSnapshotPolicy`] if none is supplied.
#[must_use]
pub fn default_envelope_pre_mutation_policy() -> PreMutationSnapshotPolicy {
    PreMutationSnapshotPolicy::default()
}
