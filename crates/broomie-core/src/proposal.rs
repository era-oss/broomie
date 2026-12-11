#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use broomie_analyzer::{BasketItem, FileVisualCategory};
use broomie_platform::StandardPaths;
use broomie_platform::crypto_sign::{
    Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, sign_bytes, verify_bytes,
};
use broomie_storage::SignedCleanupProposalRecord;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::config::DeletionMode;
use crate::error::BroomieError;
use crate::plan::{CleanupPlan, verify_cleanup_plan};
use crate::safety::{BasketItemRiskReport, SafetyGuard};

/// Current schema version for signed cleanup proposals (`broomie://plan/<hash>`).
pub const SIGNED_PROPOSAL_VERSION: u32 = 1;

/// Filename inside `StandardPaths::data_dir` holding the 32-byte device signing key.
pub const PROPOSAL_KEY_FILENAME: &str = "proposal.key";

/// Filename inside `StandardPaths::state_dir` holding the 32-byte Ed25519 proposal signing seed.
pub const PROPOSAL_ED25519_KEY_FILENAME: &str = "proposal_ed25519.key";

/// Default proposal validity TTL (1 hour).
pub const PROPOSAL_DEFAULT_TTL_SECS: i64 = 3600;

/// Canonical URI prefix for signed cleanup proposal handoffs.
pub const PROPOSAL_URI_PREFIX: &str = "broomie://plan/";

/// Signature tag when authenticated with the local 32-byte device key (`blake3::keyed_hash`).
pub const SIGNATURE_KIND_BLAKE3_KEYED_DEVICE: &str = "blake3_keyed_device";

/// Signature tag prefix when authenticated with an asymmetric Ed25519 keypair (`ed25519:<pubkey_hex>`).
pub const SIGNATURE_KIND_ED25519: &str = "ed25519";

/// Prefix separating the Ed25519 scheme tag and signer public key hex inside `signature_kind`.
pub const SIGNATURE_KIND_ED25519_PREFIX: &str = "ed25519:";

/// Signature tag emitted in read-only mode when `proposal.key` does not exist yet.
pub const SIGNATURE_KIND_UNSIGNED_NO_KEY: &str = "unsigned_no_device_key";

const DEVICE_KEY_LEN: usize = 32;
const ED25519_PROPOSAL_DOMAIN_PREFIX: &[u8] = b"broomie-cleanup-proposal-v1\0";

/// Cryptographic signature scheme authenticating a [`SignedCleanupProposal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureScheme {
    /// Asymmetric Ed25519 signature verifiable across hosts via the signer's public key.
    Ed25519,
    /// Legacy symmetric per-device MAC (`blake3::keyed_hash` / HMAC-style local `proposal.key`).
    #[default]
    LegacyHmacSha256,
}

/// Canonical payload hashed (`blake3::hash`) and keyed-MAC signed (`blake3::keyed_hash`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalProposalPayload {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub source_tool: String,
    pub summary: String,
    pub deletion_mode: DeletionMode,
    pub plan_sha256: String,
    pub plan: CleanupPlan,
}

/// Signed cleanup proposal artifact exchanged between read-only MCP/CLI/GUI/TUI surfaces.
#[derive(Debug, Clone)]
pub struct SignedCleanupProposal {
    pub version: u32,
    pub proposal_hash: String,
    pub uri: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub source_tool: String,
    pub summary: String,
    pub deletion_mode: DeletionMode,
    pub plan: CleanupPlan,
    pub signature_mac_hex: String,
    pub signature_kind: String,
    pub signing_hint: Option<String>,
}

impl SignedCleanupProposal {
    /// Returns the cryptographic [`SignatureScheme`] used by this proposal.
    #[must_use]
    pub fn signature_scheme(&self) -> SignatureScheme {
        if self.signature_kind == SIGNATURE_KIND_ED25519
            || self
                .signature_kind
                .starts_with(SIGNATURE_KIND_ED25519_PREFIX)
        {
            SignatureScheme::Ed25519
        } else {
            SignatureScheme::LegacyHmacSha256
        }
    }

    /// Returns the hex-encoded Ed25519 signer public key when [`Self::signature_scheme`] is [`SignatureScheme::Ed25519`].
    #[must_use]
    pub fn signer_public_key_hex(&self) -> Option<&str> {
        self.signature_kind
            .strip_prefix(SIGNATURE_KIND_ED25519_PREFIX)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Returns the hex-encoded Ed25519 signature when [`Self::signature_scheme`] is [`SignatureScheme::Ed25519`].
    #[must_use]
    pub fn ed25519_signature_hex(&self) -> Option<&str> {
        if self.signature_scheme() == SignatureScheme::Ed25519
            && !self.signature_mac_hex.trim().is_empty()
        {
            Some(self.signature_mac_hex.trim())
        } else {
            None
        }
    }
}

#[derive(Serialize)]
struct SignedCleanupProposalWireRef<'a> {
    version: u32,
    proposal_hash: &'a str,
    uri: &'a str,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    source_tool: &'a str,
    summary: &'a str,
    deletion_mode: DeletionMode,
    plan: &'a CleanupPlan,
    signature_mac_hex: &'a str,
    signature_kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_hint: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_scheme: Option<SignatureScheme>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer_public_key_hex: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ed25519_signature_hex: Option<&'a str>,
}

#[derive(Deserialize)]
struct SignedCleanupProposalWireOwned {
    version: u32,
    proposal_hash: String,
    uri: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    source_tool: String,
    summary: String,
    deletion_mode: DeletionMode,
    plan: CleanupPlan,
    #[serde(default)]
    signature_mac_hex: String,
    #[serde(default)]
    signature_kind: String,
    #[serde(default)]
    signing_hint: Option<String>,
    #[serde(default)]
    signature_scheme: Option<SignatureScheme>,
    #[serde(default)]
    signer_public_key_hex: Option<String>,
    #[serde(default)]
    ed25519_signature_hex: Option<String>,
}

impl Serialize for SignedCleanupProposal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let is_ed25519 = self.signature_scheme() == SignatureScheme::Ed25519;
        let wire = SignedCleanupProposalWireRef {
            version: self.version,
            proposal_hash: &self.proposal_hash,
            uri: &self.uri,
            created_at: self.created_at,
            expires_at: self.expires_at,
            source_tool: &self.source_tool,
            summary: &self.summary,
            deletion_mode: self.deletion_mode,
            plan: &self.plan,
            signature_mac_hex: &self.signature_mac_hex,
            signature_kind: &self.signature_kind,
            signing_hint: &self.signing_hint,
            signature_scheme: is_ed25519.then_some(SignatureScheme::Ed25519),
            signer_public_key_hex: if is_ed25519 {
                self.signer_public_key_hex()
            } else {
                None
            },
            ed25519_signature_hex: if is_ed25519 {
                self.ed25519_signature_hex()
            } else {
                None
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignedCleanupProposal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = SignedCleanupProposalWireOwned::deserialize(deserializer)?;
        let mut signature_kind = raw.signature_kind;
        let mut signature_mac_hex = raw.signature_mac_hex;

        let wants_ed25519 = raw.signature_scheme == Some(SignatureScheme::Ed25519)
            || signature_kind == SIGNATURE_KIND_ED25519
            || signature_kind.starts_with(SIGNATURE_KIND_ED25519_PREFIX)
            || raw.signer_public_key_hex.is_some()
            || raw.ed25519_signature_hex.is_some();

        if wants_ed25519 {
            if let Some(ref pk) = raw.signer_public_key_hex {
                let norm_pk = pk.trim().to_ascii_lowercase();
                if signature_kind.is_empty() || signature_kind == SIGNATURE_KIND_ED25519 {
                    signature_kind = format!("{SIGNATURE_KIND_ED25519_PREFIX}{norm_pk}");
                } else if let Some(existing_pk) =
                    signature_kind.strip_prefix(SIGNATURE_KIND_ED25519_PREFIX)
                    && !constant_time_eq_bytes(
                        existing_pk.trim().to_ascii_lowercase().as_bytes(),
                        norm_pk.as_bytes(),
                    )
                {
                    return Err(serde::de::Error::custom(
                        "conflicting signer_public_key_hex and signature_kind in proposal",
                    ));
                }
            }
            if let Some(ref ed_sig) = raw.ed25519_signature_hex {
                let norm_sig = ed_sig.trim().to_ascii_lowercase();
                if signature_mac_hex.is_empty() {
                    signature_mac_hex = norm_sig;
                } else if !constant_time_eq_bytes(
                    signature_mac_hex.trim().to_ascii_lowercase().as_bytes(),
                    norm_sig.as_bytes(),
                ) {
                    return Err(serde::de::Error::custom(
                        "conflicting ed25519_signature_hex and signature_mac_hex in proposal",
                    ));
                }
            }
            if raw.signature_scheme == Some(SignatureScheme::LegacyHmacSha256) {
                return Err(serde::de::Error::custom(
                    "conflicting LegacyHmacSha256 scheme with Ed25519 signature fields",
                ));
            }
        }

        Ok(Self {
            version: raw.version,
            proposal_hash: raw.proposal_hash,
            uri: raw.uri,
            created_at: raw.created_at,
            expires_at: raw.expires_at,
            source_tool: raw.source_tool,
            summary: raw.summary,
            deletion_mode: raw.deletion_mode,
            plan: raw.plan,
            signature_mac_hex,
            signature_kind,
            signing_hint: raw.signing_hint,
        })
    }
}

/// Deterministic verification verdict for a [`SignedCleanupProposal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalVerifyStatus {
    /// Integrity, expiry, and `blake3::keyed_hash` MAC verified against local `proposal.key`.
    Verified,
    /// Proposal integrity and expiry are valid, `proposal.key` is absent, and MAC is empty.
    /// Never trusted as cryptographically signed; requires explicit human confirmation.
    UnsignedNoDeviceKey,
    /// Keyed MAC verification failed, or a non-empty / mismatched signature could not be verified.
    SignatureMismatch,
    /// `plan_sha256`, `proposal_hash`, or `uri` failed canonical integrity checks.
    HashMismatch,
    /// Proposal TTL has expired.
    Expired,
}

/// Detailed verification & `SafetyGuard` inspection result for human review before execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedProposalInspection {
    pub proposal: SignedCleanupProposal,
    pub status: ProposalVerifyStatus,
    pub mac_verified: bool,
    pub expired: bool,
    pub hard_blocked_count: usize,
    pub nested_marker_count: usize,
    pub item_risks: Vec<BasketItemRiskReport>,
    pub warnings: Vec<String>,
    pub can_apply: bool,
}

/// Constant-time byte slice comparison preventing timing side-channels on MAC checks.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    std::hint::black_box(diff) == 0
}

/// Returns the canonical path to `proposal.key` inside `paths.data_dir`.
pub fn proposal_device_key_path(paths: &StandardPaths) -> PathBuf {
    paths.data_dir.join(PROPOSAL_KEY_FILENAME)
}

/// Returns the canonical path to `proposal_ed25519.key` inside `paths.state_dir`.
pub fn proposal_ed25519_key_path(paths: &StandardPaths) -> PathBuf {
    paths.state_dir.join(PROPOSAL_ED25519_KEY_FILENAME)
}

/// Strips an optional `broomie://plan/` prefix and trims whitespace.
pub fn normalize_proposal_hash(uri_or_hash: &str) -> String {
    let trimmed = uri_or_hash.trim();
    trimmed
        .strip_prefix(PROPOSAL_URI_PREFIX)
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

/// Generates 32 cryptographically random bytes from the OS CSPRNG.
fn generate_random_device_key() -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>, BroomieError> {
    let mut key = Zeroizing::new([0u8; DEVICE_KEY_LEN]);
    #[cfg(unix)]
    {
        let mut urandom = File::open("/dev/urandom").map_err(|err| {
            BroomieError::Other(format!(
                "failed to open /dev/urandom for proposal key generation: {err}"
            ))
        })?;
        urandom.read_exact(&mut *key).map_err(|err| {
            BroomieError::Other(format!(
                "failed to read random bytes from /dev/urandom: {err}"
            ))
        })?;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let buf_len = u32::try_from(key.len()).unwrap_or(32);
        // SAFETY: `key` points to a valid writable 32-byte buffer, and passing a null algorithm
        // handle with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` uses the OS system CSPRNG.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                key.as_mut_ptr(),
                buf_len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(BroomieError::Other(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
            )));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        return Err(BroomieError::Other(
            "OS CSPRNG is unsupported on this platform for proposal.key generation".to_string(),
        ));
    }
    Ok(key)
}

fn read_device_key_nofollow(
    key_path: &Path,
) -> Result<Option<Zeroizing<[u8; DEVICE_KEY_LEN]>>, BroomieError> {
    let meta = match fs::symlink_metadata(key_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(BroomieError::Other(format!(
                "failed to stat proposal key {}: {err}",
                key_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(BroomieError::Other(format!(
            "refusing symlinked proposal key {}",
            key_path.display()
        )));
    }
    if !meta.is_file() {
        return Err(BroomieError::Other(format!(
            "proposal key {} is not a regular file",
            key_path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }

    let file = match opts.open(key_path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(BroomieError::Other(format!(
                "failed to open proposal key {}: {err}",
                key_path.display()
            )));
        }
    };
    let fd_meta = file.metadata().map_err(|err| {
        BroomieError::Other(format!(
            "failed to inspect opened proposal key {}: {err}",
            key_path.display()
        ))
    })?;
    if !fd_meta.is_file() {
        return Err(BroomieError::Other(format!(
            "proposal key {} is not a regular file",
            key_path.display()
        )));
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(DEVICE_KEY_LEN));
    file.take((DEVICE_KEY_LEN as u64) + 1)
        .read_to_end(&mut raw)
        .map_err(|err| {
            BroomieError::Other(format!(
                "failed to read proposal key {}: {err}",
                key_path.display()
            ))
        })?;
    if raw.len() != DEVICE_KEY_LEN {
        return Err(BroomieError::Other(format!(
            "corrupted proposal key {} (expected {} bytes, found {})",
            key_path.display(),
            DEVICE_KEY_LEN,
            raw.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; DEVICE_KEY_LEN]);
    out.copy_from_slice(&raw);
    Ok(Some(out))
}

fn read_existing_key_file(
    key_path: &Path,
) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>, BroomieError> {
    read_device_key_nofollow(key_path)?.ok_or_else(|| {
        BroomieError::Other(format!(
            "failed to open proposal key {}: not found",
            key_path.display()
        ))
    })
}

/// Ensures `paths.data_dir/proposal.key` exists on writable startup (`0o600` on Unix).
///
/// **Must ONLY be called by writable backends**, never from `new_read_only*()` (`broomie-mcp`).
pub fn ensure_proposal_device_key(
    paths: &StandardPaths,
) -> Result<Zeroizing<[u8; DEVICE_KEY_LEN]>, BroomieError> {
    fs::create_dir_all(&paths.data_dir).map_err(|err| {
        BroomieError::Other(format!(
            "failed to create data_dir {} for proposal.key: {err}",
            paths.data_dir.display()
        ))
    })?;

    let key_path = proposal_device_key_path(paths);
    match fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BroomieError::Other(format!(
                    "refusing symlinked proposal key {}",
                    key_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(BroomieError::Other(format!(
                    "proposal key {} is not a regular file",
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
            return read_existing_key_file(&key_path);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(BroomieError::Other(format!(
                "failed to stat proposal key {}: {err}",
                key_path.display()
            )));
        }
    }

    let generated = generate_random_device_key()?;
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
            file.write_all(&*generated).map_err(|err| {
                BroomieError::Other(format!(
                    "failed to write proposal key {}: {err}",
                    key_path.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                BroomieError::Other(format!(
                    "failed to fsync proposal key {}: {err}",
                    key_path.display()
                ))
            })?;
            Ok(generated)
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => read_existing_key_file(&key_path),
        Err(err) => Err(BroomieError::Other(format!(
            "failed to create proposal key {}: {err}",
            key_path.display()
        ))),
    }
}

/// Loads `paths.data_dir/proposal.key` without ever creating directories or files.
///
/// Returns `Ok(None)` when absent (normal in read-only mode before first writable launch).
pub fn load_proposal_device_key(
    paths: &StandardPaths,
) -> Result<Option<Zeroizing<[u8; DEVICE_KEY_LEN]>>, BroomieError> {
    let key_path = proposal_device_key_path(paths);
    read_device_key_nofollow(&key_path)
}

/// Loads the Ed25519 proposal signing keypair from `paths.state_dir/proposal_ed25519.key`
/// without creating directories or files.
///
/// Returns `Ok(None)` when absent (normal in read-only mode before Ed25519 key initialization).
pub fn load_proposal_signing_key(
    paths: &StandardPaths,
) -> Result<Option<Ed25519Keypair>, BroomieError> {
    let key_path = proposal_ed25519_key_path(paths);
    let Some(seed) = read_device_key_nofollow(&key_path)? else {
        return Ok(None);
    };
    let keypair = Ed25519Keypair::from_seed_slice(&*seed)
        .map_err(|err| BroomieError::Other(format!("invalid Ed25519 proposal key seed: {err}")))?;
    Ok(Some(keypair))
}

/// Generates or loads the persistent Ed25519 proposal signing keypair under
/// `paths.state_dir/proposal_ed25519.key` (`0o600` permissions on Unix, `Zeroizing` seed).
///
/// **Must ONLY be called by writable backends**, never from `new_read_only*()`.
pub fn generate_or_load_proposal_signing_key(
    paths: &StandardPaths,
) -> Result<Ed25519Keypair, BroomieError> {
    fs::create_dir_all(&paths.state_dir).map_err(|err| {
        BroomieError::Other(format!(
            "failed to create state_dir {} for {}: {err}",
            paths.state_dir.display(),
            PROPOSAL_ED25519_KEY_FILENAME
        ))
    })?;

    let key_path = proposal_ed25519_key_path(paths);
    match fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BroomieError::Other(format!(
                    "refusing symlinked Ed25519 proposal key {}",
                    key_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(BroomieError::Other(format!(
                    "Ed25519 proposal key {} is not a regular file",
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
            let seed = read_existing_key_file(&key_path)?;
            return Ed25519Keypair::from_seed_slice(&*seed).map_err(|err| {
                BroomieError::Other(format!("invalid Ed25519 proposal key seed: {err}"))
            });
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(BroomieError::Other(format!(
                "failed to stat Ed25519 proposal key {}: {err}",
                key_path.display()
            )));
        }
    }

    let generated = Ed25519Keypair::generate().map_err(|err| {
        BroomieError::Other(format!(
            "failed to generate Ed25519 proposal keypair: {err}"
        ))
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
            file.write_all(&**generated.seed_bytes()).map_err(|err| {
                BroomieError::Other(format!(
                    "failed to write Ed25519 proposal key {}: {err}",
                    key_path.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                BroomieError::Other(format!(
                    "failed to fsync Ed25519 proposal key {}: {err}",
                    key_path.display()
                ))
            })?;
            Ok(generated)
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let seed = read_existing_key_file(&key_path)?;
            Ed25519Keypair::from_seed_slice(&*seed).map_err(|err| {
                BroomieError::Other(format!("invalid Ed25519 proposal key seed: {err}"))
            })
        }
        Err(err) => Err(BroomieError::Other(format!(
            "failed to create Ed25519 proposal key {}: {err}",
            key_path.display()
        ))),
    }
}

fn ed25519_proposal_signing_message(canonical_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ED25519_PROPOSAL_DOMAIN_PREFIX.len() + canonical_bytes.len());
    msg.extend_from_slice(ED25519_PROPOSAL_DOMAIN_PREFIX);
    msg.extend_from_slice(canonical_bytes);
    msg
}

fn canonical_payload_bytes(proposal: &SignedCleanupProposal) -> Result<Vec<u8>, BroomieError> {
    let payload = CanonicalProposalPayload {
        version: proposal.version,
        created_at: proposal.created_at,
        expires_at: proposal.expires_at,
        source_tool: proposal.source_tool.clone(),
        summary: proposal.summary.clone(),
        deletion_mode: proposal.deletion_mode,
        plan_sha256: proposal.plan.plan_sha256.clone(),
        plan: proposal.plan.clone(),
    };
    serde_json::to_vec(&payload).map_err(|err| {
        BroomieError::Other(format!(
            "failed to serialize canonical proposal payload: {err}"
        ))
    })
}

/// Builds a canonical [`SignedCleanupProposal`] (`broomie://plan/<hash>`).
///
/// Uses `proposal.key` when present to compute a `blake3::keyed_hash` MAC.
/// When `proposal.key` is absent (e.g. read-only MCP before first writable launch), returns
/// `signature_kind = "unsigned_no_device_key"` and `signature_mac_hex = ""` without writing disk.
pub fn build_signed_cleanup_proposal(
    paths: &StandardPaths,
    plan: CleanupPlan,
    deletion_mode: DeletionMode,
    source_tool: impl Into<String>,
    summary: impl Into<String>,
    ttl_secs: i64,
) -> Result<SignedCleanupProposal, BroomieError> {
    let now_ms = Utc::now().timestamp_millis();
    let created_at = DateTime::from_timestamp_millis(now_ms).unwrap_or_else(Utc::now);
    let bounded_ttl = ttl_secs.clamp(1, 7 * 24 * 3600);
    let expires_at = created_at + Duration::seconds(bounded_ttl);
    let source_tool = source_tool.into();
    let summary = summary.into();

    let mut proposal = SignedCleanupProposal {
        version: SIGNED_PROPOSAL_VERSION,
        proposal_hash: String::new(),
        uri: String::new(),
        created_at,
        expires_at,
        source_tool,
        summary,
        deletion_mode,
        plan,
        signature_mac_hex: String::new(),
        signature_kind: String::new(),
        signing_hint: None,
    };

    let canonical_bytes = canonical_payload_bytes(&proposal)?;
    let hash_hex = blake3::hash(&canonical_bytes).to_hex().to_string();
    proposal.uri = format!("{PROPOSAL_URI_PREFIX}{hash_hex}");
    proposal.proposal_hash = hash_hex;

    match load_proposal_device_key(paths)? {
        Some(device_key) => {
            let mac_hex = blake3::keyed_hash(&device_key, &canonical_bytes)
                .to_hex()
                .to_string();
            proposal.signature_kind = SIGNATURE_KIND_BLAKE3_KEYED_DEVICE.to_string();
            proposal.signature_mac_hex = mac_hex;
        }
        None => {
            proposal.signature_kind = SIGNATURE_KIND_UNSIGNED_NO_KEY.to_string();
            proposal.signature_mac_hex = String::new();
            proposal.signing_hint = Some(
                "Local proposal.key is not initialized (read-only mode before first writable \
                 broomie launch). Launch `broomie` once to initialize device signing, or inspect \
                 the plan risks locally with `broomie plan verify`."
                    .to_string(),
            );
        }
    }

    Ok(proposal)
}

/// Builds an asymmetric Ed25519 [`SignedCleanupProposal`] (`signature_kind = "ed25519:<pubkey_hex>"`)
/// using an explicit [`Ed25519Keypair`] for cross-host Fleet verification.
pub fn build_ed25519_signed_cleanup_proposal_with_keypair(
    keypair: &Ed25519Keypair,
    plan: CleanupPlan,
    deletion_mode: DeletionMode,
    source_tool: impl Into<String>,
    summary: impl Into<String>,
    ttl_secs: i64,
) -> Result<SignedCleanupProposal, BroomieError> {
    let now_ms = Utc::now().timestamp_millis();
    let created_at = DateTime::from_timestamp_millis(now_ms).unwrap_or_else(Utc::now);
    let bounded_ttl = ttl_secs.clamp(1, 7 * 24 * 3600);
    let expires_at = created_at + Duration::seconds(bounded_ttl);
    let source_tool = source_tool.into();
    let summary = summary.into();

    let mut proposal = SignedCleanupProposal {
        version: SIGNED_PROPOSAL_VERSION,
        proposal_hash: String::new(),
        uri: String::new(),
        created_at,
        expires_at,
        source_tool,
        summary,
        deletion_mode,
        plan,
        signature_mac_hex: String::new(),
        signature_kind: String::new(),
        signing_hint: None,
    };

    let canonical_bytes = canonical_payload_bytes(&proposal)?;
    let hash_hex = blake3::hash(&canonical_bytes).to_hex().to_string();
    proposal.uri = format!("{PROPOSAL_URI_PREFIX}{hash_hex}");
    proposal.proposal_hash = hash_hex;

    let signing_msg = ed25519_proposal_signing_message(&canonical_bytes);
    let sig = sign_bytes(keypair, &signing_msg);
    let pubkey_hex = keypair.public_key().to_hex();
    proposal.signature_kind = format!("{SIGNATURE_KIND_ED25519_PREFIX}{pubkey_hex}");
    proposal.signature_mac_hex = sig.to_hex();
    Ok(proposal)
}

/// Builds an asymmetric Ed25519 [`SignedCleanupProposal`] from `paths.state_dir/proposal_ed25519.key`
/// when initialized, or returns `unsigned_no_device_key` in read-only mode without creating files.
pub fn build_ed25519_signed_cleanup_proposal(
    paths: &StandardPaths,
    plan: CleanupPlan,
    deletion_mode: DeletionMode,
    source_tool: impl Into<String>,
    summary: impl Into<String>,
    ttl_secs: i64,
) -> Result<SignedCleanupProposal, BroomieError> {
    match load_proposal_signing_key(paths)? {
        Some(keypair) => build_ed25519_signed_cleanup_proposal_with_keypair(
            &keypair,
            plan,
            deletion_mode,
            source_tool,
            summary,
            ttl_secs,
        ),
        None => {
            let now_ms = Utc::now().timestamp_millis();
            let created_at = DateTime::from_timestamp_millis(now_ms).unwrap_or_else(Utc::now);
            let bounded_ttl = ttl_secs.clamp(1, 7 * 24 * 3600);
            let expires_at = created_at + Duration::seconds(bounded_ttl);
            let mut proposal = SignedCleanupProposal {
                version: SIGNED_PROPOSAL_VERSION,
                proposal_hash: String::new(),
                uri: String::new(),
                created_at,
                expires_at,
                source_tool: source_tool.into(),
                summary: summary.into(),
                deletion_mode,
                plan,
                signature_mac_hex: String::new(),
                signature_kind: SIGNATURE_KIND_UNSIGNED_NO_KEY.to_string(),
                signing_hint: Some(
                    "Local proposal_ed25519.key is not initialized (read-only mode before first \
                     writable launch). Initialize Ed25519 signing or verify risks locally."
                        .to_string(),
                ),
            };
            let canonical_bytes = canonical_payload_bytes(&proposal)?;
            let hash_hex = blake3::hash(&canonical_bytes).to_hex().to_string();
            proposal.uri = format!("{PROPOSAL_URI_PREFIX}{hash_hex}");
            proposal.proposal_hash = hash_hex;
            Ok(proposal)
        }
    }
}

/// Converts a [`SignedCleanupProposal`] to a [`SignedCleanupProposalRecord`] for `StorageDb`.
pub fn proposal_to_storage_record(
    proposal: &SignedCleanupProposal,
    status: &str,
) -> Result<SignedCleanupProposalRecord, BroomieError> {
    let plan_json = serde_json::to_string(&proposal.plan).map_err(|err| {
        BroomieError::Other(format!("failed to serialize cleanup plan JSON: {err}"))
    })?;
    Ok(SignedCleanupProposalRecord {
        proposal_hash: proposal.proposal_hash.clone(),
        uri: proposal.uri.clone(),
        created_at: proposal.created_at,
        expires_at: proposal.expires_at,
        source_tool: proposal.source_tool.clone(),
        summary: proposal.summary.clone(),
        deletion_mode: format!("{:?}", proposal.deletion_mode),
        plan_json,
        signature_mac_hex: proposal.signature_mac_hex.clone(),
        signature_kind: proposal.signature_kind.clone(),
        status: status.to_string(),
        acted_at: None,
    })
}

/// Reconstructs a [`SignedCleanupProposal`] from a persisted [`SignedCleanupProposalRecord`].
pub fn proposal_from_storage_record(
    rec: &SignedCleanupProposalRecord,
) -> Result<SignedCleanupProposal, BroomieError> {
    let plan: CleanupPlan = serde_json::from_str(&rec.plan_json).map_err(|err| {
        BroomieError::Other(format!(
            "corrupted plan_json in signed_cleanup_proposals '{}': {err}",
            rec.proposal_hash
        ))
    })?;
    let deletion_mode = match rec.deletion_mode.as_str() {
        "DryRun" | "dry_run" => DeletionMode::DryRun,
        "Trash" | "trash" => DeletionMode::Trash,
        "Permanent" | "permanent" => DeletionMode::Permanent,
        "Shred" | "shred" => DeletionMode::Shred,
        _ => plan.deletion_mode,
    };
    Ok(SignedCleanupProposal {
        version: SIGNED_PROPOSAL_VERSION,
        proposal_hash: rec.proposal_hash.clone(),
        uri: rec.uri.clone(),
        created_at: rec.created_at,
        expires_at: rec.expires_at,
        source_tool: rec.source_tool.clone(),
        summary: rec.summary.clone(),
        deletion_mode,
        plan,
        signature_mac_hex: rec.signature_mac_hex.clone(),
        signature_kind: rec.signature_kind.clone(),
        signing_hint: None,
    })
}

fn basket_items_from_cleanup_plan(plan: &CleanupPlan) -> Vec<BasketItem> {
    plan.items
        .iter()
        .map(|item| BasketItem {
            path: item.path.clone(),
            size_bytes: item.size_bytes,
            is_dir: fs::symlink_metadata(&item.path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir()),
            category: FileVisualCategory::SystemOrCache,
        })
        .collect()
}

fn inspect_proposal_safety_risks(
    guard: &SafetyGuard,
    plan: &CleanupPlan,
    cancel: &CancellationToken,
) -> Result<Vec<BasketItemRiskReport>, BroomieError> {
    let basket_items = basket_items_from_cleanup_plan(plan);
    guard.inspect_basket_item_risks(&basket_items, cancel)
}

/// Verifies integrity, MAC authentication (via constant-time comparison), expiry, and
/// [`SafetyGuard`] item risks for a [`SignedCleanupProposal`].
///
/// Fails closed whenever integrity fails or whenever a non-empty / mismatched MAC cannot be
/// verified against `paths.data_dir/proposal.key`.
pub fn verify_signed_cleanup_proposal_at(
    paths: &StandardPaths,
    guard: &SafetyGuard,
    proposal: &SignedCleanupProposal,
    expected_uri_or_hash: Option<&str>,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> Result<VerifiedProposalInspection, BroomieError> {
    let mut warnings = Vec::new();
    let expired = now >= proposal.expires_at;

    // 1. Canonical CleanupPlan SHA-256 + proposal BLAKE3 hash + URI validation
    //    MUST precede any filesystem walk in `inspect_proposal_safety_risks`.
    let canonical_bytes = canonical_payload_bytes(proposal)?;
    let computed_hash = blake3::hash(&canonical_bytes).to_hex().to_string();
    let expected_uri = format!("{PROPOSAL_URI_PREFIX}{computed_hash}");

    let plan_valid = verify_cleanup_plan(&proposal.plan, None).is_ok();
    let hash_matches = constant_time_eq_bytes(
        proposal.proposal_hash.to_ascii_lowercase().as_bytes(),
        computed_hash.as_bytes(),
    );
    let uri_matches = constant_time_eq_bytes(
        proposal.uri.to_ascii_lowercase().as_bytes(),
        expected_uri.to_ascii_lowercase().as_bytes(),
    );
    let caller_hash_matches = match expected_uri_or_hash {
        Some(raw) if !raw.trim().is_empty() => {
            let norm = normalize_proposal_hash(raw);
            constant_time_eq_bytes(norm.as_bytes(), computed_hash.as_bytes())
        }
        _ => true,
    };

    if !plan_valid || !hash_matches || !uri_matches || !caller_hash_matches {
        warnings.push(
            "Proposal payload integrity verification failed (plan_sha256, proposal_hash, or URI mismatch)."
                .to_string(),
        );
        return Ok(VerifiedProposalInspection {
            proposal: proposal.clone(),
            status: ProposalVerifyStatus::HashMismatch,
            mac_verified: false,
            expired,
            hard_blocked_count: 0,
            nested_marker_count: 0,
            item_risks: Vec::new(),
            warnings,
            can_apply: false,
        });
    }

    // 2. Cryptographic signature verification (Ed25519 or Legacy keyed-BLAKE3 MAC; fails closed BEFORE disk inspection).
    if proposal.signature_scheme() == SignatureScheme::Ed25519 {
        let local_keypair = load_proposal_signing_key(paths)?;
        return verify_ed25519_proposal_with_optional_pubkey(
            guard,
            proposal,
            local_keypair
                .as_ref()
                .map(Ed25519Keypair::public_key)
                .as_ref(),
            &canonical_bytes,
            expired,
            cancel,
            warnings,
        );
    }

    let device_key = load_proposal_device_key(paths)?;
    let provided_mac_norm = proposal.signature_mac_hex.trim().to_ascii_lowercase();
    let mut mac_verified = false;

    let status = if provided_mac_norm.is_empty()
        && proposal.signature_kind == SIGNATURE_KIND_UNSIGNED_NO_KEY
    {
        if device_key.is_some() {
            warnings.push(
                "Local proposal.key exists on this device; rejecting unsigned proposal as a signature-stripping downgrade."
                    .to_string(),
            );
            ProposalVerifyStatus::SignatureMismatch
        } else {
            warnings.push(
                "Proposal is unsigned (signature_kind = unsigned_no_device_key; MAC is unverified). \
                 Review item risks carefully before confirming."
                    .to_string(),
            );
            if expired {
                warnings.push("Proposal validity window (TTL) has expired.".to_string());
                ProposalVerifyStatus::Expired
            } else {
                ProposalVerifyStatus::UnsignedNoDeviceKey
            }
        }
    } else if proposal.signature_kind != SIGNATURE_KIND_BLAKE3_KEYED_DEVICE
        || provided_mac_norm.is_empty()
    {
        warnings.push(format!(
            "Invalid or unsupported signature_kind '{}' or empty signature MAC.",
            proposal.signature_kind
        ));
        ProposalVerifyStatus::SignatureMismatch
    } else if let Some(key) = device_key {
        let expected_mac_hex = blake3::keyed_hash(&key, &canonical_bytes)
            .to_hex()
            .to_string();
        if constant_time_eq_bytes(provided_mac_norm.as_bytes(), expected_mac_hex.as_bytes()) {
            mac_verified = true;
            if expired {
                warnings.push("Proposal validity window (TTL) has expired.".to_string());
                ProposalVerifyStatus::Expired
            } else {
                ProposalVerifyStatus::Verified
            }
        } else {
            warnings.push(
                "Proposal keyed-BLAKE3 signature MAC verification failed (possible tampering or wrong device key)."
                    .to_string(),
            );
            ProposalVerifyStatus::SignatureMismatch
        }
    } else {
        warnings.push(
            "Proposal carries a non-empty signature MAC, but local proposal.key is absent — failing closed."
                .to_string(),
        );
        ProposalVerifyStatus::SignatureMismatch
    };

    finalize_proposal_inspection(
        guard,
        proposal,
        status,
        mac_verified,
        expired,
        cancel,
        warnings,
    )
}

fn verify_ed25519_proposal_with_optional_pubkey(
    guard: &SafetyGuard,
    proposal: &SignedCleanupProposal,
    trusted_pubkey: Option<&Ed25519PublicKey>,
    canonical_bytes: &[u8],
    expired: bool,
    cancel: &CancellationToken,
    mut warnings: Vec<String>,
) -> Result<VerifiedProposalInspection, BroomieError> {
    let mut sig_verified = false;
    let status = match trusted_pubkey {
        None => {
            warnings.push(
                "Proposal carries an Ed25519 signature, but no trusted Ed25519 public key is available — failing closed."
                    .to_string(),
            );
            ProposalVerifyStatus::SignatureMismatch
        }
        Some(pubkey) => {
            let embedded_pk_matches = match proposal.signer_public_key_hex() {
                Some(pk_hex) => constant_time_eq_bytes(
                    pk_hex.to_ascii_lowercase().as_bytes(),
                    pubkey.to_hex().as_bytes(),
                ),
                None => false,
            };
            let sig_opt = proposal
                .ed25519_signature_hex()
                .and_then(|hex| Ed25519Signature::from_hex(hex).ok());
            match (embedded_pk_matches, sig_opt) {
                (false, _) => {
                    warnings.push(
                        "Proposal Ed25519 signer public key is missing or does not match the trusted public key."
                            .to_string(),
                    );
                    ProposalVerifyStatus::SignatureMismatch
                }
                (true, None) => {
                    warnings
                        .push("Proposal Ed25519 signature is missing or malformed.".to_string());
                    ProposalVerifyStatus::SignatureMismatch
                }
                (true, Some(sig)) => {
                    let signing_msg = ed25519_proposal_signing_message(canonical_bytes);
                    if verify_bytes(pubkey, &signing_msg, &sig).is_ok() {
                        sig_verified = true;
                        if expired {
                            warnings
                                .push("Proposal validity window (TTL) has expired.".to_string());
                            ProposalVerifyStatus::Expired
                        } else {
                            ProposalVerifyStatus::Verified
                        }
                    } else {
                        warnings.push(
                            "Proposal Ed25519 signature verification failed (possible tampering or wrong key)."
                                .to_string(),
                        );
                        ProposalVerifyStatus::SignatureMismatch
                    }
                }
            }
        }
    };

    finalize_proposal_inspection(
        guard,
        proposal,
        status,
        sig_verified,
        expired,
        cancel,
        warnings,
    )
}

fn finalize_proposal_inspection(
    guard: &SafetyGuard,
    proposal: &SignedCleanupProposal,
    status: ProposalVerifyStatus,
    mac_verified: bool,
    expired: bool,
    cancel: &CancellationToken,
    mut warnings: Vec<String>,
) -> Result<VerifiedProposalInspection, BroomieError> {
    if matches!(status, ProposalVerifyStatus::SignatureMismatch) {
        return Ok(VerifiedProposalInspection {
            proposal: proposal.clone(),
            status,
            mac_verified: false,
            expired,
            hard_blocked_count: 0,
            nested_marker_count: 0,
            item_risks: Vec::new(),
            warnings,
            can_apply: false,
        });
    }

    // 3. Only cryptographically intact proposals trigger SafetyGuard disk risk walks.
    let item_risks = inspect_proposal_safety_risks(guard, &proposal.plan, cancel)?;
    let hard_blocked_count = item_risks
        .iter()
        .filter(|r| r.hard_blocked_reason.is_some())
        .count();
    let nested_marker_count = item_risks
        .iter()
        .filter(|r| r.has_nested_project_markers())
        .count();

    if hard_blocked_count > 0 {
        warnings.push(format!(
            "{hard_blocked_count} proposal item(s) blocked by SafetyGuard hard floor."
        ));
    }
    if nested_marker_count > 0 {
        warnings.push(format!(
            "{nested_marker_count} proposal item(s) contain nested .git or .env* markers."
        ));
    }

    let can_apply = matches!(status, ProposalVerifyStatus::Verified) && hard_blocked_count == 0;

    Ok(VerifiedProposalInspection {
        proposal: proposal.clone(),
        status,
        mac_verified,
        expired,
        hard_blocked_count,
        nested_marker_count,
        item_risks,
        warnings,
        can_apply,
    })
}

/// Cross-host verification of an Ed25519-signed [`SignedCleanupProposal`] against an explicit
/// trusted [`Ed25519PublicKey`] (used by Fleet controllers verifying worker-node proposals).
pub fn verify_proposal_with_pubkey(
    guard: &SafetyGuard,
    proposal: &SignedCleanupProposal,
    trusted_pubkey: &Ed25519PublicKey,
    expected_uri_or_hash: Option<&str>,
    now: DateTime<Utc>,
    cancel: &CancellationToken,
) -> Result<VerifiedProposalInspection, BroomieError> {
    let mut warnings = Vec::new();
    let expired = now >= proposal.expires_at;

    let canonical_bytes = canonical_payload_bytes(proposal)?;
    let computed_hash = blake3::hash(&canonical_bytes).to_hex().to_string();
    let expected_uri = format!("{PROPOSAL_URI_PREFIX}{computed_hash}");

    let plan_valid = verify_cleanup_plan(&proposal.plan, None).is_ok();
    let hash_matches = constant_time_eq_bytes(
        proposal.proposal_hash.to_ascii_lowercase().as_bytes(),
        computed_hash.as_bytes(),
    );
    let uri_matches = constant_time_eq_bytes(
        proposal.uri.to_ascii_lowercase().as_bytes(),
        expected_uri.to_ascii_lowercase().as_bytes(),
    );
    let caller_hash_matches = match expected_uri_or_hash {
        Some(raw) if !raw.trim().is_empty() => {
            let norm = normalize_proposal_hash(raw);
            constant_time_eq_bytes(norm.as_bytes(), computed_hash.as_bytes())
        }
        _ => true,
    };

    if !plan_valid || !hash_matches || !uri_matches || !caller_hash_matches {
        warnings.push(
            "Proposal payload integrity verification failed (plan_sha256, proposal_hash, or URI mismatch)."
                .to_string(),
        );
        return Ok(VerifiedProposalInspection {
            proposal: proposal.clone(),
            status: ProposalVerifyStatus::HashMismatch,
            mac_verified: false,
            expired,
            hard_blocked_count: 0,
            nested_marker_count: 0,
            item_risks: Vec::new(),
            warnings,
            can_apply: false,
        });
    }

    if proposal.signature_scheme() != SignatureScheme::Ed25519 {
        warnings.push(
            "Cross-host public-key verification requires an Ed25519-signed proposal; legacy MAC proposals cannot be verified cross-host."
                .to_string(),
        );
        return Ok(VerifiedProposalInspection {
            proposal: proposal.clone(),
            status: ProposalVerifyStatus::SignatureMismatch,
            mac_verified: false,
            expired,
            hard_blocked_count: 0,
            nested_marker_count: 0,
            item_risks: Vec::new(),
            warnings,
            can_apply: false,
        });
    }

    verify_ed25519_proposal_with_optional_pubkey(
        guard,
        proposal,
        Some(trusted_pubkey),
        &canonical_bytes,
        expired,
        cancel,
        warnings,
    )
}

/// Convenience wrapper verifying against `Utc::now()`.
pub fn verify_signed_cleanup_proposal(
    paths: &StandardPaths,
    guard: &SafetyGuard,
    proposal: &SignedCleanupProposal,
    expected_uri_or_hash: Option<&str>,
    cancel: &CancellationToken,
) -> Result<VerifiedProposalInspection, BroomieError> {
    verify_signed_cleanup_proposal_at(
        paths,
        guard,
        proposal,
        expected_uri_or_hash,
        Utc::now(),
        cancel,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::config::ScanProfile;
    #[cfg(unix)]
    use crate::plan::build_cleanup_plan;
    #[cfg(unix)]
    use crate::safety::clean_item_from_hygiene_path;
    #[cfg(unix)]
    use broomie_platform::PrivilegeLevel;
    use tempfile::TempDir;

    #[test]
    fn core09_basket_items_from_cleanup_plan_does_not_treat_symlink_dir_as_real_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let real_dir = tmp.path().join("real_dir");
        fs::create_dir_all(&real_dir).expect("mkdir");
        #[cfg(unix)]
        {
            let link_dir = tmp.path().join("link_dir");
            std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink");
            let mut item_link = clean_item_from_hygiene_path(&link_dir, false);
            item_link.selected_by_default = true;
            let mut item_real = clean_item_from_hygiene_path(&real_dir, false);
            item_real.selected_by_default = true;
            let plan = build_cleanup_plan(
                ScanProfile::Quick,
                DeletionMode::DryRun,
                vec![item_link, item_real],
            )
            .expect("plan");
            let basket = basket_items_from_cleanup_plan(&plan);
            assert_eq!(basket.len(), 2);
            assert!(
                !basket[0].is_dir,
                "symlink pointing to directory must have is_dir == false"
            );
            assert!(basket[1].is_dir, "real directory must have is_dir == true");
        }
    }

    // Uses `clean_item_from_hygiene_path`, which is Unix-only.
    #[cfg(unix)]
    #[test]
    fn tampered_proposal_skips_safety_disk_inspection() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home.clone());
        ensure_proposal_device_key(&paths).expect("device key");
        let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);

        // Create a directory containing a nested `.git` marker that `inspect_proposal_safety_risks`
        // would record in `nested_marker_count` if disk walking were reached.
        let project_dir = home.join("project_with_git");
        fs::create_dir_all(project_dir.join(".git")).expect("mkdir .git");
        let mut item = clean_item_from_hygiene_path(&project_dir, false);
        item.selected_by_default = true;
        let plan = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, vec![item])
            .expect("build plan");
        let mut proposal = build_signed_cleanup_proposal(
            &paths,
            plan,
            DeletionMode::Trash,
            "test",
            "Verify order test",
            PROPOSAL_DEFAULT_TTL_SECS,
        )
        .expect("build signed proposal");

        // Case 1: Bad signature MAC -> SignatureMismatch with zero disk risk inspection.
        proposal.signature_mac_hex = "00".repeat(32);
        let mac_fail = verify_signed_cleanup_proposal(
            &paths,
            &guard,
            &proposal,
            None,
            &CancellationToken::new(),
        )
        .expect("verify mac mismatch");
        assert_eq!(mac_fail.status, ProposalVerifyStatus::SignatureMismatch);
        assert!(mac_fail.item_risks.is_empty());
        assert_eq!(mac_fail.nested_marker_count, 0);

        // Case 2: Tampered plan_sha256 -> HashMismatch with zero disk risk inspection.
        proposal.plan.plan_sha256 = "ff".repeat(32);
        let hash_fail = verify_signed_cleanup_proposal(
            &paths,
            &guard,
            &proposal,
            None,
            &CancellationToken::new(),
        )
        .expect("verify hash mismatch");
        assert_eq!(hash_fail.status, ProposalVerifyStatus::HashMismatch);
        assert!(hash_fail.item_risks.is_empty());
        assert_eq!(hash_fail.nested_marker_count, 0);
    }

    // Builds a plan via `clean_item_from_hygiene_path`/`build_cleanup_plan` (Unix-only).
    #[cfg(unix)]
    #[test]
    fn ed25519_proposal_signs_verifies_cross_host_and_fails_closed() {
        let tmp = TempDir::new().expect("tempdir");
        let host_a_home = tmp.path().join("host_a");
        let host_b_home = tmp.path().join("host_b");
        fs::create_dir_all(&host_a_home).expect("mkdir host_a");
        fs::create_dir_all(&host_b_home).expect("mkdir host_b");
        let paths_a = StandardPaths::for_home(host_a_home.clone());
        let paths_b = StandardPaths::for_home(host_b_home);
        fs::create_dir_all(&paths_a.cache_dir).expect("mkdir cache");

        // Read-only load never creates key files.
        assert!(
            load_proposal_signing_key(&paths_a)
                .expect("load missing")
                .is_none()
        );
        assert!(!proposal_ed25519_key_path(&paths_a).exists());

        let keypair_a = generate_or_load_proposal_signing_key(&paths_a).expect("gen keypair A");
        let keypair_a_reload =
            generate_or_load_proposal_signing_key(&paths_a).expect("reload keypair A");
        assert_eq!(keypair_a.public_key(), keypair_a_reload.public_key());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(proposal_ed25519_key_path(&paths_a))
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let target = paths_a.cache_dir.join("stale.log");
        fs::write(&target, b"cache-bytes").expect("write target");
        let mut item = clean_item_from_hygiene_path(&target, false);
        item.selected_by_default = true;
        let plan = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, vec![item])
            .expect("build plan");

        let proposal = build_ed25519_signed_cleanup_proposal(
            &paths_a,
            plan,
            DeletionMode::Trash,
            "fleet_agent",
            "Ed25519 cross-host cleanup",
            PROPOSAL_DEFAULT_TTL_SECS,
        )
        .expect("build ed25519 proposal");

        assert_eq!(proposal.signature_scheme(), SignatureScheme::Ed25519);
        assert_eq!(
            proposal.signer_public_key_hex(),
            Some(keypair_a.public_key().to_hex().as_str())
        );
        assert!(
            proposal
                .ed25519_signature_hex()
                .is_some_and(|s| s.len() == 128)
        );

        // JSON wire format includes explicit Ed25519 metadata and round-trips cleanly.
        let json_str = serde_json::to_string(&proposal).expect("serialize ed25519 proposal");
        let json_val: serde_json::Value = serde_json::from_str(&json_str).expect("parse value");
        assert_eq!(json_val["signature_scheme"], "ed25519");
        assert_eq!(
            json_val["signer_public_key_hex"],
            keypair_a.public_key().to_hex()
        );
        assert_eq!(
            json_val["ed25519_signature_hex"],
            proposal.ed25519_signature_hex().expect("sig")
        );
        let roundtrip: SignedCleanupProposal =
            serde_json::from_str(&json_str).expect("deserialize roundtrip");
        assert_eq!(roundtrip.signature_scheme(), SignatureScheme::Ed25519);

        // Storage record round-trip preserves Ed25519 metadata.
        let storage_rec = proposal_to_storage_record(&roundtrip, "pending").expect("to record");
        let from_storage = proposal_from_storage_record(&storage_rec).expect("from record");
        assert_eq!(from_storage.signature_scheme(), SignatureScheme::Ed25519);

        // Host B verifies Host A's proposal cross-host using ONLY Host A's public key!
        let guard_b = SafetyGuard::new(&paths_b, PrivilegeLevel::User);
        let cancel = CancellationToken::new();
        let pubkey_a = keypair_a.public_key();
        let verified = verify_proposal_with_pubkey(
            &guard_b,
            &from_storage,
            &pubkey_a,
            Some(&from_storage.uri),
            Utc::now(),
            &cancel,
        )
        .expect("verify with pubkey A");
        assert_eq!(verified.status, ProposalVerifyStatus::Verified);
        assert!(verified.mac_verified);
        assert!(verified.can_apply);

        // Wrong public key on Host B -> SignatureMismatch.
        let keypair_b = generate_or_load_proposal_signing_key(&paths_b).expect("gen keypair B");
        let wrong_key = verify_proposal_with_pubkey(
            &guard_b,
            &from_storage,
            &keypair_b.public_key(),
            None,
            Utc::now(),
            &cancel,
        )
        .expect("verify wrong key");
        assert_eq!(wrong_key.status, ProposalVerifyStatus::SignatureMismatch);
        assert!(!wrong_key.can_apply);

        // Tampered Ed25519 signature -> SignatureMismatch.
        let mut tampered_sig = from_storage.clone();
        let mut chars: Vec<char> = tampered_sig.signature_mac_hex.chars().collect();
        chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
        tampered_sig.signature_mac_hex = chars.into_iter().collect();
        let bad_sig = verify_proposal_with_pubkey(
            &guard_b,
            &tampered_sig,
            &pubkey_a,
            None,
            Utc::now(),
            &cancel,
        )
        .expect("verify tampered sig");
        assert_eq!(bad_sig.status, ProposalVerifyStatus::SignatureMismatch);
        assert!(!bad_sig.can_apply);
    }
}
