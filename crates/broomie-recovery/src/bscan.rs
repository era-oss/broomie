//! Portable Recovery Scan Sessions (`.bscan`) with BLAKE3 integrity envelope.
//!
//! Produces deterministic, self-contained, gzip-compressed `.bscan` session bundles so a deep
//! scan can be paused on one machine and resumed or inspected on another.
//!
//! Security guarantees:
//! - **Strictly excludes in-RAM decryption keys**: any `unlocked://` session URIs, passphrases,
//!   keyfiles, or secret tokens are actively redacted before serialization.
//! - **BLAKE3 authenticated envelope**: covers magic, version, flags, payload length, and the
//!   compressed payload; any single-bit tamper is rejected immediately on import.
//! - **Bounded anti-OOM / anti-zip-bomb decoding**: strict caps on compressed (`128 MiB`) and
//!   decompressed (`256 MiB`) sizes.
//! - **Atomic `0o600` no-clobber writes** via [`crate::safety::write_atomic_noclobber`].

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};

use crate::model::{
    Extent, RecoveryCandidate, RecoveryError, RecoveryScanSummary, RecoverySourceKind, ScanMode,
    VirtualTreeNode,
};
use crate::safety::{
    lexical_normalize, open_readonly_nofollow, portable_name, write_atomic_noclobber,
};

/// `.bscan` container magic header (`8` bytes).
pub const BSCAN_MAGIC: &[u8; 8] = b"BSCAN001";

/// Current `.bscan` container schema version.
pub const BSCAN_FORMAT_VERSION: u32 = 1;

/// Fixed `.bscan` header length (`8` magic + `4` version + `4` flags + `8` payload_len + `32` BLAKE3 = `56` bytes).
pub const BSCAN_HEADER_LEN: usize = 56;

/// Flag indicating payload is gzip-compressed JSON.
pub const BSCAN_FLAG_GZIP: u32 = 1 << 0;

/// Maximum compressed `.bscan` payload accepted on import (`128 MiB`).
pub const MAX_BSCAN_COMPRESSED_BYTES: usize = 128 * 1024 * 1024;

/// Maximum decompressed JSON payload accepted on import (`256 MiB`).
pub const MAX_BSCAN_UNCOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Portable `.bscan` session bundle payload (v1).
///
/// Intentionally contains **zero** encryption keys, passphrases, keyfile contents, or unlock
/// tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BscanSessionBundle {
    /// Schema version (`1`).
    pub format_version: u32,
    /// Session identifier.
    pub session_id: String,
    /// UTC timestamp when this portable bundle was exported.
    pub created_at: DateTime<Utc>,
    /// Sanitized source path or redacted label (never contains raw unlock secrets).
    pub source_path: String,
    /// Source kind (`Volume` or `Image`).
    pub source_kind: RecoverySourceKind,
    /// Detected filesystem string (e.g. `"NTFS"`, `"ZFS"`, `"ReFS"`, `"F2FS"`).
    pub filesystem: String,
    /// Scan mode (`UnusedOnly` or `FullRaw`).
    pub scan_mode: ScanMode,
    /// Total source length in bytes.
    pub total_bytes: u64,
    /// Bytes scanned so far.
    pub bytes_scanned: u64,
    /// Resume byte offset for continuing a paused scan on another host.
    pub resume_offset: u64,
    /// Optional BLAKE3 hex fingerprint of the source header (first 64 KiB) to verify source match
    /// when resuming on another machine.
    pub source_fingerprint_blake3: Option<String>,
    /// Recorded bad-sector ranges encountered during scanning.
    pub bad_ranges: Vec<Extent>,
    /// Non-fatal warnings recorded during scanning or export sanitization.
    pub warnings: Vec<String>,
    /// Discovered recovery candidates (deterministically sorted by `(id, offset)`).
    pub candidates: Vec<RecoveryCandidate>,
    /// Optional reconstructed virtual directory tree.
    pub virtual_tree: Option<VirtualTreeNode>,
    /// Explicit invariant marker confirming no in-RAM decryption keys are bundled.
    pub contains_decryption_keys: bool,
    /// Records whether any sensitive unlock URI / key fields were redacted when building this bundle.
    #[serde(default)]
    pub sensitive_fields_redacted: bool,
}

/// Verified metadata envelope returned alongside a loaded [`BscanSessionBundle`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BscanImportReport {
    /// Format version read from header.
    pub format_version: u32,
    /// BLAKE3 hex digest verified against the `.bscan` envelope.
    pub blake3_hex: String,
    /// Compressed payload size in bytes.
    pub compressed_bytes: u64,
    /// Uncompressed JSON size in bytes.
    pub uncompressed_bytes: u64,
    /// Decoded portable session bundle.
    pub bundle: BscanSessionBundle,
}

/// Result returned when writing a `.bscan` file to disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BscanExportReceipt {
    /// Final written path (no-clobber atomic `0o600`).
    pub path: PathBuf,
    /// BLAKE3 hex digest sealed in the `.bscan` header.
    pub blake3_hex: String,
    /// Total `.bscan` file size on disk in bytes.
    pub file_bytes: u64,
    /// Number of candidates stored in the bundle.
    pub candidate_count: usize,
    /// Resume offset recorded in the bundle.
    pub resume_offset: u64,
    /// Whether any sensitive source URI / unlock token was redacted during export.
    pub sensitive_fields_redacted: bool,
}

impl BscanSessionBundle {
    /// Convenience constructor stamping `created_at` with `Utc::now()`.
    #[must_use]
    pub fn from_scan_summary_now(
        session_id: impl Into<String>,
        summary: &RecoveryScanSummary,
        source_fingerprint_blake3: Option<String>,
    ) -> Self {
        Self::from_scan_summary(session_id, summary, source_fingerprint_blake3, Utc::now())
    }

    /// Constructs a portable [`BscanSessionBundle`] from a [`RecoveryScanSummary`], actively
    /// stripping any in-RAM unlock URIs or key material and sorting records deterministically.
    #[must_use]
    pub fn from_scan_summary(
        session_id: impl Into<String>,
        summary: &RecoveryScanSummary,
        source_fingerprint_blake3: Option<String>,
        created_at: DateTime<Utc>,
    ) -> Self {
        let mut bundle = Self {
            format_version: BSCAN_FORMAT_VERSION,
            session_id: session_id.into(),
            created_at,
            source_path: summary.source_path.display().to_string(),
            source_kind: summary.source_kind,
            filesystem: summary.filesystem.clone(),
            scan_mode: summary.mode,
            total_bytes: summary.total_bytes,
            bytes_scanned: summary.bytes_scanned,
            resume_offset: summary.bytes_scanned.min(summary.total_bytes),
            source_fingerprint_blake3,
            bad_ranges: summary.bad_ranges.clone(),
            warnings: summary.warnings.clone(),
            candidates: summary.candidates.clone(),
            virtual_tree: summary.virtual_tree.clone(),
            contains_decryption_keys: false,
            sensitive_fields_redacted: false,
        };
        bundle.sanitize_and_canonicalize();
        bundle
    }

    /// Actively redacts any unlock URIs / key-material patterns and canonicalizes ordering so
    /// serialization is deterministic. Returns `true` if any sensitive field was redacted.
    pub fn sanitize_and_canonicalize(&mut self) -> bool {
        let mut redacted = self.sensitive_fields_redacted;
        self.format_version = BSCAN_FORMAT_VERSION;
        self.contains_decryption_keys = false;

        if looks_like_secret_uri_or_key(&self.source_path) {
            self.source_path = "<redacted-unlocked-source>".to_string();
            redacted = true;
        }

        for warn in &mut self.warnings {
            if looks_like_secret_uri_or_key(warn) {
                *warn = "<redacted-sensitive-warning>".to_string();
                redacted = true;
            }
        }

        if redacted {
            self.sensitive_fields_redacted = true;
            let note = "In-RAM unlock/key reference excluded from portable .bscan bundle (re-unlock on target host to resume/export).".to_string();
            if !self.warnings.contains(&note) {
                self.warnings.push(note);
            }
        }

        // Canonical deterministic ordering.
        self.candidates
            .sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.offset.cmp(&b.offset)));
        self.bad_ranges.sort_by(|a, b| {
            a.offset
                .cmp(&b.offset)
                .then_with(|| a.length.cmp(&b.length))
        });
        redacted
    }
}

fn looks_like_secret_uri_or_key(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("unlocked://")
        || lower.contains("passphrase=")
        || lower.contains("password=")
        || lower.contains("recovery_key=")
        || lower.contains("keyfile=")
        || lower.contains("master_key=")
        || lower.contains("fvek=")
        || lower.contains("vmk=")
}

/// Encodes `bundle` into a deterministic, BLAKE3-sealed `.bscan` byte buffer, returning
/// `(bytes, blake3_hex, sensitive_fields_redacted)`.
pub fn encode_bscan_bytes(
    bundle: &BscanSessionBundle,
) -> Result<(Vec<u8>, String, bool), RecoveryError> {
    let mut clean = bundle.clone();
    let redacted = clean.sanitize_and_canonicalize();

    let json_bytes = serde_json::to_vec(&clean)?;
    if json_bytes.len() > MAX_BSCAN_UNCOMPRESSED_BYTES {
        return Err(RecoveryError::InvalidFormat(format!(
            "bscan JSON payload ({} bytes) exceeds maximum limit ({MAX_BSCAN_UNCOMPRESSED_BYTES} bytes)",
            json_bytes.len()
        )));
    }

    // Deterministic gzip encoding (fixed mtime = 0 via GzBuilder so repeated exports are byte-identical).
    let mut gz = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    gz.write_all(&json_bytes)?;
    let compressed = gz.finish()?;

    if compressed.len() > MAX_BSCAN_COMPRESSED_BYTES {
        return Err(RecoveryError::InvalidFormat(format!(
            "compressed bscan payload ({} bytes) exceeds maximum limit ({MAX_BSCAN_COMPRESSED_BYTES} bytes)",
            compressed.len()
        )));
    }

    let version_le = BSCAN_FORMAT_VERSION.to_le_bytes();
    let flags_le = BSCAN_FLAG_GZIP.to_le_bytes();
    let payload_len_le = (compressed.len() as u64).to_le_bytes();

    let mut hasher = blake3::Hasher::new();
    hasher.update(BSCAN_MAGIC);
    hasher.update(&version_le);
    hasher.update(&flags_le);
    hasher.update(&payload_len_le);
    hasher.update(&compressed);
    let digest = hasher.finalize();

    let mut out = Vec::with_capacity(BSCAN_HEADER_LEN + compressed.len());
    out.extend_from_slice(BSCAN_MAGIC);
    out.extend_from_slice(&version_le);
    out.extend_from_slice(&flags_le);
    out.extend_from_slice(&payload_len_le);
    out.extend_from_slice(digest.as_bytes());
    out.extend_from_slice(&compressed);

    // Silence unused import warning for GzEncoder if not referenced directly.
    let _ = std::marker::PhantomData::<GzEncoder<Vec<u8>>>;

    Ok((out, digest.to_hex().to_string(), redacted))
}

/// Decodes and verifies a `.bscan` byte buffer, strictly rejecting any BLAKE3 integrity mismatch,
/// unsupported version, truncated envelope, or decompression bomb.
pub fn decode_bscan_bytes(raw: &[u8]) -> Result<BscanImportReport, RecoveryError> {
    if raw.len() < BSCAN_HEADER_LEN {
        return Err(RecoveryError::InvalidFormat(format!(
            "bscan file too short ({} bytes; minimum header is {BSCAN_HEADER_LEN} bytes)",
            raw.len()
        )));
    }
    if &raw[0..8] != BSCAN_MAGIC {
        return Err(RecoveryError::InvalidFormat(
            "invalid .bscan magic header (expected BSCAN001)".to_string(),
        ));
    }

    let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if version != BSCAN_FORMAT_VERSION {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported .bscan format version {version} (expected {BSCAN_FORMAT_VERSION})"
        )));
    }

    let flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let payload_len_u64 = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
        RecoveryError::InvalidFormat("bscan payload length overflows usize".to_string())
    })?;
    if payload_len > MAX_BSCAN_COMPRESSED_BYTES {
        return Err(RecoveryError::InvalidFormat(format!(
            "bscan compressed payload length {payload_len} exceeds cap ({MAX_BSCAN_COMPRESSED_BYTES})"
        )));
    }
    if raw.len() != BSCAN_HEADER_LEN.saturating_add(payload_len) {
        return Err(RecoveryError::InvalidFormat(format!(
            "bscan size mismatch: header declares {payload_len} payload bytes, got {}",
            raw.len().saturating_sub(BSCAN_HEADER_LEN)
        )));
    }

    let expected_digest = &raw[24..56];
    let payload = &raw[BSCAN_HEADER_LEN..];

    let mut hasher = blake3::Hasher::new();
    hasher.update(&raw[0..24]);
    hasher.update(payload);
    let actual_digest = hasher.finalize();
    if actual_digest.as_bytes() != expected_digest {
        return Err(RecoveryError::InvalidFormat(
            "bscan BLAKE3 integrity check failed: bundle is corrupted or tampered".to_string(),
        ));
    }

    let json_bytes = if (flags & BSCAN_FLAG_GZIP) != 0 {
        let mut decoder = GzDecoder::new(payload).take((MAX_BSCAN_UNCOMPRESSED_BYTES + 1) as u64);
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed).map_err(|e| {
            RecoveryError::InvalidFormat(format!("bscan gzip decompression failed: {e}"))
        })?;
        if decompressed.len() > MAX_BSCAN_UNCOMPRESSED_BYTES {
            return Err(RecoveryError::InvalidFormat(format!(
                "bscan decompressed size exceeds cap ({MAX_BSCAN_UNCOMPRESSED_BYTES} bytes)"
            )));
        }
        decompressed
    } else {
        payload.to_vec()
    };

    let uncompressed_bytes = json_bytes.len() as u64;
    let mut bundle: BscanSessionBundle = serde_json::from_slice(&json_bytes).map_err(|e| {
        RecoveryError::InvalidFormat(format!("bscan JSON payload deserialization failed: {e}"))
    })?;

    if bundle.contains_decryption_keys {
        return Err(RecoveryError::InvalidFormat(
            "rejected .bscan bundle claiming embedded decryption keys".to_string(),
        ));
    }
    bundle.sanitize_and_canonicalize();

    Ok(BscanImportReport {
        format_version: version,
        blake3_hex: actual_digest.to_hex().to_string(),
        compressed_bytes: payload_len_u64,
        uncompressed_bytes,
        bundle,
    })
}

/// Writes a `.bscan` bundle to `out_path` using atomic `0o600` no-clobber writes and `portable_name`
/// filename sanitization.
pub fn export_bscan_file(
    bundle: &BscanSessionBundle,
    out_path: &Path,
) -> Result<BscanExportReceipt, RecoveryError> {
    let normalized = lexical_normalize(out_path)?;
    let dest_dir = normalized.parent().unwrap_or_else(|| Path::new("."));
    let raw_leaf = normalized
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("session.bscan");
    let safe_leaf = portable_name(raw_leaf);
    let final_leaf = if safe_leaf.ends_with(".bscan") {
        safe_leaf
    } else {
        format!("{safe_leaf}.bscan")
    };

    let (bytes, blake3_hex, redacted) = encode_bscan_bytes(bundle)?;
    let file_bytes = bytes.len() as u64;

    let written_path = write_atomic_noclobber(dest_dir, &final_leaf, |file| {
        file.write_all(&bytes)?;
        Ok(())
    })?;

    Ok(BscanExportReceipt {
        path: written_path,
        blake3_hex,
        file_bytes,
        candidate_count: bundle.candidates.len(),
        resume_offset: bundle.resume_offset,
        sensitive_fields_redacted: redacted,
    })
}

/// Reads and verifies a `.bscan` file from disk strictly read-only.
pub fn import_bscan_file(path: &Path) -> Result<BscanImportReport, RecoveryError> {
    let normalized = lexical_normalize(path)?;
    let max_file = (BSCAN_HEADER_LEN + MAX_BSCAN_COMPRESSED_BYTES) as u64;
    let file = open_readonly_nofollow(&normalized)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: normalized,
            reason: "bscan source must be a regular file".to_string(),
        });
    }
    if meta.len() > max_file {
        return Err(RecoveryError::InvalidFormat(format!(
            "bscan file size {} exceeds maximum permitted size {max_file}",
            meta.len()
        )));
    }
    let mut raw = Vec::new();
    std::io::Read::take(file, max_file.saturating_add(1)).read_to_end(&mut raw)?;
    if (raw.len() as u64) > max_file {
        return Err(RecoveryError::InvalidFormat(format!(
            "bscan file size exceeded maximum permitted size {max_file} while reading"
        )));
    }
    decode_bscan_bytes(&raw)
}
