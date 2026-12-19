//! Pure-Rust Ed25519 signing/verification and `minisign` signature verification primitives.
//!
//! Designed for reuse across release verification (`update_sig`), community rules repository
//! syncing (`rules repo sync`), and Ed25519-signed cleanup proposals / policy envelopes:
//! - [`Ed25519Keypair`] wraps the 32-byte private seed in [`Zeroizing<[u8; 32]>`](zeroize::Zeroizing)
//!   and redacts secret material in [`fmt::Debug`].
//! - [`Ed25519PublicKey::verify`] and [`verify_bytes`] use `ed25519_dalek::VerifyingKey::verify_strict`
//!   to reject malleable or small-subgroup signatures.
//! - [`MinisignPublicKey`] and [`verify_minisign_signature`] verify both legacy (`Ed`) and
//!   BLAKE2b-512 prehashed (`ED`) `.minisig` signatures together with their `trusted comment`
//!   global signature.

use std::fmt;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use thiserror::Error;
use zeroize::Zeroizing;

/// Byte length of an Ed25519 private seed.
pub const ED25519_SEED_LEN: usize = 32;
/// Byte length of a compressed Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Byte length of a minisign key identifier.
pub const MINISIGN_KEY_ID_LEN: usize = 8;

const MINISIGN_ALG_LEGACY: [u8; 2] = *b"Ed";
const MINISIGN_ALG_PREHASHED: [u8; 2] = *b"ED";
const MINISIGN_PUBKEY_BYTES_LEN: usize = 2 + MINISIGN_KEY_ID_LEN + ED25519_PUBLIC_KEY_LEN;
const MINISIGN_SIG_BYTES_LEN: usize = 2 + MINISIGN_KEY_ID_LEN + ED25519_SIGNATURE_LEN;
const UNTRUSTED_COMMENT_PREFIX: &str = "untrusted comment:";
const TRUSTED_COMMENT_PREFIX: &str = "trusted comment: ";

/// Errors returned by Ed25519 and minisign operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoSignError {
    #[error("invalid key length: expected {expected} bytes, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid signature length: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength { expected: usize, actual: usize },

    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),

    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(String),

    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),

    #[error("invalid Ed25519 signature: {0}")]
    InvalidSignatureFormat(String),

    #[error("Ed25519 signature verification failed")]
    SignatureVerificationFailed,

    #[error("invalid minisign format: {0}")]
    MinisignFormat(String),

    #[error("minisign key ID mismatch: expected {expected}, got {actual}")]
    MinisignKeyIdMismatch { expected: String, actual: String },

    #[error("unsupported minisign signature algorithm `{0}`")]
    MinisignUnsupportedAlgorithm(String),

    #[error("invalid minisign trusted comment: {0}")]
    MinisignTrustedCommentInvalid(String),

    #[error("OS CSPRNG failure: {0}")]
    RngFailure(String),
}

/// 32-byte Ed25519 public verifying key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey([u8; ED25519_PUBLIC_KEY_LEN]);

impl Ed25519PublicKey {
    /// Constructs and validates an [`Ed25519PublicKey`] from raw 32-byte compressed point bytes.
    pub fn from_bytes(bytes: &[u8; ED25519_PUBLIC_KEY_LEN]) -> Result<Self, CryptoSignError> {
        VerifyingKey::from_bytes(bytes)
            .map_err(|err| CryptoSignError::InvalidPublicKey(err.to_string()))?;
        Ok(Self(*bytes))
    }

    /// Constructs and validates an [`Ed25519PublicKey`] from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoSignError> {
        let arr: &[u8; ED25519_PUBLIC_KEY_LEN] =
            bytes
                .try_into()
                .map_err(|_| CryptoSignError::InvalidKeyLength {
                    expected: ED25519_PUBLIC_KEY_LEN,
                    actual: bytes.len(),
                })?;
        Self::from_bytes(arr)
    }

    /// Parses a hex-encoded 32-byte Ed25519 public key.
    pub fn from_hex(hex_str: &str) -> Result<Self, CryptoSignError> {
        let bytes = decode_hex(hex_str)?;
        Self::from_slice(&bytes)
    }

    /// Parses a base64-encoded 32-byte Ed25519 public key.
    pub fn from_base64(b64_str: &str) -> Result<Self, CryptoSignError> {
        let bytes = decode_base64(b64_str)?;
        Self::from_slice(&bytes)
    }

    /// Returns the raw 32-byte public key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ED25519_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Returns the raw 32-byte public key array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ED25519_PUBLIC_KEY_LEN] {
        self.0
    }

    /// Encodes the public key as lowercase hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Encodes the public key as standard base64.
    #[must_use]
    pub fn to_base64(&self) -> String {
        encode_base64(&self.0)
    }

    /// Strictly verifies an Ed25519 signature over `message`.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), CryptoSignError> {
        let verifying_key = VerifyingKey::from_bytes(&self.0)
            .map_err(|err| CryptoSignError::InvalidPublicKey(err.to_string()))?;
        let dalek_sig = Signature::from_bytes(&signature.0);
        verifying_key
            .verify_strict(message, &dalek_sig)
            .map_err(|_| CryptoSignError::SignatureVerificationFailed)
    }
}

impl fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519PublicKey({})", self.to_hex())
    }
}

impl fmt::Display for Ed25519PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 64-byte Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519Signature([u8; ED25519_SIGNATURE_LEN]);

impl Ed25519Signature {
    /// Constructs an [`Ed25519Signature`] from raw 64-byte signature material.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; ED25519_SIGNATURE_LEN]) -> Self {
        Self(*bytes)
    }

    /// Constructs an [`Ed25519Signature`] from a 64-byte slice.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoSignError> {
        let arr: &[u8; ED25519_SIGNATURE_LEN] =
            bytes
                .try_into()
                .map_err(|_| CryptoSignError::InvalidSignatureLength {
                    expected: ED25519_SIGNATURE_LEN,
                    actual: bytes.len(),
                })?;
        Ok(Self(*arr))
    }

    /// Parses a hex-encoded 64-byte Ed25519 signature.
    pub fn from_hex(hex_str: &str) -> Result<Self, CryptoSignError> {
        let bytes = decode_hex(hex_str)?;
        Self::from_slice(&bytes)
    }

    /// Parses a base64-encoded 64-byte Ed25519 signature.
    pub fn from_base64(b64_str: &str) -> Result<Self, CryptoSignError> {
        let bytes = decode_base64(b64_str)?;
        Self::from_slice(&bytes)
    }

    /// Returns the raw 64-byte signature slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ED25519_SIGNATURE_LEN] {
        &self.0
    }

    /// Returns the raw 64-byte signature array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; ED25519_SIGNATURE_LEN] {
        self.0
    }

    /// Encodes the signature as lowercase hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Encodes the signature as standard base64.
    #[must_use]
    pub fn to_base64(&self) -> String {
        encode_base64(&self.0)
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signature({})", self.to_hex())
    }
}

impl fmt::Display for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Ed25519 signing keypair whose 32-byte private seed is stored in [`Zeroizing`].
#[derive(Clone)]
pub struct Ed25519Keypair {
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    public_key: Ed25519PublicKey,
}

impl Ed25519Keypair {
    /// Generates a fresh Ed25519 keypair from the operating system CSPRNG.
    pub fn generate() -> Result<Self, CryptoSignError> {
        let seed = generate_os_seed()?;
        Ok(Self::from_zeroizing_seed(seed))
    }

    /// Constructs an [`Ed25519Keypair`] from a 32-byte private seed.
    #[must_use]
    pub fn from_seed_bytes(seed: [u8; ED25519_SEED_LEN]) -> Self {
        Self::from_zeroizing_seed(Zeroizing::new(seed))
    }

    /// Constructs an [`Ed25519Keypair`] from a 32-byte seed slice.
    pub fn from_seed_slice(seed: &[u8]) -> Result<Self, CryptoSignError> {
        let arr: &[u8; ED25519_SEED_LEN] =
            seed.try_into()
                .map_err(|_| CryptoSignError::InvalidKeyLength {
                    expected: ED25519_SEED_LEN,
                    actual: seed.len(),
                })?;
        Ok(Self::from_seed_bytes(*arr))
    }

    /// Parses a hex-encoded 32-byte private seed, zeroizing intermediate decoded bytes.
    pub fn from_seed_hex(hex_str: &str) -> Result<Self, CryptoSignError> {
        let bytes = decode_hex_zeroizing(hex_str)?;
        Self::from_seed_slice(&bytes)
    }

    /// Parses a base64-encoded 32-byte private seed, zeroizing intermediate decoded bytes.
    pub fn from_seed_base64(b64_str: &str) -> Result<Self, CryptoSignError> {
        let bytes = Zeroizing::new(decode_base64(b64_str)?);
        Self::from_seed_slice(&bytes)
    }

    fn from_zeroizing_seed(seed: Zeroizing<[u8; ED25519_SEED_LEN]>) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let public_key = Ed25519PublicKey(signing_key.verifying_key().to_bytes());
        Self { seed, public_key }
    }

    /// Returns the 32-byte private seed wrapped in [`Zeroizing`] (never exposed unguarded).
    #[must_use]
    pub fn seed_bytes(&self) -> &Zeroizing<[u8; ED25519_SEED_LEN]> {
        &self.seed
    }

    /// Returns the corresponding [`Ed25519PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public_key
    }

    /// Signs `message` deterministically using Ed25519 (RFC 8032).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let signing_key = SigningKey::from_bytes(&self.seed);
        let sig = signing_key.sign(message);
        Ed25519Signature(sig.to_bytes())
    }
}

impl fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Keypair")
            .field("public_key", &self.public_key)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

/// Generates a fresh [`Ed25519Keypair`] using the OS CSPRNG.
pub fn generate_keypair() -> Result<Ed25519Keypair, CryptoSignError> {
    Ed25519Keypair::generate()
}

/// Signs `message` using `keypair`.
#[must_use]
pub fn sign_bytes(keypair: &Ed25519Keypair, message: &[u8]) -> Ed25519Signature {
    keypair.sign(message)
}

/// Strictly verifies `signature` over `message` against `public_key`.
pub fn verify_bytes(
    public_key: &Ed25519PublicKey,
    message: &[u8],
    signature: &Ed25519Signature,
) -> Result<(), CryptoSignError> {
    public_key.verify(message, signature)
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string (accepts optional surrounding whitespace).
pub fn decode_hex(hex_str: &str) -> Result<Vec<u8>, CryptoSignError> {
    let trimmed = hex_str.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(CryptoSignError::InvalidHex(
            "hex string must be non-empty with even length".to_string(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodes a hexadecimal string into a [`Zeroizing<Vec<u8>>`] buffer.
pub fn decode_hex_zeroizing(hex_str: &str) -> Result<Zeroizing<Vec<u8>>, CryptoSignError> {
    decode_hex(hex_str).map(Zeroizing::new)
}

fn hex_nibble(byte: u8) -> Result<u8, CryptoSignError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(CryptoSignError::InvalidHex(format!(
            "invalid hex byte 0x{byte:02x}"
        ))),
    }
}

/// Encodes `bytes` as standard RFC 4648 base64 with `=` padding.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard RFC 4648 base64 (strictly validating padding and canonical trailing bits).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, CryptoSignError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(4) {
        return Err(CryptoSignError::InvalidBase64(
            "base64 input must be non-empty and 4-character aligned".to_string(),
        ));
    }

    let bytes = trimmed.as_bytes();
    let total_quads = bytes.len() / 4;
    let mut out = Vec::with_capacity(total_quads * 3);

    let (quads, _) = bytes.as_chunks::<4>();
    for (idx, quad) in quads.iter().enumerate() {
        let is_last = idx + 1 == total_quads;
        let a = b64_val(quad[0])?;
        let b = b64_val(quad[1])?;

        match (quad[2], quad[3]) {
            (b'=', b'=') => {
                if !is_last {
                    return Err(CryptoSignError::InvalidBase64(
                        "unexpected `==` padding before end".to_string(),
                    ));
                }
                if (b & 0x0f) != 0 {
                    return Err(CryptoSignError::InvalidBase64(
                        "non-canonical trailing base64 bits".to_string(),
                    ));
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_ch, b'=') => {
                if !is_last {
                    return Err(CryptoSignError::InvalidBase64(
                        "unexpected `=` padding before end".to_string(),
                    ));
                }
                let c = b64_val(c_ch)?;
                if (c & 0x03) != 0 {
                    return Err(CryptoSignError::InvalidBase64(
                        "non-canonical trailing base64 bits".to_string(),
                    ));
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (b'=', _) => {
                return Err(CryptoSignError::InvalidBase64(
                    "malformed base64 `=` padding".to_string(),
                ));
            }
            (c_ch, d_ch) => {
                let c = b64_val(c_ch)?;
                let d = b64_val(d_ch)?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }

    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, CryptoSignError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(CryptoSignError::InvalidBase64(format!(
            "invalid base64 byte 0x{byte:02x}"
        ))),
    }
}

/// Minisign signature mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinisignAlgorithm {
    /// Legacy pure Ed25519 signature (`"Ed"`).
    LegacyEd,
    /// Prehashed BLAKE2b-512 Ed25519 signature (`"ED"`).
    PrehashedBlake2b,
}

impl MinisignAlgorithm {
    /// Returns the 2-byte minisign algorithm tag (`b"Ed"` or `b"ED"`).
    #[must_use]
    pub fn tag_bytes(self) -> [u8; 2] {
        match self {
            Self::LegacyEd => MINISIGN_ALG_LEGACY,
            Self::PrehashedBlake2b => MINISIGN_ALG_PREHASHED,
        }
    }
}

/// Parsed `minisign` public key (`RW...` single-line or 2-line `.pub` format).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinisignPublicKey {
    key_id: [u8; MINISIGN_KEY_ID_LEN],
    public_key: Ed25519PublicKey,
}

impl MinisignPublicKey {
    /// Constructs a [`MinisignPublicKey`] from an 8-byte key ID and an [`Ed25519PublicKey`].
    #[must_use]
    pub fn from_parts(key_id: [u8; MINISIGN_KEY_ID_LEN], public_key: Ed25519PublicKey) -> Self {
        Self { key_id, public_key }
    }

    /// Parses a `minisign` public key from either a bare `RW...` line or a 2-line `.pub` file.
    pub fn parse(input: &str) -> Result<Self, CryptoSignError> {
        let trimmed = input.trim_end_matches(['\r', '\n']);
        let lines: Vec<&str> = trimmed.lines().collect();
        let b64_line = match lines.as_slice() {
            [single] => single.trim(),
            [comment, key_line] => {
                if !comment.starts_with(UNTRUSTED_COMMENT_PREFIX) {
                    return Err(CryptoSignError::MinisignFormat(
                        "2-line minisign public key must begin with `untrusted comment:`"
                            .to_string(),
                    ));
                }
                key_line.trim()
            }
            _ => {
                return Err(CryptoSignError::MinisignFormat(
                    "minisign public key must be 1 base64 line or 2-line `.pub` content"
                        .to_string(),
                ));
            }
        };

        let raw = decode_base64(b64_line)?;
        if raw.len() != MINISIGN_PUBKEY_BYTES_LEN {
            return Err(CryptoSignError::MinisignFormat(format!(
                "expected {MINISIGN_PUBKEY_BYTES_LEN} decoded public key bytes, got {}",
                raw.len()
            )));
        }
        if raw[0..2] != MINISIGN_ALG_LEGACY {
            return Err(CryptoSignError::MinisignUnsupportedAlgorithm(
                String::from_utf8_lossy(&raw[0..2]).into_owned(),
            ));
        }

        let mut key_id = [0u8; MINISIGN_KEY_ID_LEN];
        key_id.copy_from_slice(&raw[2..10]);
        let public_key = Ed25519PublicKey::from_slice(&raw[10..42])?;
        Ok(Self { key_id, public_key })
    }

    /// Returns the raw 8-byte minisign key ID.
    #[must_use]
    pub fn key_id(&self) -> [u8; MINISIGN_KEY_ID_LEN] {
        self.key_id
    }

    /// Returns the minisign key ID encoded as lowercase hex.
    #[must_use]
    pub fn key_id_hex(&self) -> String {
        encode_hex(&self.key_id)
    }

    /// Returns the underlying [`Ed25519PublicKey`].
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.public_key
    }

    /// Formats the key in single-line `RW...` minisign base64 representation.
    #[must_use]
    pub fn to_minisign_string(&self) -> String {
        let mut buf = [0u8; MINISIGN_PUBKEY_BYTES_LEN];
        buf[0..2].copy_from_slice(&MINISIGN_ALG_LEGACY);
        buf[2..10].copy_from_slice(&self.key_id);
        buf[10..42].copy_from_slice(self.public_key.as_bytes());
        encode_base64(&buf)
    }

    /// Verifies a `.minisig` signature document against `message`.
    pub fn verify_minisig(
        &self,
        message: &[u8],
        minisig_text: &str,
    ) -> Result<MinisignVerified, CryptoSignError> {
        verify_minisign_signature(self, message, minisig_text)
    }
}

/// Parsed 4-line `.minisig` signature document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinisignSignature {
    pub untrusted_comment: String,
    pub algorithm: MinisignAlgorithm,
    pub key_id: [u8; MINISIGN_KEY_ID_LEN],
    pub signature: Ed25519Signature,
    pub trusted_comment: String,
    pub global_signature: Ed25519Signature,
}

impl MinisignSignature {
    /// Parses a 4-line `.minisig` signature file.
    pub fn parse(minisig_text: &str) -> Result<Self, CryptoSignError> {
        let trimmed = minisig_text.trim_end_matches(['\r', '\n']);
        let lines: Vec<&str> = trimmed.lines().collect();
        if lines.len() != 4 {
            return Err(CryptoSignError::MinisignFormat(format!(
                "expected 4 lines in `.minisig`, got {}",
                lines.len()
            )));
        }

        let Some(untrusted_rest) = lines[0].strip_prefix(UNTRUSTED_COMMENT_PREFIX) else {
            return Err(CryptoSignError::MinisignFormat(
                "line 1 must begin with `untrusted comment:`".to_string(),
            ));
        };
        let untrusted_comment = untrusted_rest.trim_start().to_string();

        let sig_raw = decode_base64(lines[1].trim())?;
        if sig_raw.len() != MINISIGN_SIG_BYTES_LEN {
            return Err(CryptoSignError::MinisignFormat(format!(
                "expected {MINISIGN_SIG_BYTES_LEN} decoded signature bytes, got {}",
                sig_raw.len()
            )));
        }

        let algorithm = match [sig_raw[0], sig_raw[1]] {
            MINISIGN_ALG_LEGACY => MinisignAlgorithm::LegacyEd,
            MINISIGN_ALG_PREHASHED => MinisignAlgorithm::PrehashedBlake2b,
            other => {
                return Err(CryptoSignError::MinisignUnsupportedAlgorithm(
                    String::from_utf8_lossy(&other).into_owned(),
                ));
            }
        };

        let mut key_id = [0u8; MINISIGN_KEY_ID_LEN];
        key_id.copy_from_slice(&sig_raw[2..10]);
        let signature = Ed25519Signature::from_slice(&sig_raw[10..74])?;

        let Some(trusted_rest) = lines[2].strip_prefix(TRUSTED_COMMENT_PREFIX) else {
            return Err(CryptoSignError::MinisignTrustedCommentInvalid(
                "line 3 must begin with `trusted comment: `".to_string(),
            ));
        };
        if trusted_rest.contains('\0') {
            return Err(CryptoSignError::MinisignTrustedCommentInvalid(
                "trusted comment must not contain NUL bytes".to_string(),
            ));
        }
        let trusted_comment = trusted_rest.to_string();

        let global_raw = decode_base64(lines[3].trim())?;
        let global_signature = Ed25519Signature::from_slice(&global_raw)?;

        Ok(Self {
            untrusted_comment,
            algorithm,
            key_id,
            signature,
            trusted_comment,
            global_signature,
        })
    }

    /// Formats this signature back into canonical 4-line `.minisig` text.
    #[must_use]
    pub fn format_minisig(&self) -> String {
        let mut sig_buf = [0u8; MINISIGN_SIG_BYTES_LEN];
        sig_buf[0..2].copy_from_slice(&self.algorithm.tag_bytes());
        sig_buf[2..10].copy_from_slice(&self.key_id);
        sig_buf[10..74].copy_from_slice(self.signature.as_bytes());
        format!(
            "untrusted comment: {}\n{}\ntrusted comment: {}\n{}\n",
            self.untrusted_comment,
            encode_base64(&sig_buf),
            self.trusted_comment,
            self.global_signature.to_base64()
        )
    }
}

/// Verified metadata returned by [`verify_minisign_signature`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinisignVerified {
    pub algorithm: MinisignAlgorithm,
    pub key_id: [u8; MINISIGN_KEY_ID_LEN],
    pub trusted_comment: String,
    pub untrusted_comment: String,
}

/// Verifies a `.minisig` signature document (both primary payload signature and `trusted comment`
/// global signature) against `pubkey` and `message`.
pub fn verify_minisign_signature(
    pubkey: &MinisignPublicKey,
    message: &[u8],
    minisig_text: &str,
) -> Result<MinisignVerified, CryptoSignError> {
    let parsed = MinisignSignature::parse(minisig_text)?;
    if parsed.key_id != pubkey.key_id {
        return Err(CryptoSignError::MinisignKeyIdMismatch {
            expected: pubkey.key_id_hex(),
            actual: encode_hex(&parsed.key_id),
        });
    }

    match parsed.algorithm {
        MinisignAlgorithm::LegacyEd => {
            pubkey.public_key.verify(message, &parsed.signature)?;
        }
        MinisignAlgorithm::PrehashedBlake2b => {
            let digest = blake2b512(message);
            pubkey.public_key.verify(&digest, &parsed.signature)?;
        }
    }

    let mut global_msg = Vec::with_capacity(ED25519_SIGNATURE_LEN + parsed.trusted_comment.len());
    global_msg.extend_from_slice(parsed.signature.as_bytes());
    global_msg.extend_from_slice(parsed.trusted_comment.as_bytes());
    pubkey
        .public_key
        .verify(&global_msg, &parsed.global_signature)?;

    Ok(MinisignVerified {
        algorithm: parsed.algorithm,
        key_id: parsed.key_id,
        trusted_comment: parsed.trusted_comment,
        untrusted_comment: parsed.untrusted_comment,
    })
}

/// Computes an unkeyed 64-byte RFC 7693 BLAKE2b-512 digest of `data`.
#[must_use]
pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Blake2b512::new();
    hasher.update(data);
    hasher.finalize()
}

const BLAKE2B_BLOCK_LEN: usize = 128;

const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

struct Blake2b512 {
    h: [u64; 8],
    t: u128,
    buf: [u8; BLAKE2B_BLOCK_LEN],
    buf_len: usize,
}

impl Blake2b512 {
    fn new() -> Self {
        let mut h = BLAKE2B_IV;
        // Parameter block: digest_len = 64, key_len = 0, fanout = 1, depth = 1 -> 0x0101_0040.
        h[0] ^= 0x0101_0040;
        Self {
            h,
            t: 0,
            buf: [0u8; BLAKE2B_BLOCK_LEN],
            buf_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buf_len > 0 {
            let take = (BLAKE2B_BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];

            if !data.is_empty() && self.buf_len == BLAKE2B_BLOCK_LEN {
                self.t = self.t.wrapping_add(BLAKE2B_BLOCK_LEN as u128);
                let block = self.buf;
                self.compress(&block, false);
                self.buf_len = 0;
            }
        }

        while data.len() > BLAKE2B_BLOCK_LEN {
            self.t = self.t.wrapping_add(BLAKE2B_BLOCK_LEN as u128);
            let mut block = [0u8; BLAKE2B_BLOCK_LEN];
            block.copy_from_slice(&data[..BLAKE2B_BLOCK_LEN]);
            self.compress(&block, false);
            data = &data[BLAKE2B_BLOCK_LEN..];
        }

        if !data.is_empty() {
            self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
            self.buf_len += data.len();
        }
    }

    fn finalize(mut self) -> [u8; 64] {
        self.t = self.t.wrapping_add(self.buf_len as u128);
        self.buf[self.buf_len..].fill(0);
        let block = self.buf;
        self.compress(&block, true);

        let mut out = [0u8; 64];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; BLAKE2B_BLOCK_LEN], last: bool) {
        let mut m = [0u64; 16];
        let (words, _) = block.as_chunks::<8>();
        for (i, chunk) in words.iter().enumerate() {
            m[i] = u64::from_le_bytes(*chunk);
        }

        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= self.t as u64;
        v[13] ^= (self.t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }

        for s in &BLAKE2B_SIGMA {
            blake2b_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            blake2b_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            blake2b_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            blake2b_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            blake2b_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            blake2b_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            blake2b_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            blake2b_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

#[inline]
fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn generate_os_seed() -> Result<Zeroizing<[u8; ED25519_SEED_LEN]>, CryptoSignError> {
    let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    #[cfg(unix)]
    {
        let mut urandom = File::open("/dev/urandom")
            .map_err(|err| CryptoSignError::RngFailure(format!("open /dev/urandom: {err}")))?;
        urandom
            .read_exact(&mut *seed)
            .map_err(|err| CryptoSignError::RngFailure(format!("read /dev/urandom: {err}")))?;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let buf_len = u32::try_from(seed.len()).unwrap_or(32);
        // SAFETY: `seed` points to a valid writable 32-byte buffer, and passing a null algorithm
        // handle with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` reads from the OS system CSPRNG.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                seed.as_mut_ptr(),
                buf_len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(CryptoSignError::RngFailure(format!(
                "BCryptGenRandom failed with NTSTATUS 0x{status:08x}"
            )));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        return Err(CryptoSignError::RngFailure(
            "OS CSPRNG is unsupported on this platform".to_string(),
        ));
    }
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_minisig_for_test(
        keypair: &Ed25519Keypair,
        key_id: [u8; MINISIGN_KEY_ID_LEN],
        message: &[u8],
        algorithm: MinisignAlgorithm,
        untrusted_comment: &str,
        trusted_comment: &str,
    ) -> MinisignSignature {
        let signature = match algorithm {
            MinisignAlgorithm::LegacyEd => keypair.sign(message),
            MinisignAlgorithm::PrehashedBlake2b => {
                let digest = blake2b512(message);
                keypair.sign(&digest)
            }
        };
        let mut global_msg = Vec::with_capacity(ED25519_SIGNATURE_LEN + trusted_comment.len());
        global_msg.extend_from_slice(signature.as_bytes());
        global_msg.extend_from_slice(trusted_comment.as_bytes());
        let global_signature = keypair.sign(&global_msg);

        MinisignSignature {
            untrusted_comment: untrusted_comment.to_string(),
            algorithm,
            key_id,
            signature,
            trusted_comment: trusted_comment.to_string(),
            global_signature,
        }
    }

    #[test]
    fn rfc8032_deterministic_test_vectors() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let seed1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let pub1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig1 = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

        let kp1 = Ed25519Keypair::from_seed_hex(seed1).expect("seed1");
        assert_eq!(kp1.public_key().to_hex(), pub1);
        let computed1 = sign_bytes(&kp1, b"");
        assert_eq!(computed1.to_hex(), sig1);
        assert!(verify_bytes(&kp1.public_key(), b"", &computed1).is_ok());

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let seed2 = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
        let pub2 = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
        let sig2 = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

        let kp2 = Ed25519Keypair::from_seed_hex(seed2).expect("seed2");
        assert_eq!(kp2.public_key().to_hex(), pub2);
        let computed2 = sign_bytes(&kp2, &[0x72]);
        assert_eq!(computed2.to_hex(), sig2);
        assert!(verify_bytes(&kp2.public_key(), &[0x72], &computed2).is_ok());

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let seed3 = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7";
        let pub3 = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
        let sig3 = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

        let kp3 = Ed25519Keypair::from_seed_hex(seed3).expect("seed3");
        assert_eq!(kp3.public_key().to_hex(), pub3);
        let computed3 = sign_bytes(&kp3, &[0xaf, 0x82]);
        assert_eq!(computed3.to_hex(), sig3);
        assert!(verify_bytes(&kp3.public_key(), &[0xaf, 0x82], &computed3).is_ok());

        // Tampered message & wrong key must fail closed.
        assert_eq!(
            verify_bytes(&kp3.public_key(), &[0xaf, 0x83], &computed3),
            Err(CryptoSignError::SignatureVerificationFailed)
        );
        assert_eq!(
            verify_bytes(&kp1.public_key(), &[0xaf, 0x82], &computed3),
            Err(CryptoSignError::SignatureVerificationFailed)
        );
    }

    #[test]
    fn keypair_generation_debug_redaction_and_encoding_roundtrips() {
        let kp = generate_keypair().expect("OS CSPRNG keypair");
        let debug_str = format!("{kp:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains(&encode_hex(kp.seed_bytes().as_slice())));

        let msg = b"broomie-policy-envelope-v1";
        let sig = sign_bytes(&kp, msg);
        assert!(verify_bytes(&kp.public_key(), msg, &sig).is_ok());

        // Hex & Base64 roundtrips
        let pub_b64 = kp.public_key().to_base64();
        let sig_b64 = sig.to_base64();
        let pub_rt = Ed25519PublicKey::from_base64(&pub_b64).expect("pub base64");
        let sig_rt = Ed25519Signature::from_base64(&sig_b64).expect("sig base64");
        assert_eq!(pub_rt, kp.public_key());
        assert_eq!(sig_rt, sig);
        assert!(verify_bytes(&pub_rt, msg, &sig_rt).is_ok());

        let seed_b64 = encode_base64(kp.seed_bytes().as_slice());
        let kp_rt = Ed25519Keypair::from_seed_base64(&seed_b64).expect("seed base64");
        assert_eq!(kp_rt.public_key(), kp.public_key());

        // Base64 strict validation rejects non-canonical padding or invalid chars.
        assert!(decode_base64("SGVsbG8").is_err());
        assert!(decode_base64("SGVs=G8=").is_err());
        assert!(decode_base64("AQIDBA==").is_ok());
        assert!(decode_base64("AQIDBB==").is_err());
    }

    #[test]
    fn blake2b512_matches_rfc7693_and_multiblock_vectors() {
        // RFC 7693 Appendix A ("abc")
        assert_eq!(
            encode_hex(&blake2b512(b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        // Empty input
        assert_eq!(
            encode_hex(&blake2b512(b"")),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        // Exact 128-byte block & 129-byte multi-block streaming equivalence
        let data_128 = vec![0x42u8; 128];
        let mut h = Blake2b512::new();
        h.update(&data_128[..64]);
        h.update(&data_128[64..]);
        assert_eq!(h.finalize(), blake2b512(&data_128));

        let data_257 = vec![0xab; 257];
        let mut h2 = Blake2b512::new();
        h2.update(&data_257[..128]);
        h2.update(&data_257[128..256]);
        h2.update(&data_257[256..]);
        assert_eq!(h2.finalize(), blake2b512(&data_257));
    }

    #[test]
    fn minisign_pubkey_parses_official_rw_format_and_rejects_bad_inputs() {
        // Official minisign RW... example public key format (42 bytes: "Ed" + 8-byte key_id + 32-byte pk)
        let single_line = concat!(
            "RWQf6LRCGA9i53mlYecO4I",
            "zT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
        );
        let two_line =
            format!("untrusted comment: minisign public key E74F4994013C40A8\n{single_line}\n");

        let pk1 = MinisignPublicKey::parse(single_line).expect("single-line RW pubkey");
        let pk2 = MinisignPublicKey::parse(&two_line).expect("two-line .pub");
        assert_eq!(pk1, pk2);
        assert_eq!(pk1.to_minisign_string(), single_line);
        assert!(pk1.to_minisign_string().starts_with("RW"));

        // Reject wrong prefix / wrong length / bad algorithm
        assert!(MinisignPublicKey::parse(&format!("bad comment\n{single_line}")).is_err());
        assert!(MinisignPublicKey::parse("AAAA").is_err());
        let bad_alg = encode_base64(&[b'X', b'X', 1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(MinisignPublicKey::parse(&bad_alg).is_err());
    }

    #[test]
    fn minisign_verifies_legacy_and_prehashed_and_rejects_tampering() {
        let kp = Ed25519Keypair::from_seed_hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .expect("deterministic seed");
        let key_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());
        let pubkey_str = pubkey.to_minisign_string();
        assert!(pubkey_str.starts_with("RW"));
        let parsed_pubkey = MinisignPublicKey::parse(&pubkey_str).expect("roundtrip RW pubkey");

        let payload = b"broomie v1.1.1 release tarball bytes";

        // 1. Prehashed (`ED`) minisign signature
        let prehashed_sig = sign_minisig_for_test(
            &kp,
            key_id,
            payload,
            MinisignAlgorithm::PrehashedBlake2b,
            "signature from broomie release CI",
            "timestamp:1760000000\tfile:broomie-linux-x86_64.tar.xz",
        );
        let prehashed_text = prehashed_sig.format_minisig();
        let verified_ed = parsed_pubkey
            .verify_minisig(payload, &prehashed_text)
            .expect("valid ED minisig");
        assert_eq!(verified_ed.algorithm, MinisignAlgorithm::PrehashedBlake2b);
        assert_eq!(
            verified_ed.trusted_comment,
            "timestamp:1760000000\tfile:broomie-linux-x86_64.tar.xz"
        );

        // 2. Legacy (`Ed`) minisign signature
        let legacy_sig = sign_minisig_for_test(
            &kp,
            key_id,
            payload,
            MinisignAlgorithm::LegacyEd,
            "legacy signature",
            "timestamp:1760000001\tfile:rules.toml",
        );
        let legacy_text = legacy_sig.format_minisig();
        let verified_legacy = parsed_pubkey
            .verify_minisig(payload, &legacy_text)
            .expect("valid Ed minisig");
        assert_eq!(verified_legacy.algorithm, MinisignAlgorithm::LegacyEd);

        // 3. Reject tampered payload
        assert_eq!(
            parsed_pubkey.verify_minisig(b"broomie v1.1.1 release tarball byteZ", &prehashed_text),
            Err(CryptoSignError::SignatureVerificationFailed)
        );
        assert_eq!(
            parsed_pubkey.verify_minisig(b"tampered", &legacy_text),
            Err(CryptoSignError::SignatureVerificationFailed)
        );

        // 4. Reject tampered trusted comment
        let tampered_comment = prehashed_text.replace(
            "file:broomie-linux-x86_64.tar.xz",
            "file:evil-binary.tar.xz",
        );
        assert_ne!(tampered_comment, prehashed_text);
        assert_eq!(
            parsed_pubkey.verify_minisig(payload, &tampered_comment),
            Err(CryptoSignError::SignatureVerificationFailed)
        );

        // 5. Reject tampered signature byte
        let mut bad_sig = prehashed_sig.clone();
        let mut raw_sig = bad_sig.signature.to_bytes();
        raw_sig[0] ^= 0xff;
        bad_sig.signature = Ed25519Signature::from_bytes(&raw_sig);
        assert_eq!(
            parsed_pubkey.verify_minisig(payload, &bad_sig.format_minisig()),
            Err(CryptoSignError::SignatureVerificationFailed)
        );

        // 6. Reject wrong key (different key ID)
        let other_kp = Ed25519Keypair::from_seed_hex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        )
        .expect("other seed");
        let wrong_id_pubkey = MinisignPublicKey::from_parts([0xff; 8], other_kp.public_key());
        assert!(matches!(
            wrong_id_pubkey.verify_minisig(payload, &prehashed_text),
            Err(CryptoSignError::MinisignKeyIdMismatch { .. })
        ));

        // 7. Reject wrong key even if key_id collides
        let colliding_id_pubkey = MinisignPublicKey::from_parts(key_id, other_kp.public_key());
        assert_eq!(
            colliding_id_pubkey.verify_minisig(payload, &prehashed_text),
            Err(CryptoSignError::SignatureVerificationFailed)
        );

        // 8. Reject malformed `.minisig` structure (missing trusted comment prefix / wrong line count / unknown alg)
        assert!(matches!(
            MinisignSignature::parse("untrusted comment: x\nAAAA\ntrusted comment: y\n"),
            Err(CryptoSignError::MinisignFormat(_))
        ));
        let missing_trusted_prefix =
            prehashed_text.replacen("\ntrusted comment: ", "\ncomment: ", 1);
        assert!(matches!(
            parsed_pubkey.verify_minisig(payload, &missing_trusted_prefix),
            Err(CryptoSignError::MinisignTrustedCommentInvalid(_))
        ));
    }
}
