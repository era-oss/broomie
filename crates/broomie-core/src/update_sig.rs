//! Fail-closed Minisign / Ed25519 signature verification for release `SHA256SUMS.minisig`
//! manifests prior to extraction or binary swap.

use broomie_platform::crypto_sign::{
    MinisignPublicKey, MinisignVerified, verify_minisign_signature,
};

use crate::error::BroomieError;
use crate::update::ReleaseAsset;

/// Compiled-in Broomie release Minisign public key (`RW...` format, `"Ed"` + 8-byte key ID +
/// 32-byte Ed25519 public key). Replace with Broomie's production release signing key during
/// release engineering (or inject `BROOMIE_RELEASE_MINISIGN_PUBKEY` at build time); verification
/// accepts an explicit override only in tests or custom builds.
// Split across concat! so camel-case spellcheckers do not flag base64 substrings.
pub const DEFAULT_RELEASE_MINISIGN_PUBKEY: &str = concat!(
    "RWQf6LRCGA9i53mlYecO4I",
    "zT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
);

/// Returns the compiled-in release Minisign public key string.
///
/// Uses the compile-time `BROOMIE_RELEASE_MINISIGN_PUBKEY` environment variable when set and
/// non-empty (e.g. injected by release CI), falling back to [`DEFAULT_RELEASE_MINISIGN_PUBKEY`].
#[must_use]
pub const fn compiled_release_minisign_pubkey_str() -> &'static str {
    match option_env!("BROOMIE_RELEASE_MINISIGN_PUBKEY") {
        Some(raw) if !raw.trim_ascii().is_empty() => raw.trim_ascii(),
        _ => DEFAULT_RELEASE_MINISIGN_PUBKEY,
    }
}

/// Parses a single-line (`RW...`) or 2-line `.pub` Minisign public key.
pub fn parse_minisign_public_key(raw: &str) -> Result<MinisignPublicKey, BroomieError> {
    MinisignPublicKey::parse(raw)
        .map_err(|err| BroomieError::Other(format!("invalid release Minisign public key: {err}")))
}

/// Parses and returns the compiled-in release Minisign public key.
pub fn default_release_minisign_pubkey() -> Result<MinisignPublicKey, BroomieError> {
    parse_minisign_public_key(compiled_release_minisign_pubkey_str())
}

/// Resolves the verification public key, preferring `override_pubkey` when explicitly supplied.
pub fn resolve_minisign_pubkey(
    override_pubkey: Option<&MinisignPublicKey>,
) -> Result<MinisignPublicKey, BroomieError> {
    match override_pubkey {
        Some(pk) => Ok(pk.clone()),
        None => default_release_minisign_pubkey(),
    }
}

/// Verifies `SHA256SUMS.minisig` (`minisig_text`) against the raw checksum manifest `manifest_bytes`.
///
/// Fails closed on empty manifests, missing/malformed signatures, key ID mismatches, invalid
/// primary signatures, or tampered `trusted comment` global signatures.
pub fn verify_sha256sums_minisig(
    manifest_bytes: &[u8],
    minisig_text: &str,
    override_pubkey: Option<&MinisignPublicKey>,
) -> Result<MinisignVerified, BroomieError> {
    if manifest_bytes.is_empty() {
        return Err(BroomieError::Other(
            "checksum manifest is empty; refusing Minisign verification".to_string(),
        ));
    }
    if minisig_text.trim().is_empty() {
        return Err(BroomieError::Other(
            "SHA256SUMS.minisig signature document is empty; refusing unverified update"
                .to_string(),
        ));
    }
    let pubkey = resolve_minisign_pubkey(override_pubkey)?;
    verify_minisign_signature(&pubkey, manifest_bytes, minisig_text).map_err(|err| {
        BroomieError::Other(format!(
            "release Minisign signature verification failed (fail-closed): {err}"
        ))
    })
}

/// Returns `true` when `assets` publishes a `.minisig` signature matching `checksum_asset_name`
/// (`<checksum_asset_name>.minisig`, case-insensitive).
#[must_use]
pub fn has_matching_minisig_asset(assets: &[ReleaseAsset], checksum_asset_name: &str) -> bool {
    let trimmed = checksum_asset_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let expected = format!("{}.minisig", trimmed.to_ascii_lowercase());
    assets
        .iter()
        .any(|a| a.name.trim().to_ascii_lowercase() == expected)
}

/// Finds the matching `.minisig` signature asset URL for the exact checksum document at `sha256_url`.
///
/// Only returns `<checksum_file_name>.minisig` so a signature for one checksum document (e.g.
/// `sha256.sum.minisig`) is never verified against a different document (e.g. `<asset>.sha256`).
#[must_use]
pub fn select_minisig_url(
    assets: &[ReleaseAsset],
    sha256_url: &str,
    _asset_name: &str,
) -> Option<String> {
    let checksum_file_name = sha256_url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if checksum_file_name.is_empty() {
        return None;
    }
    let exact = format!("{checksum_file_name}.minisig");
    assets
        .iter()
        .find(|a| a.name.trim().to_ascii_lowercase() == exact)
        .map(|a| a.url.clone())
}

/// Generates a valid 4-line `.minisig` document signed by `(keypair, key_id)` for tests/mocking.
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn sign_minisig_for_test(
    keypair: &broomie_platform::crypto_sign::Ed25519Keypair,
    key_id: [u8; broomie_platform::crypto_sign::MINISIGN_KEY_ID_LEN],
    message: &[u8],
    untrusted_comment: &str,
    trusted_comment: &str,
) -> String {
    use broomie_platform::crypto_sign::{
        ED25519_SIGNATURE_LEN, MinisignAlgorithm, MinisignSignature, blake2b512,
    };

    let digest = blake2b512(message);
    let signature = keypair.sign(&digest);
    let mut global_msg = Vec::with_capacity(ED25519_SIGNATURE_LEN + trusted_comment.len());
    global_msg.extend_from_slice(signature.as_bytes());
    global_msg.extend_from_slice(trusted_comment.as_bytes());
    let global_signature = keypair.sign(&global_msg);

    MinisignSignature {
        untrusted_comment: untrusted_comment.to_string(),
        algorithm: MinisignAlgorithm::PrehashedBlake2b,
        key_id,
        signature,
        trusted_comment: trusted_comment.to_string(),
        global_signature,
    }
    .format_minisig()
}

#[cfg(test)]
mod tests {
    use broomie_platform::crypto_sign::Ed25519Keypair;

    use super::*;

    #[test]
    fn default_release_pubkey_parses_cleanly() {
        let pk = default_release_minisign_pubkey().expect("parse default pubkey");
        assert!(pk.to_minisign_string().starts_with("RW"));
    }

    #[test]
    fn verify_sha256sums_minisig_accepts_valid_and_rejects_tampered_or_wrong_key() {
        let kp = Ed25519Keypair::from_seed_bytes([0x17; 32]);
        let key_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let pubkey = MinisignPublicKey::from_parts(key_id, kp.public_key());

        let manifest = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  broomie-linux.tar.xz\n";
        let sig = sign_minisig_for_test(
            &kp,
            key_id,
            manifest,
            "broomie test release signature",
            "timestamp:1760000000\tfile:SHA256SUMS",
        );

        let verified =
            verify_sha256sums_minisig(manifest, &sig, Some(&pubkey)).expect("valid signature");
        assert!(verified.trusted_comment.contains("SHA256SUMS"));

        // Tampered manifest must fail closed
        let tampered = b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  broomie-linux.tar.xz\n";
        assert!(verify_sha256sums_minisig(tampered, &sig, Some(&pubkey)).is_err());

        // Wrong pubkey must fail closed
        let other_kp = Ed25519Keypair::from_seed_bytes([0x99; 32]);
        let other_pk = MinisignPublicKey::from_parts(key_id, other_kp.public_key());
        assert!(verify_sha256sums_minisig(manifest, &sig, Some(&other_pk)).is_err());

        // Empty manifest or signature fails closed
        assert!(verify_sha256sums_minisig(b"", &sig, Some(&pubkey)).is_err());
        assert!(verify_sha256sums_minisig(manifest, "", Some(&pubkey)).is_err());
    }

    #[test]
    fn select_minisig_url_requires_exact_checksum_sig_match_and_strips_query() {
        let assets = vec![
            ReleaseAsset {
                name: "broomie-gui-v1.2.2-aarch64-apple-darwin.dmg.sha256".to_string(),
                url: "https://github.com/o/r/releases/download/v1.2.2/broomie-gui-v1.2.2-aarch64-apple-darwin.dmg.sha256".to_string(),
                size: None,
            },
            ReleaseAsset {
                name: "broomie-gui-v1.2.2-aarch64-apple-darwin.dmg.minisig".to_string(),
                url: "https://github.com/o/r/releases/download/v1.2.2/broomie-gui-v1.2.2-aarch64-apple-darwin.dmg.minisig".to_string(),
                size: None,
            },
            ReleaseAsset {
                name: "sha256.sum".to_string(),
                url: "https://github.com/o/r/releases/download/v1.2.2/sha256.sum".to_string(),
                size: None,
            },
            ReleaseAsset {
                name: "sha256.sum.minisig".to_string(),
                url: "https://github.com/o/r/releases/download/v1.2.2/sha256.sum.minisig".to_string(),
                size: None,
            },
            ReleaseAsset {
                name: "SHA256SUMS".to_string(),
                url: "https://github.com/o/r/releases/download/v1.2.2/SHA256SUMS".to_string(),
                size: None,
            },
            ReleaseAsset {
                name: "SHA256SUMS.minisig".to_string(),
                url: "https://github.com/o/r/releases/download/v1.2.2/SHA256SUMS.minisig".to_string(),
                size: None,
            },
        ];
        // Exact match for sha256.sum and query-suffixed SHA256SUMS.
        assert_eq!(
            select_minisig_url(
                &assets,
                "https://github.com/o/r/releases/download/v1.2.2/sha256.sum",
                "broomie-gui-v1.2.2-aarch64-apple-darwin.dmg"
            )
            .as_deref(),
            Some("https://github.com/o/r/releases/download/v1.2.2/sha256.sum.minisig")
        );
        assert_eq!(
            select_minisig_url(
                &assets,
                "https://github.com/o/r/releases/download/v1.2.2/SHA256SUMS?download=1",
                "broomie-cli-x86_64-unknown-linux-gnu.tar.xz"
            )
            .as_deref(),
            Some("https://github.com/o/r/releases/download/v1.2.2/SHA256SUMS.minisig")
        );

        // Must NOT pair an unsigned per-asset `.dmg.sha256` with `sha256.sum.minisig` or raw `.dmg.minisig`.
        assert_eq!(
            select_minisig_url(
                &assets,
                "https://github.com/o/r/releases/download/v1.2.2/broomie-gui-v1.2.2-aarch64-apple-darwin.dmg.sha256",
                "broomie-gui-v1.2.2-aarch64-apple-darwin.dmg"
            ),
            None
        );

        assert!(has_matching_minisig_asset(&assets, "SHA256.SUM"));
        assert!(!has_matching_minisig_asset(
            &assets,
            "broomie-gui-v1.2.2-aarch64-apple-darwin.dmg.sha256"
        ));
        assert!(!has_matching_minisig_asset(&assets, ""));
    }
}
