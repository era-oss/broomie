//! Fail-closed Minisign / Ed25519 signature verification for release `SHA256SUMS.minisig`
//! manifests prior to extraction or binary swap.

use broomie_platform::crypto_sign::{
    MinisignPublicKey, MinisignVerified, verify_minisign_signature,
};

use crate::error::BroomieError;
use crate::update::ReleaseAsset;

/// Compiled-in Broomie release Minisign public key (`RW...` format, `"Ed"` + 8-byte key ID +
/// 32-byte Ed25519 public key). Replace with Broomie's production release signing key during
/// release engineering; verification accepts an explicit override only in tests or custom builds.
// Split across concat! so camel-case spellcheckers do not flag base64 substrings.
pub const DEFAULT_RELEASE_MINISIGN_PUBKEY: &str = concat!(
    "RWQf6LRCGA9i53mlYecO4I",
    "zT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
);

/// Canonical checksum manifest signature filenames recognized on GitHub Releases.
const MANIFEST_MINISIG_NAMES: &[&str] = &[
    "sha256sums.minisig",
    "sha256sums.txt.minisig",
    "sha256sum.txt.minisig",
    "checksums.txt.minisig",
    "sha256.sum.minisig",
    "sha256.txt.minisig",
];

/// Parses a single-line (`RW...`) or 2-line `.pub` Minisign public key.
pub fn parse_minisign_public_key(raw: &str) -> Result<MinisignPublicKey, BroomieError> {
    MinisignPublicKey::parse(raw)
        .map_err(|err| BroomieError::Other(format!("invalid release Minisign public key: {err}")))
}

/// Parses and returns [`DEFAULT_RELEASE_MINISIGN_PUBKEY`].
pub fn default_release_minisign_pubkey() -> Result<MinisignPublicKey, BroomieError> {
    parse_minisign_public_key(DEFAULT_RELEASE_MINISIGN_PUBKEY)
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

/// Finds the matching `.minisig` signature asset URL for the selected checksum manifest or asset.
#[must_use]
pub fn select_minisig_url(
    assets: &[ReleaseAsset],
    sha256_url: &str,
    asset_name: &str,
) -> Option<String> {
    let checksum_file_name = sha256_url
        .rsplit('/')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if !checksum_file_name.is_empty() {
        let exact = format!("{checksum_file_name}.minisig");
        if let Some(hit) = assets.iter().find(|a| a.name.to_ascii_lowercase() == exact) {
            return Some(hit.url.clone());
        }
    }

    let asset_sha_sig = format!("{}.sha256.minisig", asset_name.to_ascii_lowercase());
    let asset_sig = format!("{}.minisig", asset_name.to_ascii_lowercase());
    if let Some(hit) = assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower == asset_sha_sig || lower == asset_sig
    }) {
        return Some(hit.url.clone());
    }

    assets
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            MANIFEST_MINISIG_NAMES.iter().any(|name| lower == *name)
        })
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
    fn select_minisig_url_prefers_exact_checksum_sig_then_manifest_sig() {
        let assets = vec![
            ReleaseAsset {
                name: "SHA256SUMS".to_string(),
                url: "https://github.com/o/r/releases/download/v1/SHA256SUMS".to_string(),
                size: None,
            },
            ReleaseAsset {
                name: "SHA256SUMS.minisig".to_string(),
                url: "https://github.com/o/r/releases/download/v1/SHA256SUMS.minisig".to_string(),
                size: None,
            },
        ];
        assert_eq!(
            select_minisig_url(
                &assets,
                "https://github.com/o/r/releases/download/v1/SHA256SUMS",
                "broomie-cli-x86_64-unknown-linux-gnu.tar.xz"
            )
            .as_deref(),
            Some("https://github.com/o/r/releases/download/v1/SHA256SUMS.minisig")
        );
    }
}
