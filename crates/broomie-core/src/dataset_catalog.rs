//! Curated Signed Dataset & Community Rule Catalog Manifest.
//!
//! Provides built-in metadata for 1-click opt-in install/update of optional datasets and community
//! packs:
//! - GeoIP Country & ASN `.mmdb`
//! - `Winapp2.ini` Community Rules
//! - NSRL Known-Good Bloom Filter
//! - Homebrew Cask `zap` App Blueprints Pack
//! - Offline PUP / Adware Signatures Pack
//!
//! **Zero startup network calls**: listing the catalog is 100% static/local. Remote downloads
//! occur ONLY when the user explicitly triggers Install / Sync, and verification is strictly
//! fail-closed (SHA-256 + Minisign Ed25519 signature).

use serde::{Deserialize, Serialize};

use crate::error::BroomieError;
use crate::events::DatasetPackKind;
use crate::update_sig::{compiled_release_minisign_pubkey_str, parse_minisign_public_key};

/// Metadata describing one entry in Broomie's built-in curated opt-in dataset catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedDatasetCatalogEntry {
    pub kind: DatasetPackKind,
    pub id: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub license: String,
    pub default_url: String,
    pub signature_url: String,
    /// Optional pinned SHA-256 hex digest for the current catalog release (`None` when the user
    /// supplies an external mirror URL/SHA-256 pin).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_sha256: Option<String>,
    /// Minisign public key (`RW...`) required when verifying signed catalog bundles.
    pub signing_pubkey: String,
    /// When `true`, remote catalog sync requires a valid Minisign signature in addition to SHA-256.
    pub signature_required: bool,
}

/// Returns the static built-in curated catalog manifest (zero network calls).
#[must_use]
pub fn curated_dataset_catalog() -> Vec<CuratedDatasetCatalogEntry> {
    let pubkey = compiled_release_minisign_pubkey_str().to_string();
    vec![
        CuratedDatasetCatalogEntry {
            kind: DatasetPackKind::GeoIpCountryMmdb,
            id: "geoip-country-mmdb".to_string(),
            name: "GeoIP Country / City (.mmdb)".to_string(),
            description: "Offline MaxMind-compatible GeoIP country lookup database for Network Time Machine & Monitor.".to_string(),
            version: "curated-2026".to_string(),
            license: "CC-BY-SA-4.0 / DB-IP".to_string(),
            default_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/GeoLite2-Country.mmdb".to_string(),
            signature_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/GeoLite2-Country.mmdb.minisig".to_string(),
            default_sha256: None,
            signing_pubkey: pubkey.clone(),
            signature_required: true,
        },
        CuratedDatasetCatalogEntry {
            kind: DatasetPackKind::GeoIpAsnMmdb,
            id: "geoip-asn-mmdb".to_string(),
            name: "GeoIP ASN (.mmdb)".to_string(),
            description: "Offline Autonomous System Number (ASN) lookup database for remote flow attribution.".to_string(),
            version: "curated-2026".to_string(),
            license: "CC-BY-SA-4.0 / DB-IP".to_string(),
            default_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/GeoLite2-ASN.mmdb".to_string(),
            signature_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/GeoLite2-ASN.mmdb.minisig".to_string(),
            default_sha256: None,
            signing_pubkey: pubkey.clone(),
            signature_required: true,
        },
        CuratedDatasetCatalogEntry {
            kind: DatasetPackKind::Winapp2Ini,
            id: "winapp2-community-ini".to_string(),
            name: "Winapp2.ini Community Rules".to_string(),
            description: "Community-maintained Windows application cache rules transpiled with strict SafetyGuard & zero-RegKey# filtering.".to_string(),
            version: "curated-2026".to_string(),
            license: "CC0-1.0".to_string(),
            default_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/Winapp2.ini".to_string(),
            signature_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/Winapp2.ini.minisig".to_string(),
            default_sha256: None,
            signing_pubkey: pubkey.clone(),
            signature_required: true,
        },
        CuratedDatasetCatalogEntry {
            kind: DatasetPackKind::NsrlBloomFilter,
            id: "nsrl-bloom-filter".to_string(),
            name: "NSRL Known-Good Bloom Filter".to_string(),
            description: "NIST NSRL known-good file hash Bloom filter to skip OS/vendor system binaries during carving and triage.".to_string(),
            version: "curated-2026".to_string(),
            license: "NIST Public Domain".to_string(),
            default_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/nsrl_bloom.bin".to_string(),
            signature_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/nsrl_bloom.bin.minisig".to_string(),
            default_sha256: None,
            signing_pubkey: pubkey.clone(),
            signature_required: true,
        },
        CuratedDatasetCatalogEntry {
            kind: DatasetPackKind::HomebrewCaskZap,
            id: "homebrew-cask-zap-blueprints".to_string(),
            name: "Homebrew Cask zap App Blueprints".to_string(),
            description: "Opt-in macOS app install-trace blueprints compiled from Homebrew Cask zap stanzas and validated via SafetyGuard.".to_string(),
            version: "curated-2026".to_string(),
            license: "BSD-2-Clause / GPL-3.0-only".to_string(),
            default_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/homebrew_cask_zap_blueprints.toml".to_string(),
            signature_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/homebrew_cask_zap_blueprints.toml.minisig".to_string(),
            default_sha256: None,
            signing_pubkey: pubkey.clone(),
            signature_required: true,
        },
        CuratedDatasetCatalogEntry {
            kind: DatasetPackKind::PupSignatures,
            id: "pup-signatures-pack".to_string(),
            name: "Offline PUP / Adware Signatures Pack".to_string(),
            description: "Extended offline adware, bundler, and SHA-256 IOC signatures for Broomie's on-demand PUP scanner.".to_string(),
            version: "curated-2026".to_string(),
            license: "GPL-3.0-only".to_string(),
            default_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/pup_signatures_pack.toml".to_string(),
            signature_url: "https://github.com/era-oss/broomie-datasets/releases/latest/download/pup_signatures_pack.toml.minisig".to_string(),
            default_sha256: None,
            signing_pubkey: pubkey,
            signature_required: true,
        },
    ]
}

/// Finds the built-in catalog entry for a given [`DatasetPackKind`].
#[must_use]
pub fn find_curated_dataset_entry(kind: DatasetPackKind) -> Option<CuratedDatasetCatalogEntry> {
    curated_dataset_catalog()
        .into_iter()
        .find(|entry| entry.kind == kind)
}

/// Fail-closed SHA-256 + Minisign signature verification for a dataset payload.
///
/// Rejects empty payloads, malformed or mismatched SHA-256 digests, missing signatures (when
/// `require_signature` is `true`), tampered signatures, and invalid Minisign public keys.
/// Returns the verified lowercase hex SHA-256 digest on success.
pub fn verify_signed_dataset_payload(
    payload: &[u8],
    expected_sha256: Option<&str>,
    signature_minisig: Option<&str>,
    pubkey_override: Option<&str>,
    require_signature: bool,
) -> Result<String, BroomieError> {
    if payload.is_empty() {
        return Err(BroomieError::Other(
            "dataset payload is empty; verification refused".to_string(),
        ));
    }

    let actual_sha256 = broomie_platform::sha256_hex(payload);
    if let Some(raw_expected) = expected_sha256 {
        let norm = raw_expected.trim().to_ascii_lowercase();
        if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BroomieError::Other(
                "expected_sha256 must be a 64-character hex digest".to_string(),
            ));
        }
        if actual_sha256 != norm {
            return Err(BroomieError::Other(format!(
                "dataset SHA-256 verification failed: expected {norm}, got {actual_sha256}"
            )));
        }
    }

    let sig_trimmed = signature_minisig.map(str::trim).filter(|s| !s.is_empty());
    if require_signature && sig_trimmed.is_none() {
        return Err(BroomieError::Other(
            "dataset Minisign signature is required (fail-closed)".to_string(),
        ));
    }

    if let Some(sig) = sig_trimmed {
        let pk_str = match pubkey_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s,
            None => compiled_release_minisign_pubkey_str(),
        };
        let pubkey = parse_minisign_public_key(pk_str)?;
        broomie_platform::crypto_sign::verify_minisign_signature(&pubkey, payload, sig).map_err(
            |err| {
                BroomieError::Other(format!(
                    "dataset Minisign signature verification failed (fail-closed): {err}"
                ))
            },
        )?;
    }

    Ok(actual_sha256)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use broomie_platform::crypto_sign::{Ed25519Keypair, MINISIGN_KEY_ID_LEN, MinisignPublicKey};

    use super::*;
    use crate::update_sig::sign_minisig_for_test;

    #[test]
    fn curated_catalog_lists_all_six_dataset_packs_without_network() {
        let catalog = curated_dataset_catalog();
        assert_eq!(catalog.len(), 6);
        for kind in [
            DatasetPackKind::GeoIpCountryMmdb,
            DatasetPackKind::GeoIpAsnMmdb,
            DatasetPackKind::Winapp2Ini,
            DatasetPackKind::NsrlBloomFilter,
            DatasetPackKind::HomebrewCaskZap,
            DatasetPackKind::PupSignatures,
        ] {
            let entry = find_curated_dataset_entry(kind).expect("catalog entry");
            assert!(entry.default_url.starts_with("https://"));
            assert!(entry.signature_url.starts_with("https://"));
            assert!(entry.signature_required);
            assert!(parse_minisign_public_key(&entry.signing_pubkey).is_ok());
        }
    }

    #[test]
    fn signed_dataset_verification_accepts_valid_and_rejects_tampered_fail_closed() {
        let keypair = Ed25519Keypair::from_seed_bytes([0x42; 32]);
        let key_id: [u8; MINISIGN_KEY_ID_LEN] = [0x42; MINISIGN_KEY_ID_LEN];
        let pubkey =
            MinisignPublicKey::from_parts(key_id, keypair.public_key()).to_minisign_string();

        let payload = b"[[signature]]\nid = \"pup-test\"\n";
        let sha = broomie_platform::sha256_hex(payload);
        let sig = sign_minisig_for_test(
            &keypair,
            key_id,
            payload,
            "untrusted comment: test dataset",
            "trusted comment: broomie-dataset-v1",
        );

        // Valid payload + SHA-256 + signature passes.
        let verified_sha =
            verify_signed_dataset_payload(payload, Some(&sha), Some(&sig), Some(&pubkey), true)
                .unwrap();
        assert_eq!(verified_sha, sha);

        // Missing signature fails closed when required.
        assert!(
            verify_signed_dataset_payload(payload, Some(&sha), None, Some(&pubkey), true).is_err()
        );

        // Tampered payload fails closed even with wrong or matching SHA.
        let tampered = b"[[signature]]\nid = \"evil\"\n";
        assert!(
            verify_signed_dataset_payload(tampered, Some(&sha), Some(&sig), Some(&pubkey), true)
                .is_err()
        );
        let tampered_sha = broomie_platform::sha256_hex(tampered);
        assert!(
            verify_signed_dataset_payload(
                tampered,
                Some(&tampered_sha),
                Some(&sig),
                Some(&pubkey),
                true
            )
            .is_err()
        );

        // Tampered signature fails closed (deterministically mutate the base64 signature line).
        let mut lines: Vec<String> = sig.lines().map(str::to_string).collect();
        let sig_line = &mut lines[1];
        let replacement = if sig_line.starts_with('A') { 'B' } else { 'A' };
        sig_line.replace_range(..1, &replacement.to_string());
        let bad_sig = lines.join("\n");
        assert_ne!(bad_sig, sig);
        assert!(
            verify_signed_dataset_payload(payload, Some(&sha), Some(&bad_sig), Some(&pubkey), true)
                .is_err()
        );
    }
}
