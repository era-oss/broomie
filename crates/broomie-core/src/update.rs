//! Read-only self-update check engine (GitHub Releases, cargo-dist target mapping,
//! SemVer comparison, and pure-Rust FIPS 180-4 SHA-256 verification).

use std::cmp::Ordering;
use std::time::Duration;

use broomie_platform::{OsKind, PlatformProfile};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;
use crate::safety::run_bounded_cli_command;

const MAX_NOTES_EXCERPT_CHARS: usize = 512;
const GITHUB_API_TIMEOUT: Duration = Duration::from_secs(12);

/// Result of checking a GitHub repository's latest release against the running version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub sha256_url: Option<String>,
    pub notes_excerpt: Option<String>,
}

fn strip_v_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
}

struct ParsedSemver<'a> {
    triple: (u64, u64, u64),
    prerelease: Option<&'a str>,
}

fn split_semver_parts(raw: &str) -> Option<ParsedSemver<'_>> {
    let without_v = strip_v_prefix(raw);
    let without_build = without_v.split('+').next().unwrap_or(without_v);
    let (core, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) => {
            let pre_trimmed = pre.trim();
            (core, (!pre_trimmed.is_empty()).then_some(pre_trimmed))
        }
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if major_s.is_empty() || minor_s.is_empty() || patch_s.is_empty() {
        return None;
    }

    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;
    Some(ParsedSemver {
        triple: (major, minor, patch),
        prerelease,
    })
}

fn compare_prerelease_ident(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        // Per SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(sa), Some(sb)) => {
                        let ord = compare_prerelease_ident(sa, sb);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

/// Parses a SemVer `major.minor.patch` triple from `raw`, stripping a leading `v`/`V`
/// and ignoring any `-prerelease` or `+build` suffix.
pub fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    split_semver_parts(raw).map(|p| p.triple)
}

/// Returns `true` if `latest` represents a strictly newer SemVer version than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some(cur) = split_semver_parts(current) else {
        return false;
    };
    let Some(lat) = split_semver_parts(latest) else {
        return false;
    };

    match lat.triple.cmp(&cur.triple) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => compare_prerelease(lat.prerelease, cur.prerelease) == Ordering::Greater,
    }
}

/// Maps the detected [`PlatformProfile`] OS and CPU architecture to a `cargo-dist` target triple.
pub fn host_dist_target_triple(profile: &PlatformProfile) -> &'static str {
    let arch_lower = profile.arch.to_ascii_lowercase();
    let is_arm64 = arch_lower == "aarch64" || arch_lower == "arm64";

    match &profile.os {
        OsKind::Linux(_) => {
            if is_arm64 {
                "aarch64-unknown-linux-gnu"
            } else {
                "x86_64-unknown-linux-gnu"
            }
        }
        OsKind::MacOs { .. } => {
            if is_arm64 {
                "aarch64-apple-darwin"
            } else {
                "x86_64-apple-darwin"
            }
        }
        OsKind::Windows { .. } => {
            if is_arm64 {
                "aarch64-pc-windows-msvc"
            } else {
                "x86_64-pc-windows-msvc"
            }
        }
    }
}

fn is_checksum_or_signature_asset(name_lower: &str) -> bool {
    name_lower.ends_with(".sha256")
        || name_lower.ends_with(".sha256sum")
        || name_lower.ends_with(".sha512")
        || name_lower.ends_with(".sig")
        || name_lower.ends_with(".minisig")
        || name_lower.ends_with(".asc")
        || name_lower.ends_with(".sbom.json")
        || name_lower.ends_with(".spdx.json")
}

fn is_archive_asset(name_lower: &str) -> bool {
    name_lower.ends_with(".tar.xz")
        || name_lower.ends_with(".tar.gz")
        || name_lower.ends_with(".tgz")
        || name_lower.ends_with(".zip")
        || name_lower.ends_with(".tar.zst")
}

fn is_installer_script(name_lower: &str) -> bool {
    name_lower.ends_with(".sh") || name_lower.ends_with(".ps1")
}

fn is_manifest_checksum_name(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "sha256sum.txt" | "sha256sums.txt" | "sha256sums" | "checksums.txt" | "sha256.txt"
    )
}

fn excerpt_release_notes(body: Option<&str>) -> Option<String> {
    let trimmed = body?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let char_count = trimmed.chars().count();
    if char_count <= MAX_NOTES_EXCERPT_CHARS {
        return Some(trimmed.to_string());
    }
    let mut out: String = trimmed.chars().take(MAX_NOTES_EXCERPT_CHARS).collect();
    out.push_str("...");
    Some(out)
}

/// Parses a GitHub Releases API JSON payload (`/repos/{owner}/{repo}/releases/latest`)
/// into an [`UpdateCheckResult`] matched against `target_triple`.
pub fn parse_github_release_json(
    raw: &str,
    current_version: &str,
    target_triple: &str,
) -> Result<UpdateCheckResult, BroomieError> {
    let val: serde_json::Value = serde_json::from_str(raw.trim())
        .map_err(|e| BroomieError::Other(format!("failed to parse GitHub release JSON: {e}")))?;

    let raw_tag = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BroomieError::Other("GitHub release JSON missing non-empty `tag_name`".to_string())
        })?;

    let latest_version = strip_v_prefix(raw_tag).to_string();
    let update_available = is_newer_version(current_version, &latest_version);

    let release_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or_default()
        .to_string();

    let notes_excerpt = excerpt_release_notes(val.get("body").and_then(|v| v.as_str()));

    let mut assets: Vec<(&str, &str)> = Vec::new();
    if let Some(arr) = val.get("assets").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(name) = item
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(url) = item
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            assets.push((name, url));
        }
    }

    // Prefer archive assets (.tar.xz, .tar.gz, .zip, ...) matching the target triple,
    // then non-script/non-checksum assets matching the target triple.
    let selected_asset = assets
        .iter()
        .find(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            name.contains(target_triple) && is_archive_asset(&lower)
        })
        .or_else(|| {
            assets.iter().find(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                name.contains(target_triple)
                    && !is_checksum_or_signature_asset(&lower)
                    && !is_installer_script(&lower)
            })
        })
        .copied();

    let asset_name = selected_asset.map(|(n, _)| n.to_string());
    let asset_url = selected_asset.map(|(_, u)| u.to_string());

    let sha256_url = selected_asset
        .and_then(|(chosen_name, _)| {
            let expected_sha = format!("{chosen_name}.sha256");
            let expected_shasum = format!("{chosen_name}.sha256sum");
            assets
                .iter()
                .find(|(name, _)| *name == expected_sha || *name == expected_shasum)
                .map(|(_, url)| (*url).to_string())
        })
        .or_else(|| {
            assets
                .iter()
                .find(|(name, _)| {
                    let lower = name.to_ascii_lowercase();
                    name.contains(target_triple)
                        && (lower.ends_with(".sha256") || lower.ends_with(".sha256sum"))
                })
                .map(|(_, url)| (*url).to_string())
        })
        .or_else(|| {
            assets
                .iter()
                .find(|(name, _)| is_manifest_checksum_name(&name.to_ascii_lowercase()))
                .map(|(_, url)| (*url).to_string())
        });

    Ok(UpdateCheckResult {
        current_version: strip_v_prefix(current_version).to_string(),
        latest_version,
        update_available,
        release_url,
        asset_name,
        asset_url,
        sha256_url,
        notes_excerpt,
    })
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn filename_matches(candidate: &str, asset_name: &str) -> bool {
    let cleaned = candidate.trim().trim_start_matches('*');
    if cleaned == asset_name {
        return true;
    }
    let basename = cleaned.rsplit(['/', '\\']).next().unwrap_or(cleaned);
    basename == asset_name
}

/// Parses a SHA-256 checksum document (either a single bare digest, `<hex>  <filename>`,
/// `<hex> *<filename>`, or `SHA256 (<filename>) = <hex>`) for `asset_name`.
pub fn parse_sha256_checksum(raw: &str, asset_name: &str) -> Option<String> {
    let non_empty_lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    if non_empty_lines.is_empty() {
        return None;
    }

    for line in &non_empty_lines {
        // BSD style: `SHA256 (asset_name) = <64-hex>`
        if let Some(rest) = line
            .strip_prefix("SHA256 (")
            .or_else(|| line.strip_prefix("sha256 ("))
            && let Some((name_part, hash_part)) = rest.split_once(") =")
        {
            let hash = hash_part.trim();
            if filename_matches(name_part, asset_name) && is_sha256_hex(hash) {
                return Some(hash.to_ascii_lowercase());
            }
        }

        // Standard style: `<64-hex>  [*]<filename>`
        let mut parts = line.split_whitespace();
        if let Some(first) = parts.next()
            && is_sha256_hex(first)
            && let Some(second) = parts.next()
            && filename_matches(second, asset_name)
        {
            return Some(first.to_ascii_lowercase());
        }
    }

    // Bare single-digest file (e.g. `foo.tar.xz.sha256` containing only the 64-hex digest).
    if non_empty_lines.len() == 1 {
        let mut parts = non_empty_lines[0].split_whitespace();
        if let Some(only) = parts.next()
            && parts.next().is_none()
            && is_sha256_hex(only)
        {
            return Some(only.to_ascii_lowercase());
        }
    }

    None
}

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the lowercase hex-encoded FIPS 180-4 SHA-256 digest of `data` in pure Rust.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

    let mut state = SHA256_INIT;

    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        compress_block(&mut state, block);
    }

    let mut final_block = [0u8; 64];
    final_block[..rem.len()].copy_from_slice(rem);
    final_block[rem.len()] = 0x80;

    if rem.len() >= 56 {
        compress_block(&mut state, &final_block);
        final_block = [0u8; 64];
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    final_block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress_block(&mut state, &final_block);

    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            out.push(HEX_LOWER[usize::from(byte >> 4)] as char);
            out.push(HEX_LOWER[usize::from(byte & 0x0f)] as char);
        }
    }
    out
}

/// Verifies `data` against `expected_hex` using constant-time-style case-insensitive hex equality.
pub fn verify_sha256_bytes(data: &[u8], expected_hex: &str) -> bool {
    let expected = expected_hex.trim().as_bytes();
    if expected.len() != 64 || !expected.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }

    let actual = sha256_hex(data);
    let mut diff = 0u8;
    for (&a, &b) in actual.as_bytes().iter().zip(expected.iter()) {
        diff |= a ^ b.to_ascii_lowercase();
    }
    diff == 0
}

fn validate_github_repo_slug(repo: &str) -> Result<&str, BroomieError> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(BroomieError::Other(format!(
            "invalid GitHub repo slug `{repo}`: expected `owner/repo`"
        )));
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        return Err(BroomieError::Other(format!(
            "invalid GitHub repo slug `{repo}`: expected `owner/repo`"
        )));
    }
    Ok(trimmed)
}

/// Strictly read-only GitHub Releases latest-version check using bounded `curl -fsSL --max-time 10`.
pub fn check_github_release(
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
) -> Result<UpdateCheckResult, BroomieError> {
    let slug = validate_github_repo_slug(repo)?;
    let url = format!("https://api.github.com/repos/{slug}/releases/latest");
    let args = vec![
        "-fsSL".to_string(),
        "--max-time".to_string(),
        "10".to_string(),
        "-H".to_string(),
        "Accept: application/vnd.github+json".to_string(),
        "-H".to_string(),
        "User-Agent: broomie".to_string(),
        url,
    ];
    let cancel = CancellationToken::new();
    let body = run_bounded_cli_command("curl", &args, GITHUB_API_TIMEOUT, None, &cancel)?;
    let triple = host_dist_target_triple(profile);
    parse_github_release_json(&body, current_version, triple)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};

    use super::*;

    fn profile_for(os: OsKind, arch: &str) -> PlatformProfile {
        PlatformProfile {
            os,
            arch: arch.to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    #[test]
    fn parse_semver_triple_handles_prefixes_and_suffixes() {
        assert_eq!(parse_semver_triple("0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver_triple("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(
            parse_semver_triple(" V2.10.4-rc.1+build.9 "),
            Some((2, 10, 4))
        );
        assert_eq!(parse_semver_triple("1.2"), None);
        assert_eq!(parse_semver_triple("1.2.3.4"), None);
        assert_eq!(parse_semver_triple("v1.a.3"), None);
        assert_eq!(parse_semver_triple(""), None);
    }

    #[test]
    fn is_newer_version_compares_numeric_and_prerelease() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0"));
        assert!(is_newer_version("0.2.0-alpha.1", "0.2.0-alpha.2"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
        assert!(!is_newer_version("invalid", "0.2.0"));
    }

    #[test]
    fn host_dist_target_triple_maps_all_supported_platforms() {
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Arch), "x86_64")),
            "x86_64-unknown-linux-gnu"
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Ubuntu), "aarch64")),
            "aarch64-unknown-linux-gnu"
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::MacOs {
                    version: "15.2".to_string()
                },
                "aarch64"
            )),
            "aarch64-apple-darwin"
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::MacOs {
                    version: "15.2".to_string()
                },
                "x86_64"
            )),
            "x86_64-apple-darwin"
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::Windows {
                    build: "26100".to_string()
                },
                "x86_64"
            )),
            "x86_64-pc-windows-msvc"
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::Windows {
                    build: "26100".to_string()
                },
                "arm64"
            )),
            "aarch64-pc-windows-msvc"
        );
    }

    #[test]
    fn sha256_hex_matches_nist_vectors_and_verifies() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        assert!(verify_sha256_bytes(
            b"abc",
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        ));
        assert!(!verify_sha256_bytes(
            b"abc",
            "0000000000000000000000000000000000000000000000000000000000000000"
        ));
        assert!(!verify_sha256_bytes(b"abc", "not-hex"));
    }

    #[test]
    fn parse_sha256_checksum_handles_single_and_multi_entry_formats() {
        let bare = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
        assert_eq!(
            parse_sha256_checksum(bare, "broomie.tar.xz").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );

        let multi = "\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  broomie-aarch64-apple-darwin.tar.xz
BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD *dist/broomie-x86_64-unknown-linux-gnu.tar.xz
";
        assert_eq!(
            parse_sha256_checksum(multi, "broomie-x86_64-unknown-linux-gnu.tar.xz").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(parse_sha256_checksum(multi, "missing.tar.xz"), None);

        let bsd = "SHA256 (broomie-x86_64-pc-windows-msvc.zip) = 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(
            parse_sha256_checksum(bsd, "broomie-x86_64-pc-windows-msvc.zip").as_deref(),
            Some("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    #[test]
    fn parse_github_release_json_matches_target_asset_and_sha256() {
        let json = r###"{
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/oo00spy00oo/broomie/releases/tag/v0.3.0",
            "body": "## Highlights\n- Hardware health\n- Self-update check",
            "assets": [
                {
                    "name": "broomie-installer.sh",
                    "browser_download_url": "https://example.invalid/broomie-installer.sh"
                },
                {
                    "name": "broomie-x86_64-unknown-linux-gnu.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz"
                },
                {
                    "name": "broomie-x86_64-unknown-linux-gnu.tar.xz.sha256",
                    "browser_download_url": "https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz.sha256"
                },
                {
                    "name": "broomie-aarch64-apple-darwin.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-aarch64-apple-darwin.tar.xz"
                }
            ]
        }"###;

        let res = parse_github_release_json(json, "0.2.0", "x86_64-unknown-linux-gnu")
            .expect("should parse release json");
        assert_eq!(res.current_version, "0.2.0");
        assert_eq!(res.latest_version, "0.3.0");
        assert!(res.update_available);
        assert_eq!(
            res.asset_name.as_deref(),
            Some("broomie-x86_64-unknown-linux-gnu.tar.xz")
        );
        assert_eq!(
            res.sha256_url.as_deref(),
            Some("https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz.sha256")
        );
        assert!(
            res.notes_excerpt
                .as_deref()
                .is_some_and(|n| n.contains("Hardware health"))
        );
    }

    #[test]
    fn validate_github_repo_slug_rejects_malformed_inputs() {
        assert!(validate_github_repo_slug("oo00spy00oo/broomie").is_ok());
        assert!(validate_github_repo_slug("bad").is_err());
        assert!(validate_github_repo_slug("../etc/passwd").is_err());
        assert!(validate_github_repo_slug("a/b/c").is_err());
    }
}
