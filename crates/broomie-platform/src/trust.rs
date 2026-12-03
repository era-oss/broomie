//! Local-first binary code-signature/package-owner trust verification, pure-Rust FIPS 180-4
//! SHA-256 hashing, and NIST SP 800-88 Rev. 2 storage media honesty probes.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::cmd::BoundedCommandError;
use crate::cmd::run_command_bounded_os;

const TRUST_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const TRUST_PROBE_MAX_BYTES: usize = 128 * 1024;
const TRUST_CACHE_MAX_ENTRIES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrustCacheKey {
    path: PathBuf,
    len: u64,
    mtime_nanos: Option<u128>,
}

fn trust_cache() -> &'static Mutex<HashMap<TrustCacheKey, BinaryTrustInfo>> {
    static CACHE: OnceLock<Mutex<HashMap<TrustCacheKey, BinaryTrustInfo>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Local OS trust verification verdict for a persistence/startup executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrustStatus {
    /// Verified OS-bundled / vendor-signed binary (Apple, Microsoft, Linux distro package).
    VerifiedOs,
    /// Valid cryptographic code signature from a third-party publisher.
    VerifiedThirdParty,
    /// Binary exists on disk but has no valid code signature / package ownership.
    Unsigned,
    /// Cryptographic signature is tampered, revoked, or invalid.
    InvalidSignature,
    /// Referenced executable does not exist on disk (dangling/orphaned entry).
    MissingBinary,
    /// Could not be verified (e.g., script without binary signature or probe unavailable).
    Unknown,
}

/// Trust metadata computed locally for a binary on disk (zero cloud lookups).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryTrustInfo {
    /// Trust verdict.
    pub status: TrustStatus,
    /// Publisher / signer common name or Linux package name, if verified.
    pub publisher: Option<String>,
    /// Team identifier, certificate thumbprint, or package version/origin.
    pub authority: Option<String>,
    /// Lowercase hex SHA-256 digest of the executable file (computed locally for non-missing regular files).
    pub sha256: Option<String>,
    /// Human-readable verification detail.
    pub detail: String,
}

/// Storage media characteristics relevant to NIST SP 800-88 Rev. 2 (2025) secure deletion advice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSanitizationProfile {
    /// Whether the backing device is solid-state (SSD/NVMe with wear leveling / TRIM).
    pub is_ssd: Option<bool>,
    /// Whether the filesystem is Copy-on-Write (APFS, Btrfs, ZFS, ReFS) where in-place overwrite
    /// does not guarantee erasing prior extents/snapshots.
    pub is_cow_fs: bool,
    /// Detected filesystem type label, if known (e.g. `"ext4"`, `"btrfs"`, `"apfs"`, `"ntfs"`).
    pub filesystem: Option<String>,
    /// Honest NIST SP 800-88 Rev. 2 guidance for users attempting secure deletion on this volume.
    pub nist_guidance: String,
}

/// Computes lowercase hex FIPS 180-4 SHA-256 of an in-memory byte slice.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

/// Computes lowercase hex FIPS 180-4 SHA-256 of a regular non-symlink file (capped at `max_bytes`).
pub fn sha256_file_hex(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize_hex())
}

/// Performs 100% local OS trust verification on `binary_path` (zero outbound network calls).
#[must_use]
pub fn verify_binary_trust_local(binary_path: &Path) -> BinaryTrustInfo {
    let Ok(meta) = std::fs::metadata(binary_path) else {
        return BinaryTrustInfo {
            status: TrustStatus::MissingBinary,
            publisher: None,
            authority: None,
            sha256: None,
            detail: format!("executable not found: {}", binary_path.display()),
        };
    };
    if !meta.is_file() {
        return BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256: None,
            detail: "target path is not a regular file".to_string(),
        };
    }

    let canonical =
        std::fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    let cache_key = TrustCacheKey {
        path: canonical,
        len: meta.len(),
        mtime_nanos,
    };
    if let Ok(guard) = trust_cache().lock()
        && let Some(cached) = guard.get(&cache_key)
    {
        return cached.clone();
    }

    // Cap local hashing at 256 MiB to keep audits responsive.
    let sha256 = sha256_file_hex(binary_path, 256 * 1024 * 1024);

    let result = {
        #[cfg(target_os = "macos")]
        {
            verify_macos_codesign(binary_path, sha256)
        }
        #[cfg(target_os = "windows")]
        {
            verify_windows_authenticode(binary_path, sha256)
        }
        #[cfg(target_os = "linux")]
        {
            verify_linux_package_owner(binary_path, sha256)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            BinaryTrustInfo {
                status: TrustStatus::Unknown,
                publisher: None,
                authority: None,
                sha256,
                detail: "trust verification unavailable on this OS".to_string(),
            }
        }
    };

    if let Ok(mut guard) = trust_cache().lock() {
        if guard.len() >= TRUST_CACHE_MAX_ENTRIES {
            guard.clear();
        }
        guard.insert(cache_key, result.clone());
    }
    result
}

/// Evaluates NIST SP 800-88 Rev. 2 (2025) media/CoW properties for a target path.
#[must_use]
pub fn probe_volume_sanitization_profile(path: &Path) -> VolumeSanitizationProfile {
    let (fs_type, is_ssd) = detect_fs_and_ssd(path);
    let is_cow_fs = fs_type.as_deref().is_some_and(|fs| {
        matches!(
            fs.to_ascii_lowercase().as_str(),
            "apfs" | "btrfs" | "zfs" | "refs" | "bcachefs" | "f2fs"
        )
    });

    let nist_guidance = if is_cow_fs || is_ssd == Some(true) {
        "NIST SP 800-88 Rev. 2: SSD wear leveling and/or Copy-on-Write filesystems (APFS/Btrfs/ZFS/ReFS) retain historical blocks and snapshots outside in-place overwrites. Prefer full-disk encryption (FileVault/LUKS/BitLocker) + cryptographic erase; multi-pass file shredding provides limited physical guarantee on flash/CoW media.".to_string()
    } else if is_ssd == Some(false) {
        "NIST SP 800-88 Rev. 2: Rotational HDD on non-CoW filesystem — single-pass zero overwrite (Clear) is effective for unshared regular files.".to_string()
    } else {
        "NIST SP 800-88 Rev. 2: Backing media type could not be confirmed; treat in-place overwrite as best-effort and rely on full-disk encryption for sensitive data.".to_string()
    };

    VolumeSanitizationProfile {
        is_ssd,
        is_cow_fs,
        filesystem: fs_type,
        nist_guidance,
    }
}

#[cfg(target_os = "macos")]
fn verify_macos_codesign(binary_path: &Path, sha256: Option<String>) -> BinaryTrustInfo {
    let verify_args = [
        OsStr::new("--verify"),
        OsStr::new("--strict"),
        binary_path.as_os_str(),
    ];
    let verify_ok = run_command_bounded_os(
        "codesign",
        &verify_args,
        &[],
        TRUST_PROBE_TIMEOUT,
        TRUST_PROBE_MAX_BYTES,
    );
    match verify_ok {
        Ok(out) if out.status.success() => {
            let info_args = [
                OsStr::new("-dv"),
                OsStr::new("--verbose=2"),
                binary_path.as_os_str(),
            ];
            let info_out = run_command_bounded_os(
                "codesign",
                &info_args,
                &[],
                TRUST_PROBE_TIMEOUT,
                TRUST_PROBE_MAX_BYTES,
            )
            .ok();
            let stderr = info_out
                .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
                .unwrap_or_default();
            parse_macos_codesign_info(&stderr, sha256)
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let lower = stderr.to_ascii_lowercase();
            let status = if lower.contains("not signed") {
                TrustStatus::Unsigned
            } else {
                TrustStatus::InvalidSignature
            };
            BinaryTrustInfo {
                status,
                publisher: None,
                authority: None,
                sha256,
                detail: if stderr.is_empty() {
                    "codesign verification failed".to_string()
                } else {
                    stderr
                },
            }
        }
        Err(BoundedCommandError::TimedOut) => BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256,
            detail: "codesign verification timed out".to_string(),
        },
        Err(err) => BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256,
            detail: format!("codesign unavailable: {err}"),
        },
    }
}

/// Pure parser for macOS `codesign -dv --verbose=2` stderr output.
#[must_use]
pub fn parse_macos_codesign_info(stderr: &str, sha256: Option<String>) -> BinaryTrustInfo {
    let mut authority: Option<String> = None;
    let mut team_id: Option<String> = None;
    let mut is_apple = false;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if let Some(auth) = trimmed.strip_prefix("Authority=") {
            if authority.is_none() {
                authority = Some(auth.to_string());
            }
            if auth.contains("Apple") || auth == "Software Signing" {
                is_apple = true;
            }
        } else if let Some(tid) = trimmed.strip_prefix("TeamIdentifier=")
            && tid != "not set"
        {
            team_id = Some(tid.to_string());
        } else if trimmed.starts_with("Signature=adhoc") {
            return BinaryTrustInfo {
                status: TrustStatus::Unsigned,
                publisher: None,
                authority: Some("adhoc".to_string()),
                sha256,
                detail: "ad-hoc signed binary (no trusted developer certificate)".to_string(),
            };
        }
    }
    let status = if is_apple {
        TrustStatus::VerifiedOs
    } else if authority.is_some() {
        TrustStatus::VerifiedThirdParty
    } else {
        TrustStatus::Unsigned
    };
    BinaryTrustInfo {
        status,
        publisher: authority.clone(),
        authority: team_id.or(authority),
        sha256,
        detail: if is_apple {
            "verified Apple OS signature".to_string()
        } else if status == TrustStatus::VerifiedThirdParty {
            "verified macOS developer signature".to_string()
        } else {
            "unsigned macOS binary".to_string()
        },
    }
}

#[cfg(target_os = "windows")]
fn verify_windows_authenticode(binary_path: &Path, sha256: Option<String>) -> BinaryTrustInfo {
    let script = "param([string]$p); $s = Get-AuthenticodeSignature -LiteralPath $p; [PSCustomObject]@{ Status = [string]$s.Status; Subject = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { $null } } | ConvertTo-Json -Compress";
    let args = [
        OsStr::new("-NoProfile"),
        OsStr::new("-NonInteractive"),
        OsStr::new("-Command"),
        OsStr::new(script),
        OsStr::new("-p"),
        binary_path.as_os_str(),
    ];
    let out = run_command_bounded_os(
        "powershell.exe",
        &args,
        &[],
        TRUST_PROBE_TIMEOUT,
        TRUST_PROBE_MAX_BYTES,
    );
    match out {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            parse_windows_authenticode_json(&stdout, sha256)
        }
        Ok(o) => BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256,
            detail: format!("Authenticode probe failed (exit {})", o.status),
        },
        Err(BoundedCommandError::TimedOut) => BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256,
            detail: "Authenticode probe timed out".to_string(),
        },
        Err(err) => BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256,
            detail: format!("PowerShell unavailable: {err}"),
        },
    }
}

/// Pure parser for Windows `Get-AuthenticodeSignature` JSON summary (zero extra dependencies).
#[must_use]
pub fn parse_windows_authenticode_json(json_str: &str, sha256: Option<String>) -> BinaryTrustInfo {
    fn extract_json_string_field(raw: &str, field: &str) -> Option<String> {
        let needle = format!("\"{field}\"");
        let pos = raw.find(&needle)?;
        let rest = raw[pos + needle.len()..].trim_start();
        let rest = rest.strip_prefix(':')?.trim_start();
        if rest.starts_with("null") {
            return None;
        }
        let rest = rest.strip_prefix('"')?;
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(out),
                '\\' => {
                    if let Some(esc) = chars.next() {
                        match esc {
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            other => out.push(other),
                        }
                    }
                }
                other => out.push(other),
            }
        }
        None
    }

    let trimmed = json_str.trim();
    if let Some(status_str) = extract_json_string_field(trimmed, "Status") {
        let subject = extract_json_string_field(trimmed, "Subject");
        let is_ms = subject.as_deref().is_some_and(|s| {
            s.contains("Microsoft Corporation") || s.contains("Microsoft Windows")
        });
        let status = match status_str.as_str() {
            "Valid" if is_ms => TrustStatus::VerifiedOs,
            "Valid" => TrustStatus::VerifiedThirdParty,
            "NotSigned" => TrustStatus::Unsigned,
            "HashMismatch" | "NotTrusted" | "UnknownError" => TrustStatus::InvalidSignature,
            _ => TrustStatus::Unknown,
        };
        return BinaryTrustInfo {
            status,
            publisher: subject.clone(),
            authority: subject,
            sha256,
            detail: format!("Authenticode status: {status_str}"),
        };
    }
    BinaryTrustInfo {
        status: TrustStatus::Unknown,
        publisher: None,
        authority: None,
        sha256,
        detail: "unparsable Authenticode output".to_string(),
    }
}

#[cfg(target_os = "linux")]
fn verify_linux_package_owner(binary_path: &Path, sha256: Option<String>) -> BinaryTrustInfo {
    let canonical =
        std::fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());
    for (prog, args, distro_label) in [
        ("pacman", vec!["-Qoq"], "pacman"),
        ("dpkg", vec!["-S"], "dpkg"),
        ("rpm", vec!["-qf", "--qf", "%{NAME}\n"], "rpm"),
    ] {
        let mut os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        os_args.push(canonical.as_os_str());
        if let Ok(out) = run_command_bounded_os(
            prog,
            &os_args,
            &[("LC_ALL", "C")],
            TRUST_PROBE_TIMEOUT,
            TRUST_PROBE_MAX_BYTES,
        ) && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !text.is_empty() {
                let pkg = text
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let is_system_bin = canonical.starts_with("/usr/")
                    || canonical.starts_with("/bin/")
                    || canonical.starts_with("/sbin/")
                    || canonical.starts_with("/lib/");
                return BinaryTrustInfo {
                    status: if is_system_bin {
                        TrustStatus::VerifiedOs
                    } else {
                        TrustStatus::VerifiedThirdParty
                    },
                    publisher: Some(pkg.clone()),
                    authority: Some(distro_label.to_string()),
                    sha256,
                    detail: format!("owned by {distro_label} package `{pkg}`"),
                };
            }
        }
    }
    BinaryTrustInfo {
        status: TrustStatus::Unsigned,
        publisher: None,
        authority: None,
        sha256,
        detail: "not owned by any detected system package manager".to_string(),
    }
}

fn detect_fs_and_ssd(path: &Path) -> (Option<String>, Option<bool>) {
    #[cfg(target_os = "linux")]
    {
        let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut best_mount_len = 0usize;
        let mut best_fs: Option<String> = None;
        let mut best_dev: Option<String> = None;
        if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
            for line in mounts.lines() {
                let mut parts = line.split_whitespace();
                let (Some(dev), Some(mnt), Some(fs)) = (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if target.starts_with(mnt) && mnt.len() >= best_mount_len {
                    best_mount_len = mnt.len();
                    best_fs = Some(fs.to_string());
                    best_dev = Some(dev.to_string());
                }
            }
        }
        let is_ssd = best_dev.as_deref().and_then(|dev| {
            let base = dev.rsplit('/').next()?;
            let disk = base.trim_end_matches(|c: char| c.is_ascii_digit());
            let disk = disk.strip_suffix('p').unwrap_or(disk);
            let rot =
                std::fs::read_to_string(format!("/sys/block/{disk}/queue/rotational")).ok()?;
            match rot.trim() {
                "0" => Some(true),
                "1" => Some(false),
                _ => None,
            }
        });
        (best_fs, is_ssd)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = path;
        (Some("apfs".to_string()), Some(true))
    }
    #[cfg(target_os = "windows")]
    {
        let _ = path;
        (Some("ntfs".to_string()), None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = path;
        (None, None)
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency pure-Rust FIPS 180-4 SHA-256
// ---------------------------------------------------------------------------

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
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
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k_i, &w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let next = [a, b, c, d, e, f, g, h];
        for (s, n) in self.state.iter_mut().zip(next) {
            *s = s.wrapping_add(n);
        }
    }

    fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bits;
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = [0u8; 64];
            let need = 64 - self.buf_len;
            self.update(&pad[..need]);
        }
        let pad = [0u8; 56];
        let zeros = 56 - self.buf_len;
        if zeros > 0 {
            self.buf[self.buf_len..56].copy_from_slice(&pad[..zeros]);
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let final_block = self.buf;
        self.compress(&final_block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            for shift in (0..8).rev() {
                let nibble = ((word >> (shift * 4)) & 0x0f) as u8;
                let ch = if nibble < 10 {
                    (b'0' + nibble) as char
                } else {
                    (b'a' + (nibble - 10)) as char
                };
                out.push(ch);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_macos_and_windows_signature_outputs() {
        let apple = "Authority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nTeamIdentifier=not set\n";
        let info = parse_macos_codesign_info(apple, None);
        assert_eq!(info.status, TrustStatus::VerifiedOs);

        let adhoc = "Signature=adhoc\n";
        assert_eq!(
            parse_macos_codesign_info(adhoc, None).status,
            TrustStatus::Unsigned
        );

        let win = r#"{"Status":"Valid","Subject":"CN=Microsoft Windows, O=Microsoft Corporation"}"#;
        assert_eq!(
            parse_windows_authenticode_json(win, None).status,
            TrustStatus::VerifiedOs
        );
        let win_bad = r#"{"Status":"HashMismatch","Subject":"CN=Bad"}"#;
        assert_eq!(
            parse_windows_authenticode_json(win_bad, None).status,
            TrustStatus::InvalidSignature
        );
    }
}
