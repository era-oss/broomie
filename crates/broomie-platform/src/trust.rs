//! Local-first binary code-signature/package-owner trust verification, pure-Rust FIPS 180-4
//! SHA-256 hashing, and NIST SP 800-88 Rev. 2 storage media honesty probes.

use std::collections::HashMap;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Duration;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "macos")]
use crate::cmd::BoundedCommandError;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::cmd::run_command_bounded_os;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const TRUST_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(any(target_os = "linux", target_os = "macos"))]
const TRUST_PROBE_MAX_BYTES: usize = 128 * 1024;
const TRUST_CACHE_MAX_ENTRIES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrustCacheKey {
    path: PathBuf,
    len: u64,
    mtime_nanos: Option<u128>,
}

#[derive(Debug, Default)]
struct TrustCache {
    next_seq: u64,
    entries: HashMap<TrustCacheKey, (u64, BinaryTrustInfo)>,
}

impl TrustCache {
    fn get(&mut self, key: &TrustCacheKey) -> Option<BinaryTrustInfo> {
        let next_seq = self.next_seq.saturating_add(1);
        let (seq, info) = self.entries.get_mut(key)?;
        self.next_seq = next_seq;
        *seq = next_seq;
        Some(info.clone())
    }

    fn insert(&mut self, key: TrustCacheKey, value: BinaryTrustInfo) {
        if self.entries.len() >= TRUST_CACHE_MAX_ENTRIES && !self.entries.contains_key(&key) {
            self.evict_oldest_half();
        }
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.insert(key, (self.next_seq, value));
    }

    fn evict_oldest_half(&mut self) {
        let target_len = TRUST_CACHE_MAX_ENTRIES / 2;
        if self.entries.len() <= target_len {
            return;
        }
        let mut seqs: Vec<u64> = self.entries.values().map(|(seq, _)| *seq).collect();
        seqs.sort_unstable();
        let drop_count = self.entries.len() - target_len;
        let cutoff = seqs[drop_count - 1];
        self.entries.retain(|_, (seq, _)| *seq > cutoff);
    }
}

fn trust_cache() -> &'static Mutex<TrustCache> {
    static CACHE: OnceLock<Mutex<TrustCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(TrustCache::default()))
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

/// Computes raw 32-byte FIPS 180-4 SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_bytes()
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
    {
        let mut guard = trust_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = guard.get(&cache_key) {
            return cached;
        }
    }

    // Cap local hashing at 256 MiB to keep audits responsive; hash `&cache_key.path`
    // (canonicalized target) so symlinked binaries like `/bin/sh` still get hashed (PLAT-09).
    let sha256 = sha256_file_hex(&cache_key.path, 256 * 1024 * 1024);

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

    trust_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(cache_key, result.clone());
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
        OsStr::new("--"),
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
                OsStr::new("--"),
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
            let mut info = parse_macos_codesign_info(&stderr, sha256);
            if info.status == TrustStatus::VerifiedOs {
                let anchor_args = [
                    OsStr::new("--verify"),
                    OsStr::new("-R=anchor apple"),
                    OsStr::new("--"),
                    binary_path.as_os_str(),
                ];
                let anchored_apple = run_command_bounded_os(
                    "codesign",
                    &anchor_args,
                    &[],
                    TRUST_PROBE_TIMEOUT,
                    TRUST_PROBE_MAX_BYTES,
                )
                .is_ok_and(|o| o.status.success());
                if !anchored_apple {
                    info.status = TrustStatus::VerifiedThirdParty;
                    info.detail =
                        "verified macOS signature (not anchored to Apple OS root)".to_string();
                }
            }
            info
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
    let mut leaf_authority: Option<String> = None;
    let mut team_id: Option<String> = None;
    let mut saw_apple_ca = false;
    let mut authority_count = 0usize;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if let Some(auth) = trimmed.strip_prefix("Authority=") {
            authority_count += 1;
            if leaf_authority.is_none() {
                leaf_authority = Some(auth.to_string());
            }
            if auth == "Apple Root CA" || auth == "Apple Code Signing Certification Authority" {
                saw_apple_ca = true;
            }
        } else if let Some(tid) = trimmed.strip_prefix("TeamIdentifier=")
            && tid != "not set"
            && !tid.is_empty()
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
    let is_apple_os = leaf_authority.as_deref() == Some("Software Signing")
        && team_id.is_none()
        && (authority_count <= 1 || saw_apple_ca);
    let status = if is_apple_os {
        TrustStatus::VerifiedOs
    } else if leaf_authority.is_some() {
        TrustStatus::VerifiedThirdParty
    } else {
        TrustStatus::Unsigned
    };
    BinaryTrustInfo {
        status,
        publisher: leaf_authority.clone(),
        authority: team_id.or(leaf_authority),
        sha256,
        detail: if is_apple_os {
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
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS,
        CERT_CONTEXT, CERT_NAME_RDN_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
        CertVerifyCertificateChainPolicy,
    };
    use windows_sys::Win32::Security::WinTrust::{
        CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO,
        WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::{BOOL, GUID, PCWSTR};

    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
    const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004_u32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111_u32 as i32;
    const TRUST_E_FAIL: i32 = 0x800B_010B_u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
    const CERT_E_EXPIRED: i32 = 0x800B_0101_u32 as i32;
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
    const CERT_E_CHAINING: i32 = 0x800B_010A_u32 as i32;
    const CERT_E_REVOKED: i32 = 0x800B_010C_u32 as i32;
    const CERT_E_UNTRUSTEDTESTROOT: i32 = 0x800B_010D_u32 as i32;
    const CERT_E_WRONG_USAGE: i32 = 0x800B_0110_u32 as i32;
    const GENERIC_READ: u32 = 0x8000_0000;

    #[repr(C)]
    struct WinCatalogInfo {
        cb_struct: u32,
        wsz_catalog_file: [u16; 260],
    }

    fn extract_cert_names(cert_ctx: *const CERT_CONTEXT) -> (Option<String>, Option<String>) {
        if cert_ctx.is_null() {
            return (None, None);
        }
        let mut buf = vec![0u16; 512];
        let mut simple_name = None;
        let mut rdn_name = None;
        // SAFETY: `cert_ctx` is a valid `CERT_CONTEXT` and `buf` holds 512 UTF-16 code units.
        let len = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                std::ptr::null(),
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(512),
            )
        };
        if len > 1 {
            simple_name = Some(String::from_utf16_lossy(&buf[..(len as usize - 1)]));
        }
        buf.fill(0);
        // SAFETY: `cert_ctx` is a valid `CERT_CONTEXT` and `buf` holds 512 UTF-16 code units.
        let rdn_len = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_RDN_TYPE,
                0,
                std::ptr::null(),
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(512),
            )
        };
        if rdn_len > 1 {
            rdn_name = Some(String::from_utf16_lossy(&buf[..(rdn_len as usize - 1)]));
        }
        (simple_name, rdn_name)
    }

    fn inspect_wintrust_state(
        wintrust_mod: *mut c_void,
        h_state_data: HANDLE,
    ) -> (bool, Option<String>, Option<String>) {
        if wintrust_mod.is_null() || h_state_data.is_null() {
            return (false, None, None);
        }
        type FnProvData = unsafe extern "system" fn(HANDLE) -> *mut c_void;
        type FnGetSigner =
            unsafe extern "system" fn(*mut c_void, u32, BOOL, u32) -> *mut CRYPT_PROVIDER_SGNR;

        // SAFETY: `wintrust_mod` is a valid loaded `wintrust.dll` handle.
        let p_prov = unsafe {
            GetProcAddress(
                wintrust_mod,
                c"WTHelperProvDataFromStateData".as_ptr().cast(),
            )
        };
        // SAFETY: Same loaded `wintrust.dll` handle.
        let p_sgnr = unsafe {
            GetProcAddress(
                wintrust_mod,
                c"WTHelperGetProvSignerFromChain".as_ptr().cast(),
            )
        };
        let (Some(prov_raw), Some(sgnr_raw)) = (p_prov, p_sgnr) else {
            return (false, None, None);
        };
        // SAFETY: Signature matches `wintrust.h` `WTHelperProvDataFromStateData`.
        let wt_prov: FnProvData = unsafe { std::mem::transmute(prov_raw) };
        // SAFETY: Signature matches `wintrust.h` `WTHelperGetProvSignerFromChain`.
        let wt_sgnr: FnGetSigner = unsafe { std::mem::transmute(sgnr_raw) };

        // SAFETY: `h_state_data` is live between `WTD_STATEACTION_VERIFY` and `WTD_STATEACTION_CLOSE`.
        let prov_data = unsafe { wt_prov(h_state_data) };
        if prov_data.is_null() {
            return (false, None, None);
        }
        // SAFETY: `prov_data` is non-null `CRYPT_PROVIDER_DATA`.
        let sgnr = unsafe { wt_sgnr(prov_data, 0, 0, 0) };
        if sgnr.is_null() {
            return (false, None, None);
        }
        // SAFETY: `sgnr` is a valid `CRYPT_PROVIDER_SGNR` owned by `h_state_data`.
        let sgnr_ref = unsafe { &*sgnr };

        let mut is_ms_root = false;
        if !sgnr_ref.pChainContext.is_null() {
            let policy_para = CERT_CHAIN_POLICY_PARA {
                cbSize: u32::try_from(std::mem::size_of::<CERT_CHAIN_POLICY_PARA>()).unwrap_or(0),
                dwFlags: 0,
                pvExtraPolicyPara: std::ptr::null_mut(),
            };
            let mut policy_status = CERT_CHAIN_POLICY_STATUS {
                cbSize: u32::try_from(std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>()).unwrap_or(0),
                ..Default::default()
            };
            // SAFETY: `pChainContext` is a valid `CERT_CHAIN_CONTEXT` and structs are sized accurately.
            let ok = unsafe {
                CertVerifyCertificateChainPolicy(
                    CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                    sgnr_ref.pChainContext,
                    &policy_para,
                    &mut policy_status,
                )
            };
            is_ms_root = ok != 0 && policy_status.dwError == 0;
        }

        let (publisher, subject_rdn) =
            if sgnr_ref.csCertChain > 0 && !sgnr_ref.pasCertChain.is_null() {
                // SAFETY: `pasCertChain` points to `csCertChain >= 1` `CRYPT_PROVIDER_CERT` elements.
                let leaf_cert = unsafe { (*sgnr_ref.pasCertChain).pCert };
                extract_cert_names(leaf_cert)
            } else {
                (None, None)
            };

        (is_ms_root, publisher, subject_rdn)
    }

    fn verify_catalog_signature(
        wintrust_mod: *mut c_void,
        wide_path: &[u16],
    ) -> Option<(i32, bool, Option<String>, Option<String>)> {
        if wintrust_mod.is_null() {
            return None;
        }
        type FnAcquireCtx2 =
            unsafe extern "system" fn(*mut isize, *const GUID, PCWSTR, *const c_void, u32) -> BOOL;
        type FnAcquireCtx = unsafe extern "system" fn(*mut isize, *const GUID, u32) -> BOOL;
        type FnCalcHash2 = unsafe extern "system" fn(isize, HANDLE, *mut u32, *mut u8, u32) -> BOOL;
        type FnCalcHash = unsafe extern "system" fn(HANDLE, *mut u32, *mut u8, u32) -> BOOL;
        type FnEnumCat = unsafe extern "system" fn(isize, *const u8, u32, u32, *mut isize) -> isize;
        type FnCatInfo = unsafe extern "system" fn(isize, *mut WinCatalogInfo, u32) -> BOOL;
        type FnRelCat = unsafe extern "system" fn(isize, isize, u32) -> BOOL;
        type FnRelCtx = unsafe extern "system" fn(isize, u32) -> BOOL;

        // SAFETY: `wintrust_mod` is a valid loaded `wintrust.dll` module.
        let p_enum = unsafe {
            GetProcAddress(
                wintrust_mod,
                c"CryptCATAdminEnumCatalogFromHash".as_ptr().cast(),
            )
        };
        // SAFETY: `wintrust_mod` is a valid loaded `wintrust.dll` module.
        let p_info = unsafe {
            GetProcAddress(
                wintrust_mod,
                c"CryptCATCatalogInfoFromContext".as_ptr().cast(),
            )
        };
        // SAFETY: `wintrust_mod` is a valid loaded `wintrust.dll` module.
        let p_rel_cat = unsafe {
            GetProcAddress(
                wintrust_mod,
                c"CryptCATAdminReleaseCatalogContext".as_ptr().cast(),
            )
        };
        // SAFETY: `wintrust_mod` is a valid loaded `wintrust.dll` module.
        let p_rel_ctx =
            unsafe { GetProcAddress(wintrust_mod, c"CryptCATAdminReleaseContext".as_ptr().cast()) };
        let (Some(enum_raw), Some(info_raw), Some(rel_cat_raw), Some(rel_ctx_raw)) =
            (p_enum, p_info, p_rel_cat, p_rel_ctx)
        else {
            return None;
        };

        // SAFETY: Signature matches `mscat.h` `CryptCATAdminEnumCatalogFromHash`.
        let cat_enum: FnEnumCat = unsafe { std::mem::transmute(enum_raw) };
        // SAFETY: Signature matches `mscat.h` `CryptCATCatalogInfoFromContext`.
        let cat_info_fn: FnCatInfo = unsafe { std::mem::transmute(info_raw) };
        // SAFETY: Signature matches `mscat.h` `CryptCATAdminReleaseCatalogContext`.
        let cat_rel_cat: FnRelCat = unsafe { std::mem::transmute(rel_cat_raw) };
        // SAFETY: Signature matches `mscat.h` `CryptCATAdminReleaseContext`.
        let cat_rel_ctx: FnRelCtx = unsafe { std::mem::transmute(rel_ctx_raw) };

        let mut h_cat_admin: isize = 0;
        let mut using_ctx2 = false;
        let sha256_alg: Vec<u16> = "SHA256\0".encode_utf16().collect();
        // SAFETY: Querying `wintrust.dll` exports.
        if let Some(p_acq2) = unsafe {
            GetProcAddress(
                wintrust_mod,
                c"CryptCATAdminAcquireContext2".as_ptr().cast(),
            )
        } {
            // SAFETY: Signature matches `CryptCATAdminAcquireContext2`.
            let acq2: FnAcquireCtx2 = unsafe { std::mem::transmute(p_acq2) };
            // SAFETY: `h_cat_admin` and `sha256_alg` are valid.
            if unsafe {
                acq2(
                    &mut h_cat_admin,
                    std::ptr::null(),
                    sha256_alg.as_ptr(),
                    std::ptr::null(),
                    0,
                )
            } != 0
            {
                using_ctx2 = true;
            }
        }
        if h_cat_admin == 0 {
            // SAFETY: Querying fallback `CryptCATAdminAcquireContext`.
            let p_acq = unsafe {
                GetProcAddress(wintrust_mod, c"CryptCATAdminAcquireContext".as_ptr().cast())
            }?;
            // SAFETY: Signature matches `CryptCATAdminAcquireContext`.
            let acq: FnAcquireCtx = unsafe { std::mem::transmute(p_acq) };
            // SAFETY: `h_cat_admin` is valid stack output.
            if unsafe { acq(&mut h_cat_admin, std::ptr::null(), 0) } == 0 {
                return None;
            }
        }

        // SAFETY: `wide_path` is NUL-terminated UTF-16.
        let h_file = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if h_file.is_null() || h_file == INVALID_HANDLE_VALUE {
            // SAFETY: `h_cat_admin` was acquired above.
            unsafe {
                let _ = cat_rel_ctx(h_cat_admin, 0);
            }
            return None;
        }

        let mut hash_len: u32 = 0;
        let mut hash = Vec::new();
        let hash_ok = if using_ctx2 {
            // SAFETY: `wintrust_mod` is a valid loaded `wintrust.dll` module.
            if let Some(p_calc2) = unsafe {
                GetProcAddress(
                    wintrust_mod,
                    c"CryptCATAdminCalcHashFromFileHandle2".as_ptr().cast(),
                )
            } {
                // SAFETY: Signature matches `CryptCATAdminCalcHashFromFileHandle2`.
                let calc2: FnCalcHash2 = unsafe { std::mem::transmute(p_calc2) };
                // SAFETY: Query buffer size first, then fill.
                let _ =
                    unsafe { calc2(h_cat_admin, h_file, &mut hash_len, std::ptr::null_mut(), 0) };
                if hash_len > 0 {
                    hash.resize(hash_len as usize, 0);
                    // SAFETY: `hash` was resized to `hash_len` bytes and handles are valid.
                    unsafe { calc2(h_cat_admin, h_file, &mut hash_len, hash.as_mut_ptr(), 0) != 0 }
                } else {
                    false
                }
            } else {
                false
            }
        } else if let Some(p_calc) = {
            // SAFETY: `wintrust_mod` is a valid loaded `wintrust.dll` module.
            unsafe {
                GetProcAddress(
                    wintrust_mod,
                    c"CryptCATAdminCalcHashFromFileHandle".as_ptr().cast(),
                )
            }
        } {
            // SAFETY: Signature matches `CryptCATAdminCalcHashFromFileHandle`.
            let calc: FnCalcHash = unsafe { std::mem::transmute(p_calc) };
            // SAFETY: Query buffer size first, then fill.
            let _ = unsafe { calc(h_file, &mut hash_len, std::ptr::null_mut(), 0) };
            if hash_len > 0 {
                hash.resize(hash_len as usize, 0);
                // SAFETY: `hash` was resized to `hash_len` bytes and `h_file` is valid.
                unsafe { calc(h_file, &mut hash_len, hash.as_mut_ptr(), 0) != 0 }
            } else {
                false
            }
        } else {
            false
        };

        if !hash_ok || hash_len == 0 {
            // SAFETY: Release file handle and catalog admin context.
            unsafe {
                CloseHandle(h_file);
                let _ = cat_rel_ctx(h_cat_admin, 0);
            }
            return None;
        }
        hash.truncate(hash_len as usize);
        let mut member_tag = String::with_capacity(hash.len() * 2);
        for &b in &hash {
            use std::fmt::Write;
            write!(member_tag, "{b:02X}").ok();
        }
        let mut member_tag_w: Vec<u16> = member_tag.encode_utf16().collect();
        member_tag_w.push(0);

        let mut prev_cat: isize = 0;
        let mut best: Option<(i32, bool, Option<String>, Option<String>)> = None;
        loop {
            // SAFETY: `h_cat_admin` and `hash` are valid; `prev_cat` tracks enumeration cursor.
            let cat_ctx = unsafe {
                cat_enum(
                    h_cat_admin,
                    hash.as_ptr(),
                    hash.len() as u32,
                    0,
                    &mut prev_cat,
                )
            };
            if cat_ctx == 0 {
                break;
            }
            let mut cat_info = WinCatalogInfo {
                cb_struct: u32::try_from(std::mem::size_of::<WinCatalogInfo>()).unwrap_or(0),
                wsz_catalog_file: [0u16; 260],
            };
            // SAFETY: `cat_ctx` and `cat_info` are valid.
            if unsafe { cat_info_fn(cat_ctx, &mut cat_info, 0) } != 0 {
                let mut wci = WINTRUST_CATALOG_INFO {
                    cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_CATALOG_INFO>())
                        .unwrap_or(0),
                    dwCatalogVersion: 0,
                    pcwszCatalogFilePath: cat_info.wsz_catalog_file.as_ptr(),
                    pcwszMemberTag: member_tag_w.as_ptr(),
                    pcwszMemberFilePath: wide_path.as_ptr(),
                    hMemberFile: h_file,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: hash.len() as u32,
                    pcCatalogContext: std::ptr::null_mut(),
                    hCatAdmin: h_cat_admin,
                };
                let mut td = WINTRUST_DATA {
                    cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
                    dwUIChoice: WTD_UI_NONE,
                    fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
                    dwUnionChoice: WTD_CHOICE_CATALOG,
                    Anonymous: WINTRUST_DATA_0 { pCatalog: &mut wci },
                    dwStateAction: WTD_STATEACTION_VERIFY,
                    dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                    ..Default::default()
                };
                let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                // SAFETY: `action_guid` and `td` point to live stack buffers.
                let hr = unsafe {
                    WinVerifyTrust(
                        INVALID_HANDLE_VALUE,
                        &mut action_guid,
                        (&mut td as *mut WINTRUST_DATA).cast::<c_void>(),
                    )
                };
                let (is_ms_root, pub_name, rdn) = if hr == 0 {
                    inspect_wintrust_state(wintrust_mod, td.hWVTStateData)
                } else {
                    (false, None, None)
                };
                td.dwStateAction = WTD_STATEACTION_CLOSE;
                // SAFETY: Close `hWVTStateData` allocated by `WTD_STATEACTION_VERIFY`.
                unsafe {
                    WinVerifyTrust(
                        INVALID_HANDLE_VALUE,
                        &mut action_guid,
                        (&mut td as *mut WINTRUST_DATA).cast::<c_void>(),
                    );
                }
                if hr == 0 {
                    best = Some((hr, is_ms_root, pub_name, rdn));
                    // SAFETY: Release current catalog context and break on verified match.
                    unsafe {
                        let _ = cat_rel_cat(h_cat_admin, cat_ctx, 0);
                    }
                    break;
                }
                best = Some((hr, false, None, None));
            }
            prev_cat = cat_ctx;
        }

        // SAFETY: Clean up open file handle and catalog admin context.
        unsafe {
            CloseHandle(h_file);
            let _ = cat_rel_ctx(h_cat_admin, 0);
        }
        best
    }

    let mut wide_path: Vec<u16> = binary_path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let dll_name: Vec<u16> = "wintrust.dll\0".encode_utf16().collect();
    // SAFETY: Load `wintrust.dll` strictly from System32 to avoid DLL planting (PLAT-10).
    let wintrust_mod = unsafe {
        LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
        pcwszFilePath: wide_path.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut trust_data = WINTRUST_DATA {
        cbStruct: u32::try_from(std::mem::size_of::<WINTRUST_DATA>()).unwrap_or(0),
        dwUIChoice: WTD_UI_NONE,
        // Use cached revocation checks locally (zero outbound network) without disabling revocation (PLAT-09).
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    // SAFETY: `action_guid` and `trust_data` are initialized WinTrust structs pointing to
    // NUL-terminated `wide_path`. `INVALID_HANDLE_VALUE` disables interactive UI prompts.
    let mut hr = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast::<c_void>(),
        )
    };

    let (mut is_ms_root, mut publisher, mut subject_rdn) = if hr == 0 {
        inspect_wintrust_state(wintrust_mod, trust_data.hWVTStateData)
    } else {
        (false, None, None)
    };

    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: Matches `WTD_STATEACTION_VERIFY` to release WinTrust provider state handle.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast::<c_void>(),
        );
    }

    if publisher.is_none() && subject_rdn.is_none() && hr == 0 {
        let (p, r) = extract_windows_signer_names(&wide_path);
        publisher = p;
        subject_rdn = r;
    }

    // Fall back to Windows catalog signature verification (`WTD_CHOICE_CATALOG`) for inbox OS
    // binaries (e.g., `svchost.exe`) that have no embedded PE signature (PLAT-09).
    if hr == TRUST_E_NOSIGNATURE
        && let Some((cat_hr, cat_ms_root, cat_pub, cat_rdn)) =
            verify_catalog_signature(wintrust_mod, &wide_path)
    {
        hr = cat_hr;
        is_ms_root = cat_ms_root;
        publisher = cat_pub;
        subject_rdn = cat_rdn;
    }

    if !wintrust_mod.is_null() {
        // SAFETY: `wintrust_mod` was loaded via `LoadLibraryExW`.
        unsafe { FreeLibrary(wintrust_mod) };
    }

    let is_ms_subject = publisher
        .as_deref()
        .is_some_and(|s| s.contains("Microsoft Corporation") || s.contains("Microsoft Windows"))
        || subject_rdn.as_deref().is_some_and(|s| {
            s.contains("Microsoft Corporation") || s.contains("Microsoft Windows")
        });
    let is_ms = is_ms_root && is_ms_subject;

    let (status, detail) = match hr {
        0 => (
            if is_ms {
                TrustStatus::VerifiedOs
            } else {
                TrustStatus::VerifiedThirdParty
            },
            if is_ms {
                "verified Windows OS Authenticode signature".to_string()
            } else {
                "verified Windows third-party Authenticode signature".to_string()
            },
        ),
        TRUST_E_NOSIGNATURE | TRUST_E_PROVIDER_UNKNOWN | TRUST_E_SUBJECT_FORM_UNKNOWN => (
            TrustStatus::Unsigned,
            format!(
                "unsigned Windows binary (WinVerifyTrust 0x{:08X})",
                hr as u32
            ),
        ),
        TRUST_E_BAD_DIGEST
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | TRUST_E_EXPLICIT_DISTRUST
        | TRUST_E_FAIL
        | CERT_E_EXPIRED
        | CERT_E_UNTRUSTEDROOT
        | CERT_E_CHAINING
        | CERT_E_REVOKED
        | CERT_E_UNTRUSTEDTESTROOT
        | CERT_E_WRONG_USAGE => (
            TrustStatus::InvalidSignature,
            format!(
                "invalid Windows Authenticode signature (0x{:08X})",
                hr as u32
            ),
        ),
        other => (
            TrustStatus::Unknown,
            format!("WinVerifyTrust returned 0x{:08X}", other as u32),
        ),
    };

    BinaryTrustInfo {
        status,
        publisher: publisher.or_else(|| subject_rdn.clone()),
        authority: subject_rdn,
        sha256,
        detail,
    }
}

#[cfg(target_os = "windows")]
fn extract_windows_signer_names(wide_path: &[u16]) -> (Option<String>, Option<String>) {
    use std::ffi::c_void;

    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_RDN_TYPE,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
        CMSG_SIGNER_INFO_PARAM, CertCloseStore, CertFindCertificateInStore,
        CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose, CryptMsgGetParam,
        CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let mut enc: u32 = 0;
    let mut content_type: u32 = 0;
    let mut format_type: u32 = 0;
    let mut h_store: HCERTSTORE = std::ptr::null_mut();
    let mut h_msg: *mut c_void = std::ptr::null_mut();

    // SAFETY: `wide_path` is NUL-terminated UTF-16 and output pointers are valid stack locations.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast::<c_void>(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut enc,
            &mut content_type,
            &mut format_type,
            &mut h_store,
            &mut h_msg,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || h_msg.is_null() || h_store.is_null() {
        if !h_msg.is_null() {
            // SAFETY: `h_msg` was opened by `CryptQueryObject`.
            unsafe { CryptMsgClose(h_msg) };
        }
        if !h_store.is_null() {
            // SAFETY: `h_store` was opened by `CryptQueryObject`.
            unsafe { CertCloseStore(h_store, 0) };
        }
        return (None, None);
    }

    let mut signer_size: u32 = 0;
    // SAFETY: Querying required buffer length for `CMSG_SIGNER_INFO_PARAM`.
    let size_ok = unsafe {
        CryptMsgGetParam(
            h_msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            std::ptr::null_mut(),
            &mut signer_size,
        )
    };
    if size_ok == 0 || (signer_size as usize) < std::mem::size_of::<CMSG_SIGNER_INFO>() {
        // SAFETY: Closing handles acquired from `CryptQueryObject`.
        unsafe {
            CryptMsgClose(h_msg);
            CertCloseStore(h_store, 0);
        }
        return (None, None);
    }

    let mut signer_buf = vec![0u8; signer_size as usize];
    // SAFETY: `signer_buf` has exact length `signer_size`.
    let param_ok = unsafe {
        CryptMsgGetParam(
            h_msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            signer_buf.as_mut_ptr().cast::<c_void>(),
            &mut signer_size,
        )
    };
    if param_ok == 0 {
        // SAFETY: Closing handles acquired from `CryptQueryObject`.
        unsafe {
            CryptMsgClose(h_msg);
            CertCloseStore(h_store, 0);
        }
        return (None, None);
    }

    // SAFETY: `signer_buf` was populated with a valid `CMSG_SIGNER_INFO` header.
    let signer_info =
        unsafe { std::ptr::read_unaligned(signer_buf.as_ptr().cast::<CMSG_SIGNER_INFO>()) };
    // SAFETY: `CERT_INFO` is POD; only `Issuer` and `SerialNumber` are read by `CERT_FIND_SUBJECT_CERT`.
    let mut cert_info: CERT_INFO = unsafe { std::mem::zeroed() };
    cert_info.Issuer = signer_info.Issuer;
    cert_info.SerialNumber = signer_info.SerialNumber;

    // SAFETY: `h_store` and `cert_info` are valid for `CERT_FIND_SUBJECT_CERT`.
    let cert_ctx: *const CERT_CONTEXT = unsafe {
        CertFindCertificateInStore(
            h_store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            (&cert_info as *const CERT_INFO).cast::<c_void>(),
            std::ptr::null(),
        )
    };

    let (mut simple_name, mut rdn_name) = (None, None);
    if !cert_ctx.is_null() {
        let mut buf = vec![0u16; 512];
        // SAFETY: `cert_ctx` is non-null and `buf` holds 512 UTF-16 code units.
        let len = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                std::ptr::null(),
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(512),
            )
        };
        if len > 1 {
            simple_name = Some(String::from_utf16_lossy(&buf[..(len as usize - 1)]));
        }

        buf.fill(0);
        // SAFETY: `cert_ctx` is non-null and `buf` holds 512 UTF-16 code units.
        let rdn_len = unsafe {
            CertGetNameStringW(
                cert_ctx,
                CERT_NAME_RDN_TYPE,
                0,
                std::ptr::null(),
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(512),
            )
        };
        if rdn_len > 1 {
            rdn_name = Some(String::from_utf16_lossy(&buf[..(rdn_len as usize - 1)]));
        }

        // SAFETY: `cert_ctx` was allocated by `CertFindCertificateInStore`.
        unsafe { CertFreeCertificateContext(cert_ctx) };
    }

    // SAFETY: Closing handles acquired from `CryptQueryObject`.
    unsafe {
        CryptMsgClose(h_msg);
        CertCloseStore(h_store, 0);
    }

    (simple_name, rdn_name)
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

/// Normalizes Linux usrmerge legacy root symlink paths (`/bin/...`, `/sbin/...`, `/lib/...`,
/// `/lib64/...`) to their canonical `/usr/...` counterparts for package-owner lookups.
#[must_use]
pub fn normalize_usrmerge_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    for (legacy, merged) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
    ] {
        if let Some(rest) = raw.strip_prefix(legacy) {
            return PathBuf::from(format!("{merged}{rest}"));
        }
    }
    match raw.as_ref() {
        "/bin" => PathBuf::from("/usr/bin"),
        "/sbin" => PathBuf::from("/usr/sbin"),
        "/lib" => PathBuf::from("/usr/lib"),
        "/lib64" => PathBuf::from("/usr/lib64"),
        _ => path.to_path_buf(),
    }
}

/// Pure parser inferring Flatpak app/runtime ownership from anchored system
/// (`/var/lib/flatpak/...`) or user (`<home>/.local/share/flatpak/...`) Flatpak paths.
#[must_use]
pub fn parse_flatpak_owner_from_path(path: &Path) -> Option<(String, String)> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    if normalized.split('/').any(|seg| seg == ".." || seg == ".") {
        return None;
    }

    let after_root = if let Some(rest) = normalized.strip_prefix("/var/lib/flatpak/") {
        rest
    } else if let Some(rest) = normalized.strip_prefix("/root/.local/share/flatpak/") {
        rest
    } else if let Some(rest) = normalized
        .strip_prefix("/home/")
        .or_else(|| normalized.strip_prefix("/var/home/"))
        .or_else(|| normalized.strip_prefix("/Users/"))
    {
        let (_, user_tail) = rest.split_once('/')?;
        user_tail.strip_prefix(".local/share/flatpak/")?
    } else if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME")
        .map(|v| v.to_string_lossy().replace('\\', "/"))
        .filter(|v| v.starts_with('/') && !v.starts_with("/tmp/"))
        && let Some(rest) = normalized.strip_prefix(xdg_data.trim_end_matches('/'))
    {
        rest.strip_prefix("/flatpak/")?
    } else {
        return None;
    };

    let rest = after_root
        .strip_prefix("app/")
        .or_else(|| after_root.strip_prefix("runtime/"))?;
    let app_id = rest.split('/').next().unwrap_or("").trim();
    if app_id.is_empty()
        || !app_id.contains('.')
        || app_id.starts_with('.')
        || app_id.ends_with('.')
        || app_id.starts_with('-')
    {
        return None;
    }
    Some((app_id.to_string(), "flatpak".to_string()))
}

#[cfg(any(target_os = "linux", test))]
fn escape_dpkg_search_pattern(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        if matches!(ch, '\\' | '*' | '?' | '[' | ']') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Pure parser inferring Snap package ownership from `/snap/<pkg>/...` paths.
#[must_use]
pub fn parse_snap_owner_from_path(path: &Path) -> Option<(String, String)> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let rest = normalized.strip_prefix("/snap/")?;
    let pkg = rest.split('/').next().unwrap_or("").trim();
    if pkg.is_empty() || pkg == "bin" {
        return None;
    }
    Some((pkg.to_string(), "snap".to_string()))
}

/// Pure parser inferring Nix store package ownership from `/nix/store/<hash>-<name>/...`.
#[must_use]
pub fn parse_nix_store_owner_from_path(path: &Path) -> Option<(String, String)> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let rest = normalized.strip_prefix("/nix/store/")?;
    let store_entry = rest.split('/').next().unwrap_or("").trim();
    let (_, pkg_name) = store_entry.split_once('-')?;
    if pkg_name.is_empty() {
        return None;
    }
    Some((pkg_name.to_string(), "nix".to_string()))
}

/// Pure parser for Alpine `apk info --who-owns <path>` output.
#[must_use]
pub fn parse_apk_who_owns_output(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((_, owner)) = trimmed.split_once(" is owned by ") {
            let pkg = owner.trim();
            if !pkg.is_empty() {
                return Some(pkg.to_string());
            }
        }
    }
    None
}

/// Pure parser for Void Linux `xbps-query -o <path>` output.
#[must_use]
pub fn parse_xbps_owner_output(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let lhs = lhs.trim();
            let rhs = rhs.trim();
            let candidate = if lhs.starts_with('/') {
                rhs.split_whitespace().next().unwrap_or("")
            } else {
                lhs.split_whitespace().next().unwrap_or("")
            };
            if !candidate.is_empty() {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

/// Pure parser for openSUSE `zypper se --provides` table output.
#[must_use]
pub fn parse_zypper_owner_output(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() >= 3 && (cols[0] == "i" || cols[0] == "i+") && !cols[1].is_empty() {
            return Some(cols[1].to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn verify_linux_package_owner(binary_path: &Path, sha256: Option<String>) -> BinaryTrustInfo {
    let canonical =
        std::fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.to_path_buf());

    // Fast path for sandboxed / immutable store packages (Flatpak, Snap, Nix), using the
    // canonicalized path only so symlinks inside user-controlled paths cannot spoof ownership.
    if let Some((pkg, mgr)) = parse_flatpak_owner_from_path(canonical.as_path())
        .or_else(|| parse_snap_owner_from_path(canonical.as_path()))
        .or_else(|| parse_nix_store_owner_from_path(canonical.as_path()))
    {
        return BinaryTrustInfo {
            status: TrustStatus::VerifiedThirdParty,
            publisher: Some(pkg.clone()),
            authority: Some(mgr.clone()),
            sha256,
            detail: format!("owned by {mgr} package `{pkg}`"),
        };
    }

    let mut candidates = Vec::new();
    for path in [
        canonical.clone(),
        normalize_usrmerge_path(&canonical),
        binary_path.to_path_buf(),
        normalize_usrmerge_path(binary_path),
    ] {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    }

    let is_system_bin = candidates.iter().any(|p| {
        p.starts_with("/usr/")
            || p.starts_with("/bin/")
            || p.starts_with("/sbin/")
            || p.starts_with("/lib/")
            || p.starts_with("/lib64/")
    });

    for candidate in &candidates {
        let dpkg_escaped = escape_dpkg_search_pattern(&candidate.to_string_lossy());
        for (prog, args, arg_target, distro_label) in [
            (
                "pacman",
                vec!["-Qoq", "--"],
                candidate.as_os_str(),
                "pacman",
            ),
            (
                "dpkg",
                vec!["-S", "--"],
                OsStr::new(dpkg_escaped.as_str()),
                "dpkg",
            ),
            (
                "rpm",
                vec!["-qf", "--qf", "%{NAME}\n", "--"],
                candidate.as_os_str(),
                "rpm",
            ),
            (
                "apk",
                vec!["info", "--who-owns", "--"],
                candidate.as_os_str(),
                "apk",
            ),
            (
                "xbps-query",
                vec!["-o", "--"],
                candidate.as_os_str(),
                "xbps",
            ),
        ] {
            let mut os_args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
            os_args.push(arg_target);
            if let Ok(out) = run_command_bounded_os(
                prog,
                &os_args,
                &[("LC_ALL", "C")],
                TRUST_PROBE_TIMEOUT,
                TRUST_PROBE_MAX_BYTES,
            ) && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                let parsed_pkg = match distro_label {
                    "apk" => parse_apk_who_owns_output(&text),
                    "xbps" => parse_xbps_owner_output(&text),
                    _ => {
                        let first = text
                            .trim()
                            .lines()
                            .next()
                            .unwrap_or("")
                            .split(':')
                            .next()
                            .unwrap_or("")
                            .trim();
                        if first.is_empty() {
                            None
                        } else {
                            Some(first.to_string())
                        }
                    }
                };
                if let Some(pkg) = parsed_pkg {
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

        // openSUSE zypper fallback if `rpm` did not claim the path.
        let path_str = candidate.to_string_lossy();
        let zypper_args = [
            OsStr::new("--non-interactive"),
            OsStr::new("se"),
            OsStr::new("--provides"),
            OsStr::new("--match-exact"),
            OsStr::new("--"),
            OsStr::new(path_str.as_ref()),
        ];
        if let Ok(out) = run_command_bounded_os(
            "zypper",
            &zypper_args,
            &[("LC_ALL", "C")],
            TRUST_PROBE_TIMEOUT,
            TRUST_PROBE_MAX_BYTES,
        ) && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(pkg) = parse_zypper_owner_output(&text) {
                return BinaryTrustInfo {
                    status: if is_system_bin {
                        TrustStatus::VerifiedOs
                    } else {
                        TrustStatus::VerifiedThirdParty
                    },
                    publisher: Some(pkg.clone()),
                    authority: Some("zypper".to_string()),
                    sha256,
                    detail: format!("owned by zypper package `{pkg}`"),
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
            let disk = crate::fs_probe::resolve_linux_base_block_device(dev)?;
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
        detect_fs_and_ssd_macos(path)
    }
    #[cfg(target_os = "windows")]
    {
        detect_fs_and_ssd_windows(path)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = path;
        (None, None)
    }
}

#[cfg(target_os = "macos")]
fn detect_fs_and_ssd_macos(path: &Path) -> (Option<String>, Option<bool>) {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOBSDNameMatching(main_port: u32, options: u32, bsd_name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingService(main_port: u32, matching: *mut c_void) -> u32;
        fn IORegistryEntrySearchCFProperty(
            entry: u32,
            plane: *const c_char,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *const c_void;
        fn IOObjectRelease(object: u32) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFDictionaryGetValue(the_dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFStringGetCString(
            the_string: *const c_void,
            buffer: *mut c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFBooleanGetValue(boolean: *const c_void) -> u8;
        fn CFGetTypeID(cf: *const c_void) -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFRelease(cf: *const c_void);
    }

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_IO_REGISTRY_ITERATE_RECURSIVELY: u32 = 0x0000_0001;
    const K_IO_REGISTRY_ITERATE_PARENTS: u32 = 0x0000_0002;

    let probe_path = path
        .ancestors()
        .find(|p| p.exists())
        .unwrap_or_else(|| Path::new("/"));
    let Ok(c_path) = CString::new(probe_path.as_os_str().as_bytes()) else {
        return (None, None);
    };

    // SAFETY: `libc::statfs` is POD; zeroed memory is valid before passing to `statfs`.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is NUL-terminated and `st` is a valid out buffer.
    if unsafe { libc::statfs(c_path.as_ptr(), &mut st) } != 0 {
        return (None, None);
    }

    // SAFETY: `f_fstypename` is NUL-terminated by the Darwin kernel.
    let fs_name = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .to_ascii_lowercase();
    // SAFETY: `f_mntfromname` is NUL-terminated by the Darwin kernel.
    let mnt_from = unsafe { CStr::from_ptr(st.f_mntfromname.as_ptr()) }
        .to_string_lossy()
        .into_owned();

    let bsd_raw = mnt_from.strip_prefix("/dev/").unwrap_or(&mnt_from);
    let bsd_whole = if let Some(rest) = bsd_raw.strip_prefix("disk") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            bsd_raw.to_string()
        } else {
            format!("disk{digits}")
        }
    } else {
        bsd_raw.to_string()
    };

    let mut is_ssd: Option<bool> = None;
    for candidate_bsd in [bsd_raw, bsd_whole.as_str()] {
        if candidate_bsd.is_empty() {
            continue;
        }
        let Ok(c_bsd) = CString::new(candidate_bsd) else {
            continue;
        };
        // SAFETY: `c_bsd` is NUL-terminated ASCII/UTF-8.
        let matching = unsafe { IOBSDNameMatching(0, 0, c_bsd.as_ptr()) };
        if matching.is_null() {
            continue;
        }
        // SAFETY: `IOServiceGetMatchingService` consumes one reference to `matching`.
        let service = unsafe { IOServiceGetMatchingService(0, matching) };
        if service == 0 {
            continue;
        }

        // SAFETY: Static C string constants with UTF-8 CoreFoundation encoding.
        let key_dev_chars = unsafe {
            CFStringCreateWithCString(
                std::ptr::null(),
                c"Device Characteristics".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        // SAFETY: Static C string constant.
        let key_med_type = unsafe {
            CFStringCreateWithCString(
                std::ptr::null(),
                c"Medium Type".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        // SAFETY: Static C string constant.
        let key_solid_state = unsafe {
            CFStringCreateWithCString(
                std::ptr::null(),
                c"Solid State".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };

        if !key_dev_chars.is_null() && !key_med_type.is_null() {
            // SAFETY: `service` is a valid IORegistryEntry; returned CFTypeRef follows Create Rule.
            let dev_dict = unsafe {
                IORegistryEntrySearchCFProperty(
                    service,
                    c"IOService".as_ptr(),
                    key_dev_chars,
                    std::ptr::null(),
                    K_IO_REGISTRY_ITERATE_RECURSIVELY | K_IO_REGISTRY_ITERATE_PARENTS,
                )
            };
            if !dev_dict.is_null() {
                // SAFETY: `dev_dict` is non-null CFTypeRef; verify dictionary type before access.
                if unsafe { CFGetTypeID(dev_dict) == CFDictionaryGetTypeID() } {
                    // SAFETY: `dev_dict` is a CFDictionary and `key_med_type` is a CFString.
                    let val = unsafe { CFDictionaryGetValue(dev_dict, key_med_type) };
                    // SAFETY: `val` is checked for non-null and CFString type.
                    if !val.is_null() && unsafe { CFGetTypeID(val) == CFStringGetTypeID() } {
                        let mut buf = [0 as c_char; 64];
                        // SAFETY: `buf` holds 64 bytes for UTF-8 C string copy.
                        let ok = unsafe {
                            CFStringGetCString(
                                val,
                                buf.as_mut_ptr(),
                                buf.len() as isize,
                                K_CF_STRING_ENCODING_UTF8,
                            )
                        };
                        if ok != 0 {
                            // SAFETY: `CFStringGetCString` NUL-terminates `buf` on success.
                            let s = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
                            if s == "Solid State" {
                                is_ssd = Some(true);
                            } else if s == "Rotational" {
                                is_ssd = Some(false);
                            }
                        }
                    }
                }
                // SAFETY: `IORegistryEntrySearchCFProperty` returns an owned reference.
                unsafe { CFRelease(dev_dict) };
            }
        }

        if is_ssd.is_none() && !key_solid_state.is_null() {
            // SAFETY: `service` is a valid IORegistryEntry; returned CFTypeRef follows Create Rule.
            let ss_val = unsafe {
                IORegistryEntrySearchCFProperty(
                    service,
                    c"IOService".as_ptr(),
                    key_solid_state,
                    std::ptr::null(),
                    K_IO_REGISTRY_ITERATE_RECURSIVELY | K_IO_REGISTRY_ITERATE_PARENTS,
                )
            };
            if !ss_val.is_null() {
                // SAFETY: Check `CFBoolean` type before calling `CFBooleanGetValue`.
                if unsafe { CFGetTypeID(ss_val) == CFBooleanGetTypeID() } {
                    // SAFETY: `ss_val` is confirmed to be `CFBoolean`.
                    is_ssd = Some(unsafe { CFBooleanGetValue(ss_val) } != 0);
                }
                // SAFETY: `IORegistryEntrySearchCFProperty` returns an owned reference.
                unsafe { CFRelease(ss_val) };
            }
        }

        for cf in [key_dev_chars, key_med_type, key_solid_state] {
            if !cf.is_null() {
                // SAFETY: Each non-null key was created via `CFStringCreateWithCString`.
                unsafe { CFRelease(cf) };
            }
        }
        // SAFETY: `service` was acquired from `IOServiceGetMatchingService`.
        unsafe { IOObjectRelease(service) };

        if is_ssd.is_some() {
            break;
        }
    }

    (Some(fs_name), is_ssd)
}

#[cfg(target_os = "windows")]
fn detect_fs_and_ssd_windows(path: &Path) -> (Option<String>, Option<bool>) {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeInformationW,
        GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
        STORAGE_PROPERTY_QUERY, StorageDeviceSeekPenaltyProperty,
    };

    let probe_path = path.ancestors().find(|p| p.exists()).unwrap_or(path);
    let mut wide_path: Vec<u16> = probe_path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let mut vol_root = vec![0u16; 260];
    // SAFETY: `wide_path` is NUL-terminated UTF-16 and `vol_root` has capacity 260.
    let got_vol = unsafe {
        GetVolumePathNameW(
            wide_path.as_ptr(),
            vol_root.as_mut_ptr(),
            u32::try_from(vol_root.len()).unwrap_or(260),
        )
    };
    let root_ptr = if got_vol != 0 {
        vol_root.as_ptr()
    } else {
        wide_path.as_ptr()
    };

    let mut fs_name_buf = [0u16; 64];
    // SAFETY: `root_ptr` is NUL-terminated UTF-16 and `fs_name_buf` has capacity 64.
    let fs_ok = unsafe {
        GetVolumeInformationW(
            root_ptr,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name_buf.as_mut_ptr(),
            u32::try_from(fs_name_buf.len()).unwrap_or(64),
        )
    };
    let fs_name = if fs_ok != 0 {
        let len = fs_name_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name_buf.len());
        let label = String::from_utf16_lossy(&fs_name_buf[..len]).to_ascii_lowercase();
        if label.is_empty() { None } else { Some(label) }
    } else {
        None
    };

    let mut guid_buf = [0u16; 128];
    // SAFETY: `root_ptr` is NUL-terminated UTF-16 and `guid_buf` holds 128 UTF-16 units.
    let got_guid = unsafe {
        GetVolumeNameForVolumeMountPointW(
            root_ptr,
            guid_buf.as_mut_ptr(),
            u32::try_from(guid_buf.len()).unwrap_or(128),
        )
    };

    let mut device_wide: Vec<u16> = if got_guid != 0 {
        let len = guid_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(guid_buf.len());
        let mut s = guid_buf[..len].to_vec();
        if s.last().copied() == Some(b'\\' as u16) {
            s.pop();
        }
        s
    } else {
        let root_len = vol_root.iter().position(|&c| c == 0).unwrap_or(0);
        let root_str = String::from_utf16_lossy(&vol_root[..root_len]);
        let drive = root_str.trim_end_matches('\\');
        if drive.len() == 2 && drive.ends_with(':') {
            format!(r"\\.\{drive}").encode_utf16().collect()
        } else {
            Vec::new()
        }
    };

    let mut is_ssd: Option<bool> = None;
    if !device_wide.is_empty() {
        device_wide.push(0);
        // SAFETY: Opening volume metadata handle (`dwDesiredAccess = 0`) works unprivileged.
        let handle = unsafe {
            CreateFileW(
                device_wide.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut::<c_void>(),
            )
        };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            let mut query = STORAGE_PROPERTY_QUERY {
                PropertyId: StorageDeviceSeekPenaltyProperty,
                QueryType: PropertyStandardQuery,
                AdditionalParameters: [0],
            };
            // SAFETY: `DEVICE_SEEK_PENALTY_DESCRIPTOR` is POD and zero-initializable.
            let mut desc: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { std::mem::zeroed() };
            let mut bytes_returned: u32 = 0;
            // SAFETY: `query` and `desc` match `IOCTL_STORAGE_QUERY_PROPERTY` input/output sizes.
            let io_ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    (&mut query as *mut STORAGE_PROPERTY_QUERY).cast::<c_void>(),
                    u32::try_from(std::mem::size_of::<STORAGE_PROPERTY_QUERY>()).unwrap_or(12),
                    (&mut desc as *mut DEVICE_SEEK_PENALTY_DESCRIPTOR).cast::<c_void>(),
                    u32::try_from(std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>())
                        .unwrap_or(12),
                    &mut bytes_returned,
                    std::ptr::null_mut(),
                )
            };
            if io_ok != 0
                && (bytes_returned as usize)
                    >= std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()
            {
                is_ssd = Some(desc.IncursSeekPenalty == 0);
            }
            // SAFETY: `handle` was opened by `CreateFileW`.
            unsafe { CloseHandle(handle) };
        }
    }

    (fs_name, is_ssd)
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency pure-Rust FIPS 180-4 SHA-256
// ---------------------------------------------------------------------------

/// Streaming pure-Rust FIPS 180-4 SHA-256 hasher.
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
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

    /// Creates a new SHA-256 hasher initialized with standard FIPS 180-4 IV.
    #[must_use]
    pub const fn new() -> Self {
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

    /// Feeds additional input bytes into the running SHA-256 digest.
    pub fn update(&mut self, mut data: &[u8]) {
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

    /// Finalizes the SHA-256 computation and returns the raw 32-byte digest.
    #[must_use]
    pub fn finalize_bytes(mut self) -> [u8; 32] {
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

        let mut digest = [0u8; 32];
        for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        digest
    }

    /// Finalizes the SHA-256 computation and returns the lowercase hex digest.
    #[must_use]
    pub fn finalize_hex(self) -> String {
        let digest = self.finalize_bytes();
        let mut out = String::with_capacity(64);
        for byte in digest {
            for shift in [4, 0] {
                let nibble = (byte >> shift) & 0x0f;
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
    fn sha256_bytes_and_streaming_match_nist_vectors() {
        let expected_abc: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(sha256_bytes(b"abc"), expected_abc);

        let mut single = Sha256::new();
        single.update(b"abc");
        assert_eq!(single.finalize_bytes(), expected_abc);

        let mut chunked = Sha256::new();
        chunked.update(b"a");
        chunked.update(b"bc");
        assert_eq!(chunked.finalize_bytes(), expected_abc);

        let expected_empty: [u8; 32] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(Sha256::default().finalize_bytes(), expected_empty);
    }

    #[test]
    fn parses_macos_and_windows_signature_outputs() {
        let apple = "Authority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nTeamIdentifier=not set\n";
        let info = parse_macos_codesign_info(apple, None);
        assert_eq!(info.status, TrustStatus::VerifiedOs);

        // Third-party Developer ID and Mac App Store binaries chain up to `Apple Root CA`;
        // they MUST classify as `VerifiedThirdParty`, never `VerifiedOs` (PLAT-03).
        let third_party_dev_id = "Authority=Developer ID Application: Evil Corp (TEAM999999)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=TEAM999999\n";
        let dev_info = parse_macos_codesign_info(third_party_dev_id, None);
        assert_eq!(dev_info.status, TrustStatus::VerifiedThirdParty);
        assert_eq!(dev_info.authority.as_deref(), Some("TEAM999999"));

        let third_party_mas = "Authority=Apple Mac OS Application Signing\nAuthority=Apple Worldwide Developer Relations Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=APPSTORE12\n";
        assert_eq!(
            parse_macos_codesign_info(third_party_mas, None).status,
            TrustStatus::VerifiedThirdParty
        );

        let spoofed_leaf =
            "Authority=Software Signing\nAuthority=Custom Untrusted CA\nTeamIdentifier=not set\n";
        assert_eq!(
            parse_macos_codesign_info(spoofed_leaf, None).status,
            TrustStatus::VerifiedThirdParty
        );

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

    #[test]
    fn normalize_usrmerge_and_linux_package_parsers_work() {
        assert_eq!(
            normalize_usrmerge_path(Path::new("/bin/bash")),
            PathBuf::from("/usr/bin/bash")
        );
        assert_eq!(
            normalize_usrmerge_path(Path::new("/sbin/ip")),
            PathBuf::from("/usr/sbin/ip")
        );
        assert_eq!(
            normalize_usrmerge_path(Path::new("/lib/x86_64-linux-gnu/libc.so.6")),
            PathBuf::from("/usr/lib/x86_64-linux-gnu/libc.so.6")
        );
        assert_eq!(
            normalize_usrmerge_path(Path::new("/lib64/ld-linux-x86-64.so.2")),
            PathBuf::from("/usr/lib64/ld-linux-x86-64.so.2")
        );
        assert_eq!(
            normalize_usrmerge_path(Path::new("/usr/bin/env")),
            PathBuf::from("/usr/bin/env")
        );

        assert_eq!(
            parse_flatpak_owner_from_path(Path::new(
                "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/active/files/bin/firefox"
            )),
            Some(("org.mozilla.firefox".to_string(), "flatpak".to_string()))
        );
        assert_eq!(
            parse_flatpak_owner_from_path(Path::new(
                "/home/alice/.local/share/flatpak/runtime/org.freedesktop.Platform/x86_64/23.08/active/files/bin/sh"
            )),
            Some((
                "org.freedesktop.Platform".to_string(),
                "flatpak".to_string()
            ))
        );
        // Unanchored `/tmp/flatpak/...` or nested user paths must NOT spoof Flatpak ownership (PLAT-09).
        assert_eq!(
            parse_flatpak_owner_from_path(Path::new(
                "/tmp/flatpak/app/com.legit.App/x86_64/stable/active/files/bin/evil"
            )),
            None
        );
        assert_eq!(
            parse_flatpak_owner_from_path(Path::new(
                "/home/alice/Downloads/flatpak/app/com.legit.App/evil"
            )),
            None
        );
        assert_eq!(
            escape_dpkg_search_pattern("/usr/bin/[foo*?].bar\\baz"),
            r"/usr/bin/\[foo\*\?\].bar\\baz"
        );
        assert_eq!(
            parse_snap_owner_from_path(Path::new("/snap/firefox/4173/usr/lib/firefox/firefox")),
            Some(("firefox".to_string(), "snap".to_string()))
        );
        assert_eq!(
            parse_snap_owner_from_path(Path::new("/snap/bin/firefox")),
            None
        );
        assert_eq!(
            parse_nix_store_owner_from_path(Path::new(
                "/nix/store/4w2h093p9q52w45y8f1l0w0z3n8v0x5q-ripgrep-14.1.0/bin/rg"
            )),
            Some(("ripgrep-14.1.0".to_string(), "nix".to_string()))
        );
        assert_eq!(
            parse_apk_who_owns_output("/usr/bin/curl is owned by curl-8.5.0-r0\n"),
            Some("curl-8.5.0-r0".to_string())
        );
        assert_eq!(
            parse_xbps_owner_output("/usr/bin/curl: curl-8.5.0_1 (https://curl.se)\n"),
            Some("curl-8.5.0_1".to_string())
        );
        assert_eq!(
            parse_zypper_owner_output(
                "S  | Name | Summary | Type\n---+------+---------+--------\ni+ | bash | The GNU Bourne-Again SHell | package\n"
            ),
            Some("bash".to_string())
        );
    }

    #[test]
    fn trust_cache_evicts_oldest_half_instead_of_clearing_all() {
        let mut cache = TrustCache::default();
        let mk_info = |label: &str| BinaryTrustInfo {
            status: TrustStatus::Unknown,
            publisher: None,
            authority: None,
            sha256: None,
            detail: label.to_string(),
        };
        let mk_key = |i: usize| TrustCacheKey {
            path: PathBuf::from(format!("/bin/fake-{i}")),
            len: i as u64,
            mtime_nanos: None,
        };

        for i in 0..TRUST_CACHE_MAX_ENTRIES {
            cache.insert(mk_key(i), mk_info(&format!("entry-{i}")));
        }
        assert_eq!(cache.entries.len(), TRUST_CACHE_MAX_ENTRIES);

        // Touch entry 0 before overflow so LRU-half eviction keeps it and drops entry 1 instead.
        assert!(cache.get(&mk_key(0)).is_some(), "entry 0 hit promotes seq");

        // Inserting one more evicts the least-recently-used half rather than wiping all 2048 entries.
        cache.insert(mk_key(TRUST_CACHE_MAX_ENTRIES), mk_info("entry-overflow"));
        assert_eq!(cache.entries.len(), TRUST_CACHE_MAX_ENTRIES / 2 + 1);
        assert!(
            cache.get(&mk_key(0)).is_some(),
            "recently accessed entry must survive LRU-half eviction"
        );
        assert!(
            cache.get(&mk_key(1)).is_none(),
            "oldest untouched entry evicted"
        );
        assert!(
            cache.get(&mk_key(TRUST_CACHE_MAX_ENTRIES / 2)).is_none(),
            "oldest untouched half evicted"
        );
        assert!(
            cache
                .get(&mk_key(TRUST_CACHE_MAX_ENTRIES / 2 + 1))
                .is_some(),
            "newest half retained"
        );
        assert!(
            cache.get(&mk_key(TRUST_CACHE_MAX_ENTRIES)).is_some(),
            "newly inserted entry retained"
        );
    }
}
