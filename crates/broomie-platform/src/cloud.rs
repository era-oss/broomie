//! Cloud-sync placeholder detection (`SF_DATALESS`, Windows Cloud Filter attributes) and
//! safe local-copy dehydration (reclaiming local SSD blocks without deleting cloud items).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::PlatformError;

/// Cloud storage provider recognized for local cache dehydration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CloudProvider {
    /// Apple iCloud Drive (`~/Library/Mobile Documents`, `~/Library/CloudStorage/iCloud*`).
    ICloud,
    /// Microsoft OneDrive Files On-Demand.
    OneDrive,
    /// Dropbox Smart Sync / local cache.
    Dropbox,
    /// Google Drive for Desktop / DriveFS cache.
    GoogleDrive,
    /// Other OS-managed FileProvider / Cloud Filter volume.
    Other,
}

impl CloudProvider {
    /// Human-readable display label.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::ICloud => "iCloud Drive",
            Self::OneDrive => "OneDrive",
            Self::Dropbox => "Dropbox",
            Self::GoogleDrive => "Google Drive",
            Self::Other => "Cloud Storage",
        }
    }
}

/// Classification of a file's cloud hydration state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CloudHydrationState {
    /// Regular local file (not cloud-managed or fully local without placeholder marker).
    Local,
    /// Cloud-only placeholder (`SF_DATALESS` on macOS or `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` /
    /// `FILE_ATTRIBUTE_OFFLINE` on Windows). Reading this file would trigger a cloud download!
    DatalessPlaceholder,
    /// Hydrated local copy backed by a cloud provider that can be safely evicted/dehydrated.
    HydratedCloudCopy,
}

/// Outcome of attempting to dehydrate/evict a single local cloud copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DehydrateOutcome {
    /// Bytes freed locally (estimated from pre-dehydration allocated size).
    pub freed_bytes: u64,
    /// Whether the file was already dataless before this call.
    pub already_dataless: bool,
    /// Short method description (e.g. `"macos-fileprovider-evict"`, `"windows-attrib-dehydrate"`).
    pub method: String,
}

/// macOS `SF_DATALESS` BSD file flag (`sys/stat.h`: `0x40000000`).
pub const MACOS_SF_DATALESS: u32 = 0x4000_0000;

/// Windows `FILE_ATTRIBUTE_OFFLINE` (`0x1000`).
pub const WIN_FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;

/// Windows `FILE_ATTRIBUTE_RECALL_ON_OPEN` (`0x00040000`).
pub const WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;

/// Windows `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` (`0x00400000`).
pub const WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// Windows `FILE_ATTRIBUTE_PINNED` (`0x00080000`).
pub const WIN_FILE_ATTRIBUTE_PINNED: u32 = 0x0008_0000;

/// Windows `FILE_ATTRIBUTE_UNPINNED` (`0x00100000`).
pub const WIN_FILE_ATTRIBUTE_UNPINNED: u32 = 0x0010_0000;

/// Pure helper evaluating macOS `st_flags` for `SF_DATALESS`.
#[must_use]
pub const fn is_macos_dataless_flags(st_flags: u32) -> bool {
    (st_flags & MACOS_SF_DATALESS) != 0
}

/// Pure helper evaluating Windows file attributes for Cloud Filter recall/offline placeholders.
#[must_use]
pub const fn is_windows_cloud_placeholder_attrs(attrs: u32) -> bool {
    (attrs
        & (WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
            | WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN
            | WIN_FILE_ATTRIBUTE_OFFLINE))
        != 0
}

/// Checks whether `metadata` represents a cloud-only placeholder whose contents are NOT stored
/// locally (and therefore must NEVER be opened/read by scanners or hashers to avoid triggering
/// unwanted cloud rehydration downloads).
#[must_use]
pub fn is_cloud_placeholder_metadata(metadata: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        if is_macos_dataless_flags(metadata.st_flags()) {
            return true;
        }
        // Fallback: non-empty regular file occupying 0 allocated blocks inside a cloud container.
        metadata.is_file() && metadata.len() > 0 && metadata.st_blocks() == 0
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        is_windows_cloud_placeholder_attrs(metadata.file_attributes())
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = metadata;
        false
    }
}

/// Checks via `symlink_metadata` (never following symlinks or opening file contents) whether
/// `path` is a cloud-only placeholder (`SF_DATALESS` on macOS, Cloud Filter recall on Windows).
#[must_use]
pub fn is_cloud_placeholder(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| is_cloud_placeholder_metadata(&meta))
        .unwrap_or(false)
}

/// Infers a [`CloudProvider`] from a filesystem path when it lies inside a known sync root.
#[must_use]
pub fn detect_cloud_provider_for_path(path: &Path) -> Option<CloudProvider> {
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if lower.contains("/library/mobile documents/")
        || lower.contains("/library/cloudstorage/icloud")
        || lower.ends_with("/library/mobile documents")
    {
        Some(CloudProvider::ICloud)
    } else if lower.contains("/onedrive") || lower.contains("/library/cloudstorage/onedrive") {
        Some(CloudProvider::OneDrive)
    } else if lower.contains("/dropbox") || lower.contains("/library/cloudstorage/dropbox") {
        Some(CloudProvider::Dropbox)
    } else if lower.contains("/google drive")
        || lower.contains("/library/cloudstorage/googledrive")
        || lower.contains("/drivefs/")
    {
        Some(CloudProvider::GoogleDrive)
    } else if lower.contains("/library/cloudstorage/") {
        Some(CloudProvider::Other)
    } else {
        None
    }
}

/// Dehydrates (evicts local SSD blocks of) a hydrated cloud-synced file without deleting the
/// authoritative cloud copy.
///
/// - Never operates on symlinks or non-regular files.
/// - Returns `already_dataless: true` with `freed_bytes: 0` if already evicted.
/// - On macOS: invokes Foundation `NSFileManager::evictUbiquitousItemAtURL:` (or `fileproviderctl`
///   fallback when applicable).
/// - On Windows: clears pinned state and marks unpinned (`attrib +U -P`) for OneDrive / Cloud
///   Filter placeholders.
/// - On Linux / unsupported targets: returns [`PlatformError::Unsupported`].
pub fn dehydrate_cloud_file(path: &Path) -> Result<DehydrateOutcome, PlatformError> {
    let meta = std::fs::symlink_metadata(path).map_err(PlatformError::Io)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PlatformError::Unsupported(format!(
            "cloud dehydration only supports regular non-symlink files: {}",
            path.display()
        )));
    }
    if is_cloud_placeholder_metadata(&meta) {
        return Ok(DehydrateOutcome {
            freed_bytes: 0,
            already_dataless: true,
            method: "already-dataless".to_string(),
        });
    }
    let pre_bytes = meta.len();

    #[cfg(target_os = "macos")]
    {
        // Use Swift/ObjC-bridge-free `swift` / `osascript` ObjC invocation of
        // `NSFileManager.defaultManager.evictUbiquitousItemAtURL:` (Sonoma+ removed `brctl evict`).
        let status = std::process::Command::new("osascript")
            .args([
                "-l",
                "JavaScript",
                "-e",
                "ObjC.import('Foundation'); function run(argv) { var u = $.NSURL.fileURLWithPath(argv[0]); var err = Ref(); var ok = $.NSFileManager.defaultManager.evictUbiquitousItemAtURLError(u, err); if (!ok) { throw new Error(err[0] ? ObjC.unwrap(err[0].localizedDescription) : 'evict failed'); } }",
                "--",
            ])
            .arg(path)
            .status()
            .map_err(PlatformError::Io)?;
        if !status.success() {
            return Err(PlatformError::System(format!(
                "NSFileManager.evictUbiquitousItemAtURL failed with exit status {status}"
            )));
        }
        return Ok(DehydrateOutcome {
            freed_bytes: pre_bytes,
            already_dataless: false,
            method: "macos-nsfilemanager-evict".to_string(),
        });
    }

    #[cfg(target_os = "windows")]
    {
        let status = std::process::Command::new("attrib.exe")
            .args(["+U", "-P"])
            .arg(path)
            .status()
            .map_err(PlatformError::Io)?;
        if !status.success() {
            return Err(PlatformError::System(format!(
                "attrib.exe +U -P failed with exit status {status}"
            )));
        }
        return Ok(DehydrateOutcome {
            freed_bytes: pre_bytes,
            already_dataless: false,
            method: "windows-attrib-dehydrate".to_string(),
        });
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = pre_bytes;
        Err(PlatformError::Unsupported(
            "OS-native cloud placeholder dehydration requires macOS FileProvider/iCloud or Windows Cloud Filter".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_placeholder_flag_helpers_detect_dataless_and_recall_bits() {
        assert!(is_macos_dataless_flags(MACOS_SF_DATALESS));
        assert!(!is_macos_dataless_flags(0));
        assert!(is_windows_cloud_placeholder_attrs(
            WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ));
        assert!(is_windows_cloud_placeholder_attrs(
            WIN_FILE_ATTRIBUTE_OFFLINE
        ));
        assert!(!is_windows_cloud_placeholder_attrs(
            WIN_FILE_ATTRIBUTE_PINNED
        ));
    }

    #[test]
    fn detect_cloud_provider_recognizes_common_sync_roots() {
        assert_eq!(
            detect_cloud_provider_for_path(Path::new(
                "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/doc.pdf"
            )),
            Some(CloudProvider::ICloud)
        );
        assert_eq!(
            detect_cloud_provider_for_path(Path::new(r"C:\Users\alice\OneDrive\video.mp4")),
            Some(CloudProvider::OneDrive)
        );
        assert_eq!(
            detect_cloud_provider_for_path(Path::new("/home/alice/Dropbox/archive.zip")),
            Some(CloudProvider::Dropbox)
        );
        assert_eq!(
            detect_cloud_provider_for_path(Path::new("/home/alice/Projects/broomie")),
            None
        );
    }
}
