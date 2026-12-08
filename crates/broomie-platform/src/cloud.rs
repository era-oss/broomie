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

/// Pure helper computing target Windows file attributes for cloud placeholder dehydration:
/// clears `FILE_ATTRIBUTE_PINNED` (`0x0008_0000`) and sets `FILE_ATTRIBUTE_UNPINNED` (`0x0010_0000`).
#[must_use]
pub const fn resolve_windows_dehydrate_attributes(attrs: u32) -> u32 {
    (attrs & !WIN_FILE_ATTRIBUTE_PINNED) | WIN_FILE_ATTRIBUTE_UNPINNED
}

/// Checks whether `metadata` represents a cloud-only placeholder whose contents are NOT stored
/// locally (and therefore must NEVER be opened/read by scanners or hashers to avoid triggering
/// unwanted cloud rehydration downloads).
#[must_use]
pub fn is_cloud_placeholder_metadata(metadata: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        is_macos_dataless_flags(metadata.st_flags())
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

/// Zero-syscall helper evaluating macOS `getattrlistbulk` attributes (`st_flags`, allocated size,
/// and logical data length) for cloud-only dataless placeholders.
#[must_use]
pub fn is_macos_cloud_placeholder_raw(
    path: &Path,
    st_flags: u32,
    alloc_size: u64,
    data_length: u64,
) -> bool {
    is_macos_dataless_flags(st_flags)
        || (alloc_size == 0 && data_length > 0 && detect_cloud_provider_for_path(path).is_some())
}

/// Checks via `symlink_metadata` (never following symlinks or opening file contents) whether
/// `path` is a cloud-only placeholder (`SF_DATALESS` or zero-block file inside a cloud sync root
/// on macOS; Cloud Filter recall attributes on Windows).
#[must_use]
pub fn is_cloud_placeholder(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    is_cloud_placeholder_metadata_at(path, &meta)
}

/// Checks already-fetched file `metadata` alongside `path` for cloud-only placeholder status
/// (`SF_DATALESS` / Windows Cloud Filter attributes, plus the macOS zero-block cloud-root check).
#[must_use]
pub fn is_cloud_placeholder_metadata_at(path: &Path, metadata: &std::fs::Metadata) -> bool {
    if is_cloud_placeholder_metadata(metadata) {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt;
        // Restrict the `st_blocks() == 0` heuristic strictly to known cloud sync containers so
        // local sparse VM disk images and databases are never misclassified as placeholders.
        if detect_cloud_provider_for_path(path).is_some()
            && metadata.is_file()
            && metadata.len() > 0
            && metadata.st_blocks() == 0
        {
            return true;
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
    false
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
    if is_cloud_placeholder_metadata_at(path, &meta) {
        return Ok(DehydrateOutcome {
            freed_bytes: 0,
            already_dataless: true,
            method: "already-dataless".to_string(),
        });
    }
    let pre_bytes = meta.len();

    #[cfg(target_os = "macos")]
    {
        dehydrate_macos_nsfilemanager(path)?;
        Ok(DehydrateOutcome {
            freed_bytes: pre_bytes,
            already_dataless: false,
            method: "macos-nsfilemanager-evict".to_string(),
        })
    }

    #[cfg(target_os = "windows")]
    {
        let _ = pre_bytes;
        let (method, freed_bytes) = dehydrate_windows_native(path)?;
        Ok(DehydrateOutcome {
            freed_bytes,
            already_dataless: false,
            method: method.to_string(),
        })
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = pre_bytes;
        Err(PlatformError::Unsupported(
            "OS-native cloud placeholder dehydration requires macOS FileProvider/iCloud or Windows Cloud Filter".to_string(),
        ))
    }
}

#[cfg(target_os = "macos")]
fn dehydrate_macos_nsfilemanager(path: &Path) -> Result<(), PlatformError> {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::os::unix::ffi::OsStrExt;

    #[link(name = "objc")]
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }

    struct AutoreleasePoolGuard(*mut c_void, *mut c_void);
    impl Drop for AutoreleasePoolGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && !self.1.is_null() {
                // SAFETY: `objc_msgSend` with `(id, SEL) -> void` matches `[NSAutoreleasePool drain]`.
                let msg_send: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                    unsafe { std::mem::transmute(objc_msgSend as *const ()) };
                // SAFETY: `self.0` is an initialized `NSAutoreleasePool` and `self.1` is `drain`.
                unsafe { msg_send(self.0, self.1) };
            }
        }
    }

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        PlatformError::System(format!(
            "cannot convert path with interior NUL byte: {}",
            path.display()
        ))
    })?;

    // SAFETY: Transmuting `objc_msgSend` to fixed-arity C-ABI function pointers per signature is
    // required on ARM64/x86_64 macOS to match the Objective-C runtime calling convention.
    let send_0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
        unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    // SAFETY: Same fixed-arity C-ABI transmute for single-pointer-argument Objective-C selectors.
    let send_1: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void =
        unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    // SAFETY: Same fixed-arity C-ABI transmute for `evictUbiquitousItemAtURL:error:` returning BOOL (`i8`).
    let send_2_bool: unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> i8 = unsafe { std::mem::transmute(objc_msgSend as *const ()) };

    // SAFETY: Standard Foundation Objective-C class/selector lookups with static NUL-terminated names.
    let pool_cls = unsafe { objc_getClass(c"NSAutoreleasePool".as_ptr()) };
    // SAFETY: Same static selector registration.
    let sel_alloc = unsafe { sel_registerName(c"alloc".as_ptr()) };
    // SAFETY: Same static selector registration.
    let sel_init = unsafe { sel_registerName(c"init".as_ptr()) };
    // SAFETY: Same static selector registration.
    let sel_drain = unsafe { sel_registerName(c"drain".as_ptr()) };
    let pool = if !pool_cls.is_null() {
        // SAFETY: `[[NSAutoreleasePool alloc] init]` creates an autorelease pool for this scope.
        let alloced = unsafe { send_0(pool_cls, sel_alloc) };
        if !alloced.is_null() {
            // SAFETY: `alloced` is a freshly allocated `NSAutoreleasePool`.
            unsafe { send_0(alloced, sel_init) }
        } else {
            std::ptr::null_mut()
        }
    } else {
        std::ptr::null_mut()
    };
    let _pool_guard = AutoreleasePoolGuard(pool, sel_drain);

    // SAFETY: Foundation classes and selectors exist when linked against `Foundation.framework`.
    let ns_string_cls = unsafe { objc_getClass(c"NSString".as_ptr()) };
    // SAFETY: Static NUL-terminated selector name.
    let sel_utf8 = unsafe { sel_registerName(c"stringWithUTF8String:".as_ptr()) };
    // SAFETY: Static NUL-terminated class name.
    let ns_url_cls = unsafe { objc_getClass(c"NSURL".as_ptr()) };
    // SAFETY: Static NUL-terminated selector name.
    let sel_file_url = unsafe { sel_registerName(c"fileURLWithPath:".as_ptr()) };
    // SAFETY: Static NUL-terminated class name.
    let fm_cls = unsafe { objc_getClass(c"NSFileManager".as_ptr()) };
    // SAFETY: Static NUL-terminated selector name.
    let sel_default_mgr = unsafe { sel_registerName(c"defaultManager".as_ptr()) };
    // SAFETY: Static NUL-terminated selector name.
    let sel_evict = unsafe { sel_registerName(c"evictUbiquitousItemAtURL:error:".as_ptr()) };

    if ns_string_cls.is_null() || ns_url_cls.is_null() || fm_cls.is_null() {
        return Err(PlatformError::System(
            "Foundation Objective-C classes unavailable".to_string(),
        ));
    }

    // SAFETY: `c_path` is valid NUL-terminated UTF-8 for the duration of this call.
    let ns_path = unsafe { send_1(ns_string_cls, sel_utf8, c_path.as_ptr().cast_mut().cast()) };
    if ns_path.is_null() {
        return Err(PlatformError::System(
            "NSString stringWithUTF8String: returned null".to_string(),
        ));
    }
    // SAFETY: `ns_path` is a valid `NSString`.
    let ns_url = unsafe { send_1(ns_url_cls, sel_file_url, ns_path) };
    if ns_url.is_null() {
        return Err(PlatformError::System(
            "NSURL fileURLWithPath: returned null".to_string(),
        ));
    }
    // SAFETY: `fm_cls` is `NSFileManager` class object.
    let fm = unsafe { send_0(fm_cls, sel_default_mgr) };
    if fm.is_null() {
        return Err(PlatformError::System(
            "NSFileManager defaultManager returned null".to_string(),
        ));
    }

    let mut ns_err: *mut c_void = std::ptr::null_mut();
    // SAFETY: `fm` is `NSFileManager`, `ns_url` is `NSURL`, and `&mut ns_err` is a valid `NSError**`.
    let ok = unsafe { send_2_bool(fm, sel_evict, ns_url, &mut ns_err) };
    if ok == 0 {
        let mut detail = String::from("evictUbiquitousItemAtURL:error: returned NO");
        if !ns_err.is_null() {
            // SAFETY: Static NUL-terminated selector names on `NSError` / `NSString`.
            let sel_desc = unsafe { sel_registerName(c"localizedDescription".as_ptr()) };
            // SAFETY: Static NUL-terminated selector name.
            let sel_cstr = unsafe { sel_registerName(c"UTF8String".as_ptr()) };
            // SAFETY: `ns_err` is a non-null `NSError` populated by Cocoa.
            let desc_ns = unsafe { send_0(ns_err, sel_desc) };
            if !desc_ns.is_null() {
                // SAFETY: `desc_ns` is an `NSString` and `UTF8String` returns a NUL-terminated UTF-8 pointer.
                let c_ptr = unsafe { send_0(desc_ns, sel_cstr) }.cast::<c_char>();
                if !c_ptr.is_null() {
                    // SAFETY: `c_ptr` is NUL-terminated for the lifetime of the autorelease pool.
                    detail = unsafe { CStr::from_ptr(c_ptr) }
                        .to_string_lossy()
                        .into_owned();
                }
            }
        }
        return Err(PlatformError::System(format!(
            "NSFileManager.evictUbiquitousItemAtURL failed: {detail}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn dehydrate_windows_native(path: &Path) -> Result<(&'static str, u64), PlatformError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::CloudFilters::{
        CF_DEHYDRATE_FLAG_NONE, CF_DEHYDRATE_FLAGS, CF_OPEN_FILE_FLAG_NONE, CF_OPEN_FILE_FLAGS,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_STANDARD_INFO, FileAttributeTagInfo, FileStandardInfo, GetFileAttributesW,
        GetFileInformationByHandleEx, OPEN_EXISTING, SetFileAttributesW,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    const CF_PLACEHOLDER_STATE_PLACEHOLDER: u32 = 0x0000_0001;

    fn query_windows_alloc_and_placeholder(
        wide_path: &[u16],
        cf_state_fn: Option<unsafe extern "system" fn(u32, u32) -> u32>,
    ) -> Result<(u64, bool, u32), PlatformError> {
        // SAFETY: `wide_path` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` avoids
        // following symlinks/reparse junctions.
        let handle = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut::<c_void>(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }

        let mut std_info = FILE_STANDARD_INFO::default();
        // SAFETY: `handle` is valid and `std_info` is properly sized `FILE_STANDARD_INFO`.
        let std_ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut std_info as *mut FILE_STANDARD_INFO).cast::<c_void>(),
                u32::try_from(std::mem::size_of::<FILE_STANDARD_INFO>()).unwrap_or(0),
            )
        };
        let alloc_bytes = if std_ok != 0 && std_info.AllocationSize > 0 {
            std_info.AllocationSize as u64
        } else {
            0
        };

        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `handle` is valid and `tag_info` is properly sized `FILE_ATTRIBUTE_TAG_INFO`.
        let tag_ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast::<c_void>(),
                u32::try_from(std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(0),
            )
        };
        // SAFETY: `handle` was opened by `CreateFileW`.
        unsafe { CloseHandle(handle) };

        if tag_ok == 0 {
            return Err(PlatformError::Io(std::io::Error::last_os_error()));
        }
        let is_cloud_reparse = if (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            if let Some(get_state) = cf_state_fn {
                // SAFETY: `CfGetPlaceholderStateFromAttributeTag` takes plain `u32` attributes and tag.
                let state = unsafe { get_state(tag_info.FileAttributes, tag_info.ReparseTag) };
                (state & CF_PLACEHOLDER_STATE_PLACEHOLDER) != 0
            } else {
                (tag_info.ReparseTag & 0xFFFF_0FFF) == 0x9000_001A
            }
        } else {
            false
        };
        Ok((alloc_bytes, is_cloud_reparse, tag_info.FileAttributes))
    }

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    // Load `cldapi.dll` strictly from System32 to avoid DLL planting (PLAT-10).
    let dll_name: Vec<u16> = "cldapi.dll\0".encode_utf16().collect();
    // SAFETY: `dll_name` is a NUL-terminated UTF-16 DLL name.
    let cldapi = unsafe {
        LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };

    type FnCfGetState = unsafe extern "system" fn(u32, u32) -> u32;
    let cf_state_fn: Option<FnCfGetState> = if !cldapi.is_null() {
        // SAFETY: `cldapi` is valid and symbol name is NUL-terminated ASCII.
        unsafe {
            GetProcAddress(
                cldapi,
                c"CfGetPlaceholderStateFromAttributeTag".as_ptr().cast(),
            )
            .map(|p| std::mem::transmute(p))
        }
    } else {
        None
    };

    let (pre_alloc, is_placeholder, _) =
        match query_windows_alloc_and_placeholder(&wide_path, cf_state_fn) {
            Ok(res) => res,
            Err(err) => {
                if !cldapi.is_null() {
                    // SAFETY: `cldapi` was loaded with `LoadLibraryExW`.
                    unsafe { FreeLibrary(cldapi) };
                }
                return Err(err);
            }
        };

    if !is_placeholder {
        if !cldapi.is_null() {
            // SAFETY: `cldapi` was loaded with `LoadLibraryExW`.
            unsafe { FreeLibrary(cldapi) };
        }
        return Err(PlatformError::Unsupported(format!(
            "file is not a Windows Cloud Filter placeholder: {}",
            path.display()
        )));
    }

    if !cldapi.is_null() {
        type FnCfOpen =
            unsafe extern "system" fn(*const u16, CF_OPEN_FILE_FLAGS, *mut HANDLE) -> i32;
        type FnCfDehydrate =
            unsafe extern "system" fn(HANDLE, i64, i64, CF_DEHYDRATE_FLAGS, *mut OVERLAPPED) -> i32;
        type FnCfClose = unsafe extern "system" fn(HANDLE);

        // SAFETY: `cldapi` is a valid module handle and symbol names are NUL-terminated ASCII.
        let p_open = unsafe { GetProcAddress(cldapi, c"CfOpenFileWithOplock".as_ptr().cast()) };
        // SAFETY: Same module and static NUL-terminated ASCII symbol name.
        let p_dehydrate =
            unsafe { GetProcAddress(cldapi, c"CfDehydratePlaceholder".as_ptr().cast()) };
        // SAFETY: Same module and static NUL-terminated ASCII symbol name.
        let p_close = unsafe { GetProcAddress(cldapi, c"CfCloseHandle".as_ptr().cast()) };

        let mut cldapi_dehydrated = false;
        if let (Some(open_fn), Some(dehydrate_fn), Some(close_fn)) = (p_open, p_dehydrate, p_close)
        {
            // SAFETY: Function pointer signatures match `Win32::Storage::CloudFilters` definitions.
            let cf_open: FnCfOpen = unsafe { std::mem::transmute(open_fn) };
            // SAFETY: Same matching signature for `CfDehydratePlaceholder`.
            let cf_dehydrate: FnCfDehydrate = unsafe { std::mem::transmute(dehydrate_fn) };
            // SAFETY: Same matching signature for `CfCloseHandle`.
            let cf_close: FnCfClose = unsafe { std::mem::transmute(close_fn) };

            let mut handle: HANDLE = std::ptr::null_mut();
            // SAFETY: `wide_path` is NUL-terminated UTF-16 and `handle` is an initialized out slot.
            let open_hr =
                unsafe { cf_open(wide_path.as_ptr(), CF_OPEN_FILE_FLAG_NONE, &mut handle) };
            if open_hr >= 0 && !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                // SAFETY: `handle` was opened by `CfOpenFileWithOplock`; offset 0 and length -1 dehydrate the whole file.
                let dehydrate_hr = unsafe {
                    cf_dehydrate(handle, 0, -1, CF_DEHYDRATE_FLAG_NONE, std::ptr::null_mut())
                };
                // SAFETY: `handle` must be closed with `CfCloseHandle`.
                unsafe { cf_close(handle) };
                cldapi_dehydrated = dehydrate_hr >= 0;
            } else {
                // Fall back to `CreateFileW` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `CfDehydratePlaceholder`.
                // SAFETY: `wide_path` is NUL-terminated UTF-16.
                let raw_handle = unsafe {
                    CreateFileW(
                        wide_path.as_ptr(),
                        FILE_WRITE_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                        std::ptr::null_mut::<c_void>(),
                    )
                };
                if !raw_handle.is_null() && raw_handle != INVALID_HANDLE_VALUE {
                    // SAFETY: `raw_handle` is a valid open file handle.
                    let dehydrate_hr = unsafe {
                        cf_dehydrate(
                            raw_handle,
                            0,
                            -1,
                            CF_DEHYDRATE_FLAG_NONE,
                            std::ptr::null_mut(),
                        )
                    };
                    // SAFETY: `raw_handle` was opened with `CreateFileW`.
                    unsafe { CloseHandle(raw_handle) };
                    cldapi_dehydrated = dehydrate_hr >= 0;
                }
            }
        }
        if cldapi_dehydrated {
            let post_alloc = query_windows_alloc_and_placeholder(&wide_path, cf_state_fn)
                .map(|(a, _, _)| a)
                .unwrap_or(pre_alloc);
            // SAFETY: `cldapi` was loaded with `LoadLibraryExW`.
            unsafe { FreeLibrary(cldapi) };
            return Ok((
                "windows-cldapi-dehydrate",
                pre_alloc.saturating_sub(post_alloc),
            ));
        }
        // SAFETY: `cldapi` was loaded with `LoadLibraryExW`.
        unsafe { FreeLibrary(cldapi) };
    }

    // Fallback for verified Cloud Filter placeholders: update attributes (`+U -P`).
    // SAFETY: `wide_path` is NUL-terminated UTF-16.
    let current_attrs = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
    if current_attrs == INVALID_FILE_ATTRIBUTES {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    let next_attrs = resolve_windows_dehydrate_attributes(current_attrs);
    // SAFETY: `wide_path` is NUL-terminated UTF-16 and `next_attrs` is valid Win32 file attributes.
    if unsafe { SetFileAttributesW(wide_path.as_ptr(), next_attrs) } == 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    let post_alloc = query_windows_alloc_and_placeholder(&wide_path, None)
        .map(|(a, _, _)| a)
        .unwrap_or(pre_alloc);
    Ok((
        "windows-attrib-dehydrate",
        pre_alloc.saturating_sub(post_alloc),
    ))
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

    #[test]
    fn macos_cloud_placeholder_raw_detects_dataless_and_zero_block_cloud_root() {
        assert!(is_macos_cloud_placeholder_raw(
            Path::new("/tmp/local/file.bin"),
            MACOS_SF_DATALESS,
            0,
            0
        ));
        assert!(is_macos_cloud_placeholder_raw(
            Path::new("/Users/alice/OneDrive/invoice.zip"),
            0,
            0,
            5120
        ));
        assert!(!is_macos_cloud_placeholder_raw(
            Path::new("/Users/alice/OneDrive/hydrated.zip"),
            0,
            4096,
            5120
        ));
        assert!(!is_macos_cloud_placeholder_raw(
            Path::new("/Users/alice/Projects/vm.qcow2"),
            0,
            0,
            1024 * 1024
        ));
    }

    #[test]
    fn resolve_windows_dehydrate_attributes_clears_pinned_and_sets_unpinned() {
        let initial = WIN_FILE_ATTRIBUTE_PINNED | 0x20; // ARCHIVE | PINNED
        let updated = resolve_windows_dehydrate_attributes(initial);
        assert_eq!(updated & WIN_FILE_ATTRIBUTE_PINNED, 0);
        assert_ne!(updated & WIN_FILE_ATTRIBUTE_UNPINNED, 0);
        assert_ne!(updated & 0x20, 0);

        // Idempotent when already unpinned
        assert_eq!(resolve_windows_dehydrate_attributes(updated), updated);
    }
}
