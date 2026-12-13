use std::borrow::Cow;
use std::io;
use std::path::Path;

/// Scan the fixture, not the host's entire NTFS volume. A drive-letter path can trigger
/// raw MFT/USN enumeration on elevated Windows runners, even for a four-file subdirectory.
/// A volume GUID path names the same local directory without selecting that fast path.
pub fn fixture_scan_root(path: &Path) -> io::Result<Cow<'_, Path>> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use std::path::PathBuf;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, GetFinalPathNameByHandleW, VOLUME_NAME_GUID,
        };

        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let mut buf = vec![0u16; 260];
        loop {
            // SAFETY: `dir` owns a live directory handle; `buf` is writable for the supplied
            // number of UTF-16 units, and the API returns the number written or required.
            let len = unsafe {
                GetFinalPathNameByHandleW(
                    dir.as_raw_handle(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    VOLUME_NAME_GUID,
                )
            } as usize;
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            if len < buf.len() {
                return Ok(Cow::Owned(PathBuf::from(OsString::from_wide(&buf[..len]))));
            }
            buf.resize(len, 0);
        }
    }
    #[cfg(not(windows))]
    Ok(Cow::Borrowed(path))
}
