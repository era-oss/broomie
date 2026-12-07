//! Deep file hygiene scanner: magic-byte extension mismatch detection (`infer`) and
//! structural integrity checks for PNG, JPEG, ZIP, and PDF files.

use std::collections::HashMap;
#[cfg(unix)]
use std::collections::HashSet;
use std::fs::File;
use std::io::{Cursor, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::disk_tree::prepare_safe_walk;
use crate::error::AnalyzerError;

const HEADER_READ_BYTES: usize = 8192;
const SMALL_IMAGE_DECODE_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
const ZIP_EOCD_SEARCH_BYTES: u64 = 65_557;
const PDF_HEADER_SEARCH_BYTES: usize = 1024;
const PDF_EOF_SEARCH_BYTES: u64 = 2048;

/// A file whose extension disagrees with its magic-byte content signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadExtensionEntry {
    /// Path to the mismatched file.
    pub path: PathBuf,
    /// Lowercased file extension currently on disk (without leading dot).
    pub current_extension: String,
    /// Extension detected by magic bytes (`infer`).
    pub detected_extension: String,
    /// MIME type detected by magic bytes (`infer`).
    pub detected_mime: String,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// A file that failed structural integrity or decode verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokenFileEntry {
    /// Path to the broken or truncated file.
    pub path: PathBuf,
    /// Format checked (e.g. `"png"`, `"jpeg"`, `"zip"`, `"pdf"`).
    pub format: String,
    /// Human-readable reason describing the structural failure.
    pub reason: String,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// Summary report returned by [`find_broken_and_mismatched_files`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokenFilesReport {
    /// Total non-empty regular files scanned.
    pub scanned_files: u64,
    /// Structurally broken or truncated files sorted by `size_bytes` descending.
    pub broken_files: Vec<BrokenFileEntry>,
    /// Files with mismatched extensions sorted by `size_bytes` descending.
    pub bad_extensions: Vec<BadExtensionEntry>,
}

enum StructuralFormat {
    Png,
    Jpeg,
    Zip,
    Pdf,
}

struct FileOutcome {
    broken: Option<BrokenFileEntry>,
    bad_extension: Option<BadExtensionEntry>,
}

/// Scans `root` for structurally broken files (PNG, JPEG, ZIP, PDF) and optionally
/// detects files whose extension disagrees with their magic-byte signature (`infer`).
pub fn find_broken_and_mismatched_files(
    root: &Path,
    check_bad_extensions: bool,
    cancel: &CancellationToken,
) -> Result<BrokenFilesReport, AnalyzerError> {
    let (_walk_root, _root_meta, walker) = prepare_safe_walk(root, cancel)?;

    let mut targets: Vec<(PathBuf, u64)> = Vec::new();
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during deep hygiene scan");
                continue;
            }
        };

        if !entry.file_type().is_file() {
            continue;
        }

        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %entry.path().display(), error = %err, "skipping metadata error");
                continue;
            }
        };

        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
            tracing::debug!(path = %entry.path().display(), "skipping cloud-only placeholder during deep hygiene scan");
            continue;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                continue;
            }
        }

        let size_bytes = meta.len();
        if size_bytes == 0 {
            continue;
        }

        targets.push((entry.path(), size_bytes));
    }

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let scanned_files = targets.len() as u64;

    let outcomes: Vec<FileOutcome> = targets
        .into_par_iter()
        .filter_map(|(path, size_bytes)| {
            if cancel.is_cancelled() {
                return None;
            }
            inspect_file(&path, size_bytes, check_bad_extensions)
        })
        .collect();

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut broken_files = Vec::new();
    let mut bad_extensions = Vec::new();
    for outcome in outcomes {
        if let Some(broken) = outcome.broken {
            broken_files.push(broken);
        }
        if let Some(bad) = outcome.bad_extension {
            bad_extensions.push(bad);
        }
    }

    broken_files.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    bad_extensions.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(BrokenFilesReport {
        scanned_files,
        broken_files,
        bad_extensions,
    })
}

fn inspect_file(path: &Path, size_bytes: u64, check_bad_extensions: bool) -> Option<FileOutcome> {
    if broomie_platform::is_cloud_placeholder(path) {
        tracing::debug!(path = %path.display(), "skipping cloud-only placeholder before opening");
        return None;
    }
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "skipping unreadable file");
            return None;
        }
    };

    let to_read =
        usize::try_from(size_bytes.min(HEADER_READ_BYTES as u64)).unwrap_or(HEADER_READ_BYTES);
    let mut header = vec![0u8; to_read];
    let n = match read_up_to(&mut file, &mut header) {
        Ok(n) => n,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed reading file header");
            return None;
        }
    };
    let header = &header[..n];

    let current_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .filter(|e| !e.is_empty());

    // `infer` scans the first ~1 KiB for `%PDF-`, which false-positives on `.json`/`.txt`/source
    // files that merely mention `"%PDF-"` in text. Only treat a `pdf` detection as genuine when
    // `%PDF-` begins the file (after optional BOM/whitespace) or the extension is `.pdf`/`.ai`.
    let detected = infer::get(header).filter(|kind| {
        kind.extension() != "pdf"
            || matches!(current_ext.as_deref(), Some("pdf" | "ai"))
            || is_pdf_magic_header(header)
    });

    let bad_extension = if check_bad_extensions
        && let (Some(curr), Some(kind)) = (current_ext.as_deref(), detected)
        && !is_ignored_extension(curr)
        && !extensions_are_compatible(curr, kind.extension(), kind.mime_type())
    {
        Some(BadExtensionEntry {
            path: path.to_path_buf(),
            current_extension: curr.to_string(),
            detected_extension: kind.extension().to_string(),
            detected_mime: kind.mime_type().to_string(),
            size_bytes,
        })
    } else {
        None
    };

    let format_to_check = select_structural_format(header, detected, current_ext.as_deref());
    let broken = format_to_check.and_then(|fmt| {
        verify_structural_integrity(path, &mut file, size_bytes, header, fmt)
            .err()
            .map(|(format, reason)| BrokenFileEntry {
                path: path.to_path_buf(),
                format,
                reason,
                size_bytes,
            })
    });

    if broken.is_none() && bad_extension.is_none() {
        return None;
    }

    Some(FileOutcome {
        broken,
        bad_extension,
    })
}

fn select_structural_format(
    header: &[u8],
    detected: Option<infer::Type>,
    current_ext: Option<&str>,
) -> Option<StructuralFormat> {
    // Prefer magic-byte detection when a specific format is recognized so a valid PNG
    // misnamed `.jpg` is verified as PNG (bad-extension only, not falsely broken).
    if header.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(StructuralFormat::Png);
    }
    if header.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(StructuralFormat::Jpeg);
    }
    if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
        return Some(StructuralFormat::Zip);
    }
    if is_pdf_magic_header(header) {
        return Some(StructuralFormat::Pdf);
    }

    if let Some(kind) = detected {
        return match kind.extension() {
            "png" => Some(StructuralFormat::Png),
            "jpg" => Some(StructuralFormat::Jpeg),
            "zip" => Some(StructuralFormat::Zip),
            "pdf" => Some(StructuralFormat::Pdf),
            _ => None,
        };
    }

    match current_ext {
        Some("png") => Some(StructuralFormat::Png),
        Some("jpg" | "jpeg") => Some(StructuralFormat::Jpeg),
        Some("zip") => Some(StructuralFormat::Zip),
        Some("pdf") => Some(StructuralFormat::Pdf),
        _ => None,
    }
}

fn verify_structural_integrity(
    path: &Path,
    file: &mut File,
    size_bytes: u64,
    header: &[u8],
    fmt: StructuralFormat,
) -> Result<(), (String, String)> {
    match fmt {
        StructuralFormat::Png => {
            verify_png(path, file, size_bytes, header).map_err(|reason| ("png".to_string(), reason))
        }
        StructuralFormat::Jpeg => verify_jpeg(path, file, size_bytes, header)
            .map_err(|reason| ("jpeg".to_string(), reason)),
        StructuralFormat::Zip => {
            verify_zip(file, size_bytes, header).map_err(|reason| ("zip".to_string(), reason))
        }
        StructuralFormat::Pdf => {
            verify_pdf(file, size_bytes, header).map_err(|reason| ("pdf".to_string(), reason))
        }
    }
}

fn verify_png(path: &Path, file: &mut File, size_bytes: u64, header: &[u8]) -> Result<(), String> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if header.len() < 8 || header[..8] != PNG_SIG {
        return Err("invalid PNG signature".to_string());
    }

    file.seek(SeekFrom::Start(8))
        .map_err(|e| format!("failed to seek PNG chunks: {e}"))?;

    let mut offset = 8u64;
    let mut chunk_idx = 0usize;
    let mut saw_iend = false;
    let mut chunk_hdr = [0u8; 8];

    while offset < size_bytes {
        if let Err(err) = file.read_exact(&mut chunk_hdr) {
            return Err(format!("truncated PNG chunk header: {err}"));
        }

        let len = u32::from_be_bytes([chunk_hdr[0], chunk_hdr[1], chunk_hdr[2], chunk_hdr[3]]);
        let chunk_type = [chunk_hdr[4], chunk_hdr[5], chunk_hdr[6], chunk_hdr[7]];

        if chunk_idx == 0 && (&chunk_type != b"IHDR" || len != 13) {
            return Err("first PNG chunk is not valid IHDR".to_string());
        }

        let Some(end_offset) = offset
            .checked_add(8)
            .and_then(|v| v.checked_add(u64::from(len)))
            .and_then(|v| v.checked_add(4))
        else {
            return Err("PNG chunk length overflow".to_string());
        };
        if end_offset > size_bytes {
            return Err("truncated PNG chunk payload or CRC".to_string());
        }

        if &chunk_type == b"IEND" {
            saw_iend = true;
            break;
        }

        let skip = i64::from(len) + 4;
        file.seek(SeekFrom::Current(skip))
            .map_err(|e| format!("failed to skip PNG chunk payload: {e}"))?;
        offset = end_offset;
        chunk_idx += 1;
    }

    if !saw_iend {
        return Err("missing IEND chunk".to_string());
    }

    if size_bytes <= SMALL_IMAGE_DECODE_LIMIT_BYTES {
        let bytes = read_entire_file(file, size_bytes)
            .map_err(|e| format!("failed reading PNG for decode ({}): {e}", path.display()))?;
        if let Err(err) = image::load_from_memory_with_format(&bytes, image::ImageFormat::Png)
            && !is_non_corrupt_image_error(&err)
        {
            return Err(format!("PNG decode failed: {err}"));
        }
    }

    Ok(())
}

fn verify_jpeg(path: &Path, file: &mut File, size_bytes: u64, header: &[u8]) -> Result<(), String> {
    if size_bytes < 4 || header.len() < 2 || header[0] != 0xFF || header[1] != 0xD8 {
        return Err("missing JPEG SOI marker".to_string());
    }

    if size_bytes <= SMALL_IMAGE_DECODE_LIMIT_BYTES {
        let bytes = read_entire_file(file, size_bytes)
            .map_err(|e| format!("failed reading JPEG for decode ({}): {e}", path.display()))?;
        if !bytes_contain_jpeg_eoi(&bytes) {
            return Err("missing JPEG EOI marker".to_string());
        }
        if let Err(err) = image::load_from_memory_with_format(&bytes, image::ImageFormat::Jpeg)
            && !is_non_corrupt_image_error(&err)
        {
            return Err(format!("JPEG decode failed: {err}"));
        }
        return Ok(());
    }

    if !file_contains_jpeg_eoi(file, size_bytes)? {
        return Err("missing JPEG EOI marker".to_string());
    }

    Ok(())
}

fn file_contains_jpeg_eoi(file: &mut File, size_bytes: u64) -> Result<bool, String> {
    const CHUNK_SIZE: u64 = 64 * 1024;
    let mut end = size_bytes;
    let mut buf = vec![0u8; (CHUNK_SIZE as usize) + 1];

    // Scan backwards in chunks with a 1-byte overlap so an EOI marker (`FF D9`) split
    // across a chunk boundary is never missed, while normal JPEGs match in the first read
    // and Motion Photos / MPF files still locate EOI before their appended payload.
    while end > 2 {
        let start = end.saturating_sub(CHUNK_SIZE).max(2);
        let len = (end - start) as usize;
        if len < 2 {
            break;
        }
        file.seek(SeekFrom::Start(start))
            .map_err(|e| format!("failed to seek JPEG tail: {e}"))?;
        file.read_exact(&mut buf[..len])
            .map_err(|e| format!("failed to read JPEG tail: {e}"))?;
        if buf[..len].windows(2).any(|w| w == [0xFF, 0xD9]) {
            return Ok(true);
        }
        if start == 2 {
            break;
        }
        end = start + 1;
    }

    Ok(false)
}

fn bytes_contain_jpeg_eoi(bytes: &[u8]) -> bool {
    let mut i = 2usize; // skip SOI (FF D8)
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            break;
        }
        while i + 1 < bytes.len() && bytes[i + 1] == 0xFF {
            i += 1;
        }
        if i + 1 >= bytes.len() {
            break;
        }
        let marker = bytes[i + 1];
        i += 2;
        match marker {
            0xD9 => return true,
            0x00 | 0x01 | 0xD0..=0xD8 => continue,
            0xDA => {
                if i + 1 >= bytes.len() {
                    return false;
                }
                let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
                if seg_len < 2 || i + seg_len > bytes.len() {
                    return false;
                }
                i += seg_len;
                return bytes[i..].windows(2).any(|w| w == [0xFF, 0xD9]);
            }
            _ => {
                if i + 1 >= bytes.len() {
                    return false;
                }
                let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
                if seg_len < 2 || i + seg_len > bytes.len() {
                    return false;
                }
                i += seg_len;
            }
        }
    }
    false
}

fn verify_zip(file: &mut File, size_bytes: u64, header: &[u8]) -> Result<(), String> {
    if size_bytes < 22 {
        return Err("truncated ZIP archive (smaller than minimum EOCD)".to_string());
    }
    if !(header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06")) {
        return Err("invalid ZIP local header signature".to_string());
    }

    let tail_len = size_bytes.min(ZIP_EOCD_SEARCH_BYTES) as usize;
    let tail_start = size_bytes - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("failed to seek ZIP tail: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("failed to read ZIP tail: {e}"))?;

    let Some(pos) = tail.windows(4).rposition(|w| w == b"PK\x05\x06") else {
        return Err("missing ZIP end-of-central-directory (EOCD) signature".to_string());
    };
    if pos + 22 > tail.len() {
        return Err("truncated ZIP end-of-central-directory record".to_string());
    }

    Ok(())
}

fn verify_pdf(file: &mut File, size_bytes: u64, header: &[u8]) -> Result<(), String> {
    let head_slice = &header[..header.len().min(PDF_HEADER_SEARCH_BYTES)];
    if !head_slice.windows(5).any(|w| w == b"%PDF-") {
        return Err("missing %PDF- header".to_string());
    }

    let tail_len = size_bytes.min(PDF_EOF_SEARCH_BYTES) as usize;
    let tail_start = size_bytes - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("failed to seek PDF trailer: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("failed to read PDF trailer: {e}"))?;

    if !tail.windows(5).any(|w| w == b"%%EOF") {
        return Err("missing %%EOF trailer".to_string());
    }

    Ok(())
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

fn read_entire_file(file: &mut File, size_bytes: u64) -> std::io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(0))?;
    let limit = size_bytes.min(SMALL_IMAGE_DECODE_LIMIT_BYTES);
    let cap = usize::try_from(limit).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > limit {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "file grew beyond image decode limit during read",
        ));
    }
    Ok(buf)
}

fn is_pdf_magic_header(header: &[u8]) -> bool {
    let stripped_bom = header.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(header);
    stripped_bom.trim_ascii_start().starts_with(b"%PDF-")
}

fn is_non_corrupt_image_error(err: &image::ImageError) -> bool {
    matches!(
        err,
        image::ImageError::Limits(_) | image::ImageError::Unsupported(_)
    )
}

fn is_ignored_extension(ext: &str) -> bool {
    ext.bytes().all(|b| b.is_ascii_digit())
        || matches!(
            ext,
            "bak" | "tmp" | "part" | "crdownload" | "download" | "orig" | "old"
        )
}

fn extensions_are_compatible(current: &str, detected_ext: &str, detected_mime: &str) -> bool {
    if current == detected_ext {
        return true;
    }

    match detected_ext {
        "jpg" if matches!(current, "jpg" | "jpeg" | "jpe" | "jfif") => return true,
        "tif"
            if matches!(
                current,
                "tif" | "tiff" | "dng" | "cr2" | "nef" | "arw" | "orf" | "pef" | "sr2" | "rw2"
            ) =>
        {
            return true;
        }
        "bmp" if matches!(current, "bmp" | "dib") => return true,
        "ico" if matches!(current, "ico" | "cur") => return true,
        "psd" if matches!(current, "psd" | "psb") => return true,
        "pdf" if matches!(current, "pdf" | "ai") => return true,
        "ps" if matches!(current, "ps" | "eps" | "ai") => return true,
        "html" if matches!(current, "htm" | "html" | "xhtml") => return true,
        "mp4" | "m4v" | "m4a"
            if matches!(
                current,
                "mp4" | "m4v" | "m4a" | "m4b" | "m4p" | "m4r" | "f4v" | "3gp" | "3g2"
            ) =>
        {
            return true;
        }
        "heic" | "heif" | "avif" if matches!(current, "heic" | "heif" | "hif" | "avif") => {
            return true;
        }
        "mkv" | "webm" if matches!(current, "mkv" | "webm" | "mka" | "mks" | "mk3d") => {
            return true;
        }
        "mpg" if matches!(current, "mpg" | "mpeg") => return true,
        "ogg" | "oga" | "ogv" | "opus" if matches!(current, "ogg" | "oga" | "ogv" | "opus") => {
            return true;
        }
        "aif" | "aiff" if matches!(current, "aif" | "aiff") => return true,
        "mov" if matches!(current, "mov" | "qt") => return true,
        "mid" if matches!(current, "mid" | "midi") => return true,
        "exe" | "dll"
            if matches!(
                current,
                "exe"
                    | "dll"
                    | "sys"
                    | "scr"
                    | "ocx"
                    | "cpl"
                    | "efi"
                    | "pyd"
                    | "node"
                    | "ax"
                    | "drv"
                    | "mui"
                    | "acm"
                    | "ime"
                    | "tsp"
                    | "winmd"
            ) =>
        {
            return true;
        }
        "elf"
            if matches!(
                current,
                "elf" | "so" | "o" | "ko" | "node" | "axf" | "bin" | "appimage" | "out" | "prx"
            ) =>
        {
            return true;
        }
        "mach" if matches!(current, "mach" | "dylib" | "so" | "o" | "bundle") => {
            return true;
        }
        "tar" if matches!(current, "tar" | "ova" | "gem" | "cpgz") => return true,
        "gz" if matches!(
            current,
            "gz" | "tgz"
                | "svgz"
                | "crate"
                | "blend"
                | "dia"
                | "xopp"
                | "gnumeric"
                | "cpgz"
                | "unitypackage"
        ) =>
        {
            return true;
        }
        "bz2" if matches!(current, "bz2" | "tbz" | "tbz2") => return true,
        "xz" if matches!(current, "xz" | "txz" | "lzma" | "tlz") => return true,
        "zst" if matches!(current, "zst" | "zstd" | "tzst") => return true,
        "sqlite"
            if matches!(
                current,
                "sqlite"
                    | "sqlite3"
                    | "db"
                    | "db3"
                    | "s3db"
                    | "sqlitedb"
                    | "gpkg"
                    | "mbtiles"
                    | "anki2"
            ) =>
        {
            return true;
        }
        _ => {}
    }

    // ZIP-based container formats (Office OOXML, OpenDocument, Java/Android/Python/IDE packages, etc.).
    if detected_ext == "zip" && is_zip_container_extension(current) {
        return true;
    }
    if matches!(
        detected_ext,
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub"
    ) && (current == "zip" || is_zip_container_extension(current))
    {
        return true;
    }

    // OLE / Compound File Binary (CFBF) containers.
    if (matches!(detected_ext, "doc" | "xls" | "ppt" | "msi" | "cfb")
        || detected_mime == "application/x-ole-storage")
        && matches!(
            current,
            "doc"
                | "xls"
                | "ppt"
                | "msi"
                | "msg"
                | "cfb"
                | "pub"
                | "vsd"
                | "dot"
                | "xlt"
                | "pot"
                | "msp"
                | "mst"
        )
    {
        return true;
    }

    // XML / HTML / SVG text-based markup formats.
    if (matches!(detected_ext, "xml" | "html" | "svg")
        || matches!(
            detected_mime,
            "text/xml" | "application/xml" | "text/html" | "image/svg+xml"
        ))
        && is_markup_extension(current)
    {
        return true;
    }

    false
}

fn is_zip_container_extension(ext: &str) -> bool {
    matches!(
        ext,
        "zip"
            | "docx"
            | "xlsx"
            | "pptx"
            | "odt"
            | "ods"
            | "odp"
            | "jar"
            | "war"
            | "ear"
            | "apk"
            | "epub"
            | "whl"
            | "vsix"
            | "xpi"
            | "crx"
            | "nupkg"
            | "kra"
            | "pages"
            | "numbers"
            | "key"
            | "zipx"
            | "cbz"
            | "aab"
            | "aar"
            | "ipa"
            | "appx"
            | "msix"
            | "kmz"
            | "3mf"
            | "xps"
            | "oxps"
            | "docm"
            | "xlsm"
            | "pptm"
            | "dotx"
            | "xltx"
            | "potx"
            | "odg"
            | "odf"
            | "odb"
            | "sketch"
            | "love"
            | "mcpack"
            | "mcworld"
            | "mcaddon"
            | "ipsw"
            | "sublime-package"
            | "osz"
            | "egg"
            | "pex"
            | "pyz"
            | "potm"
            | "xlam"
            | "docb"
            | "ppsx"
            | "ppsm"
            | "sldx"
            | "sldm"
            | "xltm"
            | "dotm"
            | "oxt"
            | "xmind"
            | "sb3"
            | "jmod"
            | "ggb"
            | "twbx"
            | "pbix"
            | "usdz"
            | "reality"
            | "appxbundle"
            | "msixbundle"
            | "eappx"
            | "emsix"
            | "xap"
            | "slx"
            | "mlx"
            | "ifczip"
            | "f3d"
    )
}

fn is_markup_extension(ext: &str) -> bool {
    matches!(
        ext,
        "xml"
            | "html"
            | "htm"
            | "xhtml"
            | "svg"
            | "plist"
            | "csproj"
            | "fsproj"
            | "vbproj"
            | "vcproj"
            | "vcxproj"
            | "vcxitems"
            | "props"
            | "targets"
            | "xsd"
            | "xsl"
            | "xslt"
            | "rss"
            | "atom"
            | "kml"
            | "gpx"
            | "dae"
            | "fxml"
            | "xaml"
            | "nuspec"
            | "config"
            | "manifest"
            | "ui"
            | "qrc"
            | "iml"
            | "ipr"
            | "iws"
            | "resx"
            | "dtd"
            | "wsdl"
            | "wadl"
            | "xib"
            | "storyboard"
            | "xcworkspacedata"
            | "xcscheme"
            | "entitlements"
            | "tcx"
            | "osm"
            | "drawio"
            | "dio"
            | "rdf"
            | "owl"
            | "opml"
            | "xspf"
            | "ttml"
            | "smil"
            | "mml"
            | "mathml"
            | "fb2"
            | "ncx"
            | "scxml"
            | "bpmn"
            | "dmn"
            | "jrxml"
            | "glade"
            | "ts"
            | "strings"
    )
}

// ============================================================================
// v0.13.0 Dev & Media Hygiene Pack:
//   1. Filename Sanitizer (Bidi/control chars, repeated spaces, uppercase media ext)
//   2. Corrupted Video (ffprobe) Scanner
//   3. Pure-Rust Non-Stripped ELF32/ELF64 Debug Section Detector
// ============================================================================

const FFPROBE_TIMEOUT: Duration = Duration::from_secs(10);
const FFPROBE_MAX_OUTPUT_BYTES: usize = 512 * 1024;
const MAX_ELF_SHSTRTAB_BYTES: usize = 16 * 1024 * 1024;
const MAX_ELF_SECTION_COUNT: usize = 65_536;

fn default_true() -> bool {
    true
}

/// Options controlling [`plan_filename_sanitization`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilenameSanitizeOptions {
    /// Strip Unicode Bidi override/isolate, zero-width, and ASCII/C1 control characters.
    #[serde(default = "default_true")]
    pub strip_bidi_and_control: bool,
    /// Collapse consecutive spaces into a single space and trim leading/trailing spaces.
    #[serde(default = "default_true")]
    pub collapse_spaces: bool,
    /// Normalize uppercase/mixed-case media extensions (`.JPG`, `.PNG`, `.MP4`, `.MOV`, etc.) to lowercase.
    #[serde(default = "default_true")]
    pub normalize_media_extensions: bool,
}

impl Default for FilenameSanitizeOptions {
    fn default() -> Self {
        Self {
            strip_bidi_and_control: true,
            collapse_spaces: true,
            normalize_media_extensions: true,
        }
    }
}

/// Single proposed filename sanitization rename candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilenameSanitizeCandidate {
    /// Current path on disk.
    pub original_path: PathBuf,
    /// Target sanitized path in the same directory.
    pub sanitized_path: PathBuf,
    /// Original filename component.
    pub original_name: String,
    /// Sanitized filename component.
    pub sanitized_name: String,
    /// Human-readable reasons describing the applied transformations.
    pub reasons: Vec<String>,
    /// `true` if applying this rename would collide with an existing file or another candidate.
    pub collision: bool,
}

/// Summary report returned by [`plan_filename_sanitization`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilenameSanitizeReport {
    /// Scanned root directory.
    pub root: PathBuf,
    /// Total regular non-symlink files inspected.
    pub scanned_files: u64,
    /// Proposed rename candidates (sorted deterministically by `original_path`).
    pub candidates: Vec<FilenameSanitizeCandidate>,
    /// Number of candidates flagged with `collision == true`.
    pub collision_count: usize,
}

/// Per-file outcome emitted by [`apply_filename_sanitization`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilenameSanitizeOutcome {
    /// Original file path.
    pub original_path: PathBuf,
    /// Target sanitized path.
    pub sanitized_path: PathBuf,
    /// `true` if the file was renamed on disk.
    pub applied: bool,
    /// Reason skipped or failed, if `applied == false`.
    pub skipped_reason: Option<String>,
}

/// Aggregate result returned by [`apply_filename_sanitization`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilenameSanitizeApplyResult {
    /// Whether this execution was a non-mutating `dry_run`.
    pub dry_run: bool,
    /// Count of files renamed (or eligible to rename in `dry_run`).
    pub renamed_count: usize,
    /// Count of candidates skipped due to filename collision (fail-closed).
    pub skipped_collision_count: usize,
    /// Count of candidates that failed during `rename`.
    pub failed_count: usize,
    /// Per-candidate outcomes.
    pub outcomes: Vec<FilenameSanitizeOutcome>,
}

fn is_bidi_or_invisible_or_control(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn is_normalizable_media_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "heic"
            | "heif"
            | "bmp"
            | "tif"
            | "tiff"
            | "mp4"
            | "mov"
            | "mkv"
            | "avi"
            | "webm"
            | "m4v"
            | "mp3"
            | "m4a"
            | "flac"
            | "wav"
            | "aac"
            | "ogg"
    )
}

/// Computes a sanitized filename for `name` according to `options`, returning the sanitized name
/// and a list of transformation reasons.
#[must_use]
pub fn sanitize_filename_str(
    name: &str,
    options: &FilenameSanitizeOptions,
) -> (String, Vec<String>) {
    let mut current = name.to_string();
    let mut reasons = Vec::new();

    if options.strip_bidi_and_control {
        let stripped: String = current
            .chars()
            .filter(|&c| !is_bidi_or_invisible_or_control(c))
            .collect();
        if stripped != current {
            reasons.push("stripped Bidi/zero-width/control characters".to_string());
            current = stripped;
        }
    }

    if options.collapse_spaces {
        let mut collapsed = String::with_capacity(current.len());
        let mut prev_space = false;
        for ch in current.chars() {
            if ch == ' ' {
                if !prev_space {
                    collapsed.push(' ');
                }
                prev_space = true;
            } else {
                collapsed.push(ch);
                prev_space = false;
            }
        }
        let trimmed = collapsed.trim().to_string();
        if trimmed != current {
            reasons.push("collapsed repeated or outer spaces".to_string());
            current = trimmed;
        }
    }

    if options.normalize_media_extensions
        && let Some((stem, ext)) = current.rsplit_once('.')
        && !stem.is_empty()
        && is_normalizable_media_ext(ext)
    {
        let lower_ext = ext.to_ascii_lowercase();
        if ext != lower_ext {
            reasons.push(format!(
                "normalized uppercase extension '.{ext}' -> '.{lower_ext}'"
            ));
            current = format!("{stem}.{lower_ext}");
        }
    }

    if current.is_empty() || current == "." || current == ".." {
        return (name.to_string(), Vec::new());
    }

    (current, reasons)
}

fn same_file_identity(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) else {
            return false;
        };
        !ma.file_type().is_symlink()
            && !mb.file_type().is_symlink()
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
    }
    #[cfg(windows)]
    {
        let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) else {
            return false;
        };
        if ma.file_type().is_symlink() || mb.file_type().is_symlink() {
            return false;
        }
        matches!(
            (
                crate::reflink::windows_file_identity(a),
                crate::reflink::windows_file_identity(b),
            ),
            (Some(id_a), Some(id_b)) if id_a == id_b
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        a == b
    }
}

fn path_fold_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

fn toggle_filename_case(name: &str) -> Option<String> {
    if name.chars().any(|c| c.is_ascii_alphabetic()) {
        let flipped: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        return (flipped != name).then_some(flipped);
    }
    let lower = name.to_lowercase();
    if lower != name {
        return Some(lower);
    }
    let upper = name.to_uppercase();
    if upper != name {
        return Some(upper);
    }
    None
}

fn probe_dir_case_insensitive(file_path: &Path, dir: &Path) -> bool {
    if let Some(name) = file_path.file_name().and_then(|n| n.to_str())
        && let Some(alt_name) = toggle_filename_case(name)
    {
        let alt_path = dir.join(alt_name);
        if std::fs::symlink_metadata(&alt_path).is_ok() {
            return same_file_identity(file_path, &alt_path);
        }
        return false;
    }
    if let Some(dname) = dir.file_name().and_then(|n| n.to_str())
        && let Some(parent) = dir.parent()
        && let Some(alt_dir) = toggle_filename_case(dname)
    {
        let alt_path = parent.join(alt_dir);
        if std::fs::symlink_metadata(&alt_path).is_ok() {
            return same_file_identity(dir, &alt_path);
        }
        return false;
    }
    cfg!(any(target_os = "macos", target_os = "windows"))
}

fn detect_target_collision_on_disk(
    original_path: &Path,
    sanitized_path: &Path,
    case_only_change: bool,
) -> bool {
    match std::fs::symlink_metadata(sanitized_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Ok(_) => !(case_only_change && same_file_identity(original_path, sanitized_path)),
        Err(_) => true,
    }
}

fn rename_no_clobber(src: &Path, dst: &Path, case_only_same_file: bool) -> std::io::Result<()> {
    if case_only_same_file {
        if !same_file_identity(src, dst) {
            return Err(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "target path identity changed before case-only rename",
            ));
        }
        return std::fs::rename(src, dst);
    }

    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "source path contains NUL byte",
            ));
        };
        let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "destination path contains NUL byte",
            ));
        };
        // SAFETY: `c_src` and `c_dst` are valid NUL-terminated paths for the duration of `renameat2`.
        let rc = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                c_src.as_ptr(),
                libc::AT_FDCWD,
                c_dst.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(code) if code == libc::ENOSYS || code == libc::EINVAL || code == libc::EOPNOTSUPP
        ) {
            match std::fs::symlink_metadata(dst) {
                Err(e) if e.kind() == ErrorKind::NotFound => return std::fs::rename(src, dst),
                _ => {
                    return Err(std::io::Error::new(
                        ErrorKind::AlreadyExists,
                        "destination already exists",
                    ));
                }
            }
        }
        Err(err)
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_src) = CString::new(src.as_os_str().as_bytes()) else {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "source path contains NUL byte",
            ));
        };
        let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) else {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "destination path contains NUL byte",
            ));
        };
        // SAFETY: `c_src` and `c_dst` are valid NUL-terminated paths for the duration of `renamex_np`.
        let rc = unsafe { libc::renamex_np(c_src.as_ptr(), c_dst.as_ptr(), libc::RENAME_EXCL) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(code) if code == libc::ENOSYS || code == libc::ENOTSUP || code == libc::EINVAL
        ) {
            match std::fs::symlink_metadata(dst) {
                Err(e) if e.kind() == ErrorKind::NotFound => return std::fs::rename(src, dst),
                _ => {
                    return Err(std::io::Error::new(
                        ErrorKind::AlreadyExists,
                        "destination already exists",
                    ));
                }
            }
        }
        Err(err)
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: Both pointers refer to valid NUL-terminated UTF-16 buffers; flag 0 forbids replacement.
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
        if ok != 0 {
            return Ok(());
        }
        return Err(std::io::Error::last_os_error());
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        match std::fs::symlink_metadata(dst) {
            Err(e) if e.kind() == ErrorKind::NotFound => std::fs::rename(src, dst),
            _ => Err(std::io::Error::new(
                ErrorKind::AlreadyExists,
                "destination already exists",
            )),
        }
    }
}

fn count_target_collisions(
    raw_candidates: &[(PathBuf, PathBuf, String, String, Vec<String>)],
    assume_case_insensitive: bool,
) -> (
    HashMap<PathBuf, usize>,
    HashMap<String, usize>,
    HashMap<PathBuf, bool>,
) {
    let mut exact_counts: HashMap<PathBuf, usize> = HashMap::new();
    let mut folded_counts: HashMap<String, usize> = HashMap::new();
    let mut dir_ci_cache: HashMap<PathBuf, bool> = HashMap::new();
    for (orig_path, sanitized_path, _, _, _) in raw_candidates {
        *exact_counts.entry(sanitized_path.clone()).or_insert(0) += 1;
        *folded_counts
            .entry(path_fold_key(sanitized_path))
            .or_insert(0) += 1;
        if let Some(parent) = sanitized_path.parent() {
            dir_ci_cache.entry(parent.to_path_buf()).or_insert_with(|| {
                assume_case_insensitive || probe_dir_case_insensitive(orig_path, parent)
            });
        }
    }
    (exact_counts, folded_counts, dir_ci_cache)
}

/// Scans `root` and produces a collision-checked [`FilenameSanitizeReport`] without modifying disk.
pub fn plan_filename_sanitization(
    root: &Path,
    options: &FilenameSanitizeOptions,
    cancel: &CancellationToken,
) -> Result<FilenameSanitizeReport, AnalyzerError> {
    let (_walk_root, _root_meta, walker) = prepare_safe_walk(root, cancel)?;

    let mut scanned_files = 0u64;
    let mut raw_candidates: Vec<(PathBuf, PathBuf, String, String, Vec<String>)> = Vec::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
            continue;
        }
        scanned_files += 1;

        let orig_path = entry.path();
        let Some(orig_name_owned) = orig_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
        else {
            continue;
        };
        let (sanitized_name, reasons) = sanitize_filename_str(&orig_name_owned, options);
        if sanitized_name == orig_name_owned || reasons.is_empty() {
            continue;
        }
        let Some(parent) = orig_path.parent() else {
            continue;
        };
        let sanitized_path = parent.join(&sanitized_name);
        raw_candidates.push((
            orig_path,
            sanitized_path,
            orig_name_owned,
            sanitized_name,
            reasons,
        ));
    }

    let (exact_counts, folded_counts, dir_ci_cache) =
        count_target_collisions(&raw_candidates, false);

    let mut candidates = Vec::with_capacity(raw_candidates.len());
    let mut collision_count = 0usize;
    for (original_path, sanitized_path, original_name, sanitized_name, reasons) in raw_candidates {
        let dir_is_ci = sanitized_path
            .parent()
            .and_then(|p| dir_ci_cache.get(p).copied())
            .unwrap_or(cfg!(any(target_os = "macos", target_os = "windows")));
        let duplicate_target = if dir_is_ci {
            folded_counts
                .get(&path_fold_key(&sanitized_path))
                .copied()
                .unwrap_or(0)
                > 1
        } else {
            exact_counts.get(&sanitized_path).copied().unwrap_or(0) > 1
        };
        let case_only_change = path_fold_key(&original_path) == path_fold_key(&sanitized_path);
        let existing_target = original_path != sanitized_path
            && detect_target_collision_on_disk(&original_path, &sanitized_path, case_only_change);
        let collision = duplicate_target || existing_target;
        if collision {
            collision_count += 1;
        }
        candidates.push(FilenameSanitizeCandidate {
            original_path,
            sanitized_path,
            original_name,
            sanitized_name,
            reasons,
            collision,
        });
    }

    candidates.sort_by(|a, b| a.original_path.cmp(&b.original_path));

    Ok(FilenameSanitizeReport {
        root: root.to_path_buf(),
        scanned_files,
        candidates,
        collision_count,
    })
}

/// Applies a [`FilenameSanitizeReport`], failing closed on any detected or runtime collision.
pub fn apply_filename_sanitization(
    report: &FilenameSanitizeReport,
    dry_run: bool,
) -> Result<FilenameSanitizeApplyResult, AnalyzerError> {
    let mut outcomes = Vec::with_capacity(report.candidates.len());
    let mut renamed_count = 0usize;
    let mut skipped_collision_count = 0usize;
    let mut failed_count = 0usize;

    for cand in &report.candidates {
        if cand.collision {
            skipped_collision_count += 1;
            outcomes.push(FilenameSanitizeOutcome {
                original_path: cand.original_path.clone(),
                sanitized_path: cand.sanitized_path.clone(),
                applied: false,
                skipped_reason: Some("collision detected; failed closed".to_string()),
            });
            continue;
        }

        let case_only_change =
            path_fold_key(&cand.original_path) == path_fold_key(&cand.sanitized_path);
        let target_collision = cand.original_path != cand.sanitized_path
            && detect_target_collision_on_disk(
                &cand.original_path,
                &cand.sanitized_path,
                case_only_change,
            );
        if target_collision {
            skipped_collision_count += 1;
            outcomes.push(FilenameSanitizeOutcome {
                original_path: cand.original_path.clone(),
                sanitized_path: cand.sanitized_path.clone(),
                applied: false,
                skipped_reason: Some(
                    "target path already exists on disk; failed closed".to_string(),
                ),
            });
            continue;
        }
        let case_only_same_file =
            case_only_change && same_file_identity(&cand.original_path, &cand.sanitized_path);

        if dry_run {
            renamed_count += 1;
            outcomes.push(FilenameSanitizeOutcome {
                original_path: cand.original_path.clone(),
                sanitized_path: cand.sanitized_path.clone(),
                applied: false,
                skipped_reason: None,
            });
            continue;
        }

        match rename_no_clobber(
            &cand.original_path,
            &cand.sanitized_path,
            case_only_same_file,
        ) {
            Ok(()) => {
                renamed_count += 1;
                outcomes.push(FilenameSanitizeOutcome {
                    original_path: cand.original_path.clone(),
                    sanitized_path: cand.sanitized_path.clone(),
                    applied: true,
                    skipped_reason: None,
                });
            }
            Err(err) => {
                failed_count += 1;
                outcomes.push(FilenameSanitizeOutcome {
                    original_path: cand.original_path.clone(),
                    sanitized_path: cand.sanitized_path.clone(),
                    applied: false,
                    skipped_reason: Some(format!("rename failed: {err}")),
                });
            }
        }
    }

    Ok(FilenameSanitizeApplyResult {
        dry_run,
        renamed_count,
        skipped_collision_count,
        failed_count,
        outcomes,
    })
}

/// Corrupted or unreadable video container reported by [`scan_corrupted_videos`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorruptedVideoEntry {
    /// Path to the corrupted video file.
    pub path: PathBuf,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Lowercased video file extension.
    pub extension: String,
    /// Error summary reported by `ffprobe`.
    pub reason: String,
}

/// Report returned by [`scan_corrupted_videos`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorruptedVideoReport {
    /// Scanned root directory.
    pub root: PathBuf,
    /// `false` if `ffprobe` is not installed on `PATH` (degrades gracefully without error).
    pub ffprobe_available: bool,
    /// Total video files probed.
    pub scanned_videos: u64,
    /// Corrupted video entries sorted by `size_bytes` descending.
    pub corrupted_videos: Vec<CorruptedVideoEntry>,
    /// Optional status note (e.g. when `ffprobe` is absent).
    pub note: Option<String>,
}

fn is_supported_video_extension(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "mp4" | "mov" | "mkv" | "avi" | "webm"
    )
}

fn safe_ffprobe_input_arg(path: &Path) -> std::ffi::OsString {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon.into_os_string();
    }
    let raw = path.to_string_lossy();
    if path.is_relative() && !raw.starts_with("./") && !raw.starts_with(".\\") {
        let mut prefixed = std::ffi::OsString::from("./");
        prefixed.push(path.as_os_str());
        return prefixed;
    }
    path.as_os_str().to_os_string()
}

fn ffprobe_video_args(input_arg: &std::ffi::OsStr) -> [&std::ffi::OsStr; 10] {
    [
        std::ffi::OsStr::new("-v"),
        std::ffi::OsStr::new("error"),
        std::ffi::OsStr::new("-protocol_whitelist"),
        std::ffi::OsStr::new("file"),
        std::ffi::OsStr::new("-allowed_extensions"),
        std::ffi::OsStr::new("NONE"),
        std::ffi::OsStr::new("-show_format"),
        std::ffi::OsStr::new("-show_streams"),
        std::ffi::OsStr::new("-i"),
        input_arg,
    ]
}

/// Scans `root` for corrupted video containers (`.mp4`, `.mov`, `.mkv`, `.avi`, `.webm`) using
/// bounded `ffprobe -v error -show_format -show_streams`.
///
/// Returns `ffprobe_available: false` gracefully if `ffprobe` is not found in `PATH`.
pub fn scan_corrupted_videos(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<CorruptedVideoReport, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    if !crate::outdated::binary_exists_in_path("ffprobe") {
        return Ok(CorruptedVideoReport {
            root: root.to_path_buf(),
            ffprobe_available: false,
            scanned_videos: 0,
            corrupted_videos: Vec::new(),
            note: Some("ffprobe executable not found in PATH".to_string()),
        });
    }

    let (_walk_root, _root_meta, walker) = prepare_safe_walk(root, cancel)?;
    let mut video_targets: Vec<(PathBuf, u64, String)> = Vec::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
            continue;
        }
        let path = entry.path();
        let Some(ext) = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .filter(|e| is_supported_video_extension(e))
        else {
            continue;
        };
        video_targets.push((path, meta.len(), ext));
    }

    let scanned_videos = video_targets.len() as u64;
    let mut corrupted_videos = Vec::new();

    for (path, size_bytes, extension) in video_targets {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        if size_bytes == 0 {
            corrupted_videos.push(CorruptedVideoEntry {
                path,
                size_bytes,
                extension,
                reason: "zero-byte video container".to_string(),
            });
            continue;
        }

        let input_arg = safe_ffprobe_input_arg(&path);
        let args = ffprobe_video_args(input_arg.as_os_str());
        match broomie_platform::run_command_bounded_os(
            "ffprobe",
            &args,
            &[],
            FFPROBE_TIMEOUT,
            FFPROBE_MAX_OUTPUT_BYTES,
        ) {
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let has_stream_or_format =
                    stdout.contains("[STREAM]") || stdout.contains("[FORMAT]");
                if !out.status.success() || !stderr.is_empty() || !has_stream_or_format {
                    let reason = if !stderr.is_empty() {
                        stderr
                    } else if !out.status.success() {
                        format!("ffprobe exited with status {:?}", out.status.code())
                    } else {
                        "ffprobe reported no valid format or media streams".to_string()
                    };
                    corrupted_videos.push(CorruptedVideoEntry {
                        path,
                        size_bytes,
                        extension,
                        reason,
                    });
                }
            }
            Err(err) => {
                corrupted_videos.push(CorruptedVideoEntry {
                    path,
                    size_bytes,
                    extension,
                    reason: format!("ffprobe probe error: {err}"),
                });
            }
        }
    }

    corrupted_videos.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(CorruptedVideoReport {
        root: root.to_path_buf(),
        ffprobe_available: true,
        scanned_videos,
        corrupted_videos,
        note: None,
    })
}

/// Pure-Rust ELF32/ELF64 debug & symbol section summary returned by [`inspect_elf_debug_sections`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfDebugInfo {
    /// `true` for ELF64 (`EI_CLASS == 2`), `false` for ELF32 (`EI_CLASS == 1`).
    pub is_elf64: bool,
    /// `true` for little-endian (`EI_DATA == 1`), `false` for big-endian (`EI_DATA == 2`).
    pub is_little_endian: bool,
    /// ELF `e_machine` architecture identifier.
    pub machine: u16,
    /// `true` if a `.symtab` section is present.
    pub has_symtab: bool,
    /// `true` if any `.debug_*` or `.zdebug_*` section is present.
    pub has_debug_sections: bool,
    /// Names of detected debug/symbol sections (e.g. `.symtab`, `.debug_info`).
    pub debug_sections: Vec<String>,
    /// Total byte size of `.symtab` sections.
    pub symtab_bytes: u64,
    /// Total byte size of `.debug_*` / `.zdebug_*` sections.
    pub debug_bytes: u64,
    /// Estimated strippable bytes (`symtab_bytes + debug_bytes`).
    pub strippable_bytes: u64,
}

/// Non-stripped ELF binary entry reported by [`scan_non_stripped_elf_binaries`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonStrippedElfEntry {
    /// Path to the ELF binary.
    pub path: PathBuf,
    /// Total file size in bytes.
    pub size_bytes: u64,
    /// Estimated strippable `.symtab` + `.debug_*` bytes.
    pub strippable_bytes: u64,
    /// Bytes used by `.symtab`.
    pub symtab_bytes: u64,
    /// Bytes used by `.debug_*` / `.zdebug_*`.
    pub debug_bytes: u64,
    /// Names of detected symbol/debug sections.
    pub debug_sections: Vec<String>,
    /// `true` for ELF64, `false` for ELF32.
    pub is_elf64: bool,
}

/// Summary report returned by [`scan_non_stripped_elf_binaries`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonStrippedElfReport {
    /// Scanned root directory.
    pub root: PathBuf,
    /// Total ELF binaries inspected.
    pub scanned_elf_files: u64,
    /// Non-stripped ELF binaries sorted by `strippable_bytes` descending.
    pub non_stripped_binaries: Vec<NonStrippedElfEntry>,
    /// Total strippable `.symtab` + `.debug_*` bytes across all flagged binaries.
    pub total_strippable_bytes: u64,
}

/// Combined media & ELF hygiene report for `ScanCorruptedVideosAndElf`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaElfHygieneReport {
    /// Corrupted video scan report (`ffprobe`).
    pub videos: CorruptedVideoReport,
    /// Non-stripped ELF debug symbol report.
    pub elf: NonStrippedElfReport,
}

fn read_u16(slice: &[u8], offset: usize, le: bool) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(offset..offset + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    })
}

fn read_u32(slice: &[u8], offset: usize, le: bool) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(offset..offset + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    })
}

fn read_u64(slice: &[u8], offset: usize, le: bool) -> Option<u64> {
    let bytes: [u8; 8] = slice.get(offset..offset + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    })
}

fn read_cstr_from_table(table: &[u8], offset: usize) -> Option<&str> {
    let tail = table.get(offset..)?;
    let nul_pos = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..nul_pos]).ok()
}

fn inspect_elf_reader<R: Read + Seek>(reader: &mut R, total_len: u64) -> Option<ElfDebugInfo> {
    if total_len < 52 {
        return None;
    }
    let mut ehdr = [0u8; 64];
    reader.seek(SeekFrom::Start(0)).ok()?;
    reader.read_exact(&mut ehdr[..52]).ok()?;
    if &ehdr[0..4] != b"\x7fELF" {
        return None;
    }

    let ei_class = ehdr[4];
    let ei_data = ehdr[5];
    let is_elf64 = match ei_class {
        1 => false,
        2 => true,
        _ => return None,
    };
    let le = match ei_data {
        1 => true,
        2 => false,
        _ => return None,
    };

    if is_elf64 {
        if total_len < 64 {
            return None;
        }
        reader.read_exact(&mut ehdr[52..64]).ok()?;
    }

    let machine = read_u16(&ehdr, 18, le)?;
    let (e_shoff, e_shentsize, mut e_shnum, mut e_shstrndx) = if is_elf64 {
        (
            read_u64(&ehdr, 40, le)?,
            usize::from(read_u16(&ehdr, 58, le)?),
            usize::from(read_u16(&ehdr, 60, le)?),
            usize::from(read_u16(&ehdr, 62, le)?),
        )
    } else {
        (
            u64::from(read_u32(&ehdr, 32, le)?),
            usize::from(read_u16(&ehdr, 46, le)?),
            usize::from(read_u16(&ehdr, 48, le)?),
            usize::from(read_u16(&ehdr, 50, le)?),
        )
    };

    if e_shoff == 0 {
        return Some(ElfDebugInfo {
            is_elf64,
            is_little_endian: le,
            machine,
            has_symtab: false,
            has_debug_sections: false,
            debug_sections: Vec::new(),
            symtab_bytes: 0,
            debug_bytes: 0,
            strippable_bytes: 0,
        });
    }

    const MAX_ELF_SECTION_HEADER_BYTES: usize = 256;
    const MAX_ELF_SECTION_TABLE_BYTES: usize = 8 * 1024 * 1024;
    let min_shentsize = if is_elf64 { 64 } else { 40 };
    if e_shentsize < min_shentsize
        || e_shentsize > MAX_ELF_SECTION_HEADER_BYTES
        || e_shoff >= total_len
    {
        return None;
    }

    // Handle ELF extended section count (e_shnum == 0 -> section 0 sh_size) and
    // extended string index (e_shstrndx == 0xffff -> section 0 sh_link).
    if e_shnum == 0 || e_shstrndx == 0xFFFF {
        let mut sh0 = vec![0u8; e_shentsize];
        if e_shoff.checked_add(e_shentsize as u64)? > total_len {
            return None;
        }
        reader.seek(SeekFrom::Start(e_shoff)).ok()?;
        reader.read_exact(&mut sh0).ok()?;
        if e_shnum == 0 {
            let ext_num = if is_elf64 {
                read_u64(&sh0, 32, le)?
            } else {
                u64::from(read_u32(&sh0, 20, le)?)
            };
            e_shnum = usize::try_from(ext_num).ok()?;
        }
        if e_shstrndx == 0xFFFF {
            let ext_idx = if is_elf64 {
                read_u32(&sh0, 40, le)?
            } else {
                read_u32(&sh0, 24, le)?
            };
            e_shstrndx = usize::try_from(ext_idx).ok()?;
        }
    }

    if e_shnum == 0 {
        return Some(ElfDebugInfo {
            is_elf64,
            is_little_endian: le,
            machine,
            has_symtab: false,
            has_debug_sections: false,
            debug_sections: Vec::new(),
            symtab_bytes: 0,
            debug_bytes: 0,
            strippable_bytes: 0,
        });
    }

    if e_shnum > MAX_ELF_SECTION_COUNT || e_shstrndx >= e_shnum {
        return None;
    }

    let table_bytes = e_shnum.checked_mul(e_shentsize)?;
    if table_bytes > MAX_ELF_SECTION_TABLE_BYTES {
        return None;
    }
    let table_end = e_shoff.checked_add(u64::try_from(table_bytes).ok()?)?;
    if table_end > total_len {
        return None;
    }

    let mut sh_table = vec![0u8; table_bytes];
    reader.seek(SeekFrom::Start(e_shoff)).ok()?;
    reader.read_exact(&mut sh_table).ok()?;

    let shstr_off_in_table = e_shstrndx * e_shentsize;
    let shstr_hdr = &sh_table[shstr_off_in_table..shstr_off_in_table + e_shentsize];
    let (shstr_file_off, shstr_size) = if is_elf64 {
        (read_u64(shstr_hdr, 24, le)?, read_u64(shstr_hdr, 32, le)?)
    } else {
        (
            u64::from(read_u32(shstr_hdr, 16, le)?),
            u64::from(read_u32(shstr_hdr, 20, le)?),
        )
    };

    let shstr_len = usize::try_from(shstr_size).ok()?;
    if shstr_len > MAX_ELF_SHSTRTAB_BYTES {
        return None;
    }
    let shstr_end = shstr_file_off.checked_add(shstr_size)?;
    if shstr_end > total_len {
        return None;
    }

    let mut shstrtab = vec![0u8; shstr_len];
    reader.seek(SeekFrom::Start(shstr_file_off)).ok()?;
    reader.read_exact(&mut shstrtab).ok()?;

    let mut has_symtab = false;
    let mut has_debug_sections = false;
    let mut debug_sections = Vec::new();
    let mut symtab_bytes = 0u64;
    let mut debug_bytes = 0u64;

    for idx in 0..e_shnum {
        let hdr = &sh_table[idx * e_shentsize..(idx + 1) * e_shentsize];
        let sh_name_idx = usize::try_from(read_u32(hdr, 0, le)?).ok()?;
        let sh_size = if is_elf64 {
            read_u64(hdr, 32, le)?
        } else {
            u64::from(read_u32(hdr, 20, le)?)
        };

        let Some(name) = read_cstr_from_table(&shstrtab, sh_name_idx) else {
            continue;
        };
        if name == ".symtab" {
            has_symtab = true;
            symtab_bytes = symtab_bytes.saturating_add(sh_size);
            debug_sections.push(name.to_string());
        } else if name.starts_with(".debug_") || name.starts_with(".zdebug_") {
            has_debug_sections = true;
            debug_bytes = debug_bytes.saturating_add(sh_size);
            debug_sections.push(name.to_string());
        }
    }

    let strippable_bytes = symtab_bytes.saturating_add(debug_bytes);
    Some(ElfDebugInfo {
        is_elf64,
        is_little_endian: le,
        machine,
        has_symtab,
        has_debug_sections,
        debug_sections,
        symtab_bytes,
        debug_bytes,
        strippable_bytes,
    })
}

/// Parses an in-memory ELF32 or ELF64 binary slice in pure Rust (zero `readelf` subprocesses)
/// and reports `.symtab` / `.debug_*` / `.zdebug_*` section byte counts.
///
/// Returns `None` if `bytes` is not a valid ELF32/ELF64 binary.
#[must_use]
pub fn inspect_elf_debug_sections(bytes: &[u8]) -> Option<ElfDebugInfo> {
    let mut cursor = Cursor::new(bytes);
    inspect_elf_reader(&mut cursor, bytes.len() as u64)
}

/// Scans `root` for non-stripped ELF32/ELF64 binaries of size `>= min_bytes` containing `.symtab`
/// or `.debug_*` / `.zdebug_*` sections without spawning external tools.
pub fn scan_non_stripped_elf_binaries(
    root: &Path,
    min_bytes: u64,
    cancel: &CancellationToken,
) -> Result<NonStrippedElfReport, AnalyzerError> {
    let (_walk_root, _root_meta, walker) = prepare_safe_walk(root, cancel)?;

    let mut targets: Vec<(PathBuf, u64)> = Vec::new();
    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
            continue;
        }
        let size_bytes = meta.len();
        if size_bytes >= min_bytes.max(52) {
            targets.push((entry.path(), size_bytes));
        }
    }

    let outcomes: Vec<Option<(bool, Option<NonStrippedElfEntry>)>> = targets
        .into_par_iter()
        .map(|(path, size_bytes)| {
            if cancel.is_cancelled() {
                return None;
            }
            let mut file = File::open(&path).ok()?;
            let mut magic = [0u8; 4];
            file.read_exact(&mut magic).ok()?;
            if &magic != b"\x7fELF" {
                return Some((false, None));
            }
            let info = inspect_elf_reader(&mut file, size_bytes)?;
            let flagged =
                (info.has_symtab || info.has_debug_sections).then_some(NonStrippedElfEntry {
                    path,
                    size_bytes,
                    strippable_bytes: info.strippable_bytes,
                    symtab_bytes: info.symtab_bytes,
                    debug_bytes: info.debug_bytes,
                    debug_sections: info.debug_sections,
                    is_elf64: info.is_elf64,
                });
            Some((true, flagged))
        })
        .collect();

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut scanned_elf_files = 0u64;
    let mut non_stripped_binaries = Vec::new();
    let mut total_strippable_bytes = 0u64;

    for (is_elf, entry_opt) in outcomes.into_iter().flatten() {
        if is_elf {
            scanned_elf_files += 1;
        }
        if let Some(entry) = entry_opt {
            total_strippable_bytes = total_strippable_bytes.saturating_add(entry.strippable_bytes);
            non_stripped_binaries.push(entry);
        }
    }

    non_stripped_binaries.sort_by(|a, b| {
        b.strippable_bytes
            .cmp(&a.strippable_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(NonStrippedElfReport {
        root: root.to_path_buf(),
        scanned_elf_files,
        non_stripped_binaries,
        total_strippable_bytes,
    })
}

/// Runs both [`scan_corrupted_videos`] and [`scan_non_stripped_elf_binaries`] under `root`.
pub fn scan_corrupted_videos_and_elf(
    root: &Path,
    min_elf_bytes: u64,
    cancel: &CancellationToken,
) -> Result<MediaElfHygieneReport, AnalyzerError> {
    let videos = scan_corrupted_videos(root, cancel)?;
    let elf = scan_non_stripped_elf_binaries(root, min_elf_bytes, cancel)?;
    Ok(MediaElfHygieneReport { videos, elf })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn verify_jpeg_accepts_large_jpeg_with_trailing_motion_photo_payload() {
        let tmp = tempdir().unwrap();
        let ok_large = tmp.path().join("motion_large.jpg");
        {
            let mut f = File::create(&ok_large).unwrap();
            // SOI + minimal SOS + EOI + 17 MiB trailing MP4 Motion Photo payload (> 16 MiB)
            f.write_all(&[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, 0xFF, 0xD9])
                .unwrap();
            f.seek(SeekFrom::Start(
                SMALL_IMAGE_DECODE_LIMIT_BYTES + 1024 * 1024,
            ))
            .unwrap();
            f.write_all(b"ftypmp42motion").unwrap();
        }
        let size = std::fs::metadata(&ok_large).unwrap().len();
        assert!(size > SMALL_IMAGE_DECODE_LIMIT_BYTES);
        let mut file = File::open(&ok_large).unwrap();
        let mut header = [0u8; 64];
        let n = read_up_to(&mut file, &mut header).unwrap();
        assert!(verify_jpeg(&ok_large, &mut file, size, &header[..n]).is_ok());

        // Large file missing EOI anywhere must still fail.
        let bad_large = tmp.path().join("truncated_large.jpg");
        {
            let mut f = File::create(&bad_large).unwrap();
            f.write_all(&[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00])
                .unwrap();
            f.seek(SeekFrom::Start(
                SMALL_IMAGE_DECODE_LIMIT_BYTES + 1024 * 1024,
            ))
            .unwrap();
            f.write_all(b"EOF").unwrap();
        }
        let bad_size = std::fs::metadata(&bad_large).unwrap().len();
        let mut bad_file = File::open(&bad_large).unwrap();
        let n_bad = read_up_to(&mut bad_file, &mut header).unwrap();
        assert!(verify_jpeg(&bad_large, &mut bad_file, bad_size, &header[..n_bad]).is_err());
    }

    #[test]
    fn case_collision_no_clobber_ffprobe_flags_and_elf_shentsize_bounds() {
        // SEC-04: case-insensitive collision counting folds targets even if case differs,
        // and no-clobber rename refuses to overwrite an existing distinct file.
        let tmp = tempdir().unwrap();
        let f1 = tmp.path().join("Photo\u{200B}.jpg");
        let f2 = tmp.path().join("photo\u{200C}.jpg");
        std::fs::write(&f1, b"alpha").unwrap();
        std::fs::write(&f2, b"beta").unwrap();
        let raw = vec![
            (
                f1.clone(),
                tmp.path().join("Photo.jpg"),
                "Photo\u{200B}.jpg".into(),
                "Photo.jpg".into(),
                vec!["zero-width".into()],
            ),
            (
                f2.clone(),
                tmp.path().join("photo.jpg"),
                "photo\u{200C}.jpg".into(),
                "photo.jpg".into(),
                vec!["zero-width".into()],
            ),
        ];
        let (_exact, folded, _ci) = count_target_collisions(&raw, true);
        assert_eq!(
            folded
                .get(&path_fold_key(&tmp.path().join("Photo.jpg")))
                .copied(),
            Some(2)
        );
        let existing = tmp.path().join("existing.txt");
        std::fs::write(&existing, b"keep").unwrap();
        let err = rename_no_clobber(&f1, &existing, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&existing).unwrap(), b"keep");

        // SEC-10: ffprobe restricts protocols/extensions and separates flags via `-i`.
        let odd_name = Path::new("-dash:protocol.mp4");
        let safe_arg = safe_ffprobe_input_arg(odd_name);
        let argv = ffprobe_video_args(safe_arg.as_os_str());
        assert!(argv.windows(2).any(|w| w
            == [
                std::ffi::OsStr::new("-protocol_whitelist"),
                std::ffi::OsStr::new("file")
            ]));
        assert!(argv.windows(2).any(|w| w
            == [
                std::ffi::OsStr::new("-allowed_extensions"),
                std::ffi::OsStr::new("NONE")
            ]));
        assert_eq!(argv[argv.len() - 2], std::ffi::OsStr::new("-i"));
        assert_eq!(argv[argv.len() - 1], "./-dash:protocol.mp4");

        // SEC-11: oversized e_shentsize (> 256) and read_entire_file growth fail closed.
        let mut bad_shentsize = vec![0u8; 4096];
        bad_shentsize[0..4].copy_from_slice(b"\x7fELF");
        bad_shentsize[4] = 2; // ELF64
        bad_shentsize[5] = 1; // LE
        bad_shentsize[40..48].copy_from_slice(&64u64.to_le_bytes());
        bad_shentsize[58..60].copy_from_slice(&1024u16.to_le_bytes()); // e_shentsize > 256
        bad_shentsize[60..62].copy_from_slice(&1u16.to_le_bytes());
        assert!(inspect_elf_debug_sections(&bad_shentsize).is_none());

        let growing_path = tmp.path().join("grow.bin");
        std::fs::write(&growing_path, b"0123456789").unwrap();
        let mut f = File::open(&growing_path).unwrap();
        let err = read_entire_file(&mut f, 4).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
