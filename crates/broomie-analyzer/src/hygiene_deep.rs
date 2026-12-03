//! Deep file hygiene scanner: magic-byte extension mismatch detection (`infer`) and
//! structural integrity checks for PNG, JPEG, ZIP, and PDF files.

#[cfg(unix)]
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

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
    let cap = usize::try_from(size_bytes).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.read_to_end(&mut buf)?;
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
}
