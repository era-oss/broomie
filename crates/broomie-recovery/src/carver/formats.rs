//! Supported carving format definitions and compile-time first-byte signature buckets.
//!
//! Adapted from `sudo-py-dev/reclaim` (`detection.rs`, `formats.rs`) under the MIT License.

use crate::model::MediaCategory;

/// Unique carver format family identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatId {
    Png,
    Jpeg,
    Gif,
    Riff,
    Bmp,
    IsoBmff,
    TiffRaw,
    Pdf,
    Zip,
    Gzip,
    Tar,
    SevenZip,
    Ebml,
    Ogg,
    Sqlite,
}

/// Compile-time format descriptor.
#[derive(Debug, Clone, Copy)]
pub struct FormatSpec {
    /// Format identifier.
    pub id: FormatId,
    /// Human-readable default kind name.
    pub name: &'static str,
    /// Default extension without dot.
    pub extension: &'static str,
    /// Default media category.
    pub category: MediaCategory,
    /// Minimum plausible file size in bytes.
    pub min_size: u64,
    /// Maximum plausible carved file size in bytes when unbounded by container.
    pub max_size: u64,
}

impl FormatSpec {
    /// Returns the static descriptor for a [`FormatId`].
    #[must_use]
    pub const fn for_id(id: FormatId) -> Self {
        match id {
            FormatId::Png => Self {
                id,
                name: "PNG Image",
                extension: "png",
                category: MediaCategory::Image,
                min_size: 67,
                max_size: 128 * 1024 * 1024,
            },
            FormatId::Jpeg => Self {
                id,
                name: "JPEG Image",
                extension: "jpg",
                category: MediaCategory::Image,
                min_size: 128,
                max_size: 128 * 1024 * 1024,
            },
            FormatId::Gif => Self {
                id,
                name: "GIF Image",
                extension: "gif",
                category: MediaCategory::Image,
                min_size: 26,
                max_size: 128 * 1024 * 1024,
            },
            FormatId::Riff => Self {
                id,
                name: "RIFF Container",
                extension: "riff",
                category: MediaCategory::Audio,
                min_size: 20,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::Bmp => Self {
                id,
                name: "BMP Image",
                extension: "bmp",
                category: MediaCategory::Image,
                min_size: 54,
                max_size: 128 * 1024 * 1024,
            },
            FormatId::IsoBmff => Self {
                id,
                name: "MP4 / MOV / HEIF Media",
                extension: "mp4",
                category: MediaCategory::Video,
                min_size: 24,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::TiffRaw => Self {
                id,
                name: "TIFF / Camera RAW Image",
                extension: "tif",
                category: MediaCategory::Image,
                min_size: 64,
                max_size: 256 * 1024 * 1024,
            },
            FormatId::Pdf => Self {
                id,
                name: "PDF Document",
                extension: "pdf",
                category: MediaCategory::Document,
                min_size: 64,
                max_size: 256 * 1024 * 1024,
            },
            FormatId::Zip => Self {
                id,
                name: "ZIP / ZIP64 Archive",
                extension: "zip",
                category: MediaCategory::Archive,
                min_size: 22,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Gzip => Self {
                id,
                name: "GZIP Archive",
                extension: "gz",
                category: MediaCategory::Archive,
                min_size: 20,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::Tar => Self {
                id,
                name: "TAR Archive",
                extension: "tar",
                category: MediaCategory::Archive,
                min_size: 1024,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::SevenZip => Self {
                id,
                name: "7z Archive",
                extension: "7z",
                category: MediaCategory::Archive,
                min_size: 32,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Ebml => Self {
                id,
                name: "Matroska / WebM Video",
                extension: "mkv",
                category: MediaCategory::Video,
                min_size: 32,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Ogg => Self {
                id,
                name: "Ogg Audio / Video",
                extension: "ogg",
                category: MediaCategory::Audio,
                min_size: 28,
                max_size: 1024 * 1024 * 1024,
            },
            FormatId::Sqlite => Self {
                id,
                name: "SQLite 3 Database",
                extension: "sqlite",
                category: MediaCategory::Database,
                min_size: 512,
                max_size: 4 * 1024 * 1024 * 1024,
            },
        }
    }
}

/// Signature trigger rule indexed by the trigger byte.
#[derive(Debug, Clone, Copy)]
pub struct SignatureHit {
    /// Format to validate.
    pub format: FormatId,
    /// Number of bytes before the trigger position where the file actually starts (`0` for normal
    /// headers; `4` for `ftyp`; `257` for TAR `ustar`).
    pub start_backtrack: usize,
}

/// Compile-time first-byte dispatch lookup returning candidate [`SignatureHit`] rules for `byte`.
#[must_use]
pub const fn signature_bucket(byte: u8) -> &'static [SignatureHit] {
    match byte {
        0x1A => &[SignatureHit {
            format: FormatId::Ebml,
            start_backtrack: 0,
        }],
        0x1F => &[SignatureHit {
            format: FormatId::Gzip,
            start_backtrack: 0,
        }],
        0x25 => &[SignatureHit {
            format: FormatId::Pdf,
            start_backtrack: 0,
        }],
        0x37 => &[SignatureHit {
            format: FormatId::SevenZip,
            start_backtrack: 0,
        }],
        0x42 => &[SignatureHit {
            format: FormatId::Bmp,
            start_backtrack: 0,
        }],
        0x47 => &[SignatureHit {
            format: FormatId::Gif,
            start_backtrack: 0,
        }],
        0x49 => &[SignatureHit {
            format: FormatId::TiffRaw,
            start_backtrack: 0,
        }],
        0x4D => &[SignatureHit {
            format: FormatId::TiffRaw,
            start_backtrack: 0,
        }],
        0x4F => &[SignatureHit {
            format: FormatId::Ogg,
            start_backtrack: 0,
        }],
        0x50 => &[SignatureHit {
            format: FormatId::Zip,
            start_backtrack: 0,
        }],
        0x52 => &[SignatureHit {
            format: FormatId::Riff,
            start_backtrack: 0,
        }],
        0x53 => &[SignatureHit {
            format: FormatId::Sqlite,
            start_backtrack: 0,
        }],
        0x66 => &[SignatureHit {
            format: FormatId::IsoBmff,
            start_backtrack: 4,
        }],
        0x75 => &[SignatureHit {
            format: FormatId::Tar,
            start_backtrack: 257,
        }],
        0x89 => &[SignatureHit {
            format: FormatId::Png,
            start_backtrack: 0,
        }],
        0xFF => &[SignatureHit {
            format: FormatId::Jpeg,
            start_backtrack: 0,
        }],
        _ => &[],
    }
}
