//! Supported carving format definitions and compile-time first-byte signature buckets.
//!
//! Adapted from `sudo-py-dev/reclaim` (`detection.rs`, `formats.rs`) under the MIT License,
//! extended in v0.6.0 to 70+ distinct formats across all [`MediaCategory`] buckets.

use crate::model::MediaCategory;

/// Complete list of supported carving format identifiers (79 formats across all categories).
pub const SUPPORTED_CARVING_FORMATS: &[&str] = &[
    "png", "jpg", "gif", "webp", "wav", "avi", "bmp", "mp4", "mov", "m4a", "heic", "avif", "cr3",
    "tif", "cr2", "dng", "nef", "arw", "orf", "rw2", "pdf", "zip", "docx", "xlsx", "pptx", "odt",
    "ods", "epub", "gz", "tar", "7z", "mkv", "webm", "ogg", "sqlite", "rtf", "chm", "eml", "pst",
    "djvu", "ps", "psd", "ico", "svg", "raf", "exr", "jxl", "blend", "stl", "fbx", "flac", "mp3",
    "aac", "aiff", "midi", "wma", "wmv", "asf", "flv", "mts", "rar", "rar5", "zstd", "xz", "bz2",
    "lz4", "cab", "iso", "dmg", "vhdx", "qcow2", "elf", "pe", "macho", "wasm", "parquet", "pcap",
    "pcapng", "kdbx",
];

/// Returns the number of supported carving formats (`>= 52`).
#[must_use]
pub const fn supported_carving_format_count() -> usize {
    SUPPORTED_CARVING_FORMATS.len()
}

/// Returns the static slice of supported carving format identifiers.
#[must_use]
pub const fn supported_carving_formats() -> &'static [&'static str] {
    SUPPORTED_CARVING_FORMATS
}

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
    // v0.6.0 Documents / Office / Mail
    Rtf,
    Chm,
    Eml,
    Pst,
    Djvu,
    PostScript,
    // v0.6.0 Graphics / RAW / CAD
    Psd,
    Ico,
    Svg,
    Raf,
    Exr,
    Jxl,
    Blend,
    Stl,
    Fbx,
    // v0.6.0 Audio / Video
    Flac,
    Mp3,
    Aac,
    Aiff,
    Midi,
    Asf,
    Flv,
    Mts,
    // v0.6.0 Archives / Disk / Dev / Crypto
    Rar,
    Rar5,
    Zstd,
    Xz,
    Bz2,
    Lz4,
    Cab,
    Iso9660,
    Dmg,
    Vhdx,
    Qcow2,
    Elf,
    Pe,
    MachO,
    Wasm,
    Parquet,
    Pcap,
    PcapNg,
    Kdbx,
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
                name: "ZIP / Office / EPUB Archive",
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
            FormatId::Rtf => Self {
                id,
                name: "Rich Text Format Document",
                extension: "rtf",
                category: MediaCategory::Document,
                min_size: 16,
                max_size: 64 * 1024 * 1024,
            },
            FormatId::Chm => Self {
                id,
                name: "Compiled HTML Help",
                extension: "chm",
                category: MediaCategory::Document,
                min_size: 96,
                max_size: 256 * 1024 * 1024,
            },
            FormatId::Eml => Self {
                id,
                name: "RFC 5322 Email Message",
                extension: "eml",
                category: MediaCategory::Document,
                min_size: 32,
                max_size: 32 * 1024 * 1024,
            },
            FormatId::Pst => Self {
                id,
                name: "Outlook PST Mailbox",
                extension: "pst",
                category: MediaCategory::Document,
                min_size: 512,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Djvu => Self {
                id,
                name: "DjVu Document",
                extension: "djvu",
                category: MediaCategory::Document,
                min_size: 24,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::PostScript => Self {
                id,
                name: "PostScript Document",
                extension: "ps",
                category: MediaCategory::Document,
                min_size: 32,
                max_size: 128 * 1024 * 1024,
            },
            FormatId::Psd => Self {
                id,
                name: "Adobe Photoshop Document",
                extension: "psd",
                category: MediaCategory::Image,
                min_size: 34,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::Ico => Self {
                id,
                name: "Windows Icon",
                extension: "ico",
                category: MediaCategory::Image,
                min_size: 22,
                max_size: 16 * 1024 * 1024,
            },
            FormatId::Svg => Self {
                id,
                name: "SVG Vector Graphic",
                extension: "svg",
                category: MediaCategory::Image,
                min_size: 24,
                max_size: 32 * 1024 * 1024,
            },
            FormatId::Raf => Self {
                id,
                name: "Fujifilm RAF RAW Image",
                extension: "raf",
                category: MediaCategory::Image,
                min_size: 128,
                max_size: 256 * 1024 * 1024,
            },
            FormatId::Exr => Self {
                id,
                name: "OpenEXR HDR Image",
                extension: "exr",
                category: MediaCategory::Image,
                min_size: 32,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::Jxl => Self {
                id,
                name: "JPEG XL Image",
                extension: "jxl",
                category: MediaCategory::Image,
                min_size: 24,
                max_size: 256 * 1024 * 1024,
            },
            FormatId::Blend => Self {
                id,
                name: "Blender 3D Project",
                extension: "blend",
                category: MediaCategory::Other,
                min_size: 64,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::Stl => Self {
                id,
                name: "ASCII STL 3D Mesh",
                extension: "stl",
                category: MediaCategory::Other,
                min_size: 32,
                max_size: 128 * 1024 * 1024,
            },
            FormatId::Fbx => Self {
                id,
                name: "Autodesk FBX 3D Model",
                extension: "fbx",
                category: MediaCategory::Other,
                min_size: 64,
                max_size: 1024 * 1024 * 1024,
            },
            FormatId::Flac => Self {
                id,
                name: "FLAC Lossless Audio",
                extension: "flac",
                category: MediaCategory::Audio,
                min_size: 42,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::Mp3 => Self {
                id,
                name: "MP3 Audio",
                extension: "mp3",
                category: MediaCategory::Audio,
                min_size: 64,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::Aac => Self {
                id,
                name: "AAC ADTS Audio",
                extension: "aac",
                category: MediaCategory::Audio,
                min_size: 32,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::Aiff => Self {
                id,
                name: "AIFF Audio",
                extension: "aiff",
                category: MediaCategory::Audio,
                min_size: 20,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::Midi => Self {
                id,
                name: "MIDI Audio",
                extension: "mid",
                category: MediaCategory::Audio,
                min_size: 22,
                max_size: 32 * 1024 * 1024,
            },
            FormatId::Asf => Self {
                id,
                name: "ASF / WMA / WMV Media",
                extension: "asf",
                category: MediaCategory::Video,
                min_size: 64,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Flv => Self {
                id,
                name: "Flash Video",
                extension: "flv",
                category: MediaCategory::Video,
                min_size: 24,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Mts => Self {
                id,
                name: "AVCHD / MPEG-TS Video",
                extension: "mts",
                category: MediaCategory::Video,
                min_size: 768,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Rar => Self {
                id,
                name: "RAR4 Archive",
                extension: "rar",
                category: MediaCategory::Archive,
                min_size: 20,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Rar5 => Self {
                id,
                name: "RAR5 Archive",
                extension: "rar",
                category: MediaCategory::Archive,
                min_size: 24,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Zstd => Self {
                id,
                name: "Zstandard Archive",
                extension: "zst",
                category: MediaCategory::Archive,
                min_size: 10,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Xz => Self {
                id,
                name: "XZ Archive",
                extension: "xz",
                category: MediaCategory::Archive,
                min_size: 24,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Bz2 => Self {
                id,
                name: "Bzip2 Archive",
                extension: "bz2",
                category: MediaCategory::Archive,
                min_size: 14,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Lz4 => Self {
                id,
                name: "LZ4 Archive",
                extension: "lz4",
                category: MediaCategory::Archive,
                min_size: 15,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Cab => Self {
                id,
                name: "Microsoft Cabinet Archive",
                extension: "cab",
                category: MediaCategory::Archive,
                min_size: 36,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::Iso9660 => Self {
                id,
                name: "ISO-9660 Disc Image",
                extension: "iso",
                category: MediaCategory::Archive,
                min_size: 34_816,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Dmg => Self {
                id,
                name: "macOS XAR / DMG Package",
                extension: "dmg",
                category: MediaCategory::Archive,
                min_size: 32,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Vhdx => Self {
                id,
                name: "Hyper-V VHDX Virtual Disk",
                extension: "vhdx",
                category: MediaCategory::Archive,
                min_size: 64 * 1024,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Qcow2 => Self {
                id,
                name: "QEMU QCOW2 Disk Image",
                extension: "qcow2",
                category: MediaCategory::Archive,
                min_size: 104,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Elf => Self {
                id,
                name: "ELF Executable / Shared Object",
                extension: "elf",
                category: MediaCategory::Other,
                min_size: 52,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::Pe => Self {
                id,
                name: "Windows PE Executable",
                extension: "exe",
                category: MediaCategory::Other,
                min_size: 128,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::MachO => Self {
                id,
                name: "Mach-O Executable",
                extension: "macho",
                category: MediaCategory::Other,
                min_size: 64,
                max_size: 512 * 1024 * 1024,
            },
            FormatId::Wasm => Self {
                id,
                name: "WebAssembly Module",
                extension: "wasm",
                category: MediaCategory::Other,
                min_size: 8,
                max_size: 256 * 1024 * 1024,
            },
            FormatId::Parquet => Self {
                id,
                name: "Apache Parquet Columnar Store",
                extension: "parquet",
                category: MediaCategory::Database,
                min_size: 12,
                max_size: 4 * 1024 * 1024 * 1024,
            },
            FormatId::Pcap => Self {
                id,
                name: "PCAP Packet Capture",
                extension: "pcap",
                category: MediaCategory::Database,
                min_size: 24,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::PcapNg => Self {
                id,
                name: "PCAP-NG Packet Capture",
                extension: "pcapng",
                category: MediaCategory::Database,
                min_size: 28,
                max_size: 2 * 1024 * 1024 * 1024,
            },
            FormatId::Kdbx => Self {
                id,
                name: "KeePass KDBX Vault",
                extension: "kdbx",
                category: MediaCategory::Database,
                min_size: 32,
                max_size: 128 * 1024 * 1024,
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
    /// headers; `4` for `ftyp` or AVCHD MTS; `257` for TAR `ustar`; `32769` for ISO `CD001`).
    pub start_backtrack: usize,
}

/// Compile-time first-byte dispatch lookup returning candidate [`SignatureHit`] rules for `byte`.
#[must_use]
pub const fn signature_bucket(byte: u8) -> &'static [SignatureHit] {
    match byte {
        0x00 => &[
            SignatureHit {
                format: FormatId::Ico,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Jxl,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Wasm,
                start_backtrack: 0,
            },
        ],
        0x03 => &[SignatureHit {
            format: FormatId::Kdbx,
            start_backtrack: 0,
        }],
        0x04 => &[SignatureHit {
            format: FormatId::Lz4,
            start_backtrack: 0,
        }],
        0x0A => &[SignatureHit {
            format: FormatId::PcapNg,
            start_backtrack: 0,
        }],
        0x1A => &[SignatureHit {
            format: FormatId::Ebml,
            start_backtrack: 0,
        }],
        0x1F => &[SignatureHit {
            format: FormatId::Gzip,
            start_backtrack: 0,
        }],
        0x21 => &[SignatureHit {
            format: FormatId::Pst,
            start_backtrack: 0,
        }],
        0x25 => &[
            SignatureHit {
                format: FormatId::Pdf,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::PostScript,
                start_backtrack: 0,
            },
        ],
        0x28 => &[SignatureHit {
            format: FormatId::Zstd,
            start_backtrack: 0,
        }],
        0x30 => &[SignatureHit {
            format: FormatId::Asf,
            start_backtrack: 0,
        }],
        0x37 => &[SignatureHit {
            format: FormatId::SevenZip,
            start_backtrack: 0,
        }],
        0x38 => &[SignatureHit {
            format: FormatId::Psd,
            start_backtrack: 0,
        }],
        0x3C => &[SignatureHit {
            format: FormatId::Svg,
            start_backtrack: 0,
        }],
        0x41 => &[SignatureHit {
            format: FormatId::Djvu,
            start_backtrack: 0,
        }],
        0x42 => &[
            SignatureHit {
                format: FormatId::Bmp,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Blend,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Bz2,
                start_backtrack: 0,
            },
        ],
        0x43 => &[SignatureHit {
            format: FormatId::Iso9660,
            start_backtrack: 32_769,
        }],
        0x44 => &[SignatureHit {
            format: FormatId::Eml,
            start_backtrack: 0,
        }],
        0x46 => &[
            SignatureHit {
                format: FormatId::Raf,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Aiff,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Flv,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Eml,
                start_backtrack: 0,
            },
        ],
        0x47 => &[
            SignatureHit {
                format: FormatId::Gif,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Mts,
                start_backtrack: 4,
            },
        ],
        0x49 => &[
            SignatureHit {
                format: FormatId::TiffRaw,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Chm,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Mp3,
                start_backtrack: 0,
            },
        ],
        0x4B => &[SignatureHit {
            format: FormatId::Fbx,
            start_backtrack: 0,
        }],
        0x4D => &[
            SignatureHit {
                format: FormatId::TiffRaw,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Midi,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Cab,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Pe,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Pcap,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Eml,
                start_backtrack: 0,
            },
        ],
        0x4F => &[SignatureHit {
            format: FormatId::Ogg,
            start_backtrack: 0,
        }],
        0x50 => &[
            SignatureHit {
                format: FormatId::Zip,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Parquet,
                start_backtrack: 0,
            },
        ],
        0x51 => &[SignatureHit {
            format: FormatId::Qcow2,
            start_backtrack: 0,
        }],
        0x52 => &[
            SignatureHit {
                format: FormatId::Riff,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Rar5,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Rar,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Eml,
                start_backtrack: 0,
            },
        ],
        0x53 => &[SignatureHit {
            format: FormatId::Sqlite,
            start_backtrack: 0,
        }],
        0x66 => &[
            SignatureHit {
                format: FormatId::IsoBmff,
                start_backtrack: 4,
            },
            SignatureHit {
                format: FormatId::Flac,
                start_backtrack: 0,
            },
        ],
        0x73 => &[SignatureHit {
            format: FormatId::Stl,
            start_backtrack: 0,
        }],
        0x75 => &[SignatureHit {
            format: FormatId::Tar,
            start_backtrack: 257,
        }],
        0x76 => &[
            SignatureHit {
                format: FormatId::Exr,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Vhdx,
                start_backtrack: 0,
            },
        ],
        0x78 => &[SignatureHit {
            format: FormatId::Dmg,
            start_backtrack: 0,
        }],
        0x7B => &[SignatureHit {
            format: FormatId::Rtf,
            start_backtrack: 0,
        }],
        0x7F => &[SignatureHit {
            format: FormatId::Elf,
            start_backtrack: 0,
        }],
        0x89 => &[SignatureHit {
            format: FormatId::Png,
            start_backtrack: 0,
        }],
        0xA1 | 0xD4 => &[SignatureHit {
            format: FormatId::Pcap,
            start_backtrack: 0,
        }],
        0xCA | 0xCE | 0xCF | 0xFE => &[SignatureHit {
            format: FormatId::MachO,
            start_backtrack: 0,
        }],
        0xFD => &[SignatureHit {
            format: FormatId::Xz,
            start_backtrack: 0,
        }],
        0xFF => &[
            SignatureHit {
                format: FormatId::Jpeg,
                start_backtrack: 0,
            },
            SignatureHit {
                format: FormatId::Aac,
                start_backtrack: 0,
            },
        ],
        _ => &[],
    }
}
