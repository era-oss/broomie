//! Structural container & magic-byte validators for Tier 4 file carving.
//!
//! Adapted from `sudo-py-dev/reclaim` (`validation.rs`, `zip.rs`, `formats/*`, `large/*`) under
//! the MIT License, extended with MP4/MOV, ZIP64, HEIF/HEIC, and Camera RAW (CR2/NEF/ARW/DNG).

use std::io::{BufReader, Read};
use std::sync::OnceLock;

use flate2::read::DeflateDecoder;
use memchr::{memchr, memmem};
use tokio_util::sync::CancellationToken;

use crate::carver::formats::{FormatId, FormatSpec};
use crate::carver::validators_ext;
use crate::io_engine::ReadAt;
use crate::model::{Extent, MediaCategory, ValidationLevel};

/// Streaming / bounded validation state returned by structural validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateEnd {
    /// Candidate header looks valid so far, but needs more bytes (up to EOF/window growth).
    More,
    /// Candidate failed structural validation (false positive or corrupted container).
    Invalid,
    /// Candidate terminated cleanly at exact byte length `u64`.
    Complete(u64),
}

/// Complete outcome from validating a candidate at a disk offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationOutcome {
    /// Boundary determination.
    pub end: CandidateEnd,
    /// Confidence level.
    pub level: ValidationLevel,
    /// Refined extension (e.g. `"wav"` / `"webp"` / `"heic"` / `"cr2"`).
    pub extension: &'static str,
    /// Refined kind label.
    pub kind: &'static str,
    /// Refined media category.
    pub category: MediaCategory,
}

impl ValidationOutcome {
    const fn invalid(spec: FormatSpec) -> Self {
        Self {
            end: CandidateEnd::Invalid,
            level: ValidationLevel::Unverified,
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    }

    const fn more(spec: FormatSpec) -> Self {
        Self {
            end: CandidateEnd::More,
            level: ValidationLevel::Unverified,
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    }
}

/// Maximum in-memory probe window for container parsing (64 MiB).
pub const MAX_PROBE_BYTES: u64 = 64 * 1024 * 1024;

/// Reusable scratch buffers across candidate validations to avoid per-hit heap allocations.
#[derive(Debug, Default)]
pub struct ValidationScratch {
    head_buf: Vec<u8>,
    stream_buf: Vec<u8>,
    io_buf: Vec<u8>,
}

const VALIDATION_READ_BUF_BYTES: usize = 64 * 1024;

/// Reusable 64 KiB buffered random-access adapter over [`ReadAt`] backed by
/// [`ValidationScratch::io_buf`], eliminating tiny 3–16 byte syscalls in streaming validators.
pub(super) struct BufferedReadAt<'a, 'b> {
    reader: &'a dyn ReadAt,
    start_offset: u64,
    initial: &'a [u8],
    buf: &'b mut Vec<u8>,
    buf_start: u64,
    buf_len: usize,
}

impl<'a, 'b> BufferedReadAt<'a, 'b> {
    pub(super) fn new(
        reader: &'a dyn ReadAt,
        start_offset: u64,
        initial: &'a [u8],
        buf: &'b mut Vec<u8>,
    ) -> Self {
        Self {
            reader,
            start_offset,
            initial,
            buf,
            buf_start: 0,
            buf_len: 0,
        }
    }

    pub(super) fn read_exact_or_eof(
        &mut self,
        abs_offset: u64,
        dst: &mut [u8],
    ) -> std::io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let init_end = self.start_offset.saturating_add(self.initial.len() as u64);
        if abs_offset >= self.start_offset
            && abs_offset.saturating_add(dst.len() as u64) <= init_end
        {
            let local = (abs_offset - self.start_offset) as usize;
            dst.copy_from_slice(&self.initial[local..local + dst.len()]);
            return Ok(dst.len());
        }

        let buf_end = self.buf_start.saturating_add(self.buf_len as u64);
        if self.buf_len > 0
            && abs_offset >= self.buf_start
            && abs_offset.saturating_add(dst.len() as u64) <= buf_end
        {
            let local = (abs_offset - self.buf_start) as usize;
            dst.copy_from_slice(&self.buf[local..local + dst.len()]);
            return Ok(dst.len());
        }

        if dst.len() >= VALIDATION_READ_BUF_BYTES {
            return self.reader.read_exact_or_eof(abs_offset, dst);
        }

        if self.buf.len() < VALIDATION_READ_BUF_BYTES {
            self.buf.resize(VALIDATION_READ_BUF_BYTES, 0);
        }
        let got = self
            .reader
            .read_exact_or_eof(abs_offset, &mut self.buf[..VALIDATION_READ_BUF_BYTES])?;
        self.buf_start = abs_offset;
        self.buf_len = got;
        let copy_n = got.min(dst.len());
        dst[..copy_n].copy_from_slice(&self.buf[..copy_n]);
        Ok(copy_n)
    }
}

/// Validates a candidate starting at `start_offset` on `reader` (bounded by `area_end`).
pub fn validate_candidate(
    reader: &dyn ReadAt,
    format: FormatId,
    start_offset: u64,
    area_end: u64,
    max_file_size: u64,
) -> ValidationOutcome {
    let mut scratch = ValidationScratch::default();
    let cancel = CancellationToken::new();
    validate_candidate_in_window(
        reader,
        format,
        start_offset,
        area_end,
        max_file_size,
        &[],
        &mut scratch,
        &cancel,
    )
}

/// Validates a candidate starting at `start_offset` using `window_prefix` (the already-loaded
/// slice from the carver window, or `&[]`), reusing `scratch` buffers and honoring `cancel`.
///
/// Pre-validates fixed-header formats directly against `window_prefix` (or a <= 512-byte stack
/// buffer on window boundary crossings) before performing any multi-kilobyte allocation or read.
#[allow(clippy::too_many_arguments)]
pub fn validate_candidate_in_window(
    reader: &dyn ReadAt,
    format: FormatId,
    start_offset: u64,
    area_end: u64,
    max_file_size: u64,
    window_prefix: &[u8],
    scratch: &mut ValidationScratch,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    let spec = FormatSpec::for_id(format);
    let avail = area_end.saturating_sub(start_offset).min(max_file_size);
    if avail < spec.min_size || cancel.is_cancelled() {
        return ValidationOutcome::invalid(spec);
    }

    let min_prefix = 512usize.min(usize::try_from(avail).unwrap_or(512));
    let mut stack_buf = [0u8; 512];
    let prefix: &[u8] = if window_prefix.len() >= min_prefix {
        window_prefix
    } else {
        let got = reader
            .read_exact_or_eof(start_offset, &mut stack_buf[..min_prefix])
            .unwrap_or(0);
        if got < spec.min_size.min(512) as usize {
            return ValidationOutcome::invalid(spec);
        }
        &stack_buf[..got]
    };

    match format {
        FormatId::Bmp => validate_bmp(prefix, avail, spec),
        FormatId::SevenZip => validate_7z(prefix, avail, spec),
        FormatId::Sqlite => validate_sqlite(prefix, avail, spec),
        FormatId::Riff => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validate_riff_stream(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::IsoBmff => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validate_isobmff(&mut br, start_offset, prefix, avail, spec, cancel)
        }
        FormatId::Tar => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validate_tar(&mut br, start_offset, prefix, avail, spec, cancel)
        }
        FormatId::TiffRaw => {
            validate_tiff_precheck(reader, start_offset, prefix, avail, spec, scratch)
        }
        FormatId::Ebml => {
            validate_ebml_precheck(reader, start_offset, prefix, avail, spec, scratch)
        }
        FormatId::Zip => validate_zip_stream(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.head_buf,
            cancel,
        ),
        FormatId::Png => validate_png_stream(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
            cancel,
        ),
        FormatId::Jpeg => validate_jpeg_stream(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
            cancel,
        ),
        FormatId::Gif => validate_gif_stream(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
            cancel,
        ),
        FormatId::Pdf => validate_pdf_stream(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.head_buf,
            cancel,
        ),
        FormatId::Gzip => validate_gzip_stream(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
            cancel,
        ),
        FormatId::Ogg => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validate_ogg_stream(
                &mut br,
                start_offset,
                prefix,
                avail,
                spec,
                &mut scratch.stream_buf,
                cancel,
            )
        }
        FormatId::Rtf => validators_ext::validate_rtf(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
            cancel,
        ),
        FormatId::Chm => validators_ext::validate_chm(prefix, avail, spec),
        FormatId::Eml => validators_ext::validate_eml(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Pst => validators_ext::validate_pst(prefix, avail, spec),
        FormatId::Djvu => validators_ext::validate_djvu(prefix, avail, spec),
        FormatId::PostScript => validators_ext::validate_postscript(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Psd => validators_ext::validate_psd(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Ico => validators_ext::validate_ico(prefix, avail, spec),
        FormatId::Svg => validators_ext::validate_svg(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Raf => validators_ext::validate_raf(prefix, avail, spec),
        FormatId::Exr => validators_ext::validate_exr(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Jxl => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_jxl(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Blend => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_blend(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Stl => validators_ext::validate_stl(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Fbx => validators_ext::validate_fbx(reader, start_offset, prefix, avail, spec),
        FormatId::Flac => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_flac(&mut br, start_offset, prefix, avail, spec, cancel)
        }
        FormatId::Mp3 => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_mp3(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Aac => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_aac(&mut br, start_offset, avail, spec)
        }
        FormatId::Aiff => validators_ext::validate_aiff(prefix, avail, spec),
        FormatId::Midi => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_midi(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Asf => validators_ext::validate_asf(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Flv => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_flv(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Mts => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_mts(&mut br, start_offset, avail, spec)
        }
        FormatId::Rar => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_rar4(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Rar5 => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_rar5(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Zstd => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_zstd(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Xz => validators_ext::validate_xz(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Bz2 => validators_ext::validate_bz2(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Lz4 => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_lz4(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Cab => validators_ext::validate_cab(prefix, avail, spec),
        FormatId::Iso9660 => validators_ext::validate_iso9660(reader, start_offset, avail, spec),
        FormatId::Dmg => validators_ext::validate_dmg(reader, start_offset, prefix, avail, spec),
        FormatId::Vhdx => validators_ext::validate_vhdx(reader, start_offset, prefix, avail, spec),
        FormatId::Qcow2 => {
            validators_ext::validate_qcow2(reader, start_offset, prefix, avail, spec)
        }
        FormatId::Elf => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_elf(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Pe => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_pe(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::MachO => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_macho(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Wasm => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_wasm(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Parquet => validators_ext::validate_parquet(
            reader,
            start_offset,
            prefix,
            avail,
            spec,
            &mut scratch.stream_buf,
        ),
        FormatId::Pcap => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_pcap(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::PcapNg => {
            let mut br = BufferedReadAt::new(reader, start_offset, prefix, &mut scratch.io_buf);
            validators_ext::validate_pcapng(&mut br, start_offset, prefix, avail, spec)
        }
        FormatId::Kdbx => validators_ext::validate_kdbx(reader, start_offset, prefix, avail, spec),
    }
}

struct ReadAtCursor<'a, 'b> {
    reader: &'a dyn ReadAt,
    start_offset: u64,
    avail: u64,
    pos: u64,
    initial: &'a [u8],
    buf: &'b mut Vec<u8>,
    buf_start: u64,
    buf_len: usize,
}

impl<'a, 'b> ReadAtCursor<'a, 'b> {
    fn new(
        reader: &'a dyn ReadAt,
        start_offset: u64,
        initial: &'a [u8],
        avail: u64,
        buf: &'b mut Vec<u8>,
    ) -> Self {
        Self {
            reader,
            start_offset,
            avail,
            pos: 0,
            initial,
            buf,
            buf_start: 0,
            buf_len: 0,
        }
    }

    const fn pos(&self) -> u64 {
        self.pos
    }

    fn ensure_buf(&mut self) -> bool {
        if self.pos >= self.avail {
            return false;
        }
        if self.pos < self.initial.len() as u64 {
            return true;
        }
        let buf_end = self.buf_start.saturating_add(self.buf_len as u64);
        if self.pos >= self.buf_start && self.pos < buf_end {
            return true;
        }
        const CHUNK_SIZE: usize = 256 * 1024;
        let rem = self.avail - self.pos;
        let to_read = usize::try_from(rem.min(CHUNK_SIZE as u64)).unwrap_or(CHUNK_SIZE);
        self.buf.resize(to_read, 0);
        let got = self
            .reader
            .read_exact_or_eof(
                self.start_offset.saturating_add(self.pos),
                &mut self.buf[..to_read],
            )
            .unwrap_or(0);
        self.buf_start = self.pos;
        self.buf_len = got;
        got > 0
    }

    fn read_byte(&mut self) -> Option<u8> {
        if !self.ensure_buf() {
            return None;
        }
        let b = if self.pos < self.initial.len() as u64 {
            self.initial[self.pos as usize]
        } else {
            let idx = (self.pos - self.buf_start) as usize;
            self.buf[idx]
        };
        self.pos += 1;
        Some(b)
    }

    fn read_exact_bytes(&mut self, dst: &mut [u8]) -> bool {
        let mut filled = 0usize;
        while filled < dst.len() {
            if !self.ensure_buf() {
                return false;
            }
            let src_slice = if self.pos < self.initial.len() as u64 {
                let init_cap = self
                    .initial
                    .len()
                    .min(usize::try_from(self.avail).unwrap_or(usize::MAX));
                &self.initial[self.pos as usize..init_cap]
            } else {
                let idx = (self.pos - self.buf_start) as usize;
                &self.buf[idx..self.buf_len]
            };
            if src_slice.is_empty() {
                return false;
            }
            let take = src_slice.len().min(dst.len() - filled);
            dst[filled..filled + take].copy_from_slice(&src_slice[..take]);
            self.pos += take as u64;
            filled += take;
        }
        true
    }

    fn skip(&mut self, len: u64) -> bool {
        let Some(next) = self.pos.checked_add(len) else {
            return false;
        };
        if next > self.avail {
            return false;
        }
        self.pos = next;
        true
    }

    fn current_slice(&mut self) -> &[u8] {
        if !self.ensure_buf() {
            return &[];
        }
        if self.pos < self.initial.len() as u64 {
            let init_cap = self
                .initial
                .len()
                .min(usize::try_from(self.avail).unwrap_or(usize::MAX));
            &self.initial[self.pos as usize..init_cap]
        } else {
            let idx = (self.pos - self.buf_start) as usize;
            &self.buf[idx..self.buf_len]
        }
    }

    fn advance_in_slice(&mut self, n: u64) {
        self.pos = self.pos.saturating_add(n);
    }
}

struct ReadAtIoReader<'a> {
    reader: &'a dyn ReadAt,
    cur: u64,
    end: u64,
}

impl Read for ReadAtIoReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.cur >= self.end || out.is_empty() {
            return Ok(0);
        }
        let rem = self.end - self.cur;
        let step = usize::try_from(rem.min(out.len() as u64)).unwrap_or(out.len());
        let got = self.reader.read_exact_or_eof(self.cur, &mut out[..step])?;
        self.cur = self.cur.saturating_add(got as u64);
        Ok(got)
    }
}

fn validate_png_stream(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    stream_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if !initial.starts_with(b"\x89PNG\r\n\x1a\n") || initial.len() < 33 {
        return ValidationOutcome::invalid(spec);
    }
    let mut stream = ReadAtCursor::new(reader, start_offset, initial, avail, stream_buf);
    if !stream.skip(8) {
        return ValidationOutcome::invalid(spec);
    }

    let mut saw_ihdr = false;
    let mut hdr = [0u8; 8];
    let mut scratch = [0u8; 64 * 1024];

    while stream.pos().saturating_add(12) <= avail {
        if cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        if !stream.read_exact_bytes(&mut hdr) {
            return ValidationOutcome::more(spec);
        }
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let ctype = [hdr[4], hdr[5], hdr[6], hdr[7]];
        if !saw_ihdr {
            if &ctype != b"IHDR" || len != 13 {
                return ValidationOutcome::invalid(spec);
            }
            saw_ihdr = true;
        }
        let Some(crc_end) = stream
            .pos()
            .checked_add(u64::from(len))
            .and_then(|p| p.checked_add(4))
        else {
            return ValidationOutcome::invalid(spec);
        };
        if crc_end > avail {
            return ValidationOutcome::more(spec);
        }

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&ctype);

        if &ctype == b"IHDR" {
            let mut ihdr = [0u8; 13];
            if !stream.read_exact_bytes(&mut ihdr) {
                return ValidationOutcome::more(spec);
            }
            hasher.update(&ihdr);
            let w = u32::from_be_bytes([ihdr[0], ihdr[1], ihdr[2], ihdr[3]]);
            let h = u32::from_be_bytes([ihdr[4], ihdr[5], ihdr[6], ihdr[7]]);
            if w == 0 || h == 0 || w > 65_535 || h > 65_535 {
                return ValidationOutcome::invalid(spec);
            }
        } else {
            let mut rem = u64::from(len);
            let mut iter_count = 0u32;
            while rem > 0 {
                if (iter_count & 15) == 0 && cancel.is_cancelled() {
                    return ValidationOutcome::invalid(spec);
                }
                iter_count = iter_count.wrapping_add(1);
                let take = usize::try_from(rem.min(scratch.len() as u64)).unwrap_or(scratch.len());
                if !stream.read_exact_bytes(&mut scratch[..take]) {
                    return ValidationOutcome::more(spec);
                }
                hasher.update(&scratch[..take]);
                rem -= take as u64;
            }
        }

        let mut crc_bytes = [0u8; 4];
        if !stream.read_exact_bytes(&mut crc_bytes) {
            return ValidationOutcome::more(spec);
        }
        let expected_crc = u32::from_be_bytes(crc_bytes);
        if hasher.finalize() != expected_crc {
            return ValidationOutcome::invalid(spec);
        }

        if &ctype == b"IEND" {
            return ValidationOutcome {
                end: CandidateEnd::Complete(stream.pos()),
                level: ValidationLevel::Validated,
                extension: spec.extension,
                kind: spec.name,
                category: spec.category,
            };
        }
    }

    ValidationOutcome::more(spec)
}

fn validate_jpeg_stream(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    stream_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if !initial.starts_with(b"\xFF\xD8\xFF") || initial.len() < 16 {
        return ValidationOutcome::invalid(spec);
    }
    // Marker byte after FF D8 FF must be plausible (APP0..APP15, DQT, SOF, etc.).
    if initial[3] < 0xC0 {
        return ValidationOutcome::invalid(spec);
    }

    let mut stream = ReadAtCursor::new(reader, start_offset, initial, avail, stream_buf);
    if !stream.skip(2) {
        return ValidationOutcome::invalid(spec);
    }
    let mut saw_sof = false;
    let mut saw_sos = false;
    let mut steps = 0u32;

    while stream.pos().saturating_add(1) < avail {
        if (steps & 4095) == 0 && cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        steps = steps.wrapping_add(1);
        let Some(first) = stream.read_byte() else {
            return ValidationOutcome::more(spec);
        };
        if first != 0xFF {
            if saw_sos {
                continue;
            }
            return ValidationOutcome::invalid(spec);
        }

        let mut marker = 0xFFu8;
        while marker == 0xFF {
            let Some(next) = stream.read_byte() else {
                return ValidationOutcome::more(spec);
            };
            marker = next;
        }

        if marker == 0x00 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xD9 {
            if saw_sos || saw_sof {
                return ValidationOutcome {
                    end: CandidateEnd::Complete(stream.pos()),
                    level: ValidationLevel::Validated,
                    extension: spec.extension,
                    kind: spec.name,
                    category: spec.category,
                };
            }
            return ValidationOutcome::invalid(spec);
        }
        if marker == 0x01 || marker == 0xD8 {
            continue;
        }

        let mut len_bytes = [0u8; 2];
        if !stream.read_exact_bytes(&mut len_bytes) {
            return ValidationOutcome::more(spec);
        }
        let seg_len = u16::from_be_bytes(len_bytes) as usize;
        if seg_len < 2 {
            return ValidationOutcome::invalid(spec);
        }
        if !stream.skip((seg_len - 2) as u64) {
            return ValidationOutcome::more(spec);
        }
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            saw_sof = true;
        }

        if marker == 0xDA {
            saw_sos = true;
            // Scan entropy-coded stream skipping `FF 00` byte stuffing and RST0..RST7 until `FF D9`.
            let mut ecs_steps = 0u32;
            loop {
                if (ecs_steps & 4095) == 0 && cancel.is_cancelled() {
                    return ValidationOutcome::invalid(spec);
                }
                ecs_steps = ecs_steps.wrapping_add(1);
                let slice = stream.current_slice();
                if slice.is_empty() {
                    return ValidationOutcome::more(spec);
                }
                if let Some(ff_idx) = slice.iter().position(|&b| b == 0xFF) {
                    stream.advance_in_slice(ff_idx as u64);
                    // Read the `0xFF` and peek/consume following marker byte.
                    let _ = stream.read_byte();
                    let mut next = 0xFFu8;
                    while next == 0xFF {
                        let Some(b) = stream.read_byte() else {
                            return ValidationOutcome::more(spec);
                        };
                        next = b;
                    }
                    if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                        continue;
                    }
                    if next == 0xD9 {
                        return ValidationOutcome {
                            end: CandidateEnd::Complete(stream.pos()),
                            level: ValidationLevel::Validated,
                            extension: spec.extension,
                            kind: spec.name,
                            category: spec.category,
                        };
                    }
                    // Another marker (e.g. progressive SOS/DHT): step back 2 so outer loop reads FF + marker.
                    // Better: handle non-stuffing marker directly or step back?
                    // `stream.pos` is right after `0xFF next`; rewind 2 bytes if possible or handle directly:
                    if next == 0x01 || next == 0xD8 {
                        continue;
                    }
                    let mut seg_len_bytes = [0u8; 2];
                    if !stream.read_exact_bytes(&mut seg_len_bytes) {
                        return ValidationOutcome::more(spec);
                    }
                    let next_seg_len = u16::from_be_bytes(seg_len_bytes) as usize;
                    if next_seg_len < 2 {
                        return ValidationOutcome::invalid(spec);
                    }
                    if !stream.skip((next_seg_len - 2) as u64) {
                        return ValidationOutcome::more(spec);
                    }
                    if next != 0xDA {
                        break;
                    }
                } else {
                    let adv = slice.len() as u64;
                    stream.advance_in_slice(adv);
                }
            }
        }
    }

    ValidationOutcome::more(spec)
}

fn validate_gif_stream(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    stream_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if initial.len() < 14 || (!initial.starts_with(b"GIF87a") && !initial.starts_with(b"GIF89a")) {
        return ValidationOutcome::invalid(spec);
    }
    let w = u16::from_le_bytes([initial[6], initial[7]]);
    let h = u16::from_le_bytes([initial[8], initial[9]]);
    if w == 0 || h == 0 {
        return ValidationOutcome::invalid(spec);
    }
    let packed = initial[10];
    let mut stream = ReadAtCursor::new(reader, start_offset, initial, avail, stream_buf);
    if !stream.skip(13) {
        return ValidationOutcome::more(spec);
    }
    if (packed & 0x80) != 0 {
        let gct_size = 3u64 * (1u64 << ((packed & 0x07) + 1));
        if !stream.skip(gct_size) {
            return ValidationOutcome::more(spec);
        }
    }

    let skip_sub_blocks = |s: &mut ReadAtCursor<'_, '_>| -> bool {
        let mut blocks = 0u32;
        while let Some(sub_len) = s.read_byte() {
            if sub_len == 0 {
                return true;
            }
            if (blocks & 1023) == 0 && cancel.is_cancelled() {
                return false;
            }
            blocks = blocks.wrapping_add(1);
            if !s.skip(u64::from(sub_len)) {
                return false;
            }
        }
        false
    };

    while let Some(tag) = stream.read_byte() {
        if cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        match tag {
            0x3B => {
                return ValidationOutcome {
                    end: CandidateEnd::Complete(stream.pos()),
                    level: ValidationLevel::Validated,
                    extension: spec.extension,
                    kind: spec.name,
                    category: spec.category,
                };
            }
            0x21 => {
                if stream.read_byte().is_none() || !skip_sub_blocks(&mut stream) {
                    return ValidationOutcome::more(spec);
                }
            }
            0x2C => {
                let mut desc = [0u8; 9];
                if !stream.read_exact_bytes(&mut desc) {
                    return ValidationOutcome::more(spec);
                }
                let lct_packed = desc[8];
                if (lct_packed & 0x80) != 0 {
                    let lct_size = 3u64 * (1u64 << ((lct_packed & 0x07) + 1));
                    if !stream.skip(lct_size) {
                        return ValidationOutcome::more(spec);
                    }
                }
                if stream.read_byte().is_none() || !skip_sub_blocks(&mut stream) {
                    return ValidationOutcome::more(spec);
                }
            }
            _ => return ValidationOutcome::invalid(spec),
        }
    }

    ValidationOutcome::more(spec)
}

fn validate_riff_stream(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    prefix: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if prefix.len() < 16 || &prefix[0..4] != b"RIFF" {
        return ValidationOutcome::invalid(spec);
    }
    let riff_size = u64::from(u32::from_le_bytes([
        prefix[4], prefix[5], prefix[6], prefix[7],
    ]));
    let total_size = riff_size.saturating_add(8);
    if total_size < 20 || total_size > avail {
        return ValidationOutcome::invalid(spec);
    }

    let form = &prefix[8..12];
    match form {
        b"WEBP" => {
            let chunk_id = &prefix[12..16];
            if !matches!(chunk_id, b"VP8 " | b"VP8L" | b"VP8X") {
                return ValidationOutcome::invalid(spec);
            }
            ValidationOutcome {
                end: CandidateEnd::Complete(total_size),
                level: ValidationLevel::Validated,
                extension: "webp",
                kind: "WebP Image",
                category: MediaCategory::Image,
            }
        }
        b"WAVE" => {
            if !has_riff_subchunk_stream(reader, start_offset, prefix, total_size, b"fmt ") {
                return ValidationOutcome::invalid(spec);
            }
            ValidationOutcome {
                end: CandidateEnd::Complete(total_size),
                level: ValidationLevel::Validated,
                extension: "wav",
                kind: "WAV Audio",
                category: MediaCategory::Audio,
            }
        }
        b"AVI " => {
            if !has_riff_subchunk_stream(reader, start_offset, prefix, total_size, b"hdrl") {
                return ValidationOutcome::invalid(spec);
            }
            ValidationOutcome {
                end: CandidateEnd::Complete(total_size),
                level: ValidationLevel::Validated,
                extension: "avi",
                kind: "AVI Video",
                category: MediaCategory::Video,
            }
        }
        _ => ValidationOutcome::invalid(spec),
    }
}

fn has_riff_subchunk_stream(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    prefix: &[u8],
    total_size: u64,
    target: &[u8; 4],
) -> bool {
    let limit = total_size.min(1024 * 1024);
    let mut pos = 12u64;
    let mut chunks = 0usize;
    let mut hdr = [0u8; 8];

    while pos.saturating_add(8) <= limit && chunks < 1024 {
        let hdr_slice = if pos.saturating_add(8) <= prefix.len() as u64 {
            let p = pos as usize;
            &prefix[p..p + 8]
        } else {
            let got = reader
                .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
                .unwrap_or(0);
            if got < 8 {
                break;
            }
            &hdr[..]
        };

        if &hdr_slice[0..4] == target {
            return true;
        }
        let sz = u64::from(u32::from_le_bytes([
            hdr_slice[4],
            hdr_slice[5],
            hdr_slice[6],
            hdr_slice[7],
        ]));
        let padded = sz.saturating_add(sz & 1);
        let Some(next) = pos.checked_add(8).and_then(|p| p.checked_add(padded)) else {
            break;
        };
        if next <= pos {
            break;
        }
        pos = next;
        chunks += 1;
    }
    false
}

fn validate_bmp(data: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 54 || &data[0..2] != b"BM" {
        return ValidationOutcome::invalid(spec);
    }
    let file_size = u64::from(u32::from_le_bytes([data[2], data[3], data[4], data[5]]));
    let pix_off = u64::from(u32::from_le_bytes([data[10], data[11], data[12], data[13]]));
    let dib_size = u32::from_le_bytes([data[14], data[15], data[16], data[17]]);
    if file_size < 54 || file_size > avail || pix_off < 26 || pix_off >= file_size {
        return ValidationOutcome::invalid(spec);
    }
    if !matches!(dib_size, 12 | 40 | 52 | 56 | 108 | 124) {
        return ValidationOutcome::invalid(spec);
    }
    let width = i32::from_le_bytes([data[18], data[19], data[20], data[21]]);
    let height = i32::from_le_bytes([data[22], data[23], data[24], data[25]]).unsigned_abs();
    if width <= 0 || height == 0 || width > 32768 || height > 32768 {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete(file_size),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn validate_isobmff(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if data.len() < 16 || &data[4..8] != b"ftyp" {
        return ValidationOutcome::invalid(spec);
    }
    let ftyp_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if !(16..=256).contains(&ftyp_size) || ftyp_size > data.len() || (ftyp_size as u64) > avail {
        return ValidationOutcome::invalid(spec);
    }

    let major_brand = &data[8..12];
    let is_avif = matches!(major_brand, b"avif" | b"avis");
    let is_cr3 = major_brand == b"crx ";
    let is_heif = matches!(
        major_brand,
        b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1"
    );
    let is_mov = major_brand == b"qt  ";
    let is_mp4 = matches!(
        major_brand,
        b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"M4V " | b"M4A " | b"M4B " | b"dash"
    );
    if !is_avif && !is_cr3 && !is_heif && !is_mov && !is_mp4 {
        return ValidationOutcome::invalid(spec);
    }

    // Walk top-level ISO BMFF boxes using seek-based reads so large MP4/MOV files work cleanly.
    let mut pos: u64 = 0;
    let mut box_count = 0usize;
    let mut saw_moov_or_meta = false;
    let mut saw_mdat = false;
    let mut box_hdr = [0u8; 16];

    while pos + 8 <= avail && box_count < 8192 {
        if cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        let (got, hdr_slice): (usize, &[u8]) = if pos.saturating_add(16) <= data.len() as u64 {
            let p = pos as usize;
            (16, &data[p..p + 16])
        } else {
            let g = reader
                .read_exact_or_eof(start_offset.saturating_add(pos), &mut box_hdr)
                .unwrap_or(0);
            (g, &box_hdr[..g])
        };
        if got < 8 {
            break;
        }
        let sz32 = u32::from_be_bytes([hdr_slice[0], hdr_slice[1], hdr_slice[2], hdr_slice[3]]);
        let btype = &hdr_slice[4..8];

        let box_len = if sz32 == 1 {
            if got < 16 {
                break;
            }
            u64::from_be_bytes([
                hdr_slice[8],
                hdr_slice[9],
                hdr_slice[10],
                hdr_slice[11],
                hdr_slice[12],
                hdr_slice[13],
                hdr_slice[14],
                hdr_slice[15],
            ])
        } else if sz32 == 0 {
            avail - pos
        } else {
            u64::from(sz32)
        };

        if box_len < 8 || pos.saturating_add(box_len) > avail {
            break;
        }
        if !is_known_bmff_box(btype) {
            break;
        }

        if btype == b"moov" || btype == b"meta" {
            saw_moov_or_meta = true;
        } else if btype == b"mdat" {
            saw_mdat = true;
        }

        pos = pos.saturating_add(box_len);
        box_count += 1;
        if sz32 == 0 {
            break;
        }
    }

    if pos <= u64::from(ftyp_size as u32) || (!saw_moov_or_meta && !saw_mdat) {
        return ValidationOutcome::invalid(spec);
    }

    let (ext, kind, category) = if is_avif {
        ("avif", "AVIF Image", MediaCategory::Image)
    } else if is_cr3 {
        ("cr3", "Canon CR3 RAW Image", MediaCategory::Image)
    } else if is_heif {
        ("heic", "HEIF / HEIC Image", MediaCategory::Image)
    } else if is_mov {
        ("mov", "QuickTime MOV Video", MediaCategory::Video)
    } else if matches!(major_brand, b"M4A " | b"M4B ") {
        ("m4a", "MPEG-4 Audio", MediaCategory::Audio)
    } else {
        ("mp4", "MP4 Video", MediaCategory::Video)
    };

    ValidationOutcome {
        end: CandidateEnd::Complete(pos),
        level: if saw_moov_or_meta {
            ValidationLevel::Validated
        } else {
            ValidationLevel::Heuristic
        },
        extension: ext,
        kind,
        category,
    }
}

fn is_known_bmff_box(b: &[u8]) -> bool {
    matches!(
        b,
        b"ftyp"
            | b"moov"
            | b"mdat"
            | b"free"
            | b"skip"
            | b"wide"
            | b"meta"
            | b"uuid"
            | b"udta"
            | b"moof"
            | b"mfra"
            | b"pdin"
            | b"sidx"
    )
}

fn validate_tiff_precheck(
    reader: &dyn ReadAt,
    start_offset: u64,
    prefix: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut ValidationScratch,
) -> ValidationOutcome {
    if prefix.len() < 16 {
        return ValidationOutcome::invalid(spec);
    }
    let little = if &prefix[0..4] == b"II\x2A\x00"
        || &prefix[0..4] == b"IIRO"
        || &prefix[0..4] == b"IIRS"
        || &prefix[0..4] == b"IIU\x00"
    {
        true
    } else if &prefix[0..4] == b"MM\x00\x2A" {
        false
    } else {
        return ValidationOutcome::invalid(spec);
    };
    let ifd0_off = if little {
        u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]) as usize
    } else {
        u32::from_be_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]) as usize
    };
    let max_head = avail.min(1024 * 1024);
    if ifd0_off < 8 || (ifd0_off as u64).saturating_add(2) > max_head {
        return ValidationOutcome::invalid(spec);
    }
    if ifd0_off + 2 <= prefix.len() {
        let entry_count = if little {
            u16::from_le_bytes([prefix[ifd0_off], prefix[ifd0_off + 1]]) as usize
        } else {
            u16::from_be_bytes([prefix[ifd0_off], prefix[ifd0_off + 1]]) as usize
        };
        let ifd_end = ifd0_off + 2 + entry_count.saturating_mul(12);
        if entry_count == 0 || entry_count > 512 || (ifd_end as u64) > max_head {
            return ValidationOutcome::invalid(spec);
        }
        if ifd_end <= prefix.len() {
            return validate_tiff_raw(reader, start_offset, prefix, avail, spec);
        }
    }

    let head_len = usize::try_from(max_head).unwrap_or(1024 * 1024);
    scratch.head_buf.resize(head_len, 0);
    let got = reader
        .read_exact_or_eof(start_offset, &mut scratch.head_buf[..head_len])
        .unwrap_or(0);
    if got < 16 {
        return ValidationOutcome::invalid(spec);
    }
    validate_tiff_raw(reader, start_offset, &scratch.head_buf[..got], avail, spec)
}

fn validate_tiff_raw(
    reader: &dyn ReadAt,
    start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if data.len() < 16 {
        return ValidationOutcome::invalid(spec);
    }
    let is_orf = &data[0..4] == b"IIRO" || &data[0..4] == b"IIRS";
    let is_rw2 = &data[0..4] == b"IIU\x00";
    let little = if &data[0..4] == b"II\x2A\x00" || is_orf || is_rw2 {
        true
    } else if &data[0..4] == b"MM\x00\x2A" {
        false
    } else {
        return ValidationOutcome::invalid(spec);
    };

    let read_u16 = |b: &[u8], o: usize| -> u16 {
        if little {
            u16::from_le_bytes([b[o], b[o + 1]])
        } else {
            u16::from_be_bytes([b[o], b[o + 1]])
        }
    };
    let read_u32 = |b: &[u8], o: usize| -> u32 {
        if little {
            u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        } else {
            u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        }
    };

    let is_cr2 = little && data.len() >= 12 && &data[8..12] == b"CR\x02\x00";
    let ifd0_off = read_u32(data, 4) as usize;
    if ifd0_off < 8 || ifd0_off + 2 > data.len() {
        return ValidationOutcome::invalid(spec);
    }

    let entry_count = read_u16(data, ifd0_off) as usize;
    if entry_count == 0 || entry_count > 512 || ifd0_off + 2 + entry_count * 12 > data.len() {
        return ValidationOutcome::invalid(spec);
    }

    let mut max_end = (ifd0_off + 2 + entry_count * 12 + 4) as u64;
    let mut is_dng = false;
    let mut strip_offsets: Vec<u64> = Vec::new();
    let mut strip_counts: Vec<u64> = Vec::new();
    let mut tile_offsets: Vec<u64> = Vec::new();
    let mut tile_counts: Vec<u64> = Vec::new();
    let mut make_hint: Option<&'static str> = None;

    let read_tiff_u64_values = |typ: u16, count: u64, eoff: usize, val_or_off: u32| -> Vec<u64> {
        let elem_size = match typ {
            1 => 1usize,
            3 => 2usize,
            4 => 4usize,
            _ => return Vec::new(),
        };
        let Ok(cnt) = usize::try_from(count) else {
            return Vec::new();
        };
        if cnt == 0 || cnt > 262_144 {
            return Vec::new();
        }
        let Some(byte_len) = cnt.checked_mul(elem_size) else {
            return Vec::new();
        };

        let mut owned = Vec::new();
        let raw: &[u8] = if byte_len <= 4 {
            &data[eoff + 8..eoff + 8 + byte_len]
        } else {
            let arr_off = u64::from(val_or_off);
            if arr_off.saturating_add(byte_len as u64) > avail {
                return Vec::new();
            }
            if let Ok(off_usize) = usize::try_from(arr_off)
                && off_usize
                    .checked_add(byte_len)
                    .is_some_and(|e| e <= data.len())
            {
                &data[off_usize..off_usize + byte_len]
            } else {
                owned.resize(byte_len, 0);
                let got = reader
                    .read_exact_or_eof(start_offset.saturating_add(arr_off), &mut owned)
                    .unwrap_or(0);
                if got < byte_len {
                    return Vec::new();
                }
                &owned
            }
        };

        let mut vals = Vec::with_capacity(cnt);
        for idx in 0..cnt {
            let pos = idx * elem_size;
            let v = match elem_size {
                1 => u64::from(raw[pos]),
                2 => u64::from(read_u16(raw, pos)),
                4 => u64::from(read_u32(raw, pos)),
                _ => 0,
            };
            vals.push(v);
        }
        vals
    };

    for i in 0..entry_count {
        let eoff = ifd0_off + 2 + i * 12;
        let tag = read_u16(data, eoff);
        let typ = read_u16(data, eoff + 2);
        let count = read_u32(data, eoff + 4) as u64;
        let val_or_off = read_u32(data, eoff + 8);

        if tag == 0xC612 {
            // DNGVersion tag
            is_dng = true;
        }
        let type_size = match typ {
            1 | 2 | 6 | 7 => 1u64,
            3 | 8 => 2,
            4 | 9 | 11 => 4,
            5 | 10 | 12 => 8,
            _ => 0,
        };
        let byte_len = count.saturating_mul(type_size);
        if byte_len > 4 {
            let ext_end = u64::from(val_or_off).saturating_add(byte_len);
            if ext_end <= avail {
                max_end = max_end.max(ext_end);
            }
            if tag == 0x010F && count <= 256 {
                let mut make_owned = Vec::new();
                let make_slice: Option<&[u8]> = if let Some(end) =
                    (val_or_off as usize).checked_add(count as usize)
                    && end <= data.len()
                {
                    Some(&data[val_or_off as usize..end])
                } else if u64::from(val_or_off).saturating_add(count) <= avail {
                    let cnt = count as usize;
                    make_owned.resize(cnt, 0);
                    let got = reader
                        .read_exact_or_eof(
                            start_offset.saturating_add(u64::from(val_or_off)),
                            &mut make_owned,
                        )
                        .unwrap_or(0);
                    (got == cnt).then_some(make_owned.as_slice())
                } else {
                    None
                };
                if let Some(bytes) = make_slice {
                    let make = String::from_utf8_lossy(bytes);
                    let upper = make.to_ascii_uppercase();
                    if upper.contains("NIKON") {
                        make_hint = Some("nef");
                    } else if upper.contains("SONY") {
                        make_hint = Some("arw");
                    } else if upper.contains("CANON") && is_cr2 {
                        make_hint = Some("cr2");
                    }
                }
            }
        }

        match tag {
            0x0111 => strip_offsets.extend(read_tiff_u64_values(typ, count, eoff, val_or_off)),
            0x0117 => strip_counts.extend(read_tiff_u64_values(typ, count, eoff, val_or_off)),
            0x0144 => tile_offsets.extend(read_tiff_u64_values(typ, count, eoff, val_or_off)),
            0x0145 => tile_counts.extend(read_tiff_u64_values(typ, count, eoff, val_or_off)),
            _ => {}
        }
    }

    for (off, len) in strip_offsets
        .iter()
        .zip(strip_counts.iter())
        .chain(tile_offsets.iter().zip(tile_counts.iter()))
    {
        let end = off.saturating_add(*len);
        if end <= avail {
            max_end = max_end.max(end);
        }
    }

    // Also include CR2 raw slice offset if present at header+12.
    if is_cr2 && data.len() >= 16 {
        let raw_ifd_off = u64::from(read_u32(data, 12));
        if raw_ifd_off > 0 && raw_ifd_off < avail {
            max_end = max_end.max(raw_ifd_off.saturating_add(64));
        }
    }

    let (ext, kind) = if is_orf {
        ("orf", "Olympus ORF RAW Image")
    } else if is_rw2 {
        ("rw2", "Panasonic RW2 RAW Image")
    } else if is_cr2 {
        ("cr2", "Canon CR2 RAW Image")
    } else if is_dng {
        ("dng", "Adobe DNG RAW Image")
    } else if make_hint == Some("nef") {
        ("nef", "Nikon NEF RAW Image")
    } else if make_hint == Some("arw") {
        ("arw", "Sony ARW RAW Image")
    } else {
        ("tif", "TIFF Image")
    };

    ValidationOutcome {
        end: CandidateEnd::Complete(max_end.min(avail)),
        level: ValidationLevel::Validated,
        extension: ext,
        kind,
        category: MediaCategory::Image,
    }
}

fn validate_pdf_stream(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    chunk_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if !initial.starts_with(b"%PDF-1.") && !initial.starts_with(b"%PDF-2.") {
        return ValidationOutcome::invalid(spec);
    }

    const CHUNK_SIZE: usize = 1024 * 1024;
    const OVERLAP: usize = 2048;
    const INCREMENTAL_LOOKAHEAD_BYTES: u64 = 64 * 1024;
    let needle = b"%%EOF";

    let mut last_eof: Option<(u64, bool)> = None; // (end_offset, has_xref_or_trailer)
    let mut chunk_start = 0u64;
    let mut used_initial = false;

    while chunk_start < avail {
        if cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        let slice: &[u8] = if !used_initial && chunk_start == 0 && !initial.is_empty() {
            used_initial = true;
            let cap = initial
                .len()
                .min(usize::try_from(avail).unwrap_or(usize::MAX));
            &initial[..cap]
        } else {
            let step =
                usize::try_from((avail - chunk_start).min(CHUNK_SIZE as u64)).unwrap_or(CHUNK_SIZE);
            chunk_buf.resize(step, 0);
            let got = reader
                .read_exact_or_eof(
                    start_offset.saturating_add(chunk_start),
                    &mut chunk_buf[..step],
                )
                .unwrap_or(0);
            if got == 0 {
                break;
            }
            &chunk_buf[..got]
        };

        let start_i = if chunk_start == 0 { 8usize } else { 0usize };
        if start_i + needle.len() <= slice.len() {
            static PDF_EOF_FINDER: OnceLock<memmem::Finder<'static>> = OnceLock::new();
            let finder = PDF_EOF_FINDER.get_or_init(|| memmem::Finder::new(b"%%EOF"));
            for rel_i in finder.find_iter(&slice[start_i..]) {
                if cancel.is_cancelled() {
                    return ValidationOutcome::invalid(spec);
                }
                let i = start_i + rel_i;
                let mut end = i + needle.len();
                if slice.get(end) == Some(&b'\r') {
                    end += 1;
                }
                if slice.get(end) == Some(&b'\n') {
                    end += 1;
                }
                let abs_end = chunk_start.saturating_add(end as u64);
                let tail_ctx = &slice[i.saturating_sub(2048)..i];
                let has_struct = memmem::find(tail_ctx, b"startxref").is_some()
                    || memmem::find(tail_ctx, b"trailer").is_some()
                    || memmem::find(tail_ctx, b"xref").is_some()
                    || memmem::find(tail_ctx, b"/XRef").is_some();
                last_eof = Some((abs_end, has_struct));

                // Stop immediately after `%%EOF` if followed by zero padding or next file header.
                if let Some(rest) = slice.get(end..end + 16)
                    && (rest.iter().all(|&b| b == 0) || rest.starts_with(b"%PDF-"))
                {
                    return ValidationOutcome {
                        end: CandidateEnd::Complete(abs_end),
                        level: if has_struct {
                            ValidationLevel::Validated
                        } else {
                            ValidationLevel::Heuristic
                        },
                        extension: spec.extension,
                        kind: spec.name,
                        category: spec.category,
                    };
                }
            }
        }

        let chunk_end = chunk_start.saturating_add(slice.len() as u64);
        if let Some((end, has_struct)) = last_eof
            && chunk_end >= end.saturating_add(INCREMENTAL_LOOKAHEAD_BYTES)
        {
            return ValidationOutcome {
                end: CandidateEnd::Complete(end),
                level: if has_struct {
                    ValidationLevel::Validated
                } else {
                    ValidationLevel::Heuristic
                },
                extension: spec.extension,
                kind: spec.name,
                category: spec.category,
            };
        }

        if chunk_end >= avail {
            break;
        }
        chunk_start = if slice.len() > OVERLAP {
            chunk_end - OVERLAP as u64
        } else {
            chunk_end
        };
    }

    if let Some((end, has_struct)) = last_eof {
        ValidationOutcome {
            end: CandidateEnd::Complete(end),
            level: if has_struct {
                ValidationLevel::Validated
            } else {
                ValidationLevel::Heuristic
            },
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    } else {
        ValidationOutcome::more(spec)
    }
}

/// Virtual [`ReadAt`] concatenating two physical [`Extent`] fragments from an underlying reader.
struct ConcatTwoExtents<'a> {
    reader: &'a dyn ReadAt,
    ext1: Extent,
    ext2: Extent,
}

impl ReadAt for ConcatTwoExtents<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let total = self.ext1.length.saturating_add(self.ext2.length);
        if buf.is_empty() || offset >= total {
            return Ok(0);
        }
        let mut done = 0usize;
        if offset < self.ext1.length {
            let rem1 = self.ext1.length - offset;
            let step1 = usize::try_from(rem1.min(buf.len() as u64)).unwrap_or(buf.len());
            let g1 = self
                .reader
                .read_at(self.ext1.offset.saturating_add(offset), &mut buf[..step1])?;
            done += g1;
            if g1 < step1 || done == buf.len() {
                return Ok(done);
            }
        }
        let off2 = offset
            .saturating_add(done as u64)
            .saturating_sub(self.ext1.length);
        if off2 < self.ext2.length && done < buf.len() {
            let rem2 = self.ext2.length - off2;
            let step2 =
                usize::try_from(rem2.min((buf.len() - done) as u64)).unwrap_or(buf.len() - done);
            let g2 = self.reader.read_at(
                self.ext2.offset.saturating_add(off2),
                &mut buf[done..done + step2],
            )?;
            done += g2;
        }
        Ok(done)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.ext1.length.saturating_add(self.ext2.length))
    }
}

/// Attempts bi-fragment continuation recovery for JPEG, MP4 (`IsoBmff`), and PDF when fragment 1
/// hits a free-extent boundary (`area_end`) or an embedded foreign gap before its footer/trailer.
pub(crate) fn try_validate_bifragment_extents(
    reader: &dyn ReadAt,
    format: FormatId,
    cand_start: u64,
    area_end: u64,
    max_file_size: u64,
    remaining_ranges: &[Extent],
    cancel: &CancellationToken,
) -> Option<(Vec<Extent>, ValidationOutcome)> {
    if !matches!(format, FormatId::Jpeg | FormatId::IsoBmff | FormatId::Pdf)
        || cancel.is_cancelled()
    {
        return None;
    }
    let avail1 = area_end.saturating_sub(cand_start).min(max_file_size);
    if avail1 < 512 {
        return None;
    }
    let mut head = [0u8; 512];
    if reader.read_exact_or_eof(cand_start, &mut head).ok()? < 64 {
        return None;
    }

    let valid_prefix = match format {
        FormatId::Jpeg => head.starts_with(b"\xFF\xD8\xFF") && head[3] >= 0xC0,
        FormatId::IsoBmff => {
            &head[4..8] == b"ftyp" && u32::from_be_bytes([head[0], head[1], head[2], head[3]]) >= 16
        }
        FormatId::Pdf => head.starts_with(b"%PDF-1.") || head.starts_with(b"%PDF-2."),
        _ => false,
    };
    if !valid_prefix {
        return None;
    }

    // Determine fragment 1's valid length (either up to `area_end`, or up to the discontinuity
    // inside a single contiguous range).
    let frag1_len = match format {
        FormatId::IsoBmff => {
            let mut pos = 0u64;
            let mut hdr = [0u8; 16];
            let mut boxes = 0usize;
            while pos + 8 <= avail1 && boxes < 1024 {
                if reader
                    .read_exact_or_eof(cand_start.saturating_add(pos), &mut hdr)
                    .unwrap_or(0)
                    < 8
                {
                    break;
                }
                let sz32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let btype = &hdr[4..8];
                if !is_known_bmff_box(btype) {
                    break;
                }
                let box_len = if sz32 == 1 {
                    if reader
                        .read_exact_or_eof(cand_start.saturating_add(pos), &mut hdr)
                        .unwrap_or(0)
                        < 16
                    {
                        break;
                    }
                    u64::from_be_bytes([
                        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
                    ])
                } else {
                    u64::from(sz32)
                };
                if box_len < 8 {
                    break;
                }
                if pos.saturating_add(box_len) > avail1 {
                    pos = avail1;
                    break;
                }
                pos = pos.saturating_add(box_len);
                boxes += 1;
            }
            pos
        }
        _ => avail1,
    };
    if frag1_len < 512 {
        return None;
    }
    let frag1 = Extent {
        offset: cand_start,
        length: frag1_len,
    };

    // Build candidate fragment-2 ranges: either subsequent free extents, or if none exist,
    // scan up to 16 MiB forward in the source for the matching tail marker (`FF D9`, `%%EOF`, `moov`).
    let mut cand_frag2s: Vec<Extent> = Vec::new();
    for &r in remaining_ranges.iter().take(64) {
        if r.offset >= area_end && r.length > 0 {
            cand_frag2s.push(r);
        }
    }

    if cand_frag2s.is_empty() {
        // Single-extent Raw/FullRaw fallback: probe forward up to 16 MiB for a second fragment
        // after an embedded foreign gap.
        let source_len = reader.len().ok()?;
        let probe_start = cand_start.saturating_add(frag1_len).min(source_len);
        let probe_len = source_len.saturating_sub(probe_start).min(16 * 1024 * 1024);
        if probe_len > 0 {
            cand_frag2s.push(Extent {
                offset: probe_start,
                length: probe_len,
            });
        }
    }

    for r2 in cand_frag2s {
        if cancel.is_cancelled() {
            return None;
        }
        let max2 = max_file_size.saturating_sub(frag1.length);
        if max2 < 16 {
            return None;
        }
        let ext2 = Extent {
            offset: r2.offset,
            length: r2.length.min(max2),
        };
        let concat = ConcatTwoExtents {
            reader,
            ext1: frag1,
            ext2,
        };
        let total_avail = frag1.length.saturating_add(ext2.length);
        let outcome = validate_candidate(&concat, format, 0, total_avail, total_avail);
        if let CandidateEnd::Complete(total_len) = outcome.end
            && total_len > frag1.length
        {
            let frag2_len = total_len - frag1.length;
            return Some((
                vec![
                    frag1,
                    Extent {
                        offset: ext2.offset,
                        length: frag2_len,
                    },
                ],
                outcome,
            ));
        }
    }

    None
}

fn validate_zip_stream(
    reader: &dyn ReadAt,
    start_offset: u64,
    prefix: &[u8],
    avail: u64,
    spec: FormatSpec,
    chunk_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if prefix.len() < 30 || &prefix[0..4] != b"PK\x03\x04" {
        return ValidationOutcome::invalid(spec);
    }
    let name_len = u16::from_le_bytes([prefix[26], prefix[27]]) as usize;
    let scan_cap = avail.min(MAX_PROBE_BYTES);
    if name_len == 0 || name_len > 1024 || 30u64 + (name_len as u64) > scan_cap {
        return ValidationOutcome::invalid(spec);
    }

    const CHUNK_SIZE: usize = 1024 * 1024;
    const OVERLAP: usize = 64;

    let mut chunk_start = 0u64;
    let mut used_prefix = false;

    while chunk_start < scan_cap {
        if cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        let slice: &[u8] = if !used_prefix && chunk_start == 0 && !prefix.is_empty() {
            used_prefix = true;
            let cap = prefix
                .len()
                .min(usize::try_from(scan_cap).unwrap_or(usize::MAX));
            &prefix[..cap]
        } else {
            let step = usize::try_from((scan_cap - chunk_start).min(CHUNK_SIZE as u64))
                .unwrap_or(CHUNK_SIZE);
            chunk_buf.resize(step, 0);
            let got = reader
                .read_exact_or_eof(
                    start_offset.saturating_add(chunk_start),
                    &mut chunk_buf[..step],
                )
                .unwrap_or(0);
            if got == 0 {
                break;
            }
            &chunk_buf[..got]
        };

        let start_i = if chunk_start == 0 { 30usize } else { 0usize };
        if start_i + 22 <= slice.len() {
            static ZIP_EOCD_FINDER: OnceLock<memmem::Finder<'static>> = OnceLock::new();
            let eocd_finder = ZIP_EOCD_FINDER.get_or_init(|| memmem::Finder::new(b"PK\x05\x06"));
            for rel_i in eocd_finder.find_iter(&slice[start_i..]) {
                if cancel.is_cancelled() {
                    return ValidationOutcome::invalid(spec);
                }
                let i = start_i + rel_i;
                if i + 22 > slice.len() {
                    break;
                }
                let pos = chunk_start.saturating_add(i as u64);
                let comment_len = u64::from(u16::from_le_bytes([slice[i + 20], slice[i + 21]]));
                let eocd_end = pos.saturating_add(22).saturating_add(comment_len);
                let chunk_end_abs = chunk_start.saturating_add(slice.len() as u64);
                let eocd_readable = eocd_end <= scan_cap
                    && (eocd_end <= chunk_end_abs || {
                        let mut one = [0u8; 1];
                        reader
                            .read_exact_or_eof(start_offset.saturating_add(eocd_end - 1), &mut one)
                            .unwrap_or(0)
                            == 1
                    });
                if eocd_readable {
                    let has_zip64_loc = if pos >= 20 {
                        if i >= 20 {
                            &slice[i - 20..i - 16] == b"PK\x06\x07"
                        } else {
                            let mut loc = [0u8; 4];
                            reader
                                .read_exact_or_eof(start_offset.saturating_add(pos - 20), &mut loc)
                                .unwrap_or(0)
                                == 4
                                && &loc == b"PK\x06\x07"
                        }
                    } else {
                        false
                    };
                    let cd_off = u64::from(u32::from_le_bytes([
                        slice[i + 16],
                        slice[i + 17],
                        slice[i + 18],
                        slice[i + 19],
                    ]));
                    let cd_valid = if cd_off < pos {
                        if cd_off >= chunk_start
                            && (cd_off - chunk_start) as usize + 4 <= slice.len()
                        {
                            let local = (cd_off - chunk_start) as usize;
                            &slice[local..local + 4] == b"PK\x01\x02"
                        } else if (cd_off as usize).saturating_add(4) <= prefix.len() {
                            let p = cd_off as usize;
                            &prefix[p..p + 4] == b"PK\x01\x02"
                        } else {
                            let mut sig = [0u8; 4];
                            reader
                                .read_exact_or_eof(start_offset.saturating_add(cd_off), &mut sig)
                                .unwrap_or(0)
                                == 4
                                && &sig == b"PK\x01\x02"
                        }
                    } else {
                        cd_off == 0xFFFF_FFFF && has_zip64_loc
                    };
                    if cd_valid {
                        let (ext, kind, cat) = classify_zip_subtype(
                            reader,
                            start_offset,
                            prefix,
                            cd_off,
                            pos,
                            has_zip64_loc,
                        );
                        return ValidationOutcome {
                            end: CandidateEnd::Complete(eocd_end),
                            level: ValidationLevel::Validated,
                            extension: ext,
                            kind,
                            category: cat,
                        };
                    }
                }
            }
        }

        let chunk_end = chunk_start.saturating_add(slice.len() as u64);
        if chunk_end >= scan_cap || slice.len() <= OVERLAP {
            break;
        }
        chunk_start = chunk_end - OVERLAP as u64;
    }

    ValidationOutcome::invalid(spec)
}

fn classify_zip_subtype(
    reader: &dyn ReadAt,
    start_offset: u64,
    prefix: &[u8],
    cd_off: u64,
    eocd_pos: u64,
    has_zip64_loc: bool,
) -> (&'static str, &'static str, MediaCategory) {
    // Check stored `mimetype` entry at start of archive (standard for EPUB / ODT / ODS).
    if prefix.len() >= 46
        && &prefix[0..4] == b"PK\x03\x04"
        && u16::from_le_bytes([prefix[8], prefix[9]]) == 0
    {
        let name_len = u16::from_le_bytes([prefix[26], prefix[27]]) as usize;
        let extra_len = u16::from_le_bytes([prefix[28], prefix[29]]) as usize;
        let comp_sz = u32::from_le_bytes([prefix[18], prefix[19], prefix[20], prefix[21]]) as usize;
        if name_len == 8
            && prefix.get(30..38) == Some(b"mimetype")
            && let Some(mime) = prefix.get(38 + extra_len..38 + extra_len + comp_sz)
        {
            if mime.starts_with(b"application/epub+zip") {
                return ("epub", "EPUB eBook", MediaCategory::Document);
            }
            if mime.starts_with(b"application/vnd.oasis.opendocument.text") {
                return ("odt", "OpenDocument Text", MediaCategory::Document);
            }
            if mime.starts_with(b"application/vnd.oasis.opendocument.spreadsheet") {
                return ("ods", "OpenDocument Spreadsheet", MediaCategory::Document);
            }
        }
    }

    if cd_off < eocd_pos && cd_off != 0xFFFF_FFFF {
        let cd_len = usize::try_from((eocd_pos - cd_off).min(65_536)).unwrap_or(65_536);
        let mut cd_buf = vec![0u8; cd_len];
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(cd_off), &mut cd_buf)
            .unwrap_or(0);
        let cd = &cd_buf[..got];
        let mut pos = 0usize;
        let mut entries = 0usize;
        let mut saw_container_xml = false;
        let mut saw_epub_pkg = false;
        while pos + 46 <= cd.len() && entries < 256 {
            if &cd[pos..pos + 4] != b"PK\x01\x02" {
                break;
            }
            let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
            let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
            let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
            let Some(name_end) = (pos + 46).checked_add(name_len) else {
                break;
            };
            if name_end > cd.len() {
                break;
            }
            let name = &cd[pos + 46..name_end];
            if name.starts_with(b"word/") {
                return ("docx", "Word DOCX Document", MediaCategory::Document);
            }
            if name.starts_with(b"xl/") {
                return ("xlsx", "Excel XLSX Spreadsheet", MediaCategory::Document);
            }
            if name.starts_with(b"ppt/") {
                return (
                    "pptx",
                    "PowerPoint PPTX Presentation",
                    MediaCategory::Document,
                );
            }
            if name == b"META-INF/container.xml" {
                saw_container_xml = true;
            }
            if name.ends_with(b".\x6Fpf") {
                saw_epub_pkg = true;
            }
            pos = name_end + extra_len + comment_len;
            entries += 1;
        }
        if saw_container_xml && saw_epub_pkg {
            return ("epub", "EPUB eBook", MediaCategory::Document);
        }
    }

    (
        "zip",
        if has_zip64_loc {
            "ZIP64 Archive"
        } else {
            "ZIP Archive"
        },
        MediaCategory::Archive,
    )
}

fn skip_gzip_cstr(
    stream: &mut ReadAtCursor<'_, '_>,
    spec: FormatSpec,
    cancel: &CancellationToken,
) -> Option<ValidationOutcome> {
    const MAX_GZIP_HEADER_CSTR_BYTES: usize = 64 * 1024;
    let mut scanned = 0usize;
    loop {
        if cancel.is_cancelled() {
            return Some(ValidationOutcome::invalid(spec));
        }
        let remaining_cap = MAX_GZIP_HEADER_CSTR_BYTES.saturating_sub(scanned);
        if remaining_cap == 0 {
            return Some(ValidationOutcome::invalid(spec));
        }
        let slice = stream.current_slice();
        if slice.is_empty() {
            return Some(ValidationOutcome::more(spec));
        }
        let check_len = slice.len().min(remaining_cap);
        if let Some(nul_idx) = memchr(0, &slice[..check_len]) {
            stream.advance_in_slice((nul_idx + 1) as u64);
            return None;
        }
        stream.advance_in_slice(check_len as u64);
        scanned += check_len;
        if scanned >= MAX_GZIP_HEADER_CSTR_BYTES {
            return Some(ValidationOutcome::invalid(spec));
        }
    }
}

fn validate_gzip_stream(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    stream_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if initial.len() < 18 || initial[0] != 0x1F || initial[1] != 0x8B || initial[2] != 0x08 {
        return ValidationOutcome::invalid(spec);
    }
    let flags = initial[3];
    if (flags & 0xE0) != 0 {
        return ValidationOutcome::invalid(spec);
    }

    let mut stream = ReadAtCursor::new(reader, start_offset, initial, avail, stream_buf);
    if !stream.skip(10) {
        return ValidationOutcome::more(spec);
    }
    if (flags & 0x04) != 0 {
        let mut xlen_b = [0u8; 2];
        if !stream.read_exact_bytes(&mut xlen_b) {
            return ValidationOutcome::more(spec);
        }
        let xlen = u16::from_le_bytes(xlen_b) as u64;
        if !stream.skip(xlen) {
            return ValidationOutcome::more(spec);
        }
    }
    if (flags & 0x08) != 0
        && let Some(early) = skip_gzip_cstr(&mut stream, spec, cancel)
    {
        return early;
    }
    if (flags & 0x10) != 0
        && let Some(early) = skip_gzip_cstr(&mut stream, spec, cancel)
    {
        return early;
    }
    if (flags & 0x02) != 0 && !stream.skip(2) {
        return ValidationOutcome::more(spec);
    }

    let deflate_start = stream.pos();
    if deflate_start >= avail {
        return ValidationOutcome::more(spec);
    }

    // Stream DEFLATE directly from `reader` so >8 MiB gzip files validate in O(1) memory.
    let io_reader = BufReader::with_capacity(
        64 * 1024,
        ReadAtIoReader {
            reader,
            cur: start_offset.saturating_add(deflate_start),
            end: start_offset.saturating_add(avail),
        },
    );
    let mut decoder = DeflateDecoder::new(io_reader);
    let mut hasher = crc32fast::Hasher::new();
    let mut out_total: u64 = 0;
    let out_cap: u64 = avail
        .saturating_mul(8)
        .clamp(256 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let mut scratch = [0u8; 8192];
    let mut iters = 0u32;
    loop {
        if (iters & 127) == 0 && cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        iters = iters.wrapping_add(1);
        match decoder.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&scratch[..n]);
                out_total = out_total.saturating_add(n as u64);
                if out_total > out_cap {
                    return ValidationOutcome::invalid(spec);
                }
            }
            Err(_) => return ValidationOutcome::invalid(spec),
        }
    }

    let consumed = decoder.total_in();
    let Some(trailer_pos) = deflate_start.checked_add(consumed) else {
        return ValidationOutcome::invalid(spec);
    };
    if trailer_pos.saturating_add(8) > avail {
        return ValidationOutcome::more(spec);
    }

    let mut trailer = [0u8; 8];
    let got = reader
        .read_exact_or_eof(start_offset.saturating_add(trailer_pos), &mut trailer)
        .unwrap_or(0);
    if got < 8 {
        return ValidationOutcome::more(spec);
    }

    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    let actual_crc = hasher.finalize();
    let actual_isize = (out_total & 0xFFFF_FFFF) as u32;

    if actual_crc != expected_crc || actual_isize != expected_isize {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete(trailer_pos + 8),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn validate_tar(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if data.len() < 512 || &data[257..262] != b"ustar" {
        return ValidationOutcome::invalid(spec);
    }
    if !verify_tar_header_checksum(&data[0..512]) {
        return ValidationOutcome::invalid(spec);
    }

    let mut pos: u64 = 0;
    let mut hdr = [0u8; 512];
    let mut members = 0usize;
    let mut zero_blocks = 0u8;

    while pos + 512 <= avail && members < 100_000 {
        if (members & 1023) == 0 && cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 512 {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            pos += 512;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;
        if &hdr[257..262] != b"ustar" || !verify_tar_header_checksum(&hdr) {
            break;
        }
        let size = parse_tar_octal(&hdr[124..136]).unwrap_or(0);
        let padded = size.div_ceil(512).saturating_mul(512);
        pos = pos.saturating_add(512).saturating_add(padded);
        members += 1;
    }

    if members == 0 || pos > avail {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete(pos.min(avail)),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn verify_tar_header_checksum(hdr: &[u8]) -> bool {
    let Some(expected) = parse_tar_octal(&hdr[148..156]) else {
        return false;
    };
    let mut sum: u64 = 0;
    for (idx, &b) in hdr[0..512].iter().enumerate() {
        sum += if (148..156).contains(&idx) {
            u64::from(b' ')
        } else {
            u64::from(b)
        };
    }
    sum == expected
}

fn parse_tar_octal(slice: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(slice).ok()?;
    let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
    if trimmed.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(trimmed, 8).ok()
}

fn validate_7z(data: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 32 || &data[0..6] != b"\x37\x7A\xBC\xAF\x27\x1C" {
        return ValidationOutcome::invalid(spec);
    }
    let start_hdr_crc = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if crc32fast::hash(&data[12..32]) != start_hdr_crc {
        return ValidationOutcome::invalid(spec);
    }
    let next_off = u64::from_le_bytes([
        data[12], data[13], data[14], data[15], data[16], data[17], data[18], data[19],
    ]);
    let next_size = u64::from_le_bytes([
        data[20], data[21], data[22], data[23], data[24], data[25], data[26], data[27],
    ]);
    let Some(total) = 32u64
        .checked_add(next_off)
        .and_then(|v| v.checked_add(next_size))
    else {
        return ValidationOutcome::invalid(spec);
    };
    if total > avail {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete(total),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn validate_ebml_precheck(
    reader: &dyn ReadAt,
    start_offset: u64,
    prefix: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut ValidationScratch,
) -> ValidationOutcome {
    if prefix.len() < 32 || &prefix[0..4] != b"\x1A\x45\xDF\xA3" {
        return ValidationOutcome::invalid(spec);
    }
    let Some((ebml_size, hdr_off)) = parse_ebml_vint(&prefix[4..]) else {
        return ValidationOutcome::invalid(spec);
    };
    let Some(ebml_end) = usize::try_from(ebml_size)
        .ok()
        .and_then(|s| 4usize.checked_add(hdr_off)?.checked_add(s))
    else {
        return ValidationOutcome::invalid(spec);
    };
    let max_head = avail.min(1024 * 1024);
    if (ebml_end as u64).saturating_add(8) > max_head {
        return ValidationOutcome::invalid(spec);
    }
    if ebml_end + 16 <= prefix.len() {
        return validate_ebml(prefix, avail, spec);
    }
    let head_len = usize::try_from(max_head).unwrap_or(1024 * 1024);
    scratch.head_buf.resize(head_len, 0);
    let got = reader
        .read_exact_or_eof(start_offset, &mut scratch.head_buf[..head_len])
        .unwrap_or(0);
    validate_ebml(&scratch.head_buf[..got], avail, spec)
}

fn validate_ebml(data: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 32 || &data[0..4] != b"\x1A\x45\xDF\xA3" {
        return ValidationOutcome::invalid(spec);
    }
    let Some((ebml_size, hdr_off)) = parse_ebml_vint(&data[4..]) else {
        return ValidationOutcome::invalid(spec);
    };
    let ebml_end = 4usize
        .saturating_add(hdr_off)
        .saturating_add(ebml_size as usize);
    if ebml_end + 8 > data.len() {
        return ValidationOutcome::invalid(spec);
    }
    let hdr_bytes = &data[4..ebml_end];
    let is_webm = hdr_bytes.windows(4).any(|w| w == b"webm");
    let is_mkv = hdr_bytes.windows(8).any(|w| w == b"matroska");
    if !is_webm && !is_mkv {
        return ValidationOutcome::invalid(spec);
    }

    // Expect Segment element `18 53 80 67` immediately after EBML header.
    if data.get(ebml_end..ebml_end + 4) != Some(&[0x18, 0x53, 0x80, 0x67]) {
        return ValidationOutcome::invalid(spec);
    }
    let Some((seg_size, seg_hdr_len)) = parse_ebml_vint(&data[ebml_end + 4..]) else {
        return ValidationOutcome::invalid(spec);
    };
    let total = (ebml_end + 4 + seg_hdr_len) as u64 + seg_size;
    if total > avail {
        return ValidationOutcome::invalid(spec);
    }

    let (ext, kind) = if is_webm {
        ("webm", "WebM Video")
    } else {
        ("mkv", "Matroska Video")
    };
    ValidationOutcome {
        end: CandidateEnd::Complete(total),
        level: ValidationLevel::Validated,
        extension: ext,
        kind,
        category: MediaCategory::Video,
    }
}

fn parse_ebml_vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 8 || bytes.len() < len {
        return None;
    }
    let mask = if len == 8 { 0 } else { (1u8 << (8 - len)) - 1 };
    let mut val = u64::from(first & mask);
    for &b in &bytes[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn validate_ogg_stream(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    page_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if initial.len() < 28 || &initial[0..4] != b"OggS" || initial[4] != 0 {
        return ValidationOutcome::invalid(spec);
    }

    let mut pos = 0u64;
    let mut pages = 0usize;

    while pos.saturating_add(27) <= avail {
        if cancel.is_cancelled() {
            return ValidationOutcome::invalid(spec);
        }
        let mut hdr = [0u8; 27];
        let got_hdr = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got_hdr < 27 || &hdr[0..4] != b"OggS" || hdr[4] != 0 {
            break;
        }
        let seg_count = usize::from(hdr[26]);
        let hdr_len = 27 + seg_count;
        if pos.saturating_add(hdr_len as u64) > avail {
            break;
        }

        page_buf.resize(hdr_len, 0);
        page_buf[..27].copy_from_slice(&hdr);
        if seg_count > 0 {
            let got_seg = reader
                .read_exact_or_eof(start_offset.saturating_add(pos + 27), &mut page_buf[27..])
                .unwrap_or(0);
            if got_seg < seg_count {
                break;
            }
        }
        let payload_len: usize = page_buf[27..hdr_len].iter().map(|&b| usize::from(b)).sum();
        let page_len = hdr_len + payload_len;
        let Some(page_end) = pos.checked_add(page_len as u64) else {
            break;
        };
        if page_end > avail {
            break;
        }

        page_buf.resize(page_len, 0);
        if payload_len > 0 {
            let got_payload = reader
                .read_exact_or_eof(
                    start_offset.saturating_add(pos + hdr_len as u64),
                    &mut page_buf[hdr_len..],
                )
                .unwrap_or(0);
            if got_payload < payload_len {
                break;
            }
        }

        // Verify Ogg unreflected CRC32 (bytes 22..26 zeroed).
        let expected_crc =
            u32::from_le_bytes([page_buf[22], page_buf[23], page_buf[24], page_buf[25]]);
        let actual_crc = ogg_crc32(page_buf, 22);
        if actual_crc != expected_crc {
            if pages == 0 {
                return ValidationOutcome::invalid(spec);
            }
            break;
        }
        pages += 1;
        let header_type = page_buf[5];
        pos = page_end;
        // EOS flag = 0x04
        if (header_type & 0x04) != 0 {
            return ValidationOutcome {
                end: CandidateEnd::Complete(pos),
                level: ValidationLevel::Validated,
                extension: spec.extension,
                kind: spec.name,
                category: spec.category,
            };
        }
    }

    if pages > 0 {
        ValidationOutcome {
            end: CandidateEnd::Complete(pos),
            level: ValidationLevel::Heuristic,
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    } else {
        ValidationOutcome::invalid(spec)
    }
}

const fn make_ogg_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            if (r & 0x8000_0000) != 0 {
                r = (r << 1) ^ 0x04C1_1DB7;
            } else {
                r <<= 1;
            }
            bit += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
}

const OGG_CRC32_TABLE: [u32; 256] = make_ogg_crc32_table();

fn ogg_crc32(page: &[u8], zero_off: usize) -> u32 {
    let mut crc = 0u32;
    let zero_end = zero_off.saturating_add(4).min(page.len());
    let head_end = zero_off.min(page.len());
    for &b in &page[..head_end] {
        let idx = ((crc >> 24) as u8) ^ b;
        crc = (crc << 8) ^ OGG_CRC32_TABLE[idx as usize];
    }
    for _ in head_end..zero_end {
        let idx = (crc >> 24) as u8;
        crc = (crc << 8) ^ OGG_CRC32_TABLE[idx as usize];
    }
    for &b in &page[zero_end..] {
        let idx = ((crc >> 24) as u8) ^ b;
        crc = (crc << 8) ^ OGG_CRC32_TABLE[idx as usize];
    }
    crc
}

fn validate_sqlite(data: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if data.len() <= 100 || !data.starts_with(b"SQLite format 3\0") {
        return ValidationOutcome::invalid(spec);
    }
    let raw_page_size = u16::from_be_bytes([data[16], data[17]]);
    let page_size: u64 = if raw_page_size == 1 {
        65_536
    } else {
        u64::from(raw_page_size)
    };
    if page_size < 512 || !page_size.is_power_of_two() || page_size > 65_536 {
        return ValidationOutcome::invalid(spec);
    }
    let page_count = u64::from(u32::from_be_bytes([data[28], data[29], data[30], data[31]]));
    if page_count == 0 {
        return ValidationOutcome::invalid(spec);
    }
    let total = page_size.saturating_mul(page_count);
    if total > avail {
        return ValidationOutcome::invalid(spec);
    }
    // Page 1 B-tree interior/leaf table header starts at byte 100 (`0x05` or `0x0D` typical).
    let btree_type = data[100];
    let level = if matches!(btree_type, 0x02 | 0x05 | 0x0A | 0x0D) {
        ValidationLevel::Validated
    } else {
        ValidationLevel::Heuristic
    };

    ValidationOutcome {
        end: CandidateEnd::Complete(total),
        level,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;

    #[test]
    fn eng16_gzip_header_cstr_cap_and_cancellation() {
        let spec = FormatSpec::for_id(FormatId::Gzip);

        // 1. Valid gzip with both FNAME and FCOMMENT (> 4 KiB total, well within 64 KiB cap).
        let payload = b"hello gzip header validation";
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload).unwrap();
        let compressed = enc.finish().unwrap();

        let mut gz = Vec::new();
        gz.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x18]); // FNAME | FCOMMENT
        gz.extend_from_slice(&[0u8; 6]);
        gz.extend(std::iter::repeat_n(b'f', 5000));
        gz.push(0); // FNAME NUL
        gz.extend(std::iter::repeat_n(b'c', 5000));
        gz.push(0); // FCOMMENT NUL
        gz.extend_from_slice(&compressed);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(payload);
        gz.extend_from_slice(&hasher.finalize().to_le_bytes());
        gz.extend_from_slice(&(payload.len() as u32).to_le_bytes());

        let reader = MemorySource::new(gz.clone());
        let mut buf = Vec::new();
        let ok = validate_gzip_stream(
            &reader,
            0,
            &gz[..64],
            gz.len() as u64,
            spec,
            &mut buf,
            &CancellationToken::new(),
        );
        assert_eq!(ok.end, CandidateEnd::Complete(gz.len() as u64));

        // 2. False-positive FNAME without NUL terminator exceeding 64 KiB cap -> Invalid.
        let mut bad_fname = vec![b'A'; 128 * 1024];
        bad_fname[0..4].copy_from_slice(&[0x1F, 0x8B, 0x08, 0x08]);
        let bad_reader = MemorySource::new(bad_fname.clone());
        let bad_out = validate_gzip_stream(
            &bad_reader,
            0,
            &bad_fname[..64],
            bad_fname.len() as u64,
            spec,
            &mut buf,
            &CancellationToken::new(),
        );
        assert_eq!(bad_out.end, CandidateEnd::Invalid);

        // 3. False-positive FCOMMENT without NUL terminator exceeding 64 KiB cap -> Invalid.
        let mut bad_fcomment = vec![b'B'; 128 * 1024];
        bad_fcomment[0..4].copy_from_slice(&[0x1F, 0x8B, 0x08, 0x10]);
        let bad_c_reader = MemorySource::new(bad_fcomment.clone());
        let bad_c_out = validate_gzip_stream(
            &bad_c_reader,
            0,
            &bad_fcomment[..64],
            bad_fcomment.len() as u64,
            spec,
            &mut buf,
            &CancellationToken::new(),
        );
        assert_eq!(bad_c_out.end, CandidateEnd::Invalid);

        // 4. Cancelled token during header cstr scan -> Invalid.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let cancel_out = validate_gzip_stream(
            &bad_reader,
            0,
            &bad_fname[..64],
            bad_fname.len() as u64,
            spec,
            &mut buf,
            &cancel,
        );
        assert_eq!(cancel_out.end, CandidateEnd::Invalid);
    }
}
