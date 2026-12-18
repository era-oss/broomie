//! Pure-Rust GGUF v2/v3 Header & Metadata Parser, VRAM-Fit Advisor, and Redundant
//! Quantization Detector (`M3`).
//!
//! Strictly read-only and non-executing (zero LLM inference): inspects only the binary
//! GGUF header, metadata KV table, and tensor info descriptors using explicit `checked_add`
//! / `checked_mul` bounds checks against the actual stream/file length so truncated or
//! malformed inputs never panic or cause unbounded allocations.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dev::ai_models::{AiModelEntry, AiModelRuntime, extract_quant_hint};

const GGUF_MAGIC: &[u8; 4] = b"GGUF";
const GGUF_HEADER_BYTES: u64 = 24;
const MAX_GGUF_KV_COUNT: u64 = 65_536;
const MAX_GGUF_TENSOR_COUNT: u64 = 262_144;
const MAX_GGUF_STRING_BYTES: u64 = 16 * 1024 * 1024;
const MAX_GGUF_STORED_STRING_BYTES: u64 = 64 * 1024;
const MAX_GGUF_ARRAY_LEN: u64 = 1_048_576;
const MAX_GGUF_ARRAY_DEPTH: usize = 8;
const MAX_GGUF_TENSOR_DIMS: u32 = 8;

const DEFAULT_CONTEXT_LENGTH: u64 = 4096;
const DEFAULT_HEAD_DIM: u64 = 128;
const DEFAULT_KV_HEADS: u64 = 8;
const MIB: u64 = 1024 * 1024;
const MAX_SAFETENSORS_HEADER_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MLX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

const fn default_parallel_slots() -> u64 {
    1
}

/// KV-cache quantization format for VRAM estimation.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum KvCacheQuant {
    /// Unquantized 16-bit floating point KV cache (2 bytes per element).
    #[default]
    Fp16,
    /// 8-bit block-quantized KV cache (GGML Q8_0: 34 bytes per 32 elements).
    Q8_0,
    /// 4-bit block-quantized KV cache (GGML Q4_0: 18 bytes per 32 elements).
    Q4_0,
}

impl KvCacheQuant {
    /// All supported KV-cache quantization modes.
    pub const ALL: [Self; 3] = [Self::Fp16, Self::Q8_0, Self::Q4_0];

    /// Canonical lowercase identifier (`fp16`, `q8_0`, `q4_0`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fp16 => "fp16",
            Self::Q8_0 => "q8_0",
            Self::Q4_0 => "q4_0",
        }
    }

    /// Human-readable label (`FP16`, `Q8_0`, `Q4_0`).
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Fp16 => "FP16",
            Self::Q8_0 => "Q8_0",
            Self::Q4_0 => "Q4_0",
        }
    }

    /// Parses a KV-cache quantization token case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fp16" | "f16" | "16" => Some(Self::Fp16),
            "q8_0" | "q8" | "int8" => Some(Self::Q8_0),
            "q4_0" | "q4" | "int4" => Some(Self::Q4_0),
            _ => None,
        }
    }
}

/// Model weight container format inspected by the VRAM advisor.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ModelWeightFormat {
    #[default]
    Gguf,
    MlxSafetensors,
    Safetensors,
}

impl ModelWeightFormat {
    /// Human-readable format name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Gguf => "GGUF",
            Self::MlxSafetensors => "MLX",
            Self::Safetensors => "Safetensors",
        }
    }
}

/// Parameterizable options for KV-cache and parallel-slot VRAM estimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VramCalculationOptions {
    /// Target context window length in tokens (falls back to model metadata or 4096).
    pub context_length: Option<u64>,
    /// KV-cache quantization format (`fp16`, `q8_0`, `q4_0`).
    pub kv_cache_quant: KvCacheQuant,
    /// Concurrent request slots (`OLLAMA_NUM_PARALLEL`, >= 1).
    pub parallel_slots: u64,
}

impl Default for VramCalculationOptions {
    fn default() -> Self {
        Self {
            context_length: None,
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        }
    }
}

/// Error returned when parsing a binary GGUF v2/v3 file or byte stream.
#[derive(Debug)]
pub enum GgufError {
    Io(std::io::Error),
    NotGguf,
    UnsupportedVersion(u32),
    Malformed(&'static str),
}

impl fmt::Display for GgufError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "GGUF I/O error: {err}"),
            Self::NotGguf => f.write_str("file does not start with GGUF magic header"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported GGUF version {v} (expected 2 or 3)")
            }
            Self::Malformed(reason) => write!(f, "malformed GGUF header/metadata: {reason}"),
        }
    }
}

impl std::error::Error for GgufError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for GgufError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Hardware VRAM / Unified Memory fit verdict for a local GGUF model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VramFitStatus {
    FitsInVram,
    PartialCpuOffload,
    Oversized,
    Unknown,
}

impl VramFitStatus {
    /// Human-readable classification label.
    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::FitsInVram => "Fits in VRAM",
            Self::PartialCpuOffload => "Partial CPU Offload",
            Self::Oversized => "Oversized",
            Self::Unknown => "Unknown",
        }
    }
}

/// Host accelerator memory budget supplied by caller (for example from `broomie-monitor::sensors`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMemoryBudget {
    /// Dedicated GPU VRAM in bytes (or total Apple Unified Memory bytes when `is_unified_memory` is `true`).
    pub vram_bytes: Option<u64>,
    /// Total host system RAM in bytes used to distinguish partial CPU offload vs oversized.
    pub system_ram_bytes: Option<u64>,
    /// Set `true` on Apple Silicon where GPU shares unified memory with macOS (~85% usable ceiling).
    pub is_unified_memory: bool,
    /// Optional inference context window override in tokens (falls back to GGUF KV metadata).
    pub target_context_length: Option<u64>,
    /// Non-pageable kernel/OS wired memory in bytes (reduces Apple Silicon unified-memory headroom).
    #[serde(default)]
    pub wired_memory_bytes: Option<u64>,
    /// Selected KV-cache quantization format (`fp16`, `q8_0`, `q4_0`).
    #[serde(default)]
    pub kv_cache_quant: KvCacheQuant,
    /// Concurrent inference request slots (`OLLAMA_NUM_PARALLEL`).
    #[serde(default = "default_parallel_slots")]
    pub parallel_slots: u64,
}

impl HostMemoryBudget {
    /// Constructs a host memory budget from raw GPU VRAM / unified memory and optional system RAM.
    #[must_use]
    pub fn from_telemetry(
        vram_bytes: Option<u64>,
        system_ram_bytes: Option<u64>,
        is_unified_memory: bool,
    ) -> Self {
        Self {
            vram_bytes,
            system_ram_bytes,
            is_unified_memory,
            target_context_length: None,
            wired_memory_bytes: None,
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        }
    }

    /// Attaches observed kernel/OS wired memory bytes for Apple Silicon headroom calculation.
    #[must_use]
    pub fn with_wired_memory(mut self, wired_memory_bytes: Option<u64>) -> Self {
        self.wired_memory_bytes = wired_memory_bytes;
        self
    }

    /// Applies context window, KV-cache quantization, and parallel slot options to this budget.
    #[must_use]
    pub fn with_options(mut self, opts: VramCalculationOptions) -> Self {
        if opts.context_length.is_some() {
            self.target_context_length = opts.context_length;
        }
        self.kv_cache_quant = opts.kv_cache_quant;
        self.parallel_slots = opts.parallel_slots.max(1);
        self
    }

    /// Returns effective parallel slot count (`>= 1`).
    #[must_use]
    pub fn effective_parallel_slots(self) -> u64 {
        self.parallel_slots.max(1)
    }

    /// Remaining unified memory after subtracting wired OS/kernel allocations, if known.
    #[must_use]
    pub fn wired_headroom_bytes(self) -> Option<u64> {
        if !self.is_unified_memory {
            return None;
        }
        let raw = self.vram_bytes.filter(|&v| v > 0)?;
        let wired = self.wired_memory_bytes?;
        Some(raw.saturating_sub(wired))
    }

    /// Effective GPU-accessible memory ceiling in bytes.
    #[must_use]
    pub fn effective_vram_bytes(self) -> Option<u64> {
        let raw = self.vram_bytes.filter(|&v| v > 0)?;
        if self.is_unified_memory {
            let cap_85 = raw.saturating_mul(85) / 100;
            if let Some(wired) = self.wired_memory_bytes.filter(|&w| w > 0) {
                Some(cap_85.min(raw.saturating_sub(wired)))
            } else {
                Some(cap_85)
            }
        } else {
            Some(raw)
        }
    }
}

/// Extracted binary metadata from a GGUF v2/v3 header, KV table, and tensor info descriptors,
/// or from an Apple Silicon MLX / HuggingFace `config.json` + `*.safetensors` header set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufMetadata {
    pub version: u32,
    pub tensor_count: u64,
    pub metadata_kv_count: u64,
    pub architecture: Option<String>,
    pub model_name: Option<String>,
    pub base_name: Option<String>,
    pub size_label: Option<String>,
    pub quantization: Option<String>,
    pub file_type: Option<u32>,
    pub context_length: Option<u64>,
    pub block_count: Option<u64>,
    pub embedding_length: Option<u64>,
    pub head_count: Option<u64>,
    pub head_count_kv: Option<u64>,
    pub key_length: Option<u64>,
    pub value_length: Option<u64>,
    pub parameter_count: Option<u64>,
    pub tensor_bytes: u64,
    pub file_size_bytes: u64,
    pub header_end_offset: u64,
    #[serde(default)]
    pub model_format: ModelWeightFormat,
    #[serde(default)]
    pub kv_lora_rank: Option<u64>,
    #[serde(default)]
    pub qk_rope_head_dim: Option<u64>,
    #[serde(default)]
    pub shard_count: Option<u32>,
}

/// Estimated memory footprint for loading a GGUF or MLX model into GPU/CPU memory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VramFootprintEstimate {
    pub weights_bytes: u64,
    pub kv_cache_bytes: u64,
    pub runtime_overhead_bytes: u64,
    pub total_estimated_bytes: u64,
    pub effective_context_length: u64,
    #[serde(default)]
    pub kv_cache_quant: KvCacheQuant,
    #[serde(default = "default_parallel_slots")]
    pub parallel_slots: u64,
    #[serde(default)]
    pub per_slot_kv_cache_bytes: u64,
}

/// Per-model GGUF metadata and hardware VRAM fit evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufVramAssessment {
    pub path: PathBuf,
    pub metadata: GgufMetadata,
    pub footprint: VramFootprintEstimate,
    pub fit_status: VramFitStatus,
    pub summary: String,
}

/// One model weight entry within a [`RedundantQuantGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundantQuantEntry {
    pub path: PathBuf,
    pub runtime: Option<AiModelRuntime>,
    pub model_name: String,
    pub quant: String,
    pub size_bytes: u64,
    pub fit_status: Option<VramFitStatus>,
}

/// Same base model stored in multiple distinct quantizations side-by-side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedundantQuantGroup {
    pub base_model_key: String,
    pub entries: Vec<RedundantQuantEntry>,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub recommended_keep: Option<PathBuf>,
}

/// Returns `true` when `path` is a non-symlink regular file starting with the 4-byte `GGUF` magic.
#[must_use]
pub fn is_gguf_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < GGUF_HEADER_BYTES {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && &magic == GGUF_MAGIC
}

/// Parses ONLY the GGUF v2/v3 binary header, metadata KV table, and tensor info descriptors from `path`.
pub fn parse_gguf_header(path: &Path) -> Result<GgufMetadata, GgufError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(GgufError::Malformed("refusing to parse symlink as GGUF"));
    }
    if !meta.is_file() {
        return Err(GgufError::Malformed("GGUF path is not a regular file"));
    }
    let total_len = meta.len();
    let mut file = File::open(path)?;
    parse_gguf_reader(&mut file, total_len)
}

/// Parses GGUF v2/v3 header and metadata from an in-memory byte slice with strict bounds checks.
pub fn parse_gguf_bytes(bytes: &[u8]) -> Result<GgufMetadata, GgufError> {
    let total_len =
        u64::try_from(bytes.len()).map_err(|_| GgufError::Malformed("size overflow"))?;
    let mut cursor = Cursor::new(bytes);
    parse_gguf_reader(&mut cursor, total_len)
}

fn parse_gguf_reader<R: Read + Seek>(
    reader: &mut R,
    total_len: u64,
) -> Result<GgufMetadata, GgufError> {
    if total_len < GGUF_HEADER_BYTES {
        return Err(GgufError::Malformed("truncated GGUF header (< 24 bytes)"));
    }

    let mut header = [0u8; 24];
    reader.read_exact(&mut header)?;
    if &header[0..4] != GGUF_MAGIC {
        return Err(GgufError::NotGguf);
    }

    let version = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    if version != 2 && version != 3 {
        return Err(GgufError::UnsupportedVersion(version));
    }

    let tensor_count = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    let metadata_kv_count = u64::from_le_bytes([
        header[16], header[17], header[18], header[19], header[20], header[21], header[22],
        header[23],
    ]);

    if tensor_count > MAX_GGUF_TENSOR_COUNT {
        return Err(GgufError::Malformed("tensor_count exceeds safety bound"));
    }
    if metadata_kv_count > MAX_GGUF_KV_COUNT {
        return Err(GgufError::Malformed(
            "metadata_kv_count exceeds safety bound",
        ));
    }

    let mut pos = GGUF_HEADER_BYTES;
    let mut out = GgufMetadata {
        version,
        tensor_count,
        metadata_kv_count,
        file_size_bytes: total_len,
        ..Default::default()
    };

    for _ in 0..metadata_kv_count {
        let key_opt = read_gguf_string_limited(reader, &mut pos, total_len, 256)?;
        let vtype = read_u32_le(reader, &mut pos, total_len)?;
        let key = key_opt.as_deref().unwrap_or("");
        parse_kv_value(reader, &mut pos, total_len, key, vtype, &mut out, 0)?;
    }

    let mut computed_params: u64 = 0;
    let mut tensor_bytes: u64 = 0;
    let mut quant_bytes_by_type: BTreeMap<u32, u64> = BTreeMap::new();

    for _ in 0..tensor_count {
        let _name = read_gguf_string_limited(reader, &mut pos, total_len, 0)?;
        let n_dims = read_u32_le(reader, &mut pos, total_len)?;
        if n_dims > MAX_GGUF_TENSOR_DIMS {
            return Err(GgufError::Malformed("tensor n_dims exceeds bound"));
        }

        let dims_bytes = u64::from(n_dims)
            .checked_mul(8)
            .ok_or(GgufError::Malformed("tensor dims size overflow"))?;
        ensure_remaining(pos, total_len, dims_bytes)?;

        let mut elem_count: u64 = if n_dims == 0 { 0 } else { 1 };
        for _ in 0..n_dims {
            let dim = read_u64_le(reader, &mut pos, total_len)?;
            elem_count = elem_count
                .checked_mul(dim)
                .ok_or(GgufError::Malformed("tensor element count overflow"))?;
        }

        let ggml_type = read_u32_le(reader, &mut pos, total_len)?;
        let _tensor_offset = read_u64_le(reader, &mut pos, total_len)?;

        computed_params = computed_params
            .checked_add(elem_count)
            .ok_or(GgufError::Malformed("parameter count overflow"))?;

        if let Some((block_elems, block_bytes)) = ggml_type_block_info(ggml_type)
            && elem_count > 0
        {
            if !elem_count.is_multiple_of(block_elems) {
                // Non-block-aligned tensors in malformed files still shouldn't overflow.
                let blocks = elem_count
                    .checked_add(block_elems - 1)
                    .ok_or(GgufError::Malformed("tensor block round-up overflow"))?
                    / block_elems;
                let bytes = blocks
                    .checked_mul(block_bytes)
                    .ok_or(GgufError::Malformed("tensor byte size overflow"))?;
                tensor_bytes = tensor_bytes
                    .checked_add(bytes)
                    .ok_or(GgufError::Malformed("total tensor_bytes overflow"))?;
                if n_dims >= 2 {
                    let entry = quant_bytes_by_type.entry(ggml_type).or_insert(0);
                    *entry = entry.saturating_add(bytes);
                }
            } else {
                let blocks = elem_count / block_elems;
                let bytes = blocks
                    .checked_mul(block_bytes)
                    .ok_or(GgufError::Malformed("tensor byte size overflow"))?;
                tensor_bytes = tensor_bytes
                    .checked_add(bytes)
                    .ok_or(GgufError::Malformed("total tensor_bytes overflow"))?;
                if n_dims >= 2 {
                    let entry = quant_bytes_by_type.entry(ggml_type).or_insert(0);
                    *entry = entry.saturating_add(bytes);
                }
            }
        }
    }

    out.header_end_offset = pos;
    out.tensor_bytes = tensor_bytes;
    if out.parameter_count.is_none() && computed_params > 0 {
        out.parameter_count = Some(computed_params);
    }

    if out.quantization.is_none()
        && let Some(ftype) = out.file_type
        && let Some(label) = llama_ftype_label(ftype)
    {
        out.quantization = Some(label.to_string());
    }
    if out.quantization.is_none()
        && let Some((&dom_type, _)) = quant_bytes_by_type.iter().max_by_key(|(_, bytes)| *bytes)
        && let Some(label) = ggml_type_label(dom_type)
    {
        out.quantization = Some(label.to_string());
    }

    Ok(out)
}

fn ensure_remaining(pos: u64, total_len: u64, needed: u64) -> Result<u64, GgufError> {
    let end = pos
        .checked_add(needed)
        .ok_or(GgufError::Malformed("position arithmetic overflow"))?;
    if end > total_len {
        return Err(GgufError::Malformed("unexpected EOF"));
    }
    Ok(end)
}

fn skip_bytes<R: Seek>(
    reader: &mut R,
    pos: &mut u64,
    total_len: u64,
    count: u64,
) -> Result<(), GgufError> {
    let next = ensure_remaining(*pos, total_len, count)?;
    if count > 0 {
        let delta =
            i64::try_from(count).map_err(|_| GgufError::Malformed("seek delta overflow"))?;
        reader.seek(SeekFrom::Current(delta))?;
    }
    *pos = next;
    Ok(())
}

fn read_u8<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<u8, GgufError> {
    let next = ensure_remaining(*pos, total_len, 1)?;
    let mut buf = [0u8; 1];
    reader.read_exact(&mut buf)?;
    *pos = next;
    Ok(buf[0])
}

fn read_i8<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<i8, GgufError> {
    Ok(read_u8(reader, pos, total_len)? as i8)
}

fn read_u16_le<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<u16, GgufError> {
    let next = ensure_remaining(*pos, total_len, 2)?;
    let mut buf = [0u8; 2];
    reader.read_exact(&mut buf)?;
    *pos = next;
    Ok(u16::from_le_bytes(buf))
}

fn read_i16_le<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<i16, GgufError> {
    let next = ensure_remaining(*pos, total_len, 2)?;
    let mut buf = [0u8; 2];
    reader.read_exact(&mut buf)?;
    *pos = next;
    Ok(i16::from_le_bytes(buf))
}

fn read_u32_le<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<u32, GgufError> {
    let next = ensure_remaining(*pos, total_len, 4)?;
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    *pos = next;
    Ok(u32::from_le_bytes(buf))
}

fn read_i32_le<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<i32, GgufError> {
    let next = ensure_remaining(*pos, total_len, 4)?;
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    *pos = next;
    Ok(i32::from_le_bytes(buf))
}

fn read_u64_le<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<u64, GgufError> {
    let next = ensure_remaining(*pos, total_len, 8)?;
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    *pos = next;
    Ok(u64::from_le_bytes(buf))
}

fn read_i64_le<R: Read>(reader: &mut R, pos: &mut u64, total_len: u64) -> Result<i64, GgufError> {
    let next = ensure_remaining(*pos, total_len, 8)?;
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    *pos = next;
    Ok(i64::from_le_bytes(buf))
}

fn read_gguf_string_limited<R: Read + Seek>(
    reader: &mut R,
    pos: &mut u64,
    total_len: u64,
    max_capture: u64,
) -> Result<Option<String>, GgufError> {
    let len = read_u64_le(reader, pos, total_len)?;
    if len > MAX_GGUF_STRING_BYTES {
        return Err(GgufError::Malformed(
            "GGUF string length exceeds safety bound",
        ));
    }
    if len == 0 {
        return Ok((max_capture > 0).then(String::new));
    }
    if len <= max_capture {
        let next = ensure_remaining(*pos, total_len, len)?;
        let cap_usize = usize::try_from(len)
            .map_err(|_| GgufError::Malformed("string length usize overflow"))?;
        let mut buf = vec![0u8; cap_usize];
        reader.read_exact(&mut buf)?;
        *pos = next;
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    } else {
        skip_bytes(reader, pos, total_len, len)?;
        Ok(None)
    }
}

fn scalar_type_width(vtype: u32) -> Option<u64> {
    match vtype {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}

fn parse_kv_value<R: Read + Seek>(
    reader: &mut R,
    pos: &mut u64,
    total_len: u64,
    key: &str,
    vtype: u32,
    out: &mut GgufMetadata,
    depth: usize,
) -> Result<(), GgufError> {
    if depth > MAX_GGUF_ARRAY_DEPTH {
        return Err(GgufError::Malformed("nested GGUF array depth exceeded"));
    }

    let key_lower = key.to_ascii_lowercase();
    let wants_string = matches!(
        key_lower.as_str(),
        "general.architecture" | "general.name" | "general.basename" | "general.size_label"
    );

    let mut as_u64: Option<u64> = None;
    match vtype {
        0 => as_u64 = Some(u64::from(read_u8(reader, pos, total_len)?)),
        1 => {
            let v = read_i8(reader, pos, total_len)?;
            as_u64 = u64::try_from(v).ok();
        }
        2 => as_u64 = Some(u64::from(read_u16_le(reader, pos, total_len)?)),
        3 => {
            let v = read_i16_le(reader, pos, total_len)?;
            as_u64 = u64::try_from(v).ok();
        }
        4 => as_u64 = Some(u64::from(read_u32_le(reader, pos, total_len)?)),
        5 => {
            let v = read_i32_le(reader, pos, total_len)?;
            as_u64 = u64::try_from(v).ok();
        }
        6 => skip_bytes(reader, pos, total_len, 4)?,
        7 => skip_bytes(reader, pos, total_len, 1)?,
        8 => {
            let max_cap = if wants_string {
                MAX_GGUF_STORED_STRING_BYTES
            } else {
                0
            };
            if let Some(val) = read_gguf_string_limited(reader, pos, total_len, max_cap)? {
                match key_lower.as_str() {
                    "general.architecture" => out.architecture = Some(val),
                    "general.name" => out.model_name = Some(val),
                    "general.basename" => out.base_name = Some(val),
                    "general.size_label" => out.size_label = Some(val),
                    _ => {}
                }
            }
            return Ok(());
        }
        9 => {
            let elem_type = read_u32_le(reader, pos, total_len)?;
            let elem_count = read_u64_le(reader, pos, total_len)?;
            if elem_count > MAX_GGUF_ARRAY_LEN {
                return Err(GgufError::Malformed("GGUF array length exceeds bound"));
            }
            if let Some(width) = scalar_type_width(elem_type) {
                let bytes = elem_count
                    .checked_mul(width)
                    .ok_or(GgufError::Malformed("GGUF array byte size overflow"))?;
                skip_bytes(reader, pos, total_len, bytes)?;
            } else if elem_type == 8 {
                let min_bytes = elem_count
                    .checked_mul(8)
                    .ok_or(GgufError::Malformed("GGUF string array size overflow"))?;
                ensure_remaining(*pos, total_len, min_bytes)?;
                for _ in 0..elem_count {
                    let _ = read_gguf_string_limited(reader, pos, total_len, 0)?;
                }
            } else if elem_type == 9 {
                let min_bytes = elem_count
                    .checked_mul(12)
                    .ok_or(GgufError::Malformed("GGUF nested array size overflow"))?;
                ensure_remaining(*pos, total_len, min_bytes)?;
                for _ in 0..elem_count {
                    parse_kv_value(reader, pos, total_len, "", 9, out, depth + 1)?;
                }
            } else {
                return Err(GgufError::Malformed("unknown GGUF array element type"));
            }
            return Ok(());
        }
        10 => as_u64 = Some(read_u64_le(reader, pos, total_len)?),
        11 => {
            let v = read_i64_le(reader, pos, total_len)?;
            as_u64 = u64::try_from(v).ok();
        }
        12 => skip_bytes(reader, pos, total_len, 8)?,
        _ => return Err(GgufError::Malformed("unknown GGUF metadata value type")),
    }

    if let Some(num) = as_u64 {
        if key_lower == "general.file_type" {
            out.file_type = u32::try_from(num).ok();
        } else if key_lower == "general.parameter_count" || key_lower.ends_with(".parameter_count")
        {
            out.parameter_count = Some(num);
        } else if key_lower.ends_with(".context_length") {
            out.context_length = Some(num);
        } else if key_lower.ends_with(".block_count") {
            out.block_count = Some(num);
        } else if key_lower.ends_with(".embedding_length") {
            out.embedding_length = Some(num);
        } else if key_lower.ends_with(".attention.head_count") {
            out.head_count = Some(num);
        } else if key_lower.ends_with(".attention.head_count_kv") {
            out.head_count_kv = Some(num);
        } else if key_lower.ends_with(".attention.key_length") {
            out.key_length = Some(num);
        } else if key_lower.ends_with(".attention.value_length") {
            out.value_length = Some(num);
        } else if key_lower.ends_with(".attention.kv_lora_rank") {
            out.kv_lora_rank = Some(num);
        } else if key_lower.ends_with(".attention.qk_rope_head_dim") {
            out.qk_rope_head_dim = Some(num);
        }
    }

    Ok(())
}

fn ggml_type_block_info(ggml_type: u32) -> Option<(u64, u64)> {
    match ggml_type {
        0 => Some((1, 4)),      // F32
        1 => Some((1, 2)),      // F16
        2 => Some((32, 18)),    // Q4_0
        3 => Some((32, 20)),    // Q4_1
        6 => Some((32, 22)),    // Q5_0
        7 => Some((32, 24)),    // Q5_1
        8 => Some((32, 34)),    // Q8_0
        9 => Some((32, 36)),    // Q8_1
        10 => Some((256, 84)),  // Q2_K
        11 => Some((256, 110)), // Q3_K
        12 => Some((256, 144)), // Q4_K
        13 => Some((256, 176)), // Q5_K
        14 => Some((256, 210)), // Q6_K
        15 => Some((256, 292)), // Q8_K
        16 => Some((256, 66)),  // IQ2_XXS
        17 => Some((256, 74)),  // IQ2_XS
        18 => Some((256, 98)),  // IQ3_XXS
        19 => Some((256, 50)),  // IQ1_S
        20 => Some((32, 18)),   // IQ4_NL
        21 => Some((256, 110)), // IQ3_S
        22 => Some((256, 82)),  // IQ2_S
        23 => Some((256, 136)), // IQ4_XS
        24 => Some((1, 1)),     // I8
        25 => Some((1, 2)),     // I16
        26 => Some((1, 4)),     // I32
        27 => Some((1, 8)),     // I64
        28 => Some((1, 8)),     // F64
        29 => Some((256, 56)),  // IQ1_M
        30 => Some((1, 2)),     // BF16
        34 => Some((256, 54)),  // TQ1_0
        35 => Some((256, 66)),  // TQ2_0
        39 => Some((32, 17)),   // MXFP4
        _ => None,
    }
}

fn ggml_type_label(ggml_type: u32) -> Option<&'static str> {
    match ggml_type {
        0 => Some("F32"),
        1 => Some("F16"),
        2 => Some("Q4_0"),
        3 => Some("Q4_1"),
        6 => Some("Q5_0"),
        7 => Some("Q5_1"),
        8 => Some("Q8_0"),
        9 => Some("Q8_1"),
        10 => Some("Q2_K"),
        11 => Some("Q3_K"),
        12 => Some("Q4_K"),
        13 => Some("Q5_K"),
        14 => Some("Q6_K"),
        15 => Some("Q8_K"),
        16 => Some("IQ2_XXS"),
        17 => Some("IQ2_XS"),
        18 => Some("IQ3_XXS"),
        19 => Some("IQ1_S"),
        20 => Some("IQ4_NL"),
        21 => Some("IQ3_S"),
        22 => Some("IQ2_S"),
        23 => Some("IQ4_XS"),
        29 => Some("IQ1_M"),
        30 => Some("BF16"),
        34 => Some("TQ1_0"),
        35 => Some("TQ2_0"),
        39 => Some("MXFP4"),
        _ => None,
    }
}

fn llama_ftype_label(ftype: u32) -> Option<&'static str> {
    match ftype {
        0 => Some("F32"),
        1 => Some("F16"),
        2 => Some("Q4_0"),
        3 => Some("Q4_1"),
        7 => Some("Q8_0"),
        8 => Some("Q5_0"),
        9 => Some("Q5_1"),
        10 => Some("Q2_K"),
        11 => Some("Q3_K_S"),
        12 => Some("Q3_K_M"),
        13 => Some("Q3_K_L"),
        14 => Some("Q4_K_S"),
        15 => Some("Q4_K_M"),
        16 => Some("Q5_K_S"),
        17 => Some("Q5_K_M"),
        18 => Some("Q6_K"),
        19 => Some("IQ2_XXS"),
        20 => Some("IQ2_XS"),
        21 => Some("Q2_K_S"),
        22 => Some("IQ3_XS"),
        23 => Some("IQ3_XXS"),
        24 => Some("IQ1_S"),
        25 => Some("IQ4_NL"),
        26 => Some("IQ3_S"),
        27 => Some("IQ3_M"),
        28 => Some("IQ2_S"),
        29 => Some("IQ2_M"),
        30 => Some("IQ4_XS"),
        31 => Some("IQ1_M"),
        32 => Some("BF16"),
        36 => Some("TQ1_0"),
        37 => Some("TQ2_0"),
        38 => Some("MXFP4"),
        _ => None,
    }
}

fn approx_bits_per_weight(quant: Option<&str>) -> f64 {
    let Some(q) = quant else {
        return 4.85;
    };
    let upper = q.to_ascii_uppercase();
    if upper.contains("F32") || upper.contains("FP32") {
        32.0
    } else if upper.contains("F16") || upper.contains("FP16") || upper.contains("BF16") {
        16.0
    } else if upper.contains("Q8") || upper.contains("INT8") || upper.contains("FP8") {
        8.5
    } else if upper.contains("Q6") {
        6.56
    } else if upper.contains("Q5") {
        5.65
    } else if upper.contains("Q4") || upper.contains("IQ4") || upper.contains("MXFP4") {
        4.85
    } else if upper.contains("Q3") || upper.contains("IQ3") {
        3.45
    } else if upper.contains("Q2") || upper.contains("IQ2") {
        2.62
    } else if upper.contains("IQ1") || upper.contains("TQ1") {
        1.75
    } else {
        4.85
    }
}

/// Returns `true` when `path` is a non-symlink regular `.safetensors` file with a valid 8-byte header prefix.
#[must_use]
pub fn is_safetensors_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < 10 {
        return false;
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if !ext.eq_ignore_ascii_case("safetensors") {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut len_buf = [0u8; 8];
    if f.read_exact(&mut len_buf).is_err() {
        return false;
    }
    let header_len = u64::from_le_bytes(len_buf);
    (2..=MAX_SAFETENSORS_HEADER_BYTES).contains(&header_len)
        && 8u64
            .checked_add(header_len)
            .is_some_and(|end| end <= meta.len())
}

/// Parses ONLY the JSON header of a Safetensors file from an in-memory byte slice.
pub fn parse_safetensors_bytes(bytes: &[u8]) -> Result<GgufMetadata, GgufError> {
    let total_len =
        u64::try_from(bytes.len()).map_err(|_| GgufError::Malformed("size overflow"))?;
    let mut cursor = Cursor::new(bytes);
    parse_safetensors_reader(&mut cursor, total_len, false)
}

/// Parses ONLY the JSON header of a Safetensors file on disk, refusing symlinks.
pub fn parse_safetensors_header(path: &Path) -> Result<GgufMetadata, GgufError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(GgufError::Malformed(
            "refusing to parse symlink as safetensors",
        ));
    }
    if !meta.is_file() {
        return Err(GgufError::Malformed(
            "safetensors path is not a regular file",
        ));
    }
    let total_len = meta.len();
    let mut file = File::open(path)?;
    let mut parsed = parse_safetensors_reader(&mut file, total_len, true)?;
    if let Some(parent) = path.parent() {
        let cfg_path = parent.join("config.json");
        if let Ok(cfg_meta) = std::fs::symlink_metadata(&cfg_path)
            && !cfg_meta.file_type().is_symlink()
            && cfg_meta.is_file()
            && cfg_meta.len() <= MAX_MLX_CONFIG_BYTES
            && let Ok(raw) = std::fs::read_to_string(&cfg_path)
        {
            drop(apply_mlx_config_json(&raw, &mut parsed));
        }
        if parsed.model_name.is_none()
            && let Some(dir_name) = parent.file_name().and_then(|n| n.to_str())
        {
            parsed.model_name = Some(dir_name.to_string());
        }
    }
    Ok(parsed)
}

fn parse_safetensors_reader<R: Read>(
    reader: &mut R,
    total_len: u64,
    verify_payload_bounds: bool,
) -> Result<GgufMetadata, GgufError> {
    if total_len < 10 {
        return Err(GgufError::Malformed("truncated safetensors header"));
    }
    let mut len_buf = [0u8; 8];
    reader.read_exact(&mut len_buf)?;
    let header_len = u64::from_le_bytes(len_buf);
    if !(2..=MAX_SAFETENSORS_HEADER_BYTES).contains(&header_len) {
        return Err(GgufError::Malformed(
            "safetensors header length outside safety bound",
        ));
    }
    let header_end = 8u64
        .checked_add(header_len)
        .ok_or(GgufError::Malformed("safetensors header offset overflow"))?;
    if header_end > total_len {
        return Err(GgufError::Malformed("truncated safetensors JSON header"));
    }
    let header_usize = usize::try_from(header_len)
        .map_err(|_| GgufError::Malformed("safetensors header usize overflow"))?;
    let mut buf = vec![0u8; header_usize];
    reader.read_exact(&mut buf)?;

    let root: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(&buf)
        .map_err(|_| GgufError::Malformed("invalid safetensors JSON header"))?;

    let mut tensor_count: u64 = 0;
    let mut tensor_bytes: u64 = 0;
    let mut parameter_count: u64 = 0;
    let mut dtype_bytes_2d: BTreeMap<String, u64> = BTreeMap::new();
    let mut dtype_bytes_all: BTreeMap<String, u64> = BTreeMap::new();

    for (name, val) in &root {
        if name == "__metadata__" {
            continue;
        }
        let obj = val
            .as_object()
            .ok_or(GgufError::Malformed("safetensors tensor entry not object"))?;
        let dtype = obj
            .get("dtype")
            .and_then(|v| v.as_str())
            .ok_or(GgufError::Malformed("safetensors tensor missing dtype"))?;
        let shape = obj
            .get("shape")
            .and_then(|v| v.as_array())
            .ok_or(GgufError::Malformed("safetensors tensor missing shape"))?;
        let offsets = obj
            .get("data_offsets")
            .and_then(|v| v.as_array())
            .filter(|a| a.len() == 2)
            .ok_or(GgufError::Malformed(
                "safetensors tensor missing data_offsets",
            ))?;

        let start = offsets[0]
            .as_u64()
            .ok_or(GgufError::Malformed("safetensors offset not u64"))?;
        let end = offsets[1]
            .as_u64()
            .ok_or(GgufError::Malformed("safetensors offset not u64"))?;
        if end < start {
            return Err(GgufError::Malformed("safetensors offset end < start"));
        }
        if verify_payload_bounds {
            let abs_end = header_end
                .checked_add(end)
                .ok_or(GgufError::Malformed("safetensors payload offset overflow"))?;
            if abs_end > total_len {
                return Err(GgufError::Malformed(
                    "safetensors tensor data_offsets exceed file length",
                ));
            }
        }

        let mut elems: u64 = if shape.is_empty() { 0 } else { 1 };
        for d in shape {
            let dim = d
                .as_u64()
                .ok_or(GgufError::Malformed("safetensors shape dim not u64"))?;
            elems = elems
                .checked_mul(dim)
                .ok_or(GgufError::Malformed("safetensors element count overflow"))?;
        }

        let span = end - start;
        tensor_count = tensor_count.saturating_add(1);
        tensor_bytes = tensor_bytes
            .checked_add(span)
            .ok_or(GgufError::Malformed("safetensors tensor_bytes overflow"))?;
        parameter_count = parameter_count
            .checked_add(elems)
            .ok_or(GgufError::Malformed("safetensors parameter count overflow"))?;

        let dtype_upper = dtype.to_ascii_uppercase();
        *dtype_bytes_all.entry(dtype_upper.clone()).or_insert(0) += span;
        if shape.len() >= 2 {
            *dtype_bytes_2d.entry(dtype_upper).or_insert(0) += span;
        }
    }

    let dom_dtype = dtype_bytes_2d
        .iter()
        .max_by_key(|(_, b)| *b)
        .or_else(|| dtype_bytes_all.iter().max_by_key(|(_, b)| *b))
        .map(|(d, _)| d.clone());

    Ok(GgufMetadata {
        version: 0,
        tensor_count,
        metadata_kv_count: 0,
        quantization: dom_dtype,
        parameter_count: (parameter_count > 0).then_some(parameter_count),
        tensor_bytes,
        file_size_bytes: total_len,
        header_end_offset: header_end,
        model_format: ModelWeightFormat::Safetensors,
        shard_count: Some(1),
        ..Default::default()
    })
}

/// Parses an Apple Silicon MLX / HuggingFace Transformers `config.json` into [`GgufMetadata`].
pub fn apply_mlx_config_json(json_str: &str, out: &mut GgufMetadata) -> Result<(), GgufError> {
    let val: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|_| GgufError::Malformed("invalid MLX/Transformers config.json"))?;
    let obj = val
        .as_object()
        .ok_or(GgufError::Malformed("config.json root must be object"))?;

    if out.architecture.is_none() {
        out.architecture = obj
            .get("model_type")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                obj.get("architectures")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            });
    }
    if out.model_name.is_none() {
        out.model_name = obj
            .get("_name_or_path")
            .and_then(|v| v.as_str())
            .map(str::to_string);
    }

    let get_u64 = |keys: &[&str]| -> Option<u64> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_u64()))
    };

    if out.block_count.is_none() {
        out.block_count = get_u64(&["num_hidden_layers", "n_layer", "num_layers"]);
    }
    if out.embedding_length.is_none() {
        out.embedding_length = get_u64(&["hidden_size", "n_embd", "dim"]);
    }
    if out.head_count.is_none() {
        out.head_count = get_u64(&["num_attention_heads", "n_head", "num_heads"]);
    }
    if out.head_count_kv.is_none() {
        out.head_count_kv = get_u64(&["num_key_value_heads", "num_kv_heads", "n_head_kv"]);
    }
    if out.key_length.is_none() {
        out.key_length = get_u64(&["head_dim", "qk_nope_head_dim"]);
    }
    if out.value_length.is_none() {
        out.value_length = get_u64(&["head_dim", "v_head_dim"]);
    }
    if out.kv_lora_rank.is_none() {
        out.kv_lora_rank = get_u64(&["kv_lora_rank"]);
    }
    if out.qk_rope_head_dim.is_none() {
        out.qk_rope_head_dim = get_u64(&["qk_rope_head_dim"]);
    }
    if out.context_length.is_none() {
        out.context_length = get_u64(&[
            "max_position_embeddings",
            "max_sequence_length",
            "n_ctx",
            "seq_length",
        ]);
    }

    if let Some(q_obj) = obj
        .get("quantization")
        .or_else(|| obj.get("quantization_config"))
        .and_then(|v| v.as_object())
    {
        out.model_format = ModelWeightFormat::MlxSafetensors;
        if let Some(bits) = q_obj.get("bits").and_then(|v| v.as_u64()) {
            let group = q_obj
                .get("group_size")
                .and_then(|v| v.as_u64())
                .map(|g| format!("g{g}"))
                .unwrap_or_default();
            out.quantization = Some(if group.is_empty() {
                format!("MLX-{bits}bit")
            } else {
                format!("MLX-{bits}bit-{group}")
            });
        } else if let Some(method) = q_obj.get("quant_method").and_then(|v| v.as_str()) {
            out.quantization = Some(method.to_ascii_uppercase());
        }
    } else if out.quantization.is_none()
        && let Some(dtype) = obj.get("torch_dtype").and_then(|v| v.as_str())
    {
        let dtype_lower = dtype.to_ascii_lowercase();
        let label = match dtype_lower.as_str() {
            "bfloat16" => "BF16",
            "float16" => "F16",
            "float32" => "F32",
            other => other,
        };
        out.quantization = Some(label.to_string());
    }

    if out.model_format == ModelWeightFormat::Safetensors
        && (obj.contains_key("quantization")
            || out
                .model_name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().contains("mlx")))
    {
        out.model_format = ModelWeightFormat::MlxSafetensors;
    }

    Ok(())
}

/// Parses an Apple Silicon MLX / HuggingFace model directory (`config.json` + `*.safetensors` headers).
pub fn parse_mlx_model_dir(dir: &Path) -> Result<GgufMetadata, GgufError> {
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(GgufError::Malformed(
            "MLX model path must be a real directory",
        ));
    }

    let cfg_path = dir.join("config.json");
    let cfg_raw = match std::fs::symlink_metadata(&cfg_path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() && m.len() <= MAX_MLX_CONFIG_BYTES => {
            Some(std::fs::read_to_string(&cfg_path)?)
        }
        _ => None,
    };

    let mut shard_paths = Vec::new();
    for entry in std::fs::read_dir(dir)?.flatten() {
        let p = entry.path();
        if let Ok(m) = std::fs::symlink_metadata(&p)
            && !m.file_type().is_symlink()
            && m.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("safetensors"))
        {
            shard_paths.push(p);
        }
    }
    shard_paths.sort();

    if cfg_raw.is_none() && shard_paths.is_empty() {
        return Err(GgufError::Malformed(
            "directory contains neither config.json nor *.safetensors files",
        ));
    }

    let mut combined = GgufMetadata {
        model_format: ModelWeightFormat::MlxSafetensors,
        model_name: dir.file_name().and_then(|n| n.to_str()).map(str::to_string),
        ..Default::default()
    };

    let mut total_tensors: u64 = 0;
    let mut total_tensor_bytes: u64 = 0;
    let mut total_file_bytes: u64 = 0;
    let mut total_params: u64 = 0;
    let mut first_quant: Option<String> = None;

    for shard in &shard_paths {
        let m = std::fs::symlink_metadata(shard)?;
        let mut f = File::open(shard)?;
        let parsed = parse_safetensors_reader(&mut f, m.len(), true)?;
        total_tensors = total_tensors.saturating_add(parsed.tensor_count);
        total_tensor_bytes = total_tensor_bytes.saturating_add(parsed.tensor_bytes);
        total_file_bytes = total_file_bytes.saturating_add(parsed.file_size_bytes);
        total_params = total_params.saturating_add(parsed.parameter_count.unwrap_or(0));
        if first_quant.is_none() {
            first_quant = parsed.quantization;
        }
    }

    combined.tensor_count = total_tensors;
    combined.tensor_bytes = total_tensor_bytes;
    combined.file_size_bytes = total_file_bytes;
    combined.parameter_count = (total_params > 0).then_some(total_params);
    combined.quantization = first_quant;
    combined.shard_count = u32::try_from(shard_paths.len()).ok().filter(|&c| c > 0);

    if let Some(raw) = cfg_raw {
        apply_mlx_config_json(&raw, &mut combined)?;
        // Note: MLX 4-bit/8-bit weights pack multiple weights into U32 elements in safetensors,
        // so `tensor_bytes` already reflects exact packed on-disk bytes.
    }

    Ok(combined)
}

/// Parses model metadata from either a GGUF file, a `.safetensors` file, or an MLX model directory.
pub fn parse_model_metadata_path(path: &Path) -> Result<GgufMetadata, GgufError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(GgufError::Malformed("refusing to parse symlink model path"));
    }
    if meta.is_dir() {
        if let Ok(mlx) = parse_mlx_model_dir(path) {
            return Ok(mlx);
        }
        // Fallback: single .gguf inside directory
        let mut ggufs = Vec::new();
        for entry in std::fs::read_dir(path)?.flatten() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gguf"))
                && is_gguf_file(&p)
            {
                ggufs.push(p);
            }
        }
        ggufs.sort();
        if let Some(first) = ggufs.first() {
            return parse_gguf_header(first);
        }
        return Err(GgufError::Malformed(
            "directory does not contain MLX safetensors or GGUF files",
        ));
    }

    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("safetensors"))
    {
        return parse_safetensors_header(path);
    }

    parse_gguf_header(path)
}

fn kv_bytes_for_elements(elements: u64, quant: KvCacheQuant) -> u64 {
    match quant {
        KvCacheQuant::Fp16 => elements.saturating_mul(2),
        // GGML Q8_0: 34 bytes per 32-element block
        KvCacheQuant::Q8_0 => elements.saturating_mul(34).div_ceil(32),
        // GGML Q4_0: 18 bytes per 32-element block
        KvCacheQuant::Q4_0 => elements.saturating_mul(18).div_ceil(32),
    }
}

/// Estimates weights, KV cache (respecting quantization & parallel slots), and runtime scratchpad
/// memory required by a GGUF or MLX model.
#[must_use]
pub fn estimate_gguf_vram_footprint_with_options(
    metadata: &GgufMetadata,
    opts: VramCalculationOptions,
) -> VramFootprintEstimate {
    let effective_context_length = opts
        .context_length
        .or(metadata.context_length)
        .unwrap_or(DEFAULT_CONTEXT_LENGTH)
        .max(1);
    let parallel_slots = opts.parallel_slots.max(1);
    let kv_cache_quant = opts.kv_cache_quant;

    let payload_file_bytes = metadata
        .file_size_bytes
        .saturating_sub(metadata.header_end_offset);
    let weights_bytes = if metadata.tensor_bytes > 0 {
        metadata.tensor_bytes
    } else if payload_file_bytes >= 1024 * 1024 {
        payload_file_bytes
    } else if let Some(params) = metadata.parameter_count.filter(|&p| p > 0) {
        let bpw = approx_bits_per_weight(metadata.quantization.as_deref());
        let est = ((params as f64) * bpw / 8.0).round() as u64;
        est.max(payload_file_bytes)
    } else {
        metadata.file_size_bytes
    };

    let per_slot_kv_cache_bytes = if let Some(layers) = metadata.block_count.filter(|&n| n > 0) {
        let elems_per_token_per_layer = if let Some(lora_rank) =
            metadata.kv_lora_rank.filter(|&r| r > 0)
        {
            // DeepSeek V2/V3/R1 Multi-head Latent Attention (MLA) compressed KV cache:
            // caches `kv_lora_rank + qk_rope_head_dim` latent elements per token per layer.
            lora_rank.saturating_add(metadata.qk_rope_head_dim.unwrap_or(0))
        } else {
            let head_dim = metadata
                .key_length
                .or(metadata.value_length)
                .filter(|&d| d > 0)
                .unwrap_or_else(|| match (metadata.embedding_length, metadata.head_count) {
                    (Some(emb), Some(heads)) if heads > 0 && emb >= heads => (emb / heads).max(1),
                    _ => DEFAULT_HEAD_DIM,
                });
            let k_dim = metadata.key_length.filter(|&d| d > 0).unwrap_or(head_dim);
            let v_dim = metadata.value_length.filter(|&d| d > 0).unwrap_or(head_dim);
            let kv_heads = metadata
                .head_count_kv
                .or(metadata.head_count)
                .filter(|&h| h > 0)
                .unwrap_or(DEFAULT_KV_HEADS);

            kv_heads.saturating_mul(k_dim.saturating_add(v_dim))
        };

        let total_elems = layers
            .saturating_mul(elems_per_token_per_layer)
            .saturating_mul(effective_context_length);
        kv_bytes_for_elements(total_elems, kv_cache_quant)
    } else if weights_bytes > 0 {
        // Fallback heuristic when layer/KV-head metadata is absent (~64 KiB/token FP16 per 4 GiB weights).
        let scale = (weights_bytes / (4 * 1024 * 1024 * 1024)).max(1);
        let fp16_bytes = effective_context_length
            .saturating_mul(64 * 1024)
            .saturating_mul(scale);
        match kv_cache_quant {
            KvCacheQuant::Fp16 => fp16_bytes,
            KvCacheQuant::Q8_0 => fp16_bytes.saturating_mul(34) / 64,
            KvCacheQuant::Q4_0 => fp16_bytes.saturating_mul(18) / 64,
        }
    } else {
        0
    };

    let kv_cache_bytes = per_slot_kv_cache_bytes.saturating_mul(parallel_slots);

    let runtime_overhead_bytes = if weights_bytes > 0 {
        (128 * MIB).saturating_add(weights_bytes / 20)
    } else {
        0
    };

    let total_estimated_bytes = weights_bytes
        .saturating_add(kv_cache_bytes)
        .saturating_add(runtime_overhead_bytes);

    VramFootprintEstimate {
        weights_bytes,
        kv_cache_bytes,
        runtime_overhead_bytes,
        total_estimated_bytes,
        effective_context_length,
        kv_cache_quant,
        parallel_slots,
        per_slot_kv_cache_bytes,
    }
}

/// Estimates weights, FP16 KV cache (1 slot), and runtime scratchpad memory required by a GGUF model.
#[must_use]
pub fn estimate_gguf_vram_footprint(
    metadata: &GgufMetadata,
    target_context_length: Option<u64>,
) -> VramFootprintEstimate {
    estimate_gguf_vram_footprint_with_options(
        metadata,
        VramCalculationOptions {
            context_length: target_context_length,
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        },
    )
}

/// Classifies a parsed GGUF or MLX model against `budget` into [`VramFitStatus`].
#[must_use]
pub fn classify_gguf_vram_fit(
    metadata: &GgufMetadata,
    budget: &HostMemoryBudget,
) -> (VramFootprintEstimate, VramFitStatus, String) {
    let footprint = estimate_gguf_vram_footprint_with_options(
        metadata,
        VramCalculationOptions {
            context_length: budget.target_context_length,
            kv_cache_quant: budget.kv_cache_quant,
            parallel_slots: budget.effective_parallel_slots(),
        },
    );
    let Some(effective_vram) = budget.effective_vram_bytes() else {
        return (
            footprint,
            VramFitStatus::Unknown,
            "Host GPU VRAM / unified memory telemetry unavailable".to_string(),
        );
    };
    if footprint.total_estimated_bytes == 0 {
        return (
            footprint,
            VramFitStatus::Unknown,
            "Model weight footprint could not be determined".to_string(),
        );
    }

    let status = if footprint.total_estimated_bytes <= effective_vram {
        VramFitStatus::FitsInVram
    } else if let Some(ram) = budget.system_ram_bytes.filter(|&r| r > 0) {
        if budget.is_unified_memory {
            if footprint.total_estimated_bytes <= ram {
                VramFitStatus::PartialCpuOffload
            } else {
                VramFitStatus::Oversized
            }
        } else if footprint.total_estimated_bytes <= effective_vram.saturating_add(ram) {
            VramFitStatus::PartialCpuOffload
        } else {
            VramFitStatus::Oversized
        }
    } else if footprint.total_estimated_bytes <= effective_vram.saturating_mul(4) {
        VramFitStatus::PartialCpuOffload
    } else {
        VramFitStatus::Oversized
    };

    let summary = format!(
        "{}: est. {} MiB total ({} MiB weights + {} MiB {} KV @ {} ctx × {} slots) vs {} MiB VRAM budget",
        status.display_name(),
        footprint.total_estimated_bytes / MIB,
        footprint.weights_bytes / MIB,
        footprint.kv_cache_bytes / MIB,
        footprint.kv_cache_quant.display_name(),
        footprint.effective_context_length,
        footprint.parallel_slots,
        effective_vram / MIB
    );

    (footprint, status, summary)
}

/// Parses a GGUF file, Safetensors file, or MLX model directory and evaluates its VRAM footprint.
pub fn assess_gguf_file(
    path: &Path,
    budget: &HostMemoryBudget,
) -> Result<GgufVramAssessment, GgufError> {
    let metadata = parse_model_metadata_path(path)?;
    let (footprint, fit_status, summary) = classify_gguf_vram_fit(&metadata, budget);
    Ok(GgufVramAssessment {
        path: path.to_path_buf(),
        metadata,
        footprint,
        fit_status,
        summary,
    })
}

/// Evaluates all GGUF and Apple Silicon MLX / Safetensors models (including extensionless Ollama /
/// Docker Model Runner GGUF blobs) in `models` against `budget`.
#[must_use]
pub fn assess_gguf_inventory(
    models: &[AiModelEntry],
    budget: &HostMemoryBudget,
) -> Vec<GgufVramAssessment> {
    let mut assessments = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();

    for model in models {
        if model.is_orphan {
            continue;
        }
        let candidates: Vec<&PathBuf> = if model.blob_paths.is_empty() {
            vec![&model.path]
        } else {
            model.blob_paths.iter().collect()
        };

        // Detect MLX / Safetensors directory (all shards in a directory containing `config.json`)
        let mlx_parent_dir = candidates.first().and_then(|c| c.parent()).filter(|dir| {
            dir.join("config.json").is_file()
                && candidates.iter().any(|c| {
                    c.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("safetensors"))
                })
        });
        if let Some(mlx_dir) = mlx_parent_dir
            && seen_paths.insert(mlx_dir.to_path_buf())
            && let Ok(mut assessment) = assess_gguf_file(mlx_dir, budget)
        {
            if assessment.metadata.model_name.is_none() {
                assessment.metadata.model_name = Some(model.model_name.clone());
            }
            if assessment.metadata.quantization.is_none() {
                assessment.metadata.quantization = model
                    .quant
                    .clone()
                    .or_else(|| extract_quant_hint(&model.model_name));
            }
            assessments.push(assessment);
            continue;
        }

        for candidate in candidates {
            if !seen_paths.insert(candidate.clone()) {
                continue;
            }
            let looks_gguf = candidate
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gguf"))
                || is_gguf_file(candidate);
            let looks_safetensors = is_safetensors_file(candidate);
            if !looks_gguf && !looks_safetensors {
                continue;
            }
            if let Ok(mut assessment) = assess_gguf_file(candidate, budget) {
                if assessment.metadata.model_name.is_none() {
                    assessment.metadata.model_name = Some(model.model_name.clone());
                }
                if assessment.metadata.quantization.is_none() {
                    assessment.metadata.quantization = model
                        .quant
                        .clone()
                        .or_else(|| extract_quant_hint(&model.model_name));
                }
                assessments.push(assessment);
            }
        }
    }

    assessments.sort_by(|a, b| a.path.cmp(&b.path));
    assessments
}

/// Normalizes a model name or filename by stripping extensions, directory prefixes, and
/// quantization tags (e.g. `-Q4_K_M`, `.q8_0`, `:fp16`) so different quantizations of the
/// same base model group together.
#[must_use]
pub fn normalize_base_model_key(raw: &str) -> String {
    let file_part = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let mut stem = file_part.to_ascii_lowercase();
    for ext in [".gguf", ".safetensors", ".onnx", ".bin", ".ckpt"] {
        if let Some(stripped) = stem.strip_suffix(ext) {
            stem = stripped.to_string();
            break;
        }
    }

    const QUANT_SUFFIXES: &[&str] = &[
        "iq2_xxs", "iq3_xxs", "iq1_s", "iq1_m", "iq2_xs", "iq2_s", "iq2_m", "iq3_xs", "iq3_s",
        "iq3_m", "iq4_nl", "iq4_xs", "q2_k_l", "q2_k_s", "q2_k", "q3_k_s", "q3_k_m", "q3_k_l",
        "q4_k_s", "q4_k_m", "q4_k_l", "q4_k", "q5_k_s", "q5_k_m", "q5_k_l", "q5_k", "q6_k", "q8_k",
        "q4_0", "q4_1", "q5_0", "q5_1", "q8_0", "q8_1", "mxfp4", "tq1_0", "tq2_0", "bf16", "fp16",
        "f16", "fp32", "f32", "fp8", "int4", "int8", "4bit", "8bit",
    ];

    let normalized = stem.replace('-', "_").replace([':', '.'], "_");
    let tokens: Vec<&str> = normalized.split('_').filter(|t| !t.is_empty()).collect();
    let mut kept = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        let matched_multi = [3usize, 2, 1].into_iter().find(|&span| {
            if i + span > tokens.len() {
                return false;
            }
            let joined = tokens[i..i + span].join("_");
            QUANT_SUFFIXES.contains(&joined.as_str())
        });
        if let Some(span) = matched_multi {
            i += span;
            continue;
        }
        kept.push(tokens[i]);
        i += 1;
    }

    let out = kept.join("-");
    if out.is_empty() { stem } else { out }
}

fn quant_quality_rank(quant: &str) -> u8 {
    let q = quant.to_ascii_lowercase();
    if q.contains("q4_k_m") {
        10
    } else if q.contains("q5_k_m") {
        9
    } else if q.contains("q6_k") {
        8
    } else if q.contains("q8_0") {
        7
    } else if q.contains("q4_k") || q.contains("q4_0") {
        6
    } else if q.contains("f16") || q.contains("fp16") || q.contains("bf16") {
        5
    } else {
        3
    }
}

/// Detects redundant quantizations (same base model stored in multiple distinct quantizations
/// side-by-side) across discovered [`AiModelEntry`] items and optional [`GgufVramAssessment`]s.
#[must_use]
pub fn detect_redundant_quantizations(
    models: &[AiModelEntry],
    assessments: &[GgufVramAssessment],
) -> Vec<RedundantQuantGroup> {
    let assessment_by_path: HashMap<&Path, &GgufVramAssessment> =
        assessments.iter().map(|a| (a.path.as_path(), a)).collect();

    let mut by_base: BTreeMap<String, Vec<RedundantQuantEntry>> = BTreeMap::new();
    let mut seen_entry_paths = std::collections::HashSet::new();

    for model in models {
        if model.is_orphan {
            continue;
        }
        let primary_path = if model.blob_paths.len() == 1 {
            &model.blob_paths[0]
        } else {
            &model.path
        };
        if !seen_entry_paths.insert(primary_path.clone()) {
            continue;
        }

        let assess = assessment_by_path
            .get(primary_path.as_path())
            .or_else(|| assessment_by_path.get(model.path.as_path()))
            .copied();

        let quant = model
            .quant
            .clone()
            .or_else(|| assess.and_then(|a| a.metadata.quantization.clone()))
            .or_else(|| extract_quant_hint(&model.model_name))
            .or_else(|| {
                primary_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(extract_quant_hint)
            });
        let Some(quant) = quant else {
            continue;
        };

        let base_source = assess
            .and_then(|a| {
                a.metadata
                    .base_name
                    .as_deref()
                    .or(a.metadata.model_name.as_deref())
            })
            .unwrap_or(&model.model_name);
        let base_key = normalize_base_model_key(base_source);
        if base_key.is_empty() {
            continue;
        }

        by_base
            .entry(base_key)
            .or_default()
            .push(RedundantQuantEntry {
                path: primary_path.clone(),
                runtime: Some(model.runtime),
                model_name: model.model_name.clone(),
                quant: quant.to_ascii_lowercase(),
                size_bytes: model.size_bytes,
                fit_status: assess.map(|a| a.fit_status),
            });
    }

    // Also include standalone GGUF assessments that weren't covered by `models`.
    for assess in assessments {
        if !seen_entry_paths.insert(assess.path.clone()) {
            continue;
        }
        let Some(ref quant) = assess.metadata.quantization else {
            continue;
        };
        let raw_name = assess
            .metadata
            .base_name
            .as_deref()
            .or(assess.metadata.model_name.as_deref())
            .or_else(|| assess.path.file_name().and_then(|n| n.to_str()))
            .unwrap_or("");
        let base_key = normalize_base_model_key(raw_name);
        if base_key.is_empty() {
            continue;
        }
        by_base
            .entry(base_key)
            .or_default()
            .push(RedundantQuantEntry {
                path: assess.path.clone(),
                runtime: None,
                model_name: raw_name.to_string(),
                quant: quant.to_ascii_lowercase(),
                size_bytes: assess
                    .footprint
                    .weights_bytes
                    .max(assess.metadata.file_size_bytes),
                fit_status: Some(assess.fit_status),
            });
    }

    let mut groups = Vec::new();
    for (base_model_key, mut entries) in by_base {
        let distinct_quants: std::collections::HashSet<&str> =
            entries.iter().map(|e| e.quant.as_str()).collect();
        if entries.len() < 2 || distinct_quants.len() < 2 {
            continue;
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let total_bytes = entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));

        let recommended = entries.iter().max_by(|a, b| {
            let a_fit = matches!(a.fit_status, Some(VramFitStatus::FitsInVram));
            let b_fit = matches!(b.fit_status, Some(VramFitStatus::FitsInVram));
            a_fit
                .cmp(&b_fit)
                .then_with(|| quant_quality_rank(&a.quant).cmp(&quant_quality_rank(&b.quant)))
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| b.path.cmp(&a.path))
        });
        let kept_bytes = recommended.map(|e| e.size_bytes).unwrap_or(0);
        let recommended_keep = recommended.map(|e| e.path.clone());
        let reclaimable_bytes = total_bytes.saturating_sub(kept_bytes);

        groups.push(RedundantQuantGroup {
            base_model_key,
            entries,
            total_bytes,
            reclaimable_bytes,
            recommended_keep,
        });
    }

    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.base_model_key.cmp(&b.base_model_key))
    });
    groups
}
