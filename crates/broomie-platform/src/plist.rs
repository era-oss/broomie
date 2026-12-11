//! Bounds-checked pure-Rust parser for Apple XML and binary (`bplist00`) property lists.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use thiserror::Error;

/// Maximum `.plist` file size accepted by [`parse_plist_file`] (8 MiB).
pub const MAX_PLIST_FILE_BYTES: u64 = 8 * 1024 * 1024;

const BPLIST_MAGIC: &[u8; 8] = b"bplist00";
const BPLIST_TRAILER_LEN: usize = 32;
const MAX_PLIST_OBJECTS: usize = 250_000;
const MAX_PLIST_DEPTH: usize = 64;

/// Errors returned while reading or parsing XML / binary `.plist` payloads.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlistError {
    #[error("I/O error reading plist: {0}")]
    Io(String),
    #[error("plist exceeds maximum size of {MAX_PLIST_FILE_BYTES} bytes")]
    TooLarge,
    #[error("plist path is a symlink or not a regular file")]
    UnsafeFileType,
    #[error("truncated or malformed binary plist: {0}")]
    MalformedBinary(String),
    #[error("unsupported binary plist version")]
    UnsupportedBinaryVersion,
    #[error("malformed XML plist: {0}")]
    MalformedXml(String),
    #[error(
        "plist exceeds nesting depth limit ({MAX_PLIST_DEPTH}) or object limit ({MAX_PLIST_OBJECTS})"
    )]
    ResourceLimitExceeded,
}

/// Parsed property list value covering types required for macOS bundles, LaunchAgents, and `hdiutil`.
#[derive(Debug, Clone, PartialEq)]
pub enum PlistValue {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    String(String),
    Data(Vec<u8>),
    Array(Vec<PlistValue>),
    Dict(BTreeMap<String, PlistValue>),
}

impl PlistValue {
    /// Returns the dictionary map if this value is a [`PlistValue::Dict`].
    pub fn as_dict(&self) -> Option<&BTreeMap<String, PlistValue>> {
        match self {
            Self::Dict(map) => Some(map),
            _ => None,
        }
    }

    /// Returns the slice of items if this value is a [`PlistValue::Array`].
    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// Returns the string slice if this value is a [`PlistValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the boolean value if this value is a [`PlistValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the signed 64-bit integer if this value is a [`PlistValue::Int`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Looks up `key` if this value is a [`PlistValue::Dict`].
    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        self.as_dict()?.get(key)
    }

    /// Returns `true` when this value is a [`PlistValue::Dict`] containing `key`.
    pub fn contains_key(&self, key: &str) -> bool {
        self.as_dict().is_some_and(|d| d.contains_key(key))
    }

    /// Looks up `key` in a dictionary and returns its string value.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::as_str)
    }

    /// Looks up `key` in a dictionary and returns its boolean value.
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(Self::as_bool)
    }

    /// Looks up `key` in a dictionary and returns its integer value.
    pub fn get_int(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(Self::as_i64)
    }

    /// Looks up `key` in a dictionary and extracts non-empty string entries if it is an array.
    pub fn get_string_array(&self, key: &str) -> Option<Vec<String>> {
        let arr = self.get(key)?.as_array()?;
        Some(
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
        )
    }

    /// Recursively finds all string values associated with `key` in nested dictionaries/arrays.
    pub fn find_all_strings_for_key(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        self.collect_strings_for_key(key, &mut out);
        out
    }

    fn collect_strings_for_key(&self, key: &str, out: &mut Vec<String>) {
        match self {
            Self::Dict(map) => {
                if let Some(val) = map.get(key)
                    && let Some(s) = val.as_str()
                {
                    out.push(s.to_string());
                }
                for v in map.values() {
                    v.collect_strings_for_key(key, out);
                }
            }
            Self::Array(items) => {
                for item in items {
                    item.collect_strings_for_key(key, out);
                }
            }
            _ => {}
        }
    }
}

/// Reads and parses a `.plist` file (binary `bplist00` or XML), refusing symlinks and files
/// exceeding [`MAX_PLIST_FILE_BYTES`].
pub fn parse_plist_file(path: &Path) -> Result<PlistValue, PlistError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| PlistError::Io(e.to_string()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PlistError::UnsafeFileType);
    }
    if meta.len() > MAX_PLIST_FILE_BYTES {
        return Err(PlistError::TooLarge);
    }
    let file = std::fs::File::open(path).map_err(|e| PlistError::Io(e.to_string()))?;
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(64 * 1024));
    file.take(MAX_PLIST_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| PlistError::Io(e.to_string()))?;
    if (bytes.len() as u64) > MAX_PLIST_FILE_BYTES {
        return Err(PlistError::TooLarge);
    }
    parse_plist_bytes(&bytes)
}

/// Parses raw `.plist` bytes (automatically detecting binary `bplist00` vs UTF-8 XML).
pub fn parse_plist_bytes(bytes: &[u8]) -> Result<PlistValue, PlistError> {
    if (bytes.len() as u64) > MAX_PLIST_FILE_BYTES {
        return Err(PlistError::TooLarge);
    }
    if bytes.starts_with(BPLIST_MAGIC) {
        return parse_bplist00(bytes);
    }
    if bytes.starts_with(b"bplist") {
        return Err(PlistError::UnsupportedBinaryVersion);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| PlistError::MalformedXml(format!("invalid UTF-8 XML plist: {e}")))?;
    parse_plist_str(text)
}

/// Parses an XML `.plist` string.
pub fn parse_plist_str(xml: &str) -> Result<PlistValue, PlistError> {
    let mut parser = XmlPlistParser::new(xml);
    parser.parse_document()
}

// ---------------------------------------------------------------------------
// Binary Property List (`bplist00`) Decoder
// ---------------------------------------------------------------------------

struct BplistDecoder<'a> {
    data: &'a [u8],
    offset_table_offset: usize,
    offset_int_size: usize,
    object_ref_size: usize,
    num_objects: usize,
    visiting: Vec<bool>,
    remaining_nodes: usize,
}

fn parse_bplist00(data: &[u8]) -> Result<PlistValue, PlistError> {
    if data.len() < BPLIST_MAGIC.len() + BPLIST_TRAILER_LEN {
        return Err(PlistError::MalformedBinary(
            "binary plist shorter than header + trailer".to_string(),
        ));
    }
    if &data[..8] != BPLIST_MAGIC {
        return Err(PlistError::UnsupportedBinaryVersion);
    }

    let trailer_start = data.len() - BPLIST_TRAILER_LEN;
    let trailer = &data[trailer_start..];
    let offset_int_size = usize::from(trailer[6]);
    let object_ref_size = usize::from(trailer[7]);

    if !matches!(offset_int_size, 1 | 2 | 4 | 8) {
        return Err(PlistError::MalformedBinary(format!(
            "invalid offset_int_size {offset_int_size}"
        )));
    }
    if !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return Err(PlistError::MalformedBinary(format!(
            "invalid object_ref_size {object_ref_size}"
        )));
    }

    let num_objects_u64 = u64::from_be_bytes([
        trailer[8],
        trailer[9],
        trailer[10],
        trailer[11],
        trailer[12],
        trailer[13],
        trailer[14],
        trailer[15],
    ]);
    let top_object_u64 = u64::from_be_bytes([
        trailer[16],
        trailer[17],
        trailer[18],
        trailer[19],
        trailer[20],
        trailer[21],
        trailer[22],
        trailer[23],
    ]);
    let offset_table_offset_u64 = u64::from_be_bytes([
        trailer[24],
        trailer[25],
        trailer[26],
        trailer[27],
        trailer[28],
        trailer[29],
        trailer[30],
        trailer[31],
    ]);

    if num_objects_u64 == 0 {
        return Err(PlistError::MalformedBinary(
            "binary plist has zero objects".to_string(),
        ));
    }
    if num_objects_u64 > MAX_PLIST_OBJECTS as u64 {
        return Err(PlistError::ResourceLimitExceeded);
    }
    if top_object_u64 >= num_objects_u64 {
        return Err(PlistError::MalformedBinary(
            "top_object index out of range".to_string(),
        ));
    }

    let num_objects =
        usize::try_from(num_objects_u64).map_err(|_| PlistError::ResourceLimitExceeded)?;
    let top_object =
        usize::try_from(top_object_u64).map_err(|_| PlistError::ResourceLimitExceeded)?;
    let offset_table_offset = usize::try_from(offset_table_offset_u64)
        .map_err(|_| PlistError::MalformedBinary("offset_table_offset overflow".to_string()))?;

    if offset_table_offset < BPLIST_MAGIC.len() || offset_table_offset >= trailer_start {
        return Err(PlistError::MalformedBinary(
            "offset_table_offset out of bounds".to_string(),
        ));
    }

    let table_len = num_objects
        .checked_mul(offset_int_size)
        .ok_or(PlistError::ResourceLimitExceeded)?;
    let table_end =
        offset_table_offset
            .checked_add(table_len)
            .ok_or(PlistError::MalformedBinary(
                "offset table overflows".to_string(),
            ))?;
    if table_end > trailer_start {
        return Err(PlistError::MalformedBinary(
            "offset table extends past trailer".to_string(),
        ));
    }

    let mut decoder = BplistDecoder {
        data,
        offset_table_offset,
        offset_int_size,
        object_ref_size,
        num_objects,
        visiting: vec![false; num_objects],
        remaining_nodes: MAX_PLIST_OBJECTS,
    };
    decoder.decode_object(top_object, 0)
}

impl<'a> BplistDecoder<'a> {
    fn read_uint_be(&self, pos: usize, size: usize) -> Result<u64, PlistError> {
        let end = pos
            .checked_add(size)
            .ok_or_else(|| PlistError::MalformedBinary("integer offset overflow".to_string()))?;
        let slice = self.data.get(pos..end).ok_or_else(|| {
            PlistError::MalformedBinary("unexpected EOF reading uint".to_string())
        })?;
        let mut val: u64 = 0;
        for &b in slice {
            val = (val << 8) | u64::from(b);
        }
        Ok(val)
    }

    fn object_offset(&self, obj_idx: usize) -> Result<usize, PlistError> {
        if obj_idx >= self.num_objects {
            return Err(PlistError::MalformedBinary(format!(
                "object reference {obj_idx} >= {}",
                self.num_objects
            )));
        }
        let pos = self.offset_table_offset + obj_idx * self.offset_int_size;
        let off_u64 = self.read_uint_be(pos, self.offset_int_size)?;
        let off = usize::try_from(off_u64)
            .map_err(|_| PlistError::MalformedBinary("object offset overflow".to_string()))?;
        if off < BPLIST_MAGIC.len() || off >= self.offset_table_offset {
            return Err(PlistError::MalformedBinary(format!(
                "object {obj_idx} offset {off} out of bounds"
            )));
        }
        Ok(off)
    }

    fn read_object_ref(&self, pos: usize) -> Result<usize, PlistError> {
        let raw = self.read_uint_be(pos, self.object_ref_size)?;
        let idx = usize::try_from(raw)
            .map_err(|_| PlistError::MalformedBinary("object ref index overflow".to_string()))?;
        if idx >= self.num_objects {
            return Err(PlistError::MalformedBinary(format!(
                "object reference {idx} out of bounds"
            )));
        }
        Ok(idx)
    }

    fn read_length(&self, pos: usize, lo: u8) -> Result<(usize, usize), PlistError> {
        if lo < 0x0F {
            return Ok((usize::from(lo), pos));
        }
        let marker = *self.data.get(pos).ok_or_else(|| {
            PlistError::MalformedBinary("unexpected EOF reading ext len".to_string())
        })?;
        if (marker >> 4) != 0x01 {
            return Err(PlistError::MalformedBinary(format!(
                "invalid extended length marker 0x{marker:02x}"
            )));
        }
        let exp = marker & 0x0F;
        if exp > 3 {
            return Err(PlistError::MalformedBinary(format!(
                "unsupported extended length integer exponent {exp}"
            )));
        }
        let int_bytes = 1usize << exp;
        let len_pos = pos + 1;
        let next_pos = len_pos
            .checked_add(int_bytes)
            .ok_or_else(|| PlistError::MalformedBinary("extended length overflow".to_string()))?;
        if next_pos > self.offset_table_offset {
            return Err(PlistError::MalformedBinary(
                "extended length exceeds object section".to_string(),
            ));
        }
        let raw = self.read_uint_be(len_pos, int_bytes)?;
        let len = usize::try_from(raw).map_err(|_| PlistError::ResourceLimitExceeded)?;
        Ok((len, next_pos))
    }

    fn decode_object(&mut self, obj_idx: usize, depth: usize) -> Result<PlistValue, PlistError> {
        if depth > MAX_PLIST_DEPTH || self.remaining_nodes == 0 {
            return Err(PlistError::ResourceLimitExceeded);
        }
        if self.visiting[obj_idx] {
            return Err(PlistError::MalformedBinary(
                "cyclic object reference in binary plist".to_string(),
            ));
        }
        self.remaining_nodes -= 1;
        self.visiting[obj_idx] = true;
        let res = self.decode_object_inner(obj_idx, depth);
        self.visiting[obj_idx] = false;
        res
    }

    fn decode_object_inner(
        &mut self,
        obj_idx: usize,
        depth: usize,
    ) -> Result<PlistValue, PlistError> {
        let offset = self.object_offset(obj_idx)?;
        let marker = *self
            .data
            .get(offset)
            .ok_or_else(|| PlistError::MalformedBinary("missing object marker".to_string()))?;
        let hi = marker >> 4;
        let lo = marker & 0x0F;
        let payload_start = offset + 1;

        match hi {
            0x0 => match lo {
                0x0 | 0xF => Ok(PlistValue::Null),
                0x8 => Ok(PlistValue::Bool(false)),
                0x9 => Ok(PlistValue::Bool(true)),
                _ => Err(PlistError::MalformedBinary(format!(
                    "unsupported primitive marker 0x{marker:02x}"
                ))),
            },
            0x1 => {
                if lo > 4 {
                    return Err(PlistError::MalformedBinary(format!(
                        "unsupported integer exponent {lo}"
                    )));
                }
                let byte_len = 1usize << lo;
                let end = payload_start.checked_add(byte_len).ok_or_else(|| {
                    PlistError::MalformedBinary("int bounds overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "integer object exceeds object section".to_string(),
                    ));
                }
                let slice = &self.data[payload_start..end];
                let val = match byte_len {
                    1 => i64::from(slice[0]),
                    2 => i64::from(u16::from_be_bytes([slice[0], slice[1]])),
                    4 => i64::from(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])),
                    8 => i64::from_be_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ]),
                    16 => {
                        let raw = i128::from_be_bytes([
                            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                            slice[7], slice[8], slice[9], slice[10], slice[11], slice[12],
                            slice[13], slice[14], slice[15],
                        ]);
                        i64::try_from(raw).map_err(|_| {
                            PlistError::MalformedBinary("128-bit integer exceeds i64".to_string())
                        })?
                    }
                    _ => unreachable!(),
                };
                Ok(PlistValue::Int(val))
            }
            0x2 => {
                let byte_len = match lo {
                    2 => 4usize,
                    3 => 8usize,
                    _ => {
                        return Err(PlistError::MalformedBinary(format!(
                            "unsupported real exponent {lo}"
                        )));
                    }
                };
                let end = payload_start.checked_add(byte_len).ok_or_else(|| {
                    PlistError::MalformedBinary("real bounds overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "real object exceeds object section".to_string(),
                    ));
                }
                let slice = &self.data[payload_start..end];
                let val = if byte_len == 4 {
                    f64::from(f32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
                } else {
                    f64::from_be_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ])
                };
                Ok(PlistValue::Real(val))
            }
            0x3 => {
                if lo != 3 {
                    return Err(PlistError::MalformedBinary(format!(
                        "unsupported date marker 0x{marker:02x}"
                    )));
                }
                let end = payload_start.checked_add(8).ok_or_else(|| {
                    PlistError::MalformedBinary("date bounds overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "date object exceeds object section".to_string(),
                    ));
                }
                let s = &self.data[payload_start..end];
                let val = f64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
                Ok(PlistValue::Real(val))
            }
            0x4 => {
                let (len, start) = self.read_length(payload_start, lo)?;
                let end = start.checked_add(len).ok_or_else(|| {
                    PlistError::MalformedBinary("data length overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "data object exceeds object section".to_string(),
                    ));
                }
                Ok(PlistValue::Data(self.data[start..end].to_vec()))
            }
            0x5 | 0x7 => {
                let (len, start) = self.read_length(payload_start, lo)?;
                let end = start.checked_add(len).ok_or_else(|| {
                    PlistError::MalformedBinary("string length overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "string object exceeds object section".to_string(),
                    ));
                }
                let slice = &self.data[start..end];
                Ok(PlistValue::String(
                    String::from_utf8_lossy(slice).into_owned(),
                ))
            }
            0x6 => {
                let (unit_count, start) = self.read_length(payload_start, lo)?;
                let byte_len = unit_count.checked_mul(2).ok_or_else(|| {
                    PlistError::MalformedBinary("UTF-16 byte length overflow".to_string())
                })?;
                let end = start.checked_add(byte_len).ok_or_else(|| {
                    PlistError::MalformedBinary("UTF-16 bounds overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "UTF-16 string exceeds object section".to_string(),
                    ));
                }
                let slice = &self.data[start..end];
                let decoded: String = char::decode_utf16(
                    slice
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .copied()
                        .map(u16::from_be_bytes),
                )
                .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect();
                Ok(PlistValue::String(decoded))
            }
            0x8 => {
                let byte_len = usize::from(lo) + 1;
                if byte_len > 8 {
                    return Err(PlistError::MalformedBinary(format!(
                        "UID length {byte_len} exceeds 8 bytes"
                    )));
                }
                let end = payload_start.checked_add(byte_len).ok_or_else(|| {
                    PlistError::MalformedBinary("UID bounds overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "UID exceeds object section".to_string(),
                    ));
                }
                let raw = self.read_uint_be(payload_start, byte_len)?;
                let val = i64::try_from(raw)
                    .map_err(|_| PlistError::MalformedBinary("UID exceeds i64".to_string()))?;
                Ok(PlistValue::Int(val))
            }
            0xA | 0xC => {
                let (count, start) = self.read_length(payload_start, lo)?;
                if count > self.remaining_nodes {
                    return Err(PlistError::ResourceLimitExceeded);
                }
                let refs_bytes = count.checked_mul(self.object_ref_size).ok_or_else(|| {
                    PlistError::MalformedBinary("array ref bytes overflow".to_string())
                })?;
                let end = start.checked_add(refs_bytes).ok_or_else(|| {
                    PlistError::MalformedBinary("array bounds overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "array references exceed object section".to_string(),
                    ));
                }
                let mut items = Vec::with_capacity(count);
                for i in 0..count {
                    let ref_pos = start + i * self.object_ref_size;
                    let child_idx = self.read_object_ref(ref_pos)?;
                    items.push(self.decode_object(child_idx, depth + 1)?);
                }
                Ok(PlistValue::Array(items))
            }
            0xD => {
                let (count, start) = self.read_length(payload_start, lo)?;
                if count > self.remaining_nodes {
                    return Err(PlistError::ResourceLimitExceeded);
                }
                let total_refs = count.checked_mul(2).ok_or_else(|| {
                    PlistError::MalformedBinary("dict ref count overflow".to_string())
                })?;
                let refs_bytes = total_refs
                    .checked_mul(self.object_ref_size)
                    .ok_or_else(|| {
                        PlistError::MalformedBinary("dict ref bytes overflow".to_string())
                    })?;
                let end = start.checked_add(refs_bytes).ok_or_else(|| {
                    PlistError::MalformedBinary("dict bounds overflow".to_string())
                })?;
                if end > self.offset_table_offset {
                    return Err(PlistError::MalformedBinary(
                        "dict references exceed object section".to_string(),
                    ));
                }
                let vals_start = start + count * self.object_ref_size;
                let mut map = BTreeMap::new();
                for i in 0..count {
                    let key_idx = self.read_object_ref(start + i * self.object_ref_size)?;
                    let val_idx = self.read_object_ref(vals_start + i * self.object_ref_size)?;
                    let key_val = self.decode_object(key_idx, depth + 1)?;
                    let PlistValue::String(key) = key_val else {
                        return Err(PlistError::MalformedBinary(
                            "dictionary key is not a string".to_string(),
                        ));
                    };
                    let val = self.decode_object(val_idx, depth + 1)?;
                    map.insert(key, val);
                }
                Ok(PlistValue::Dict(map))
            }
            _ => Err(PlistError::MalformedBinary(format!(
                "unsupported object marker 0x{marker:02x}"
            ))),
        }
    }
}

/// Encodes a [`PlistValue`] into Apple `bplist00` binary property list bytes.
pub fn encode_bplist00(root: &PlistValue) -> Result<Vec<u8>, PlistError> {
    let mut objects: Vec<Vec<u8>> = Vec::new();

    fn write_len(buf: &mut Vec<u8>, hi: u8, len: usize) {
        if len < 0x0F {
            buf.push((hi << 4) | (len as u8));
        } else {
            buf.push((hi << 4) | 0x0F);
            if len <= usize::from(u8::MAX) {
                buf.push(0x10);
                buf.push(len as u8);
            } else if len <= usize::from(u16::MAX) {
                buf.push(0x11);
                buf.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                buf.push(0x12);
                buf.extend_from_slice(&(len as u32).to_be_bytes());
            }
        }
    }

    fn emit_object(
        val: &PlistValue,
        objects: &mut Vec<Vec<u8>>,
        depth: usize,
    ) -> Result<usize, PlistError> {
        if depth > MAX_PLIST_DEPTH || objects.len() >= MAX_PLIST_OBJECTS {
            return Err(PlistError::ResourceLimitExceeded);
        }
        let idx = objects.len();
        objects.push(Vec::new());
        let mut encoded = Vec::new();
        match val {
            PlistValue::Null => encoded.push(0x00),
            PlistValue::Bool(false) => encoded.push(0x08),
            PlistValue::Bool(true) => encoded.push(0x09),
            PlistValue::Int(n) => {
                if *n >= 0 && *n <= i64::from(u8::MAX) {
                    encoded.push(0x10);
                    encoded.push(*n as u8);
                } else if *n >= 0 && *n <= i64::from(u16::MAX) {
                    encoded.push(0x11);
                    encoded.extend_from_slice(&(*n as u16).to_be_bytes());
                } else if *n >= 0 && *n <= i64::from(u32::MAX) {
                    encoded.push(0x12);
                    encoded.extend_from_slice(&(*n as u32).to_be_bytes());
                } else {
                    encoded.push(0x13);
                    encoded.extend_from_slice(&n.to_be_bytes());
                }
            }
            PlistValue::Real(r) => {
                encoded.push(0x23);
                encoded.extend_from_slice(&r.to_be_bytes());
            }
            PlistValue::Data(bytes) => {
                write_len(&mut encoded, 0x4, bytes.len());
                encoded.extend_from_slice(bytes);
            }
            PlistValue::String(s) => {
                if s.is_ascii() {
                    write_len(&mut encoded, 0x5, s.len());
                    encoded.extend_from_slice(s.as_bytes());
                } else {
                    let units: Vec<u16> = s.encode_utf16().collect();
                    write_len(&mut encoded, 0x6, units.len());
                    for u in units {
                        encoded.extend_from_slice(&u.to_be_bytes());
                    }
                }
            }
            PlistValue::Array(items) => {
                let mut child_indices = Vec::with_capacity(items.len());
                for item in items {
                    child_indices.push(emit_object(item, objects, depth + 1)?);
                }
                write_len(&mut encoded, 0xA, child_indices.len());
                for cidx in child_indices {
                    encoded.extend_from_slice(&(cidx as u32).to_be_bytes());
                }
            }
            PlistValue::Dict(map) => {
                let mut key_indices = Vec::with_capacity(map.len());
                let mut val_indices = Vec::with_capacity(map.len());
                for (k, v) in map {
                    key_indices.push(emit_object(
                        &PlistValue::String(k.clone()),
                        objects,
                        depth + 1,
                    )?);
                    val_indices.push(emit_object(v, objects, depth + 1)?);
                }
                write_len(&mut encoded, 0xD, map.len());
                for kidx in key_indices {
                    encoded.extend_from_slice(&(kidx as u32).to_be_bytes());
                }
                for vidx in val_indices {
                    encoded.extend_from_slice(&(vidx as u32).to_be_bytes());
                }
            }
        }
        objects[idx] = encoded;
        Ok(idx)
    }

    let top_idx = emit_object(root, &mut objects, 0)?;

    // Determine minimal object_ref_size (always 4 bytes in encoded arrays/dicts above, so rewrite
    // if using 4-byte refs consistently: encode ref_size = 4).
    let mut out = Vec::from(*BPLIST_MAGIC);
    let mut offsets = Vec::with_capacity(objects.len());
    for obj in &objects {
        offsets.push(out.len());
        out.extend_from_slice(obj);
    }

    let offset_table_offset = out.len();
    let offset_int_size: u8 = if offset_table_offset <= usize::from(u16::MAX) {
        2
    } else if offset_table_offset <= u32::MAX as usize {
        4
    } else {
        8
    };
    for off in offsets {
        match offset_int_size {
            2 => out.extend_from_slice(&(off as u16).to_be_bytes()),
            4 => out.extend_from_slice(&(off as u32).to_be_bytes()),
            _ => out.extend_from_slice(&(off as u64).to_be_bytes()),
        }
    }

    let mut trailer = [0u8; BPLIST_TRAILER_LEN];
    trailer[6] = offset_int_size;
    trailer[7] = 4; // object_ref_size = 4
    trailer[8..16].copy_from_slice(&(objects.len() as u64).to_be_bytes());
    trailer[16..24].copy_from_slice(&(top_idx as u64).to_be_bytes());
    trailer[24..32].copy_from_slice(&(offset_table_offset as u64).to_be_bytes());
    out.extend_from_slice(&trailer);
    Ok(out)
}

// ---------------------------------------------------------------------------
// XML Property List Decoder
// ---------------------------------------------------------------------------

struct XmlPlistParser<'a> {
    src: &'a str,
    pos: usize,
    remaining_nodes: usize,
}

impl<'a> XmlPlistParser<'a> {
    fn new(raw: &'a str) -> Self {
        let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
        Self {
            src: trimmed,
            pos: 0,
            remaining_nodes: MAX_PLIST_OBJECTS,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_trivia(&mut self) -> Result<(), PlistError> {
        loop {
            let trimmed = self.rest().trim_start();
            self.pos = self.src.len() - trimmed.len();
            if self.rest().starts_with("<!--") {
                let Some(end) = self.rest()[4..].find("-->") else {
                    return Err(PlistError::MalformedXml(
                        "unterminated XML comment".to_string(),
                    ));
                };
                self.pos += 4 + end + 3;
                continue;
            }
            if self.rest().starts_with("<?") {
                let Some(end) = self.rest()[2..].find("?>") else {
                    return Err(PlistError::MalformedXml(
                        "unterminated XML processing instruction".to_string(),
                    ));
                };
                self.pos += 2 + end + 2;
                continue;
            }
            if self.rest().starts_with("<!DOCTYPE") {
                self.skip_doctype()?;
                continue;
            }
            break;
        }
        Ok(())
    }

    fn skip_doctype(&mut self) -> Result<(), PlistError> {
        let s = self.rest();
        let bytes = s.as_bytes();
        let mut i = 0usize;
        let mut in_quote: Option<u8> = None;
        let mut bracket_depth = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_quote {
                if b == q {
                    in_quote = None;
                }
            } else {
                match b {
                    b'"' | b'\'' => in_quote = Some(b),
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth = bracket_depth.saturating_sub(1),
                    b'>' if bracket_depth == 0 => {
                        self.pos += i + 1;
                        return Ok(());
                    }
                    _ => {}
                }
            }
            i += 1;
        }
        Err(PlistError::MalformedXml("unterminated DOCTYPE".to_string()))
    }

    fn parse_open_tag(&mut self) -> Result<(&'a str, bool), PlistError> {
        self.skip_trivia()?;
        let rest = self.rest();
        let Some(after_lt) = rest.strip_prefix('<') else {
            return Err(PlistError::MalformedXml("expected '<'".to_string()));
        };
        if after_lt.starts_with('/') {
            return Err(PlistError::MalformedXml(
                "unexpected closing tag".to_string(),
            ));
        }
        let mut in_quote: Option<char> = None;
        let mut tag_end = None;
        for (idx, ch) in after_lt.char_indices() {
            if let Some(q) = in_quote {
                if ch == q {
                    in_quote = None;
                }
            } else if ch == '"' || ch == '\'' {
                in_quote = Some(ch);
            } else if ch == '>' {
                tag_end = Some(idx);
                break;
            }
        }
        let Some(end) = tag_end else {
            return Err(PlistError::MalformedXml("unterminated XML tag".to_string()));
        };
        let inside = &after_lt[..end];
        self.pos += 1 + end + 1;

        let self_closing = inside.trim_end().ends_with('/');
        let clean = if self_closing {
            inside.trim_end().strip_suffix('/').unwrap_or(inside).trim()
        } else {
            inside.trim()
        };
        let name = clean.split_whitespace().next().unwrap_or("");
        if name.is_empty() {
            return Err(PlistError::MalformedXml("empty XML tag name".to_string()));
        }
        Ok((name, self_closing))
    }

    fn peek_is_closing_tag(&mut self, name: &str) -> Result<bool, PlistError> {
        self.skip_trivia()?;
        let Some(after) = self.rest().strip_prefix("</") else {
            return Ok(false);
        };
        let Some(after_name) = after.strip_prefix(name) else {
            return Ok(false);
        };
        Ok(after_name.trim_start().starts_with('>'))
    }

    fn consume_closing_tag(&mut self, name: &str) -> Result<(), PlistError> {
        self.skip_trivia()?;
        let rest = self.rest();
        let Some(after) = rest.strip_prefix("</") else {
            return Err(PlistError::MalformedXml(format!(
                "expected closing tag </{name}>"
            )));
        };
        let Some(after_name) = after.strip_prefix(name) else {
            return Err(PlistError::MalformedXml(format!(
                "expected closing tag </{name}>"
            )));
        };
        let trimmed = after_name.trim_start();
        if !trimmed.starts_with('>') {
            return Err(PlistError::MalformedXml(format!(
                "malformed closing tag </{name}>"
            )));
        }
        let consumed = rest.len() - trimmed.len() + 1;
        self.pos += consumed;
        Ok(())
    }

    fn read_raw_text_until_close(&mut self, tag: &str) -> Result<String, PlistError> {
        let mut out = String::new();
        loop {
            let rest = self.rest();
            if let Some(after_cdata) = rest.strip_prefix("<![CDATA[") {
                let Some(end) = after_cdata.find("]]>") else {
                    return Err(PlistError::MalformedXml("unterminated CDATA".to_string()));
                };
                out.push_str(&after_cdata[..end]);
                self.pos += "<![CDATA[".len() + end + 3;
                continue;
            }
            if let Some(idx) = rest.find('<') {
                out.push_str(&unescape_xml_entities(&rest[..idx]));
                self.pos += idx;
                if self.rest().starts_with("<!--") {
                    let Some(end) = self.rest()[4..].find("-->") else {
                        return Err(PlistError::MalformedXml(
                            "unterminated XML comment".to_string(),
                        ));
                    };
                    self.pos += 4 + end + 3;
                    continue;
                }
                if self.rest().starts_with("<![CDATA[") {
                    continue;
                }
                self.consume_closing_tag(tag)?;
                return Ok(out);
            }
            return Err(PlistError::MalformedXml(format!(
                "missing closing tag </{tag}>"
            )));
        }
    }

    fn parse_document(&mut self) -> Result<PlistValue, PlistError> {
        self.skip_trivia()?;
        if self.rest().is_empty() {
            return Err(PlistError::MalformedXml("empty XML plist".to_string()));
        }
        let (root_tag, self_closing) = self.parse_open_tag()?;
        if root_tag == "plist" {
            if self_closing || self.peek_is_closing_tag("plist")? {
                if !self_closing {
                    self.consume_closing_tag("plist")?;
                }
                return Ok(PlistValue::Null);
            }
            let val = self.parse_value(0)?;
            self.consume_closing_tag("plist")?;
            return Ok(val);
        }
        self.parse_named_value(root_tag, self_closing, 0)
    }

    fn parse_value(&mut self, depth: usize) -> Result<PlistValue, PlistError> {
        let (tag, self_closing) = self.parse_open_tag()?;
        self.parse_named_value(tag, self_closing, depth)
    }

    fn parse_named_value(
        &mut self,
        tag: &str,
        self_closing: bool,
        depth: usize,
    ) -> Result<PlistValue, PlistError> {
        if depth > MAX_PLIST_DEPTH || self.remaining_nodes == 0 {
            return Err(PlistError::ResourceLimitExceeded);
        }
        self.remaining_nodes -= 1;

        match tag {
            "true" => {
                if !self_closing {
                    self.consume_closing_tag("true")?;
                }
                Ok(PlistValue::Bool(true))
            }
            "false" => {
                if !self_closing {
                    self.consume_closing_tag("false")?;
                }
                Ok(PlistValue::Bool(false))
            }
            "string" | "date" => {
                if self_closing {
                    Ok(PlistValue::String(String::new()))
                } else {
                    let s = self.read_raw_text_until_close(tag)?;
                    Ok(PlistValue::String(s))
                }
            }
            "integer" => {
                if self_closing {
                    return Err(PlistError::MalformedXml("empty <integer/>".to_string()));
                }
                let raw = self.read_raw_text_until_close("integer")?;
                let trimmed = raw.trim();
                let parsed = if let Some(hex) = trimmed.strip_prefix("0x") {
                    i64::from_str_radix(hex, 16)
                } else if let Some(hex) = trimmed.strip_prefix("0X") {
                    i64::from_str_radix(hex, 16)
                } else {
                    trimmed.parse::<i64>()
                }
                .map_err(|e| {
                    PlistError::MalformedXml(format!("invalid integer '{trimmed}': {e}"))
                })?;
                Ok(PlistValue::Int(parsed))
            }
            "real" => {
                if self_closing {
                    return Err(PlistError::MalformedXml("empty <real/>".to_string()));
                }
                let raw = self.read_raw_text_until_close("real")?;
                let trimmed = raw.trim();
                let parsed = trimmed.parse::<f64>().map_err(|e| {
                    PlistError::MalformedXml(format!("invalid real '{trimmed}': {e}"))
                })?;
                Ok(PlistValue::Real(parsed))
            }
            "data" => {
                if self_closing {
                    Ok(PlistValue::Data(Vec::new()))
                } else {
                    let raw = self.read_raw_text_until_close("data")?;
                    Ok(PlistValue::Data(raw.into_bytes()))
                }
            }
            "array" => {
                if self_closing {
                    return Ok(PlistValue::Array(Vec::new()));
                }
                let mut items = Vec::new();
                while !self.peek_is_closing_tag("array")? {
                    items.push(self.parse_value(depth + 1)?);
                }
                self.consume_closing_tag("array")?;
                Ok(PlistValue::Array(items))
            }
            "dict" => {
                if self_closing {
                    return Ok(PlistValue::Dict(BTreeMap::new()));
                }
                let mut map = BTreeMap::new();
                while !self.peek_is_closing_tag("dict")? {
                    let (key_tag, key_self_closing) = self.parse_open_tag()?;
                    if key_tag != "key" {
                        return Err(PlistError::MalformedXml(format!(
                            "expected <key> inside <dict>, found <{key_tag}>"
                        )));
                    }
                    let key = if key_self_closing {
                        String::new()
                    } else {
                        self.read_raw_text_until_close("key")?
                    };
                    let val = self.parse_value(depth + 1)?;
                    map.insert(key, val);
                }
                self.consume_closing_tag("dict")?;
                Ok(PlistValue::Dict(map))
            }
            other => Err(PlistError::MalformedXml(format!(
                "unsupported plist tag <{other}>"
            ))),
        }
    }
}

fn unescape_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after.find(';') {
            let entity = &after[..semi_idx];
            let decoded = match entity {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_xml_plist_with_entities_comments_and_nested_containers() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <!-- comment -->
    <key>CFBundleIdentifier</key>
    <string>com.example.App &amp; Co</string>
    <key>RunAtLoad</key>
    <true/>
    <key>Disabled</key>
    <false />
    <key>StartInterval</key>
    <integer>1800</integer>
    <key>ProgramArguments</key>
    <array>
        <string>/Applications/My&quot;App.app/Contents/MacOS/app</string>
        <string>--daemon</string>
    </array>
    <key>LSArchitecturesForX86_64</key>
    <array><string>x86_64</string></array>
</dict>
</plist>"#;

        let parsed = parse_plist_str(xml).expect("parse xml plist");
        assert_eq!(
            parsed.get_str("CFBundleIdentifier"),
            Some("com.example.App & Co")
        );
        assert_eq!(parsed.get_bool("RunAtLoad"), Some(true));
        assert_eq!(parsed.get_bool("Disabled"), Some(false));
        assert_eq!(parsed.get_int("StartInterval"), Some(1800));
        assert_eq!(
            parsed.get_string_array("ProgramArguments"),
            Some(vec![
                "/Applications/My\"App.app/Contents/MacOS/app".to_string(),
                "--daemon".to_string(),
            ])
        );
        assert!(parsed.contains_key("LSArchitecturesForX86_64"));
    }

    #[test]
    fn parses_bplist00_roundtrip_and_utf16_strings() {
        let mut dict = BTreeMap::new();
        dict.insert(
            "CFBundleIdentifier".to_string(),
            PlistValue::String("dev.broomie.test".to_string()),
        );
        dict.insert(
            "CFBundleDisplayName".to_string(),
            PlistValue::String("Broomie 🧹".to_string()),
        );
        dict.insert("RunAtLoad".to_string(), PlistValue::Bool(true));
        dict.insert("Disabled".to_string(), PlistValue::Bool(false));
        dict.insert("StartInterval".to_string(), PlistValue::Int(3600));
        dict.insert(
            "LSArchitecturesForX86_64".to_string(),
            PlistValue::Array(vec![PlistValue::String("x86_64".to_string())]),
        );
        let root = PlistValue::Dict(dict);
        let raw = encode_bplist00(&root).expect("encode bplist00");
        assert!(raw.starts_with(b"bplist00"));

        let decoded = parse_plist_bytes(&raw).expect("decode bplist00");
        assert_eq!(decoded, root);
    }

    #[test]
    fn parses_handcrafted_minimal_bplist00_fixture() {
        // Independent handcrafted Apple bplist00:
        // Obj 0: Dict (1 entry): key=Obj 1 ("CFBundleIdentifier"), val=Obj 2 ("com.test.bin")
        // Header: 8 bytes ("bplist00")
        // Obj 0 @ 8:  0xD1, 0x01, 0x02  (3 bytes)
        // Obj 1 @ 11: 0x5F, 0x10, 0x12, b"CFBundleIdentifier" (21 bytes)
        // Obj 2 @ 32: 0x5C, b"com.test.bin" (13 bytes)
        // Offset table @ 45 (offset_int_size = 1): [8, 11, 32]
        // Trailer @ 48 (32 bytes)
        let mut bytes = Vec::from(*b"bplist00");
        let off0 = bytes.len() as u8; // 8
        bytes.extend_from_slice(&[0xD1, 0x01, 0x02]);
        let off1 = bytes.len() as u8; // 11
        bytes.extend_from_slice(&[0x5F, 0x10, 18]);
        bytes.extend_from_slice(b"CFBundleIdentifier");
        let off2 = bytes.len() as u8; // 32
        bytes.push(0x5C);
        bytes.extend_from_slice(b"com.test.bin");
        let offset_table_offset = bytes.len() as u64;
        bytes.extend_from_slice(&[off0, off1, off2]);
        let mut trailer = [0u8; 32];
        trailer[6] = 1; // offset_int_size
        trailer[7] = 1; // object_ref_size
        trailer[8..16].copy_from_slice(&3u64.to_be_bytes());
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes());
        trailer[24..32].copy_from_slice(&offset_table_offset.to_be_bytes());
        bytes.extend_from_slice(&trailer);

        let val = parse_plist_bytes(&bytes).expect("decode handcrafted bplist00");
        assert_eq!(val.get_str("CFBundleIdentifier"), Some("com.test.bin"));
    }

    #[test]
    fn bplist00_rejects_cycles_oob_offsets_and_length_overflows() {
        // 1. Cycle: Obj 0 is Array([Obj 0])
        let mut cyc = Vec::from(*b"bplist00");
        cyc.extend_from_slice(&[0xA1, 0x00]); // Obj 0 @ 8
        let off_tbl = cyc.len() as u64;
        cyc.push(8);
        let mut trailer = [0u8; 32];
        trailer[6] = 1;
        trailer[7] = 1;
        trailer[8..16].copy_from_slice(&1u64.to_be_bytes());
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes());
        trailer[24..32].copy_from_slice(&off_tbl.to_be_bytes());
        cyc.extend_from_slice(&trailer);
        assert!(matches!(
            parse_plist_bytes(&cyc),
            Err(PlistError::MalformedBinary(_))
        ));

        // 2. OOB string length
        let mut oob = Vec::from(*b"bplist00");
        oob.extend_from_slice(&[0x5F, 0x12, 0x7F, 0xFF, 0xFF, 0xFF]);
        let off_tbl2 = oob.len() as u64;
        oob.push(8);
        let mut trailer2 = [0u8; 32];
        trailer2[6] = 1;
        trailer2[7] = 1;
        trailer2[8..16].copy_from_slice(&1u64.to_be_bytes());
        trailer2[16..24].copy_from_slice(&0u64.to_be_bytes());
        trailer2[24..32].copy_from_slice(&off_tbl2.to_be_bytes());
        oob.extend_from_slice(&trailer2);
        assert!(matches!(
            parse_plist_bytes(&oob),
            Err(PlistError::MalformedBinary(_))
        ));

        // 3. Unknown bplist version
        assert!(matches!(
            parse_plist_bytes(b"bplist01_payload_bytes"),
            Err(PlistError::UnsupportedBinaryVersion)
        ));
    }

    #[test]
    fn parse_plist_file_rejects_symlinks() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let real = tmp.path().join("real.plist");
        std::fs::write(&real, "<dict><key>A</key><true/></dict>").expect("write real");
        #[cfg(unix)]
        {
            let link = tmp.path().join("link.plist");
            std::os::unix::fs::symlink(&real, &link).expect("symlink");
            assert!(matches!(
                parse_plist_file(&link),
                Err(PlistError::UnsafeFileType)
            ));
        }
        let parsed = parse_plist_file(&real).expect("parse regular plist");
        assert_eq!(parsed.get_bool("A"), Some(true));
    }
}
