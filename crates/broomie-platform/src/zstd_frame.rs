//! Pure-Rust RFC 8878 Zstandard (Zstd) frame encoder and decoder.
//!
//! Provides a zero-dependency, offline-safe Zstd frame codec used by
//! `broomie-storage` (`disk_snapshots`) and `broomie-analyzer` (`ncdu 2.6+`
//! out-of-core snapshots).

use std::borrow::Cow;
use std::sync::OnceLock;

use crate::PlatformError;

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MAGIC_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAGIC_MAX: u32 = 0x184D_2A5F;
const ZSTD_BLOCK_MAX_SIZE: usize = 128 * 1024;
const ZSTD_MAX_WINDOW_SIZE: u64 = 128 * 1024 * 1024;
const MAX_HUFFMAN_BITS: usize = 11;

const PREDEFINED_LL_COUNTS: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const PREDEFINED_LL_LOG: u8 = 6;

const PREDEFINED_ML_COUNTS: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const PREDEFINED_ML_LOG: u8 = 6;

const PREDEFINED_OF_COUNTS: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const PREDEFINED_OF_LOG: u8 = 5;

const LL_BASELINES: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];

const LL_EXTRA_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

const ML_BASELINES: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];

const ML_EXTRA_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

fn err_corrupt(msg: impl Into<String>) -> PlatformError {
    PlatformError::System(format!("zstd corrupt frame: {}", msg.into()))
}

// ---------------------------------------------------------------------------
// Pure-Rust XXH64 (RFC 8878 Content Checksum = low 32 bits of XXH64(seed=0))
// ---------------------------------------------------------------------------

const XXH_PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(XXH_PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(XXH_PRIME64_1)
}

#[inline]
fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
    let val = xxh64_round(0, val);
    (acc ^ val)
        .wrapping_mul(XXH_PRIME64_1)
        .wrapping_add(XXH_PRIME64_4)
}

#[inline]
fn read_u64_le_slice(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[inline]
fn read_u32_le_slice(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Computes the 64-bit xxHash (`XXH64`) of `input` with `seed`.
fn xxh64(input: &[u8], seed: u64) -> u64 {
    let len = input.len();
    let mut idx = 0usize;
    let mut h64: u64;

    if len >= 32 {
        let mut v1 = seed.wrapping_add(XXH_PRIME64_1).wrapping_add(XXH_PRIME64_2);
        let mut v2 = seed.wrapping_add(XXH_PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH_PRIME64_1);

        let limit = len - 32;
        while idx <= limit {
            v1 = xxh64_round(v1, read_u64_le_slice(&input[idx..idx + 8]));
            v2 = xxh64_round(v2, read_u64_le_slice(&input[idx + 8..idx + 16]));
            v3 = xxh64_round(v3, read_u64_le_slice(&input[idx + 16..idx + 24]));
            v4 = xxh64_round(v4, read_u64_le_slice(&input[idx + 24..idx + 32]));
            idx += 32;
        }

        h64 = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        h64 = xxh64_merge_round(h64, v4);
    } else {
        h64 = seed.wrapping_add(XXH_PRIME64_5);
    }

    h64 = h64.wrapping_add(len as u64);

    while idx + 8 <= len {
        let k1 = xxh64_round(0, read_u64_le_slice(&input[idx..idx + 8]));
        h64 ^= k1;
        h64 = h64
            .rotate_left(27)
            .wrapping_mul(XXH_PRIME64_1)
            .wrapping_add(XXH_PRIME64_4);
        idx += 8;
    }

    if idx + 4 <= len {
        let k1 = (read_u32_le_slice(&input[idx..idx + 4]) as u64).wrapping_mul(XXH_PRIME64_1);
        h64 ^= k1;
        h64 = h64
            .rotate_left(23)
            .wrapping_mul(XXH_PRIME64_2)
            .wrapping_add(XXH_PRIME64_3);
        idx += 4;
    }

    while idx < len {
        h64 ^= (input[idx] as u64).wrapping_mul(XXH_PRIME64_5);
        h64 = h64.rotate_left(11).wrapping_mul(XXH_PRIME64_1);
        idx += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(XXH_PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(XXH_PRIME64_3);
    h64 ^= h64 >> 32;
    h64
}

// ---------------------------------------------------------------------------
// Bitstream Readers & Writers
// ---------------------------------------------------------------------------

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, PlatformError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| err_corrupt("unexpected end of input"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_le(&mut self) -> Result<u16, PlatformError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u24_le(&mut self) -> Result<u32, PlatformError> {
        let s = self.read_slice(3)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], 0]))
    }

    fn read_u32_le(&mut self) -> Result<u32, PlatformError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64, PlatformError> {
        let s = self.read_slice(8)?;
        Ok(read_u64_le_slice(s))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], PlatformError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| err_corrupt("length overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| err_corrupt("unexpected end of input"))?;
        self.pos = end;
        Ok(slice)
    }
}

/// Forward LSB-first bitstream reader (used for FSE table descriptions).
struct ForwardBitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> ForwardBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn remaining_bits(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.bit_pos)
    }

    fn peek_bits(&self, count: u8) -> u32 {
        if count == 0 {
            return 0;
        }
        let start_byte = self.bit_pos / 8;
        let bit_offset = self.bit_pos % 8;
        let mut acc: u64 = 0;
        for i in 0..5usize {
            if let Some(&b) = self.data.get(start_byte + i) {
                acc |= (b as u64) << (i * 8);
            }
        }
        let mask = (1u64 << count) - 1;
        ((acc >> bit_offset) & mask) as u32
    }

    fn read_bits(&mut self, count: u8) -> Result<u32, PlatformError> {
        if (count as usize) > self.remaining_bits() {
            return Err(err_corrupt("FSE header truncated"));
        }
        let val = self.peek_bits(count);
        self.bit_pos += count as usize;
        Ok(val)
    }

    fn consume_bits(&mut self, count: u8) -> Result<(), PlatformError> {
        if (count as usize) > self.remaining_bits() {
            return Err(err_corrupt("FSE header truncated"));
        }
        self.bit_pos += count as usize;
        Ok(())
    }

    fn bytes_consumed(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }
}

/// Backward bitstream reader (used for Huffman literal streams, FSE weight
/// streams, and Zstd sequence streams).
struct BackwardBitReader<'a> {
    data: &'a [u8],
    bits_remaining: usize,
}

impl<'a> BackwardBitReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, PlatformError> {
        let Some(&last) = data.last() else {
            return Err(err_corrupt("empty backward bitstream"));
        };
        if last == 0 {
            return Err(err_corrupt("missing sentinel bit in backward bitstream"));
        }
        let sentinel_pos = 7 - (last.leading_zeros() as usize);
        let bits_remaining = (data.len() - 1) * 8 + sentinel_pos;
        Ok(Self {
            data,
            bits_remaining,
        })
    }

    fn bits_remaining(&self) -> usize {
        self.bits_remaining
    }

    /// Reads `count` bits (0..=32) from the top of the remaining bitstream.
    fn read_bits(&mut self, count: u8) -> Result<u32, PlatformError> {
        let n = count as usize;
        if n > self.bits_remaining {
            return Err(err_corrupt("backward bitstream underflow"));
        }
        let new_cursor = self.bits_remaining - n;
        let val = self.extract_range(new_cursor, self.bits_remaining);
        self.bits_remaining = new_cursor;
        Ok(val)
    }

    /// Reads up to `count` bits from the top, returning `(value, actual_bits_read)`
    /// without failing if fewer than `count` bits remain (used by 2-state FSE tail).
    fn read_bits_lossy(&mut self, count: u8) -> (u32, bool) {
        let n = count as usize;
        if n == 0 {
            return (0, false);
        }
        if n > self.bits_remaining {
            let rem = self.bits_remaining;
            let raw = self.extract_range(0, rem);
            let padded = raw << (n - rem);
            self.bits_remaining = 0;
            return (padded, true);
        }
        let new_cursor = self.bits_remaining - n;
        let val = self.extract_range(new_cursor, self.bits_remaining);
        self.bits_remaining = new_cursor;
        (val, false)
    }

    /// Peeks `count` bits (1..=16) from the top, zero-padding LSBs if fewer remain.
    fn peek_bits_padded(&self, count: u8) -> u32 {
        let n = count as usize;
        if self.bits_remaining >= n {
            self.extract_range(self.bits_remaining - n, self.bits_remaining)
        } else {
            let raw = self.extract_range(0, self.bits_remaining);
            raw << (n - self.bits_remaining)
        }
    }

    fn consume(&mut self, count: u8) -> Result<(), PlatformError> {
        let n = count as usize;
        if n > self.bits_remaining {
            return Err(err_corrupt("huffman stream underflow"));
        }
        self.bits_remaining -= n;
        Ok(())
    }

    #[inline]
    fn extract_range(&self, low_bit: usize, high_bit: usize) -> u32 {
        if low_bit >= high_bit {
            return 0;
        }
        let count = high_bit - low_bit;
        let start_byte = low_bit / 8;
        let bit_offset = low_bit % 8;
        let end_byte = (high_bit - 1) / 8;
        let mut acc: u64 = 0;
        for b_idx in (start_byte..=end_byte).rev() {
            acc = (acc << 8) | (self.data[b_idx] as u64);
        }
        let mask = if count == 32 {
            u32::MAX as u64
        } else {
            (1u64 << count) - 1
        };
        ((acc >> bit_offset) & mask) as u32
    }
}

/// Backward bitstream writer (pushes bits from bottom/LSB to top/MSB, finished with sentinel `1`).
struct BackwardBitWriter {
    buf: Vec<u8>,
    bit_container: u64,
    bit_pos: u8,
}

impl BackwardBitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            bit_container: 0,
            bit_pos: 0,
        }
    }

    #[inline]
    fn push_bits(&mut self, val: u32, count: u8) {
        if count == 0 {
            return;
        }
        let mask = if count == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << count) - 1
        };
        self.bit_container |= (u64::from(val) & mask) << self.bit_pos;
        self.bit_pos += count;
        while self.bit_pos >= 8 {
            self.buf.push((self.bit_container & 0xFF) as u8);
            self.bit_container >>= 8;
            self.bit_pos -= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.push_bits(1, 1);
        if self.bit_pos > 0 {
            self.buf.push((self.bit_container & 0xFF) as u8);
        }
        self.buf
    }
}

// ---------------------------------------------------------------------------
// FSE Table Construction & Decoding
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct FseDEntry {
    symbol: u8,
    nb_bits: u8,
    new_state_base: u16,
}

#[derive(Clone, Debug)]
struct FseDTable {
    accuracy_log: u8,
    entries: Vec<FseDEntry>,
}

impl FseDTable {
    fn from_normalized_counts(counts: &[i16], accuracy_log: u8) -> Result<Self, PlatformError> {
        if accuracy_log > 15 {
            return Err(err_corrupt("FSE accuracy_log exceeds 15"));
        }
        let table_size = 1usize << accuracy_log;
        let mut symbols = vec![0u8; table_size];
        let mut high_threshold = table_size - 1;
        let mut total_weight = 0usize;

        for (sym, &count) in counts.iter().enumerate() {
            if count == -1 {
                if total_weight >= table_size {
                    return Err(err_corrupt("FSE normalized counts exceed table_size"));
                }
                symbols[high_threshold] = sym as u8;
                high_threshold = high_threshold.saturating_sub(1);
                total_weight += 1;
            } else if count > 0 {
                total_weight += count as usize;
            } else if count < -1 {
                return Err(err_corrupt("invalid negative FSE count"));
            }
        }
        if total_weight != table_size {
            return Err(err_corrupt(
                "FSE normalized counts do not sum to table_size",
            ));
        }

        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let mask = table_size - 1;
        let mut pos = 0usize;

        // Place positive-count symbols into non-low-probability slots.
        let low_prob_count = table_size - 1 - high_threshold;
        let spread_limit = table_size - low_prob_count;

        for (sym, &count) in counts.iter().enumerate() {
            if count > 0 {
                for _ in 0..count {
                    symbols[pos] = sym as u8;
                    pos = (pos + step) & mask;
                    while pos >= spread_limit {
                        pos = (pos + step) & mask;
                    }
                }
            }
        }
        if pos != 0 {
            return Err(err_corrupt("FSE symbol spread failed to cover table"));
        }

        let mut symbol_next: Vec<u16> = counts
            .iter()
            .map(|&c| if c == -1 { 1 } else { c.max(0) as u16 })
            .collect();

        let mut entries = Vec::with_capacity(table_size);
        for &sym in &symbols {
            let next_state = symbol_next[sym as usize];
            if next_state == 0 {
                return Err(err_corrupt("FSE zero next_state"));
            }
            symbol_next[sym as usize] = next_state + 1;
            let nb_bits = accuracy_log - (next_state.ilog2() as u8);
            let new_state_base = ((next_state as usize) << nb_bits) - table_size;
            entries.push(FseDEntry {
                symbol: sym,
                nb_bits,
                new_state_base: new_state_base as u16,
            });
        }

        Ok(Self {
            accuracy_log,
            entries,
        })
    }

    fn from_rle(symbol: u8) -> Self {
        Self {
            accuracy_log: 0,
            entries: vec![FseDEntry {
                symbol,
                nb_bits: 0,
                new_state_base: 0,
            }],
        }
    }

    fn parse_and_build(
        data: &[u8],
        max_symbols: usize,
        max_accuracy_log: u8,
    ) -> Result<(Self, usize), PlatformError> {
        if data.is_empty() {
            return Err(err_corrupt("empty FSE table description"));
        }
        let mut br = ForwardBitReader::new(data);
        let accuracy_log = (br.read_bits(4)? as u8) + 5;
        if accuracy_log > max_accuracy_log {
            return Err(err_corrupt("FSE accuracy_log exceeds section limit"));
        }
        let table_size = 1i32 << accuracy_log;
        let mut remaining = table_size + 1;
        let mut threshold = table_size;
        let mut nb_bits = accuracy_log + 1;
        let mut counts = vec![0i16; max_symbols];
        let mut symbol = 0usize;

        while remaining > 1 {
            if symbol >= max_symbols {
                return Err(err_corrupt("FSE table has too many symbols"));
            }
            let max_val = (2 * threshold - 1) - remaining;
            let small_mask = (threshold - 1) as u32;
            let low_bits = br.peek_bits(nb_bits - 1) & small_mask;

            let val: i32;
            if (low_bits as i32) < max_val {
                br.consume_bits(nb_bits - 1)?;
                val = low_bits as i32;
            } else {
                let raw = br.read_bits(nb_bits)? as i32;
                if raw >= threshold {
                    val = raw - max_val;
                } else {
                    val = raw;
                }
            }

            let count = val - 1;
            remaining -= if count < 0 { -count } else { count };
            counts[symbol] = count as i16;
            symbol += 1;

            if count == 0 {
                loop {
                    let repeat = br.read_bits(2)? as usize;
                    symbol += repeat;
                    if repeat < 3 {
                        break;
                    }
                    if symbol > max_symbols {
                        return Err(err_corrupt("FSE zero-run exceeds max_symbols"));
                    }
                }
            }

            while remaining < threshold && nb_bits > 1 {
                nb_bits -= 1;
                threshold >>= 1;
            }
        }

        if remaining != 1 {
            return Err(err_corrupt("FSE normalized counts overshoot table_size"));
        }

        let used_len = symbol.min(max_symbols);
        let table = Self::from_normalized_counts(&counts[..used_len], accuracy_log)?;
        Ok((table, br.bytes_consumed()))
    }
}

struct FseDState<'a> {
    table: &'a FseDTable,
    state: usize,
}

impl<'a> FseDState<'a> {
    fn init(table: &'a FseDTable, br: &mut BackwardBitReader<'_>) -> Result<Self, PlatformError> {
        let state = if table.accuracy_log == 0 {
            0
        } else {
            br.read_bits(table.accuracy_log)? as usize
        };
        if state >= table.entries.len() {
            return Err(err_corrupt("FSE initial state out of bounds"));
        }
        Ok(Self { table, state })
    }

    #[inline]
    fn symbol(&self) -> u8 {
        self.table.entries[self.state].symbol
    }

    #[inline]
    fn update(&mut self, br: &mut BackwardBitReader<'_>) -> Result<(), PlatformError> {
        let entry = self.table.entries[self.state];
        let bits = br.read_bits(entry.nb_bits)? as usize;
        self.state = (entry.new_state_base as usize) + bits;
        Ok(())
    }

    #[inline]
    fn update_lossy(&mut self, br: &mut BackwardBitReader<'_>) -> bool {
        let entry = self.table.entries[self.state];
        let (bits, overflow) = br.read_bits_lossy(entry.nb_bits);
        if overflow {
            return true;
        }
        self.state = (entry.new_state_base as usize) + (bits as usize);
        false
    }
}

// ---------------------------------------------------------------------------
// FSE Compression Table (Inverted from FseDTable for 100% Bijective Encoding)
// ---------------------------------------------------------------------------

struct FseCTable {
    accuracy_log: u8,
    counts: Vec<i16>,
    /// `d_state_lookup[sym][next_state]` = `d_state` in `0..table_size`.
    d_state_lookup: Vec<Vec<u16>>,
}

impl FseCTable {
    fn from_normalized_counts(counts: &[i16], accuracy_log: u8) -> Result<Self, PlatformError> {
        let dtable = FseDTable::from_normalized_counts(counts, accuracy_log)?;
        let table_size = 1usize << accuracy_log;
        let mut d_state_lookup: Vec<Vec<u16>> = counts
            .iter()
            .map(|&c| {
                let len = if c == -1 {
                    2
                } else if c > 0 {
                    (c as usize) * 2
                } else {
                    0
                };
                vec![0u16; len]
            })
            .collect();

        let mut sym_next: Vec<usize> = counts
            .iter()
            .map(|&c| if c == -1 { 1 } else { c.max(0) as usize })
            .collect();

        for (d_state, entry) in dtable.entries.iter().enumerate() {
            let sym = entry.symbol as usize;
            let ns = sym_next[sym];
            sym_next[sym] += 1;
            d_state_lookup[sym][ns] = d_state as u16;
        }
        let _ = table_size;

        Ok(Self {
            accuracy_log,
            counts: counts.to_vec(),
            d_state_lookup,
        })
    }

    fn init_state(&self, sym: u8) -> u16 {
        let c = self.counts[sym as usize];
        let first_ns = if c == -1 { 1 } else { c as usize };
        self.d_state_lookup[sym as usize][first_ns]
    }

    fn encode_symbol(&self, state: &mut u16, sym: u8, bw: &mut BackwardBitWriter) {
        let table_size = 1usize << self.accuracy_log;
        let c = self.counts[sym as usize];
        let c_abs = if c == -1 { 1usize } else { c as usize };
        let max_bits_out = self.accuracy_log - (c_abs.ilog2() as u8);
        let min_state_plus = c_abs << max_bits_out;
        let x = (*state as usize) + table_size;
        let nb_bits = if x >= min_state_plus {
            max_bits_out
        } else {
            max_bits_out - 1
        };
        let low_mask = (1usize << nb_bits) - 1;
        bw.push_bits((x & low_mask) as u32, nb_bits);
        let next_state = x >> nb_bits;
        *state = self.d_state_lookup[sym as usize][next_state];
    }

    fn flush_state(&self, state: u16, bw: &mut BackwardBitWriter) {
        bw.push_bits(u32::from(state), self.accuracy_log);
    }
}

// ---------------------------------------------------------------------------
// Huffman Decoding & Encoding
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct HuffDEntry {
    symbol: u8,
    nb_bits: u8,
}

#[derive(Clone, Debug)]
struct HuffDTable {
    max_bits: u8,
    entries: Vec<HuffDEntry>,
}

impl HuffDTable {
    fn from_weights(weights: &[u8]) -> Result<Self, PlatformError> {
        if weights.is_empty() || weights.len() > 255 {
            return Err(err_corrupt("invalid Huffman weight count"));
        }

        let mut pow2_sum: u32 = 0;
        for &w in weights {
            if w > MAX_HUFFMAN_BITS as u8 {
                return Err(err_corrupt("Huffman weight exceeds max bits"));
            }
            if w > 0 {
                pow2_sum = pow2_sum
                    .checked_add(1u32 << (w - 1))
                    .ok_or_else(|| err_corrupt("Huffman weight sum overflow"))?;
            }
        }
        if pow2_sum == 0 {
            return Err(err_corrupt("all Huffman weights are zero"));
        }

        let mut max_bits = 1u8;
        while (1u32 << max_bits) <= pow2_sum {
            max_bits += 1;
            if (max_bits as usize) > MAX_HUFFMAN_BITS {
                return Err(err_corrupt("Huffman max_bits exceeds 11"));
            }
        }
        let table_size = 1u32 << max_bits;
        let rem = table_size - pow2_sum;
        if !rem.is_power_of_two() {
            return Err(err_corrupt("last Huffman weight is not a power of 2"));
        }
        let last_weight = (rem.trailing_zeros() as u8) + 1;
        if (last_weight as usize) > MAX_HUFFMAN_BITS {
            return Err(err_corrupt("deduced last Huffman weight exceeds 11"));
        }

        let num_symbols = weights.len() + 1;
        let mut all_weights = Vec::with_capacity(num_symbols);
        all_weights.extend_from_slice(weights);
        all_weights.push(last_weight);

        let mut rank_count = [0u32; MAX_HUFFMAN_BITS + 1];
        for &w in &all_weights {
            rank_count[w as usize] += 1;
        }

        let mut code_start = [0u32; MAX_HUFFMAN_BITS + 1];
        let mut val = 0u32;
        for w in 1..=(max_bits as usize) {
            code_start[w] = val;
            val = (val + rank_count[w]) >> 1;
        }

        let mut entries = vec![
            HuffDEntry {
                symbol: 0,
                nb_bits: 0,
            };
            table_size as usize
        ];

        for (sym, &w) in all_weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let nb_bits = max_bits + 1 - w;
            let code = code_start[w as usize];
            code_start[w as usize] += 1;
            let shift = (w - 1) as usize;
            let fill_count = 1usize << shift;
            let base = (code as usize) << shift;
            if base + fill_count > entries.len() {
                return Err(err_corrupt("Huffman code table overflow"));
            }
            for entry in &mut entries[base..base + fill_count] {
                *entry = HuffDEntry {
                    symbol: sym as u8,
                    nb_bits,
                };
            }
        }

        Ok(Self { max_bits, entries })
    }

    fn parse_header(data: &[u8]) -> Result<(Self, usize), PlatformError> {
        let header_byte = *data
            .first()
            .ok_or_else(|| err_corrupt("missing Huffman header byte"))?;
        if header_byte < 128 {
            let compressed_size = header_byte as usize;
            if compressed_size == 0 || data.len() < 1 + compressed_size {
                return Err(err_corrupt("truncated FSE-compressed Huffman weights"));
            }
            let payload = &data[1..1 + compressed_size];
            let (fse_table, fse_hdr_len) = FseDTable::parse_and_build(payload, 12, 6)?;
            if fse_hdr_len >= payload.len() {
                return Err(err_corrupt("missing FSE weight bitstream"));
            }
            let mut br = BackwardBitReader::new(&payload[fse_hdr_len..])?;
            let mut state1 = FseDState::init(&fse_table, &mut br)?;
            let mut state2 = FseDState::init(&fse_table, &mut br)?;
            let mut weights = Vec::with_capacity(255);

            loop {
                weights.push(state1.symbol());
                if weights.len() > 255 {
                    return Err(err_corrupt("Huffman weight stream exceeds 255 symbols"));
                }
                if state1.update_lossy(&mut br) {
                    weights.push(state2.symbol());
                    break;
                }
                weights.push(state2.symbol());
                if weights.len() > 255 {
                    return Err(err_corrupt("Huffman weight stream exceeds 255 symbols"));
                }
                if state2.update_lossy(&mut br) {
                    weights.push(state1.symbol());
                    break;
                }
            }
            if weights.len() > 255 {
                return Err(err_corrupt("Huffman weight stream exceeds 255 symbols"));
            }
            let table = Self::from_weights(&weights)?;
            Ok((table, 1 + compressed_size))
        } else {
            let num_symbols = (header_byte - 127) as usize;
            let byte_count = num_symbols.div_ceil(2);
            if data.len() < 1 + byte_count {
                return Err(err_corrupt("truncated direct 4-bit Huffman weights"));
            }
            let mut weights = Vec::with_capacity(num_symbols);
            for i in 0..num_symbols {
                let b = data[1 + (i / 2)];
                let w = if i % 2 == 0 { b >> 4 } else { b & 0x0F };
                weights.push(w);
            }
            let table = Self::from_weights(&weights)?;
            Ok((table, 1 + byte_count))
        }
    }

    fn decode_stream(
        &self,
        stream: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), PlatformError> {
        let mut br = BackwardBitReader::new(stream)?;
        let out_start = out.len();
        out.reserve(expected_len);
        for _ in 0..expected_len {
            let idx = br.peek_bits_padded(self.max_bits) as usize;
            let entry = self.entries[idx];
            if entry.nb_bits == 0 {
                return Err(err_corrupt("invalid Huffman bit sequence"));
            }
            br.consume(entry.nb_bits)?;
            out.push(entry.symbol);
        }
        if br.bits_remaining() != 0 {
            return Err(err_corrupt("trailing bits in Huffman literal stream"));
        }
        debug_assert_eq!(out.len() - out_start, expected_len);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Frame & Block Decoder
// ---------------------------------------------------------------------------

static PREDEFINED_LL_TABLE: OnceLock<FseDTable> = OnceLock::new();
static PREDEFINED_OF_TABLE: OnceLock<FseDTable> = OnceLock::new();
static PREDEFINED_ML_TABLE: OnceLock<FseDTable> = OnceLock::new();

fn predefined_seq_fse_table(
    cell: &'static OnceLock<FseDTable>,
    counts: &[i16],
    accuracy_log: u8,
) -> Result<&'static FseDTable, PlatformError> {
    if let Some(table) = cell.get() {
        return Ok(table);
    }
    let built = FseDTable::from_normalized_counts(counts, accuracy_log)?;
    drop(cell.set(built));
    cell.get()
        .ok_or_else(|| err_corrupt("failed to initialize predefined FSE table"))
}

struct FrameState {
    window_size: u64,
    prev_huff: Option<HuffDTable>,
    prev_ll: Option<Cow<'static, FseDTable>>,
    prev_of: Option<Cow<'static, FseDTable>>,
    prev_ml: Option<Cow<'static, FseDTable>>,
    rep: [usize; 3],
}

/// Decodes a Zstandard (RFC 8878) byte stream into decompressed bytes, rejecting
/// corrupt/truncated frames and enforcing `max_output_bytes`.
pub fn decompress_zstd_frame(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, PlatformError> {
    if input.is_empty() {
        return Err(err_corrupt("empty input"));
    }

    let mut cur = ByteCursor::new(input);
    let mut output = Vec::new();
    let mut frames_decoded = 0usize;

    while cur.remaining() > 0 {
        let magic = cur.read_u32_le()?;
        if (ZSTD_SKIPPABLE_MAGIC_MIN..=ZSTD_SKIPPABLE_MAGIC_MAX).contains(&magic) {
            let skip_size = cur.read_u32_le()? as usize;
            let _ = cur.read_slice(skip_size)?;
            frames_decoded += 1;
            continue;
        }
        if magic != ZSTD_MAGIC {
            return Err(err_corrupt(format!("unexpected magic 0x{magic:08X}")));
        }

        let fhd = cur.read_u8()?;
        let fcs_flag = (fhd >> 6) & 0x03;
        let single_segment = ((fhd >> 5) & 1) != 0;
        let unused_bit = (fhd >> 4) & 1;
        let reserved_bit = (fhd >> 3) & 1;
        let checksum_flag = ((fhd >> 2) & 1) != 0;
        let dict_id_flag = fhd & 0x03;

        if unused_bit != 0 || reserved_bit != 0 {
            return Err(err_corrupt("reserved/unused frame header bits set"));
        }

        let mut window_size: u64 = 0;
        if !single_segment {
            let wd = cur.read_u8()?;
            let exp = (wd >> 3) as u32;
            let mantissa = (wd & 0x07) as u64;
            let window_base = 1u64 << (10 + exp);
            window_size = window_base + (window_base >> 3) * mantissa;
            if window_size > ZSTD_MAX_WINDOW_SIZE {
                return Err(err_corrupt(format!(
                    "window_size {window_size} exceeds maximum {ZSTD_MAX_WINDOW_SIZE}"
                )));
            }
        }

        let dict_id: u32 = match dict_id_flag {
            0 => 0,
            1 => u32::from(cur.read_u8()?),
            2 => u32::from(cur.read_u16_le()?),
            3 => cur.read_u32_le()?,
            _ => unreachable!(),
        };
        if dict_id != 0 {
            return Err(PlatformError::Unsupported(format!(
                "zstd external dictionary ID {dict_id} is not supported"
            )));
        }

        let frame_content_size: Option<u64> = match (fcs_flag, single_segment) {
            (0, false) => None,
            (0, true) => Some(u64::from(cur.read_u8()?)),
            (1, _) => Some(u64::from(cur.read_u16_le()?) + 256),
            (2, _) => Some(u64::from(cur.read_u32_le()?)),
            (3, _) => Some(cur.read_u64_le()?),
            _ => unreachable!(),
        };

        if let Some(fcs) = frame_content_size {
            if single_segment {
                if fcs > ZSTD_MAX_WINDOW_SIZE {
                    return Err(err_corrupt(format!(
                        "single-segment frame content size {fcs} exceeds maximum window {ZSTD_MAX_WINDOW_SIZE}"
                    )));
                }
                window_size = fcs;
            }
            if fcs > max_output_bytes as u64
                || (output.len() as u64).saturating_add(fcs) > max_output_bytes as u64
            {
                return Err(err_corrupt(format!(
                    "frame content size {fcs} exceeds max_output_bytes ({max_output_bytes})"
                )));
            }
        }

        let frame_out_start = output.len();
        let mut state = FrameState {
            window_size,
            prev_huff: None,
            prev_ll: None,
            prev_of: None,
            prev_ml: None,
            rep: [1, 4, 8],
        };

        let mut literals_scratch = Vec::new();
        loop {
            let block_hdr = cur.read_u24_le()?;
            let last_block = (block_hdr & 1) != 0;
            let block_type = (block_hdr >> 1) & 0x03;
            let block_size = (block_hdr >> 3) as usize;

            match block_type {
                0 => {
                    // Raw_Block
                    if block_size > ZSTD_BLOCK_MAX_SIZE {
                        return Err(err_corrupt("raw block exceeds 128 KiB"));
                    }
                    let raw = cur.read_slice(block_size)?;
                    ensure_output_capacity(&output, block_size, max_output_bytes)?;
                    output.extend_from_slice(raw);
                }
                1 => {
                    // RLE_Block
                    if block_size > ZSTD_BLOCK_MAX_SIZE {
                        return Err(err_corrupt("RLE block exceeds 128 KiB"));
                    }
                    let byte = cur.read_u8()?;
                    ensure_output_capacity(&output, block_size, max_output_bytes)?;
                    output.resize(output.len() + block_size, byte);
                }
                2 => {
                    // Compressed_Block
                    if block_size > ZSTD_BLOCK_MAX_SIZE {
                        return Err(err_corrupt("compressed block exceeds 128 KiB"));
                    }
                    let block_data = cur.read_slice(block_size)?;
                    decode_compressed_block(
                        block_data,
                        &mut state,
                        frame_out_start,
                        max_output_bytes,
                        &mut literals_scratch,
                        &mut output,
                    )?;
                }
                _ => {
                    return Err(err_corrupt("reserved block type 3"));
                }
            }

            if last_block {
                break;
            }
        }

        let frame_len = (output.len() - frame_out_start) as u64;
        if let Some(fcs) = frame_content_size
            && frame_len != fcs
        {
            return Err(err_corrupt(format!(
                "decoded frame length {frame_len} != declared Frame_Content_Size {fcs}"
            )));
        }

        if checksum_flag {
            let expected_crc = cur.read_u32_le()?;
            let actual_crc = (xxh64(&output[frame_out_start..], 0) & 0xFFFF_FFFF) as u32;
            if expected_crc != actual_crc {
                return Err(err_corrupt(format!(
                    "XXH64 checksum mismatch: expected 0x{expected_crc:08X}, got 0x{actual_crc:08X}"
                )));
            }
        }

        frames_decoded += 1;
    }

    if frames_decoded == 0 {
        return Err(err_corrupt("no Zstd frames decoded"));
    }

    Ok(output)
}

#[inline]
fn ensure_literals_bounds(
    output: &[u8],
    regen_size: usize,
    max_output_bytes: usize,
) -> Result<(), PlatformError> {
    if regen_size > ZSTD_BLOCK_MAX_SIZE {
        return Err(err_corrupt(format!(
            "literals size {regen_size} exceeds 128 KiB block limit"
        )));
    }
    ensure_output_capacity(output, regen_size, max_output_bytes)
}

#[inline]
fn ensure_output_capacity(
    output: &[u8],
    add: usize,
    max_output_bytes: usize,
) -> Result<(), PlatformError> {
    let new_len = output
        .len()
        .checked_add(add)
        .ok_or_else(|| err_corrupt("output size overflow"))?;
    if new_len > max_output_bytes {
        return Err(err_corrupt(format!(
            "decompressed size {new_len} exceeds max_output_bytes ({max_output_bytes})"
        )));
    }
    Ok(())
}

fn decode_compressed_block(
    block_data: &[u8],
    state: &mut FrameState,
    frame_out_start: usize,
    max_output_bytes: usize,
    literals: &mut Vec<u8>,
    output: &mut Vec<u8>,
) -> Result<(), PlatformError> {
    let block_out_start = output.len();
    let mut bcur = ByteCursor::new(block_data);

    // 1. Literals_Section
    literals.clear();
    let lit_b0 = bcur.read_u8()?;
    let lit_type = lit_b0 & 0x03;
    let size_fmt = (lit_b0 >> 2) & 0x03;

    match lit_type {
        0 => {
            // Raw_Literals_Block
            let regen_size = decode_raw_rle_lit_len(lit_b0, size_fmt, &mut bcur)?;
            ensure_literals_bounds(output, regen_size, max_output_bytes)?;
            let raw = bcur.read_slice(regen_size)?;
            literals.extend_from_slice(raw);
        }
        1 => {
            // RLE_Literals_Block
            let regen_size = decode_raw_rle_lit_len(lit_b0, size_fmt, &mut bcur)?;
            ensure_literals_bounds(output, regen_size, max_output_bytes)?;
            let byte = bcur.read_u8()?;
            literals.resize(regen_size, byte);
        }
        2 | 3 => {
            // Compressed (2) or Treeless (3)
            let (num_streams, regen_size, comp_size) =
                decode_comp_lit_header(lit_b0, size_fmt, &mut bcur)?;
            ensure_literals_bounds(output, regen_size, max_output_bytes)?;
            if comp_size > ZSTD_BLOCK_MAX_SIZE {
                return Err(err_corrupt(
                    "compressed literals size exceeds 128 KiB block limit",
                ));
            }
            let payload = bcur.read_slice(comp_size)?;

            let (tree_hdr_len, use_tree) = if lit_type == 2 {
                let (huff, hdr_len) = HuffDTable::parse_header(payload)?;
                state.prev_huff = Some(huff);
                (hdr_len, state.prev_huff.as_ref())
            } else {
                (0usize, state.prev_huff.as_ref())
            };

            let huff = use_tree.ok_or_else(|| {
                err_corrupt("treeless literals block without previous Huffman table")
            })?;
            let streams = payload
                .get(tree_hdr_len..)
                .ok_or_else(|| err_corrupt("Huffman stream offset out of range"))?;

            if regen_size == 0 {
                if !streams.is_empty() {
                    return Err(err_corrupt("non-empty stream for 0-byte literals"));
                }
            } else if num_streams == 1 {
                huff.decode_stream(streams, regen_size, literals)?;
            } else {
                if regen_size < 6 {
                    return Err(err_corrupt(
                        "4-stream literals block with regenerated_size < 6",
                    ));
                }
                if streams.len() < 6 {
                    return Err(err_corrupt(
                        "missing 6-byte jump table for 4-stream literals",
                    ));
                }
                let s1 = u16::from_le_bytes([streams[0], streams[1]]) as usize;
                let s2 = u16::from_le_bytes([streams[2], streams[3]]) as usize;
                let s3 = u16::from_le_bytes([streams[4], streams[5]]) as usize;
                let total_streams = streams.len() - 6;
                let sum123 = s1
                    .checked_add(s2)
                    .and_then(|v| v.checked_add(s3))
                    .ok_or_else(|| err_corrupt("4-stream jump table overflow"))?;
                if sum123 > total_streams {
                    return Err(err_corrupt(
                        "4-stream jump table sizes exceed compressed size",
                    ));
                }
                let s4 = total_streams - sum123;
                let p1 = 6;
                let p2 = p1 + s1;
                let p3 = p2 + s2;
                let p4 = p3 + s3;
                let chunk_len = regen_size.div_ceil(4);
                let last_len = regen_size - 3 * chunk_len;

                huff.decode_stream(&streams[p1..p2], chunk_len, literals)?;
                huff.decode_stream(&streams[p2..p3], chunk_len, literals)?;
                huff.decode_stream(&streams[p3..p4], chunk_len, literals)?;
                huff.decode_stream(&streams[p4..p4 + s4], last_len, literals)?;
            }
        }
        _ => unreachable!(),
    }

    // 2. Sequences_Section
    let seq_b0 = bcur.read_u8()?;
    let num_sequences = if seq_b0 == 0 {
        0usize
    } else if seq_b0 < 128 {
        seq_b0 as usize
    } else if seq_b0 < 255 {
        let seq_b1 = bcur.read_u8()? as usize;
        (((seq_b0 as usize) - 128) << 8) + seq_b1
    } else {
        let seq_b12 = bcur.read_u16_le()? as usize;
        seq_b12 + 0x7F00
    };

    let mut lit_pos = 0usize;

    if num_sequences > 0 {
        let modes = bcur.read_u8()?;
        if (modes & 0x03) != 0 {
            return Err(err_corrupt("reserved bits set in Symbol_Compression_Modes"));
        }
        let ll_mode = (modes >> 6) & 0x03;
        let of_mode = (modes >> 4) & 0x03;
        let ml_mode = (modes >> 2) & 0x03;

        update_seq_fse_table(
            ll_mode,
            &mut bcur,
            &PREDEFINED_LL_TABLE,
            &PREDEFINED_LL_COUNTS,
            PREDEFINED_LL_LOG,
            35,
            9,
            &mut state.prev_ll,
        )?;
        update_seq_fse_table(
            of_mode,
            &mut bcur,
            &PREDEFINED_OF_TABLE,
            &PREDEFINED_OF_COUNTS,
            PREDEFINED_OF_LOG,
            31,
            8,
            &mut state.prev_of,
        )?;
        update_seq_fse_table(
            ml_mode,
            &mut bcur,
            &PREDEFINED_ML_TABLE,
            &PREDEFINED_ML_COUNTS,
            PREDEFINED_ML_LOG,
            52,
            9,
            &mut state.prev_ml,
        )?;

        let seq_stream = bcur.read_slice(bcur.remaining())?;
        let mut br = BackwardBitReader::new(seq_stream)?;

        let ll_ref = state
            .prev_ll
            .as_deref()
            .ok_or_else(|| err_corrupt("missing LL FSE table"))?;
        let of_ref = state
            .prev_of
            .as_deref()
            .ok_or_else(|| err_corrupt("missing OF FSE table"))?;
        let ml_ref = state
            .prev_ml
            .as_deref()
            .ok_or_else(|| err_corrupt("missing ML FSE table"))?;

        let mut ll_state = FseDState::init(ll_ref, &mut br)?;
        let mut of_state = FseDState::init(of_ref, &mut br)?;
        let mut ml_state = FseDState::init(ml_ref, &mut br)?;

        for seq_idx in 0..num_sequences {
            let ll_code = ll_state.symbol() as usize;
            let of_code = of_state.symbol();
            let ml_code = ml_state.symbol() as usize;

            if ll_code >= LL_BASELINES.len() || ml_code >= ML_BASELINES.len() || of_code > 31 {
                return Err(err_corrupt("sequence symbol code out of bounds"));
            }

            let of_extra = br.read_bits(of_code)?;
            let ml_extra = br.read_bits(ML_EXTRA_BITS[ml_code])?;
            let ll_extra = br.read_bits(LL_EXTRA_BITS[ll_code])?;

            let off_val = ((1u64 << of_code) + u64::from(of_extra)) as usize;
            let ml = (ML_BASELINES[ml_code] + ml_extra) as usize;
            let ll = (LL_BASELINES[ll_code] + ll_extra) as usize;

            let lit_end = lit_pos
                .checked_add(ll)
                .ok_or_else(|| err_corrupt("literal length overflow"))?;
            if lit_end > literals.len() {
                return Err(err_corrupt(
                    "sequence literal length exceeds literals section",
                ));
            }

            ensure_output_capacity(output, ll.saturating_add(ml), max_output_bytes)?;
            output.extend_from_slice(&literals[lit_pos..lit_end]);
            lit_pos = lit_end;

            let actual_offset = resolve_offset(off_val, ll, &mut state.rep)?;
            let frame_decoded_len = output.len() - frame_out_start;
            if actual_offset == 0
                || actual_offset > frame_decoded_len
                || (actual_offset as u64) > state.window_size
            {
                return Err(err_corrupt(format!(
                    "match offset {actual_offset} out of frame/window bounds (decoded={frame_decoded_len}, window={})",
                    state.window_size
                )));
            }

            let match_start = output.len() - actual_offset;
            if actual_offset >= ml {
                output.extend_from_within(match_start..match_start + ml);
            } else {
                for i in 0..ml {
                    let b = output[match_start + (i % actual_offset)];
                    output.push(b);
                }
            }

            if output.len() - block_out_start > ZSTD_BLOCK_MAX_SIZE {
                return Err(err_corrupt("decoded compressed block exceeds 128 KiB"));
            }

            if seq_idx + 1 < num_sequences {
                ll_state.update(&mut br)?;
                ml_state.update(&mut br)?;
                of_state.update(&mut br)?;
            }
        }

        if br.bits_remaining() != 0 {
            return Err(err_corrupt("trailing bits in sequence bitstream"));
        }
    }

    // Trailing literals after all sequences
    let rem_literals = literals.len() - lit_pos;
    if rem_literals > 0 {
        ensure_output_capacity(output, rem_literals, max_output_bytes)?;
        output.extend_from_slice(&literals[lit_pos..]);
    }

    if output.len() - block_out_start > ZSTD_BLOCK_MAX_SIZE {
        return Err(err_corrupt("decoded block exceeds 128 KiB"));
    }

    Ok(())
}

fn decode_raw_rle_lit_len(
    b0: u8,
    size_fmt: u8,
    cur: &mut ByteCursor<'_>,
) -> Result<usize, PlatformError> {
    match size_fmt {
        0 | 2 => Ok((b0 >> 3) as usize),
        1 => {
            let b1 = cur.read_u8()? as usize;
            Ok(((b0 >> 4) as usize) | (b1 << 4))
        }
        3 => {
            let b1 = cur.read_u8()? as usize;
            let b2 = cur.read_u8()? as usize;
            Ok(((b0 >> 4) as usize) | (b1 << 4) | (b2 << 12))
        }
        _ => unreachable!(),
    }
}

fn decode_comp_lit_header(
    b0: u8,
    size_fmt: u8,
    cur: &mut ByteCursor<'_>,
) -> Result<(usize, usize, usize), PlatformError> {
    match size_fmt {
        0 | 1 => {
            let b1 = cur.read_u8()? as u32;
            let b2 = cur.read_u8()? as u32;
            let val = u32::from(b0) | (b1 << 8) | (b2 << 16);
            let regen = ((val >> 4) & 0x3FF) as usize;
            let comp = ((val >> 14) & 0x3FF) as usize;
            let streams = if size_fmt == 0 { 1 } else { 4 };
            Ok((streams, regen, comp))
        }
        2 => {
            let b1 = cur.read_u8()? as u32;
            let b2 = cur.read_u8()? as u32;
            let b3 = cur.read_u8()? as u32;
            let val = u32::from(b0) | (b1 << 8) | (b2 << 16) | (b3 << 24);
            let regen = ((val >> 4) & 0x3FFF) as usize;
            let comp = ((val >> 18) & 0x3FFF) as usize;
            Ok((4, regen, comp))
        }
        3 => {
            let b1 = cur.read_u8()? as u64;
            let b2 = cur.read_u8()? as u64;
            let b3 = cur.read_u8()? as u64;
            let b4 = cur.read_u8()? as u64;
            let val = u64::from(b0) | (b1 << 8) | (b2 << 16) | (b3 << 24) | (b4 << 32);
            let regen = ((val >> 4) & 0x3_FFFF) as usize;
            let comp = ((val >> 22) & 0x3_FFFF) as usize;
            Ok((4, regen, comp))
        }
        _ => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
fn update_seq_fse_table(
    mode: u8,
    cur: &mut ByteCursor<'_>,
    predefined_cell: &'static OnceLock<FseDTable>,
    predefined_counts: &[i16],
    predefined_log: u8,
    max_sym: u8,
    max_log: u8,
    slot: &mut Option<Cow<'static, FseDTable>>,
) -> Result<(), PlatformError> {
    if mode == 3 {
        if slot.is_none() {
            return Err(err_corrupt("FSE Repeat_Mode used without previous table"));
        }
        return Ok(());
    }
    let resolved = resolve_seq_fse_table(
        mode,
        cur,
        predefined_cell,
        predefined_counts,
        predefined_log,
        max_sym,
        max_log,
        slot.as_ref(),
    )?;
    *slot = Some(resolved);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_seq_fse_table(
    mode: u8,
    cur: &mut ByteCursor<'_>,
    predefined_cell: &'static OnceLock<FseDTable>,
    predefined_counts: &[i16],
    predefined_log: u8,
    max_sym: u8,
    max_log: u8,
    prev: Option<&Cow<'static, FseDTable>>,
) -> Result<Cow<'static, FseDTable>, PlatformError> {
    match mode {
        0 => Ok(Cow::Borrowed(predefined_seq_fse_table(
            predefined_cell,
            predefined_counts,
            predefined_log,
        )?)),
        1 => {
            let sym = cur.read_u8()?;
            if sym > max_sym {
                return Err(err_corrupt("RLE sequence symbol out of range"));
            }
            Ok(Cow::Owned(FseDTable::from_rle(sym)))
        }
        2 => {
            let rem = cur.data.get(cur.pos..).unwrap_or(&[]);
            let (table, used) = FseDTable::parse_and_build(rem, (max_sym as usize) + 1, max_log)?;
            let _ = cur.read_slice(used)?;
            Ok(Cow::Owned(table))
        }
        3 => prev
            .cloned()
            .ok_or_else(|| err_corrupt("FSE Repeat_Mode used without previous table")),
        _ => unreachable!(),
    }
}

#[inline]
fn resolve_offset(off_val: usize, ll: usize, rep: &mut [usize; 3]) -> Result<usize, PlatformError> {
    if off_val > 3 {
        let actual = off_val - 3;
        rep[2] = rep[1];
        rep[1] = rep[0];
        rep[0] = actual;
        return Ok(actual);
    }
    let idx = if ll == 0 { off_val } else { off_val - 1 };
    match idx {
        0 => Ok(rep[0]),
        1 => {
            rep.swap(0, 1);
            Ok(rep[0])
        }
        2 => {
            let actual = rep[2];
            rep[2] = rep[1];
            rep[1] = rep[0];
            rep[0] = actual;
            Ok(actual)
        }
        3 => {
            let actual = rep[0]
                .checked_sub(1)
                .filter(|&v| v > 0)
                .ok_or_else(|| err_corrupt("invalid repeat offset -1 underflow"))?;
            rep[2] = rep[1];
            rep[1] = rep[0];
            rep[0] = actual;
            Ok(actual)
        }
        _ => Err(err_corrupt("invalid repeat offset index")),
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 8878 Zstd Frame Encoder
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct EncSequence {
    ll: usize,
    off_val: usize,
    ml: usize,
}

fn ll_code_and_extra(ll: usize) -> (u8, u32, u8) {
    if ll < 16 {
        return (ll as u8, 0, 0);
    }
    for code in 16..LL_BASELINES.len() {
        let base = LL_BASELINES[code] as usize;
        let bits = LL_EXTRA_BITS[code];
        let span = 1usize << bits;
        if ll >= base && ll < base + span {
            return (code as u8, (ll - base) as u32, bits);
        }
    }
    (35, (ll - 65536) as u32, 16)
}

fn ml_code_and_extra(ml: usize) -> (u8, u32, u8) {
    if ml < 35 {
        return ((ml - 3) as u8, 0, 0);
    }
    for code in 32..ML_BASELINES.len() {
        let base = ML_BASELINES[code] as usize;
        let bits = ML_EXTRA_BITS[code];
        let span = 1usize << bits;
        if ml >= base && ml < base + span {
            return (code as u8, (ml - base) as u32, bits);
        }
    }
    (52, (ml - 65539) as u32, 16)
}

#[inline]
fn of_code_and_extra(off_val: usize) -> (u8, u32) {
    let code = off_val.ilog2() as u8;
    let extra = (off_val - (1usize << code)) as u32;
    (code, extra)
}

/// Compresses `input` into a self-contained, valid RFC 8878 Zstd frame, rejecting
/// inputs larger than `u32::MAX` bytes.
pub fn try_compress_zstd_frame(input: &[u8]) -> Result<Vec<u8>, PlatformError> {
    if input.len() > u32::MAX as usize {
        return Err(PlatformError::Unsupported(format!(
            "zstd input length {} exceeds u32::MAX limit",
            input.len()
        )));
    }
    Ok(compress_zstd_frame(input))
}

/// Compresses `input` into a self-contained, valid RFC 8878 Zstd frame
/// (`0xFD2FB528`, declared content size, RLE/Raw/Compressed blocks <= 128 KiB,
/// and XXH64 content checksum).
pub fn compress_zstd_frame(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(4096) + 32);
    out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());

    let total_len = input.len();
    let single_segment = total_len <= ZSTD_BLOCK_MAX_SIZE;
    let fcs_flag: u8 = if total_len < 256 && single_segment {
        0
    } else if (256..=65_791).contains(&total_len) {
        1
    } else if total_len <= u32::MAX as usize {
        2
    } else {
        3
    };

    // Checksum_Flag = 1 (bit 2), Dict_ID_Flag = 0 (bits 0..1)
    let fhd = (fcs_flag << 6) | (u8::from(single_segment) << 5) | 0x04;
    out.push(fhd);

    if !single_segment {
        // Window_Descriptor for 128 KiB: Exponent = 7 (1 << 17 = 128 KiB), Mantissa = 0
        out.push(7 << 3);
    }

    match fcs_flag {
        0 => out.push(total_len as u8),
        1 => out.extend_from_slice(&((total_len - 256) as u16).to_le_bytes()),
        2 => out.extend_from_slice(&(total_len as u32).to_le_bytes()),
        3 => out.extend_from_slice(&(total_len as u64).to_le_bytes()),
        _ => unreachable!(),
    }

    if input.is_empty() {
        // Empty Raw_Block with Last_Block = 1
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        let crc = (xxh64(input, 0) & 0xFFFF_FFFF) as u32;
        out.extend_from_slice(&crc.to_le_bytes());
        return out;
    }

    let ll_ct = FseCTable::from_normalized_counts(&PREDEFINED_LL_COUNTS, PREDEFINED_LL_LOG).ok();
    let of_ct = FseCTable::from_normalized_counts(&PREDEFINED_OF_COUNTS, PREDEFINED_OF_LOG).ok();
    let ml_ct = FseCTable::from_normalized_counts(&PREDEFINED_ML_COUNTS, PREDEFINED_ML_LOG).ok();

    let mut rep = [1usize, 4, 8];
    let mut offset = 0usize;
    let mut scratch_block = Vec::new();
    let mut hash_table = vec![u32::MAX; 1 << 15];

    while offset < total_len {
        let chunk_end = (offset + ZSTD_BLOCK_MAX_SIZE).min(total_len);
        let chunk = &input[offset..chunk_end];
        let is_last = chunk_end == total_len;
        let last_flag = u32::from(is_last);

        let first_byte = chunk[0];
        if chunk.iter().all(|&b| b == first_byte) {
            // RLE_Block (Block_Type = 1)
            let hdr = last_flag | (1 << 1) | ((chunk.len() as u32) << 3);
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            out.push(first_byte);
            // Update repeat offsets only if needed? RLE block doesn't touch repeat offsets.
            offset = chunk_end;
            continue;
        }

        let mut emitted_compressed = false;
        if chunk.len() >= 16
            && let (Some(ll_ct), Some(of_ct), Some(ml_ct)) =
                (ll_ct.as_ref(), of_ct.as_ref(), ml_ct.as_ref())
        {
            scratch_block.clear();
            let mut trial_rep = rep;
            if encode_lz77_block(
                input,
                offset,
                chunk_end,
                &mut hash_table,
                &mut trial_rep,
                ll_ct,
                of_ct,
                ml_ct,
                &mut scratch_block,
            ) && scratch_block.len() < chunk.len()
            {
                let hdr = last_flag | (2 << 1) | ((scratch_block.len() as u32) << 3);
                out.extend_from_slice(&hdr.to_le_bytes()[..3]);
                out.extend_from_slice(&scratch_block);
                rep = trial_rep;
                emitted_compressed = true;
            }
        }

        if !emitted_compressed {
            // Raw_Block (Block_Type = 0)
            let hdr = last_flag | ((chunk.len() as u32) << 3);
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            out.extend_from_slice(chunk);
        }

        offset = chunk_end;
    }

    let crc = (xxh64(input, 0) & 0xFFFF_FFFF) as u32;
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_lz77_block(
    full_input: &[u8],
    block_start: usize,
    block_end: usize,
    hash_table: &mut [u32],
    rep: &mut [usize; 3],
    ll_ct: &FseCTable,
    of_ct: &FseCTable,
    ml_ct: &FseCTable,
    out: &mut Vec<u8>,
) -> bool {
    const HASH_MASK: usize = (1 << 15) - 1;
    const MAX_WINDOW: usize = ZSTD_BLOCK_MAX_SIZE;
    if block_end > u32::MAX as usize {
        return false;
    }
    hash_table.fill(u32::MAX);

    let mut literals = Vec::new();
    let mut sequences = Vec::new();
    let mut pos = block_start;
    let mut anchor = block_start;

    while pos + 4 <= block_end {
        let mut matched_len = 0usize;
        let mut matched_off_val = 0usize;

        // Check repeat offsets first for short/cheap matches.
        for (rep_idx, &rep_dist) in rep.iter().enumerate() {
            if rep_dist > 0 && rep_dist <= pos - block_start && pos >= rep_dist {
                // Only reference within current frame/window (block_start..pos or <= 128KiB)
                if pos - rep_dist >= block_start.saturating_sub(MAX_WINDOW) {
                    let max_m = block_end - pos;
                    if max_m >= 3
                        && full_input[pos..pos + 3]
                            == full_input[pos - rep_dist..pos - rep_dist + 3]
                    {
                        let mut m = 3usize;
                        while m < max_m && full_input[pos + m] == full_input[pos - rep_dist + m] {
                            m += 1;
                        }
                        if m >= 4 || (rep_idx == 0 && pos > anchor) {
                            let ll = pos - anchor;
                            let off_val = if ll == 0 {
                                // When ll == 0, off_val=1 -> rep[1], off_val=2 -> rep[2]
                                if rep_idx == 1 {
                                    1
                                } else if rep_idx == 2 {
                                    2
                                } else {
                                    0
                                }
                            } else {
                                rep_idx + 1
                            };
                            if off_val > 0 {
                                matched_len = m;
                                matched_off_val = off_val;
                                break;
                            }
                        }
                    }
                }
            }
        }

        if matched_len == 0 {
            let h = hash4(&full_input[pos..pos + 4]) & HASH_MASK;
            let cand = hash_table[h] as usize;
            hash_table[h] = pos as u32;

            if cand < pos
                && pos - cand <= MAX_WINDOW
                && cand >= block_start.saturating_sub(MAX_WINDOW)
                && full_input[cand..cand + 4] == full_input[pos..pos + 4]
            {
                let mut m = 4usize;
                let max_m = block_end - pos;
                while m < max_m && full_input[cand + m] == full_input[pos + m] {
                    m += 1;
                }
                let actual_off = pos - cand;
                matched_len = m;
                matched_off_val = actual_off + 3;
            }
        } else {
            let h = hash4(&full_input[pos..pos + 4]) & HASH_MASK;
            hash_table[h] = pos as u32;
        }

        if matched_len >= 3 {
            let ll = pos - anchor;
            let mut tmp_rep = *rep;
            if resolve_offset(matched_off_val, ll, &mut tmp_rep).is_err() {
                pos += 1;
                continue;
            }
            literals.extend_from_slice(&full_input[anchor..pos]);
            *rep = tmp_rep;
            sequences.push(EncSequence {
                ll,
                off_val: matched_off_val,
                ml: matched_len,
            });
            pos += matched_len;
            anchor = pos;
        } else {
            pos += 1;
        }
    }

    if sequences.is_empty() {
        return false;
    }

    // Trailing literals
    literals.extend_from_slice(&full_input[anchor..block_end]);

    // Encode Literals_Section (RLE if uniform, else Raw)
    encode_literals_section(&literals, out);

    // Encode Sequences_Section
    let n_seq = sequences.len();
    if n_seq < 128 {
        out.push(n_seq as u8);
    } else if n_seq < 0x7F00 {
        out.push(((n_seq >> 8) + 128) as u8);
        out.push((n_seq & 0xFF) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&((n_seq - 0x7F00) as u16).to_le_bytes());
    }

    // Symbol_Compression_Modes = 0 (all Predefined)
    out.push(0x00);

    let mut bw = BackwardBitWriter::new();
    let last = sequences[n_seq - 1];
    let (last_ll_code, last_ll_extra, last_ll_bits) = ll_code_and_extra(last.ll);
    let (last_of_code, last_of_extra) = of_code_and_extra(last.off_val);
    let (last_ml_code, last_ml_extra, last_ml_bits) = ml_code_and_extra(last.ml);

    if last_of_code > 28 {
        return false;
    }

    let mut ll_state = ll_ct.init_state(last_ll_code);
    let mut of_state = of_ct.init_state(last_of_code);
    let mut ml_state = ml_ct.init_state(last_ml_code);

    bw.push_bits(last_ll_extra, last_ll_bits);
    bw.push_bits(last_ml_extra, last_ml_bits);
    bw.push_bits(last_of_extra, last_of_code);

    for i in (0..n_seq - 1).rev() {
        let seq = sequences[i];
        let (ll_code, ll_extra, ll_bits) = ll_code_and_extra(seq.ll);
        let (of_code, of_extra) = of_code_and_extra(seq.off_val);
        let (ml_code, ml_extra, ml_bits) = ml_code_and_extra(seq.ml);
        if of_code > 28 {
            return false;
        }

        // State updates (pushed reverse of LL -> ML -> OF)
        of_ct.encode_symbol(&mut of_state, of_code, &mut bw);
        ml_ct.encode_symbol(&mut ml_state, ml_code, &mut bw);
        ll_ct.encode_symbol(&mut ll_state, ll_code, &mut bw);

        // Extra bits (pushed reverse of OF -> ML -> LL)
        bw.push_bits(ll_extra, ll_bits);
        bw.push_bits(ml_extra, ml_bits);
        bw.push_bits(of_extra, of_code);
    }

    // Flush FSE initial states (pushed reverse of LL -> OF -> ML)
    ml_ct.flush_state(ml_state, &mut bw);
    of_ct.flush_state(of_state, &mut bw);
    ll_ct.flush_state(ll_state, &mut bw);

    let seq_bytes = bw.finish();
    out.extend_from_slice(&seq_bytes);

    out.len() <= ZSTD_BLOCK_MAX_SIZE
}

#[inline]
fn hash4(b: &[u8]) -> usize {
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    (v.wrapping_mul(0x9E37_79B1) >> 17) as usize
}

fn encode_literals_section(literals: &[u8], out: &mut Vec<u8>) {
    let len = literals.len();
    if len == 0 {
        out.push(0x00);
        return;
    }

    let first = literals[0];
    let is_rle = literals.iter().all(|&b| b == first);
    let lit_type = u32::from(is_rle);

    if len < 32 {
        out.push((lit_type as u8) | ((len as u8) << 3));
    } else if len < 4096 {
        let hdr = (lit_type as u16) | (1 << 2) | ((len as u16) << 4);
        out.extend_from_slice(&hdr.to_le_bytes());
    } else {
        let hdr = lit_type | (3 << 2) | ((len as u32) << 4);
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
    }

    if is_rle {
        out.push(first);
    } else {
        out.extend_from_slice(literals);
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::Path;
    use std::process::{Command, Stdio};

    #[test]
    fn zstd_roundtrip_empty_small_rle_and_multiblock() {
        // 1. Empty
        let empty: &[u8] = &[];
        let comp_empty = compress_zstd_frame(empty);
        assert_eq!(&comp_empty[..4], &[0x28, 0xB5, 0x2F, 0xFD]);
        assert_eq!(
            decompress_zstd_frame(&comp_empty, 1024).expect("empty decode"),
            empty
        );

        // 2. Small
        let small = b"broomie-v0.11.0-small-zstd-frame-payload";
        let comp_small = compress_zstd_frame(small);
        assert_eq!(
            decompress_zstd_frame(&comp_small, 1024).expect("small decode"),
            small
        );

        // 3. RLE (> 128 KiB uniform)
        let rle = vec![0x5Au8; 200_000];
        let comp_rle = compress_zstd_frame(&rle);
        assert!(comp_rle.len() < 128, "RLE frame should be tiny");
        assert_eq!(
            decompress_zstd_frame(&comp_rle, 300_000).expect("rle decode"),
            rle
        );

        // 4. Multi-block (> 256 KiB structured JSON-like payload)
        let mut multi = Vec::new();
        for i in 0..8000usize {
            let line = format!(
                "{{\"id\":{i},\"path\":\"/home/user/projects/broomie/file_{}.rs\",\"bytes\":{}}},\n",
                i % 64,
                (i * 4096) % 1_048_576
            );
            multi.extend_from_slice(line.as_bytes());
        }
        assert!(multi.len() > 256 * 1024);
        let comp_multi = compress_zstd_frame(&multi);
        assert!(
            comp_multi.len() < multi.len() / 2,
            "structured multi-block payload should compress significantly ({} vs {})",
            comp_multi.len(),
            multi.len()
        );
        let dec_multi =
            decompress_zstd_frame(&comp_multi, multi.len() + 64).expect("multi-block decode");
        assert_eq!(dec_multi, multi);
    }

    #[test]
    fn zstd_rejects_truncated_corrupt_checksum_and_overflow() {
        // Truncated magic only (matches legacy broomie-storage test X'28B52FFD')
        assert!(decompress_zstd_frame(&[0x28, 0xB5, 0x2F, 0xFD], 1024).is_err());
        assert!(decompress_zstd_frame(&[], 1024).is_err());

        // Corrupted checksum
        let mut comp = compress_zstd_frame(b"checksum-verification-test-payload-1234567890");
        let last = comp.len() - 1;
        comp[last] ^= 0xFF;
        assert!(decompress_zstd_frame(&comp, 1024).is_err());

        // max_output_bytes overflow guard
        let big = vec![b'A'; 4096];
        let comp_big = compress_zstd_frame(&big);
        assert!(decompress_zstd_frame(&comp_big, 4095).is_err());
        assert_eq!(
            decompress_zstd_frame(&comp_big, 4096).expect("exact bound"),
            big
        );

        // Pre-check literals bounds & window_size bounds before allocating (PLAT-15).
        // Frame with Window_Descriptor = 0xFF (~3.75 TiB) must be rejected immediately.
        let huge_window_frame = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xFF, 0x01, 0x00, 0x00];
        assert!(decompress_zstd_frame(&huge_window_frame, 1024).is_err());

        // Compressed block declaring RLE literals of 512 KiB (> 128 KiB & > max_output_bytes=1024)
        // Header: 3-byte block header (last=1, type=2 Compressed, size=4) -> (4 << 3) | (2 << 1) | 1 = 0x25
        // Literals: RLE (type=1), size_fmt=3 (20-bit length = 524287 = 0x7FFFF): b0=0xFD, b1=0xFF, b2=0x7F, byte=0x41
        let bomb_lit = [
            0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x25, 0x00, 0x00, 0xFD, 0xFF, 0x7F, 0x41,
        ];
        assert!(decompress_zstd_frame(&bomb_lit, 1024).is_err());
    }

    #[test]
    fn zstd_decodes_skippable_frame_plus_data_frame() {
        let mut stream = Vec::new();
        // Skippable frame 0x184D2A53 with 5 bytes payload
        stream.extend_from_slice(&0x184D_2A53u32.to_le_bytes());
        stream.extend_from_slice(&5u32.to_le_bytes());
        stream.extend_from_slice(b"hello");
        stream.extend_from_slice(&compress_zstd_frame(b"after-skip"));

        let decoded = decompress_zstd_frame(&stream, 1024).expect("skippable + zstd");
        assert_eq!(decoded, b"after-skip");
    }

    #[test]
    fn zstd_interop_with_system_zstd_cli_if_available() {
        let zstd_bin = Path::new("/usr/bin/zstd");
        if !zstd_bin.exists() {
            return;
        }

        // Build > 300 KiB heterogeneous corpus with mixed ASCII, binary, and repeating blocks
        // to trigger custom FSE tables, 4-stream Huffman literals, treeless blocks, repeat
        // offsets, and multi-block XXH64 checksums from `/usr/bin/zstd`.
        let mut corpus = Vec::with_capacity(340 * 1024);
        for i in 0..5000usize {
            let entry = format!(
                "entry[{i:04}] alpha/beta/gamma/{}/node_{:03}.json => val={}\n",
                if i % 3 == 0 { "cache" } else { "storage" },
                i % 97,
                (i * 7919) % 100_000
            );
            corpus.extend_from_slice(entry.as_bytes());
        }
        // Append pseudo-random incompressible tail + binary bytes (>= 128) to exercise FSE weights.
        let mut x: u64 = 0x1234_5678_9ABC_DEF0;
        for _ in 0..8192 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            corpus.push((x & 0xFF) as u8);
            if (x & 3) == 0 {
                corpus.extend_from_slice(b"REPEAT_TOKEN_");
            }
        }
        assert!(corpus.len() > 260 * 1024);

        for level in ["-1", "-3", "-9", "-15"] {
            let mut child = Command::new(zstd_bin)
                .args([level, "--check", "-c", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn /usr/bin/zstd");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(&corpus)
                .expect("write corpus");
            let out = child.wait_with_output().expect("wait zstd");
            assert!(
                out.status.success(),
                "zstd {level} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );

            let decoded = decompress_zstd_frame(&out.stdout, corpus.len() + 1024)
                .unwrap_or_else(|e| panic!("decode failed for zstd {level}: {e}"));
            assert_eq!(decoded, corpus, "mismatch for zstd {level}");
        }

        // Also verify `/usr/bin/zstd -d` decodes our pure-Rust `compress_zstd_frame` output!
        let pure_comp = compress_zstd_frame(&corpus);
        let mut dec_child = Command::new(zstd_bin)
            .args(["-d", "-c", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /usr/bin/zstd -d");
        dec_child
            .stdin
            .take()
            .expect("stdin")
            .write_all(&pure_comp)
            .expect("write pure_comp");
        let dec_out = dec_child.wait_with_output().expect("wait zstd -d");
        assert!(
            dec_out.status.success(),
            "zstd -d rejected pure-Rust frame: {}",
            String::from_utf8_lossy(&dec_out.stderr)
        );
        assert_eq!(dec_out.stdout, corpus);
    }

    #[test]
    fn zstd_predefined_fse_tables_are_memoized_and_borrowed() {
        let mut cur1 = ByteCursor::new(&[]);
        let ll1 = resolve_seq_fse_table(
            0,
            &mut cur1,
            &PREDEFINED_LL_TABLE,
            &PREDEFINED_LL_COUNTS,
            PREDEFINED_LL_LOG,
            35,
            9,
            None,
        )
        .expect("ll1");
        let mut cur2 = ByteCursor::new(&[]);
        let ll2 = resolve_seq_fse_table(
            0,
            &mut cur2,
            &PREDEFINED_LL_TABLE,
            &PREDEFINED_LL_COUNTS,
            PREDEFINED_LL_LOG,
            35,
            9,
            None,
        )
        .expect("ll2");

        let (Cow::Borrowed(ref_a), Cow::Borrowed(ref_b)) = (ll1, ll2) else {
            panic!("predefined FSE table must be borrowed from static OnceLock");
        };
        assert!(std::ptr::eq(ref_a, ref_b));

        let mut of_cur = ByteCursor::new(&[]);
        let of = resolve_seq_fse_table(
            0,
            &mut of_cur,
            &PREDEFINED_OF_TABLE,
            &PREDEFINED_OF_COUNTS,
            PREDEFINED_OF_LOG,
            31,
            8,
            None,
        )
        .expect("of");
        assert!(matches!(of, Cow::Borrowed(_)));

        let mut ml_cur = ByteCursor::new(&[]);
        let ml = resolve_seq_fse_table(
            0,
            &mut ml_cur,
            &PREDEFINED_ML_TABLE,
            &PREDEFINED_ML_COUNTS,
            PREDEFINED_ML_LOG,
            52,
            9,
            None,
        )
        .expect("ml");
        assert!(matches!(ml, Cow::Borrowed(_)));
    }
}
