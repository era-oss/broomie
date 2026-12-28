//! Pure-Rust offline MaxMind DB (`.mmdb`) GeoIP & ASN reader (`v0.13.0`).
//!
//! Parses the `\xab\xcd\xefMaxMind.com` metadata block, IPv4/IPv6 binary search tree
//! (`24`/`28`/`32`-bit records), and data section types (pointers, UTF-8 strings, uints,
//! ints, doubles, floats, booleans, maps, arrays) with zero external crates and zero
//! startup network calls.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::MonitorError;

const METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
const METADATA_SEARCH_MAX_BYTES: usize = 128 * 1024;
const MAX_MMDB_FILE_BYTES: u64 = 256 * 1024 * 1024;
const DATA_SECTION_SEPARATOR_LEN: usize = 16;
const MAX_POINTER_DEPTH: usize = 32;
const MAX_CONTAINER_ITEMS: usize = 65_536;
const MAX_DECODE_NODES: usize = 4_096;

/// Resolved offline GeoIP / ASN metadata for a single IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoIpAsnInfo {
    /// Queried IP address.
    pub ip: String,
    /// ISO-3166-1 alpha-2 country code (e.g. `"US"`, `"DE"`).
    pub country_code: Option<String>,
    /// English country name (e.g. `"United States"`).
    pub country_name: Option<String>,
    /// Autonomous System Number (e.g. `13335`).
    pub asn: Option<u32>,
    /// Autonomous System organization name (e.g. `"Cloudflare, Inc."`).
    pub asn_org: Option<String>,
}

/// Decoded MaxMind DB metadata header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmdbMetadata {
    /// Number of nodes in the binary search tree.
    pub node_count: u32,
    /// Bits per search-tree record (`24`, `28`, or `32`).
    pub record_size: u16,
    /// IP version (`4` or `6`).
    pub ip_version: u16,
    /// Database type label (e.g. `"GeoLite2-Country"`, `"GeoLite2-ASN"`).
    pub database_type: String,
    /// Binary format major version (expected `2`).
    pub binary_format_major_version: u16,
    /// Binary format minor version.
    pub binary_format_minor_version: u16,
    /// Build Unix epoch timestamp in seconds.
    pub build_epoch: u64,
}

#[derive(Debug, Clone, PartialEq)]
enum MmdbValue {
    Utf8String(String),
    Double(f64),
    Bytes(Vec<u8>),
    Uint(u128),
    Int32(i32),
    Boolean(bool),
    Float(f32),
    Map(Vec<(String, MmdbValue)>),
    Array(Vec<MmdbValue>),
}

impl MmdbValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Utf8String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(v) => u64::try_from(*v).ok(),
            Self::Int32(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    fn map_get(&self, key: &str) -> Option<&MmdbValue> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Pure-Rust MaxMind `.mmdb` reader operating on memory-backed database bytes.
#[derive(Debug, Clone)]
pub struct MmdbReader {
    bytes: Vec<u8>,
    metadata: MmdbMetadata,
    node_byte_size: usize,
    search_tree_size: usize,
    data_section_start: usize,
    metadata_end: usize,
    ipv4_start_node: Option<u32>,
}

impl MmdbReader {
    /// Opens and validates a local `.mmdb` file from disk (zero network I/O).
    pub fn open(path: &Path) -> Result<Self, MonitorError> {
        use std::io::Read;

        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(MonitorError::InvalidAction(
                "MMDB path must be a regular non-symlink file".into(),
            ));
        }
        if meta.len() > MAX_MMDB_FILE_BYTES {
            return Err(MonitorError::InvalidAction(format!(
                "MMDB file size {} exceeds safety cap {MAX_MMDB_FILE_BYTES}",
                meta.len()
            )));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = opts.open(path)?;
        let opened_meta = file.metadata()?;
        if !opened_meta.is_file() {
            return Err(MonitorError::InvalidAction(
                "opened MMDB descriptor is not a regular file".into(),
            ));
        }
        if opened_meta.len() > MAX_MMDB_FILE_BYTES {
            return Err(MonitorError::InvalidAction(format!(
                "MMDB file size {} exceeds safety cap {MAX_MMDB_FILE_BYTES}",
                opened_meta.len()
            )));
        }
        let mut bytes = Vec::new();
        file.take(MAX_MMDB_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if (bytes.len() as u64) > MAX_MMDB_FILE_BYTES {
            return Err(MonitorError::InvalidAction(format!(
                "MMDB file exceeded safety cap {MAX_MMDB_FILE_BYTES} while reading"
            )));
        }
        Self::from_bytes(bytes)
    }

    /// Parses and validates an `.mmdb` database from an in-memory byte buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, MonitorError> {
        let search_start = bytes.len().saturating_sub(METADATA_SEARCH_MAX_BYTES);
        let marker_pos = bytes[search_start..]
            .windows(METADATA_MARKER.len())
            .rposition(|w| w == METADATA_MARKER)
            .map(|rel| search_start + rel)
            .ok_or_else(|| {
                MonitorError::InvalidAction("invalid MMDB file: metadata marker not found".into())
            })?;

        let meta_start = marker_pos + METADATA_MARKER.len();
        let mut budget = MAX_DECODE_NODES;
        let (meta_val, _) =
            decode_value(&bytes, meta_start, meta_start, bytes.len(), 0, &mut budget)?;
        let metadata = parse_metadata(&meta_val)?;

        if !matches!(metadata.record_size, 24 | 28 | 32) {
            return Err(MonitorError::InvalidAction(format!(
                "unsupported MMDB record_size {}",
                metadata.record_size
            )));
        }
        if metadata.binary_format_major_version != 2 {
            return Err(MonitorError::InvalidAction(format!(
                "unsupported MMDB major version {}",
                metadata.binary_format_major_version
            )));
        }
        if metadata.ip_version != 4 && metadata.ip_version != 6 {
            return Err(MonitorError::InvalidAction(format!(
                "unsupported MMDB ip_version {}",
                metadata.ip_version
            )));
        }

        let node_byte_size = usize::from(metadata.record_size) * 2 / 8;
        let search_tree_size = (metadata.node_count as usize)
            .checked_mul(node_byte_size)
            .ok_or_else(|| MonitorError::InvalidAction("MMDB search tree overflow".into()))?;
        let data_section_start = search_tree_size
            .checked_add(DATA_SECTION_SEPARATOR_LEN)
            .ok_or_else(|| MonitorError::InvalidAction("MMDB data section overflow".into()))?;
        if data_section_start > marker_pos {
            return Err(MonitorError::InvalidAction(
                "invalid MMDB layout: search tree overlaps metadata".into(),
            ));
        }

        let mut reader = Self {
            bytes,
            metadata,
            node_byte_size,
            search_tree_size,
            data_section_start,
            metadata_end: marker_pos,
            ipv4_start_node: None,
        };
        if reader.metadata.ip_version == 6 {
            reader.ipv4_start_node = Some(reader.compute_ipv4_start_node()?);
        }
        Ok(reader)
    }

    /// Returns parsed database metadata.
    pub fn metadata(&self) -> &MmdbMetadata {
        &self.metadata
    }

    /// Looks up GeoIP / ASN attributes for `ip`. Returns `None` if not present in the tree.
    pub fn lookup(&self, ip: IpAddr) -> Option<GeoIpAsnInfo> {
        let record = self.find_record(ip).ok()??;
        let data_offset = self.record_to_data_offset(record)?;
        let mut budget = MAX_DECODE_NODES;
        let (val, _) = decode_value(
            &self.bytes,
            self.data_section_start,
            data_offset,
            self.metadata_end,
            0,
            &mut budget,
        )
        .ok()?;
        Some(extract_geo_asn_info(ip, &val))
    }

    fn compute_ipv4_start_node(&self) -> Result<u32, MonitorError> {
        let mut node = 0u32;
        for _ in 0..96 {
            if node >= self.metadata.node_count {
                break;
            }
            node = self.read_record(node, false)?;
        }
        Ok(node)
    }

    fn find_record(&self, ip: IpAddr) -> Result<Option<u32>, MonitorError> {
        let normalized = normalize_ip_for_mmdb(ip);
        if let Some(rec) = self.find_record_exact(normalized)? {
            return Ok(Some(rec));
        }
        // Fallback if an IPv6 database stored `::ffff:a.b.c.d` explicitly under `::ffff:0:0/96`.
        if self.metadata.ip_version == 6
            && let IpAddr::V6(v6) = ip
            && v6.to_ipv4_mapped().is_some()
        {
            return self.find_record_exact(IpAddr::V6(v6));
        }
        Ok(None)
    }

    fn find_record_exact(&self, ip: IpAddr) -> Result<Option<u32>, MonitorError> {
        let v4_bytes: [u8; 4];
        let v6_bytes: [u8; 16];
        let (mut node, bits): (u32, &[u8]) = match (self.metadata.ip_version, ip) {
            (4, IpAddr::V4(v4)) => {
                v4_bytes = v4.octets();
                (0, &v4_bytes[..])
            }
            (4, IpAddr::V6(_)) => return Ok(None),
            (6, IpAddr::V4(v4)) => {
                v4_bytes = v4.octets();
                (self.ipv4_start_node.unwrap_or(0), &v4_bytes[..])
            }
            (6, IpAddr::V6(v6)) => {
                v6_bytes = v6.octets();
                (0, &v6_bytes[..])
            }
            _ => return Ok(None),
        };

        for &byte in bits {
            for shift in (0..8).rev() {
                if node >= self.metadata.node_count {
                    break;
                }
                let bit_is_one = ((byte >> shift) & 1) != 0;
                node = self.read_record(node, bit_is_one)?;
            }
            if node >= self.metadata.node_count {
                break;
            }
        }

        if node == self.metadata.node_count {
            Ok(None)
        } else if node > self.metadata.node_count {
            Ok(Some(node))
        } else {
            Ok(None)
        }
    }

    fn read_record(&self, node: u32, right: bool) -> Result<u32, MonitorError> {
        let offset = (node as usize)
            .checked_mul(self.node_byte_size)
            .ok_or_else(|| MonitorError::InvalidAction("MMDB node offset overflow".into()))?;
        let end = offset
            .checked_add(self.node_byte_size)
            .ok_or_else(|| MonitorError::InvalidAction("MMDB node offset overflow".into()))?;
        if end > self.search_tree_size {
            return Err(MonitorError::InvalidAction(
                "MMDB node index out of search tree bounds".into(),
            ));
        }
        let s = &self.bytes[offset..end];
        let val = match self.metadata.record_size {
            24 => {
                let b = if right { &s[3..6] } else { &s[0..3] };
                u32::from_be_bytes([0, b[0], b[1], b[2]])
            }
            28 => {
                let mid = s[3];
                if right {
                    u32::from_be_bytes([mid & 0x0f, s[4], s[5], s[6]])
                } else {
                    u32::from_be_bytes([(mid >> 4) & 0x0f, s[0], s[1], s[2]])
                }
            }
            32 => {
                let b = if right { &s[4..8] } else { &s[0..4] };
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            }
            other => {
                return Err(MonitorError::InvalidAction(format!(
                    "unsupported record size {other}"
                )));
            }
        };
        Ok(val)
    }

    fn record_to_data_offset(&self, record: u32) -> Option<usize> {
        let diff = record.checked_sub(self.metadata.node_count)?;
        if usize::try_from(diff).ok()? < DATA_SECTION_SEPARATOR_LEN {
            return None;
        }
        let rel = (diff as usize) - DATA_SECTION_SEPARATOR_LEN;
        let abs = self.data_section_start.checked_add(rel)?;
        (abs < self.metadata_end).then_some(abs)
    }
}

/// Combines optional Country and ASN `.mmdb` lookups for a single IP address.
pub fn lookup_merged(
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
    ip: IpAddr,
) -> Option<GeoIpAsnInfo> {
    let c = country_db.and_then(|db| db.lookup(ip));
    let a = asn_db.and_then(|db| db.lookup(ip));
    match (c, a) {
        (None, None) => None,
        (Some(info), None) => Some(info),
        (None, Some(info)) => Some(info),
        (Some(mut c_info), Some(a_info)) => {
            if c_info.asn.is_none() {
                c_info.asn = a_info.asn;
            }
            if c_info.asn_org.is_none() {
                c_info.asn_org = a_info.asn_org;
            }
            if c_info.country_code.is_none() {
                c_info.country_code = a_info.country_code;
            }
            if c_info.country_name.is_none() {
                c_info.country_name = a_info.country_name;
            }
            Some(c_info)
        }
    }
}

/// Discovers locally installed `.mmdb` files inside `data_dir` without making any network calls.
pub fn discover_local_mmdb_paths(data_dir: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let country = [
        "GeoLite2-Country.mmdb",
        "GeoLite2-City.mmdb",
        "dbip-country-lite.mmdb",
    ]
    .into_iter()
    .map(|f| data_dir.join(f))
    .find(|p| p.is_file());

    let asn = ["GeoLite2-ASN.mmdb", "dbip-asn-lite.mmdb"]
        .into_iter()
        .map(|f| data_dir.join(f))
        .find(|p| p.is_file());

    (country, asn)
}

/// Convenience IPv4/IPv6 lookup parsing `ip_str`. Returns `None` on invalid IP strings.
pub fn parse_and_lookup_ip(
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
    ip_str: &str,
) -> Option<GeoIpAsnInfo> {
    let ip: IpAddr = ip_str.trim().parse().ok()?;
    lookup_merged(country_db, asn_db, ip)
}

fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT / Tailscale
}

/// Quick helper returning `true` if `ip` is a loopback, private RFC1918, CGNAT, link-local, or ULA address.
pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_ipv4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

fn extract_geo_asn_info(ip: IpAddr, root: &MmdbValue) -> GeoIpAsnInfo {
    let country_obj = root
        .map_get("country")
        .or_else(|| root.map_get("registered_country"));

    let country_code = country_obj
        .and_then(|c| c.map_get("iso_code"))
        .and_then(MmdbValue::as_str)
        .or_else(|| root.map_get("country_code").and_then(MmdbValue::as_str))
        .map(ToString::to_string);

    let country_name = country_obj
        .and_then(|c| c.map_get("names"))
        .and_then(|n| n.map_get("en"))
        .and_then(MmdbValue::as_str)
        .or_else(|| root.map_get("country_name").and_then(MmdbValue::as_str))
        .map(ToString::to_string);

    let asn = root
        .map_get("autonomous_system_number")
        .or_else(|| root.map_get("asn"))
        .and_then(MmdbValue::as_u64)
        .and_then(|n| u32::try_from(n).ok());

    let asn_org = root
        .map_get("autonomous_system_organization")
        .or_else(|| root.map_get("asn_org"))
        .and_then(MmdbValue::as_str)
        .map(ToString::to_string);

    GeoIpAsnInfo {
        ip: ip.to_string(),
        country_code,
        country_name,
        asn,
        asn_org,
    }
}

fn parse_metadata(val: &MmdbValue) -> Result<MmdbMetadata, MonitorError> {
    let node_count = val
        .map_get("node_count")
        .and_then(MmdbValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| MonitorError::InvalidAction("MMDB metadata missing node_count".into()))?;

    let record_size = val
        .map_get("record_size")
        .and_then(MmdbValue::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .ok_or_else(|| MonitorError::InvalidAction("MMDB metadata missing record_size".into()))?;

    let ip_version = val
        .map_get("ip_version")
        .and_then(MmdbValue::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .ok_or_else(|| MonitorError::InvalidAction("MMDB metadata missing ip_version".into()))?;

    let database_type = val
        .map_get("database_type")
        .and_then(MmdbValue::as_str)
        .unwrap_or("unknown")
        .to_string();

    let binary_format_major_version = val
        .map_get("binary_format_major_version")
        .and_then(MmdbValue::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(2);

    let binary_format_minor_version = val
        .map_get("binary_format_minor_version")
        .and_then(MmdbValue::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0);

    let build_epoch = val
        .map_get("build_epoch")
        .and_then(MmdbValue::as_u64)
        .unwrap_or(0);

    Ok(MmdbMetadata {
        node_count,
        record_size,
        ip_version,
        database_type,
        binary_format_major_version,
        binary_format_minor_version,
        build_epoch,
    })
}

fn decode_value(
    buf: &[u8],
    base_offset: usize,
    pos: usize,
    limit: usize,
    depth: usize,
    remaining_nodes: &mut usize,
) -> Result<(MmdbValue, usize), MonitorError> {
    if depth > MAX_POINTER_DEPTH {
        return Err(MonitorError::InvalidAction(
            "MMDB pointer recursion depth exceeded".into(),
        ));
    }
    if *remaining_nodes == 0 {
        return Err(MonitorError::InvalidAction(
            "MMDB decoded value node budget exceeded".into(),
        ));
    }
    *remaining_nodes -= 1;
    if pos >= limit || pos >= buf.len() {
        return Err(MonitorError::InvalidAction(
            "MMDB data offset out of bounds".into(),
        ));
    }

    let ctrl = buf[pos];
    let mut cursor = pos + 1;
    let raw_type = ctrl >> 5;

    if raw_type == 1 {
        let ptr_size = ((ctrl >> 3) & 0x03) as usize;
        let needed = ptr_size + 1;
        if cursor + needed > limit || cursor + needed > buf.len() {
            return Err(MonitorError::InvalidAction("MMDB pointer truncated".into()));
        }
        let val_bits = usize::from(ctrl & 0x07);
        let rel_offset: usize = match ptr_size {
            0 => (val_bits << 8) | usize::from(buf[cursor]),
            1 => {
                ((val_bits << 16) | (usize::from(buf[cursor]) << 8) | usize::from(buf[cursor + 1]))
                    + 2048
            }
            2 => {
                ((val_bits << 24)
                    | (usize::from(buf[cursor]) << 16)
                    | (usize::from(buf[cursor + 1]) << 8)
                    | usize::from(buf[cursor + 2]))
                    + 526_336
            }
            _ => u32::from_be_bytes([
                buf[cursor],
                buf[cursor + 1],
                buf[cursor + 2],
                buf[cursor + 3],
            ]) as usize,
        };
        cursor += needed;
        let target = base_offset
            .checked_add(rel_offset)
            .ok_or_else(|| MonitorError::InvalidAction("MMDB pointer target overflow".into()))?;
        let (pointed, _) =
            decode_value(buf, base_offset, target, limit, depth + 1, remaining_nodes)?;
        return Ok((pointed, cursor));
    }

    let type_id: u16 = if raw_type == 0 {
        if cursor >= limit || cursor >= buf.len() {
            return Err(MonitorError::InvalidAction(
                "MMDB extended type truncated".into(),
            ));
        }
        let ext = buf[cursor];
        cursor += 1;
        7 + u16::from(ext)
    } else {
        u16::from(raw_type)
    };

    let size_ctrl = ctrl & 0x1f;
    if type_id == 14 {
        // Boolean encodes 0/1 directly in size bits with zero payload bytes.
        return Ok((MmdbValue::Boolean(size_ctrl != 0), cursor));
    }

    let size: usize = match size_ctrl {
        0..=28 => usize::from(size_ctrl),
        29 => {
            if cursor >= limit || cursor >= buf.len() {
                return Err(MonitorError::InvalidAction(
                    "MMDB size byte truncated".into(),
                ));
            }
            let v = 29 + usize::from(buf[cursor]);
            cursor += 1;
            v
        }
        30 => {
            if cursor + 2 > limit || cursor + 2 > buf.len() {
                return Err(MonitorError::InvalidAction(
                    "MMDB size u16 truncated".into(),
                ));
            }
            let v = 285 + usize::from(u16::from_be_bytes([buf[cursor], buf[cursor + 1]]));
            cursor += 2;
            v
        }
        _ => {
            if cursor + 3 > limit || cursor + 3 > buf.len() {
                return Err(MonitorError::InvalidAction(
                    "MMDB size u24 truncated".into(),
                ));
            }
            let extra = (usize::from(buf[cursor]) << 16)
                | (usize::from(buf[cursor + 1]) << 8)
                | usize::from(buf[cursor + 2]);
            cursor += 3;
            65_821 + extra
        }
    };

    match type_id {
        2 => {
            let end = cursor.saturating_add(size);
            if end > limit || end > buf.len() {
                return Err(MonitorError::InvalidAction("MMDB utf8 truncated".into()));
            }
            let s = std::str::from_utf8(&buf[cursor..end])
                .map_err(|_| MonitorError::InvalidAction("MMDB invalid UTF-8 string".into()))?
                .to_string();
            Ok((MmdbValue::Utf8String(s), end))
        }
        3 => {
            if size != 8 || cursor + 8 > limit || cursor + 8 > buf.len() {
                return Err(MonitorError::InvalidAction("MMDB double invalid".into()));
            }
            let arr: [u8; 8] = buf[cursor..cursor + 8]
                .try_into()
                .map_err(|_| MonitorError::InvalidAction("MMDB double slice".into()))?;
            Ok((MmdbValue::Double(f64::from_be_bytes(arr)), cursor + 8))
        }
        4 => {
            let end = cursor.saturating_add(size);
            if end > limit || end > buf.len() {
                return Err(MonitorError::InvalidAction("MMDB bytes truncated".into()));
            }
            Ok((MmdbValue::Bytes(buf[cursor..end].to_vec()), end))
        }
        5 | 6 | 9 | 10 => {
            if size > 16 || cursor + size > limit || cursor + size > buf.len() {
                return Err(MonitorError::InvalidAction("MMDB uint invalid".into()));
            }
            let mut acc = 0u128;
            for &b in &buf[cursor..cursor + size] {
                acc = (acc << 8) | u128::from(b);
            }
            Ok((MmdbValue::Uint(acc), cursor + size))
        }
        7 => {
            if size > MAX_CONTAINER_ITEMS {
                return Err(MonitorError::InvalidAction("MMDB map too large".into()));
            }
            let mut entries = Vec::with_capacity(size.min(256));
            let mut cur = cursor;
            for _ in 0..size {
                let (key_val, next) =
                    decode_value(buf, base_offset, cur, limit, depth + 1, remaining_nodes)?;
                let key = key_val
                    .as_str()
                    .ok_or_else(|| {
                        MonitorError::InvalidAction("MMDB map key must be UTF-8 string".into())
                    })?
                    .to_string();
                let (val, next2) =
                    decode_value(buf, base_offset, next, limit, depth + 1, remaining_nodes)?;
                entries.push((key, val));
                cur = next2;
            }
            Ok((MmdbValue::Map(entries), cur))
        }
        8 => {
            if size > 4 || cursor + size > limit || cursor + size > buf.len() {
                return Err(MonitorError::InvalidAction("MMDB int32 invalid".into()));
            }
            let mut raw = [0u8; 4];
            let pad = 4 - size;
            raw[pad..].copy_from_slice(&buf[cursor..cursor + size]);
            Ok((MmdbValue::Int32(i32::from_be_bytes(raw)), cursor + size))
        }
        11 => {
            if size > MAX_CONTAINER_ITEMS {
                return Err(MonitorError::InvalidAction("MMDB array too large".into()));
            }
            let mut items = Vec::with_capacity(size.min(256));
            let mut cur = cursor;
            for _ in 0..size {
                let (val, next) =
                    decode_value(buf, base_offset, cur, limit, depth + 1, remaining_nodes)?;
                items.push(val);
                cur = next;
            }
            Ok((MmdbValue::Array(items), cur))
        }
        15 => {
            if size != 4 || cursor + 4 > limit || cursor + 4 > buf.len() {
                return Err(MonitorError::InvalidAction("MMDB float invalid".into()));
            }
            let arr: [u8; 4] = buf[cursor..cursor + 4]
                .try_into()
                .map_err(|_| MonitorError::InvalidAction("MMDB float slice".into()))?;
            Ok((MmdbValue::Float(f32::from_be_bytes(arr)), cursor + 4))
        }
        other => Err(MonitorError::InvalidAction(format!(
            "unsupported MMDB data type {other}"
        ))),
    }
}

/// Ensures IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) normalize cleanly when needed.
pub fn normalize_ip_for_mmdb(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

/// Returns `true` if `ip` looks like a routable public IP suitable for optional GeoIP display.
pub fn is_public_ip(ip: &str) -> bool {
    ip.trim()
        .parse::<IpAddr>()
        .map(normalize_ip_for_mmdb)
        .is_ok_and(|addr| !is_local_or_private_ip(addr))
}

#[allow(dead_code)]
fn _unused_ipv4_ipv6_smoke(_: Ipv4Addr, _: Ipv6Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_ctrl_len(type_id: u16, len: usize, out: &mut Vec<u8>) {
        let (base_type, ext) = if type_id <= 7 {
            (type_id as u8, None)
        } else {
            (0u8, Some((type_id - 7) as u8))
        };
        let (size_bits, extra): (u8, Vec<u8>) = if len < 29 {
            (len as u8, Vec::new())
        } else if len < 285 {
            (29, vec![(len - 29) as u8])
        } else {
            let rem = (len - 285) as u16;
            (30, rem.to_be_bytes().to_vec())
        };
        out.push((base_type << 5) | size_bits);
        if let Some(e) = ext {
            out.push(e);
        }
        out.extend_from_slice(&extra);
    }

    fn encode_str(s: &str, out: &mut Vec<u8>) {
        encode_ctrl_len(2, s.len(), out);
        out.extend_from_slice(s.as_bytes());
    }

    fn encode_uint(type_id: u16, val: u64, out: &mut Vec<u8>) {
        let bytes = val.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(8);
        let slice = &bytes[first_nz..];
        encode_ctrl_len(type_id, slice.len(), out);
        out.extend_from_slice(slice);
    }

    fn encode_pointer(offset: usize, out: &mut Vec<u8>) {
        assert!(offset < 2048);
        let b0 = 0b0010_0000 | (((offset >> 8) & 0x07) as u8);
        let b1 = (offset & 0xff) as u8;
        out.push(b0);
        out.push(b1);
    }

    #[derive(Clone)]
    struct TreeNode {
        left: u32,
        right: u32,
    }

    struct SyntheticTree {
        nodes: Vec<TreeNode>,
        ip_version: u16,
    }

    impl SyntheticTree {
        fn new(ip_version: u16) -> Self {
            Self {
                nodes: vec![TreeNode {
                    left: u32::MAX,
                    right: u32::MAX,
                }],
                ip_version,
            }
        }

        fn insert_prefix(&mut self, prefix_bits: &[bool], data_sentinel: u32) {
            let mut cur = 0usize;
            for (idx, &bit) in prefix_bits.iter().enumerate() {
                let is_last = idx + 1 == prefix_bits.len();
                let child = if bit {
                    self.nodes[cur].right
                } else {
                    self.nodes[cur].left
                };
                if is_last {
                    if bit {
                        self.nodes[cur].right = data_sentinel;
                    } else {
                        self.nodes[cur].left = data_sentinel;
                    }
                } else if child == u32::MAX || child >= 0x8000_0000 {
                    let next_idx = self.nodes.len() as u32;
                    self.nodes.push(TreeNode {
                        left: u32::MAX,
                        right: u32::MAX,
                    });
                    if bit {
                        self.nodes[cur].right = next_idx;
                    } else {
                        self.nodes[cur].left = next_idx;
                    }
                    cur = next_idx as usize;
                } else {
                    cur = child as usize;
                }
            }
        }

        fn build(
            self,
            record_size: u16,
            data_section: Vec<u8>,
            data_offsets: &[usize],
            db_type: &str,
        ) -> Vec<u8> {
            let node_count = self.nodes.len() as u32;
            let mut out = Vec::new();
            for node in &self.nodes {
                let resolve = |v: u32| -> u32 {
                    if v == u32::MAX {
                        node_count
                    } else if v >= 0x8000_0000 {
                        let idx = (v - 0x8000_0000) as usize;
                        node_count + 16 + (data_offsets[idx] as u32)
                    } else {
                        v
                    }
                };
                let l = resolve(node.left);
                let r = resolve(node.right);
                match record_size {
                    24 => {
                        out.extend_from_slice(&l.to_be_bytes()[1..4]);
                        out.extend_from_slice(&r.to_be_bytes()[1..4]);
                    }
                    28 => {
                        let lb = l.to_be_bytes();
                        let rb = r.to_be_bytes();
                        out.extend_from_slice(&lb[1..4]);
                        out.push(((lb[0] & 0x0f) << 4) | (rb[0] & 0x0f));
                        out.extend_from_slice(&rb[1..4]);
                    }
                    32 => {
                        out.extend_from_slice(&l.to_be_bytes());
                        out.extend_from_slice(&r.to_be_bytes());
                    }
                    _ => unreachable!(),
                }
            }
            out.extend_from_slice(&[0u8; 16]);
            out.extend_from_slice(&data_section);
            out.extend_from_slice(METADATA_MARKER);

            encode_ctrl_len(7, 7, &mut out);
            encode_str("node_count", &mut out);
            encode_uint(6, u64::from(node_count), &mut out);
            encode_str("record_size", &mut out);
            encode_uint(5, u64::from(record_size), &mut out);
            encode_str("ip_version", &mut out);
            encode_uint(5, u64::from(self.ip_version), &mut out);
            encode_str("database_type", &mut out);
            encode_str(db_type, &mut out);
            encode_str("binary_format_major_version", &mut out);
            encode_uint(5, 2, &mut out);
            encode_str("binary_format_minor_version", &mut out);
            encode_uint(5, 0, &mut out);
            encode_str("build_epoch", &mut out);
            encode_uint(9, 1_700_000_000, &mut out);
            out
        }
    }

    fn bits_of_ipv4(ip: Ipv4Addr, prefix_len: usize) -> Vec<bool> {
        let val = u32::from(ip);
        (0..prefix_len)
            .map(|i| ((val >> (31 - i)) & 1) != 0)
            .collect()
    }

    fn bits_of_ipv6(ip: Ipv6Addr, prefix_len: usize) -> Vec<bool> {
        let val = u128::from(ip);
        (0..prefix_len)
            .map(|i| ((val >> (127 - i)) & 1) != 0)
            .collect()
    }

    #[test]
    fn synthetic_mmdb_ipv4_ipv6_pointers_and_asn_country_lookup() {
        // Build data section containing a shared UTF-8 string referenced by pointer,
        // a Country+ASN IPv4 entry (`1.1.1.0/24`), and an IPv6 entry (`2606:4700::/32`).
        let mut data = Vec::new();
        let shared_org_off = data.len();
        encode_str("Cloudflare, Inc.", &mut data);

        let entry_off = data.len();
        encode_ctrl_len(7, 3, &mut data); // Map(3)
        encode_str("country", &mut data);
        encode_ctrl_len(7, 2, &mut data); // Map(2)
        encode_str("iso_code", &mut data);
        encode_str("US", &mut data);
        encode_str("names", &mut data);
        encode_ctrl_len(7, 1, &mut data);
        encode_str("en", &mut data);
        encode_str("United States", &mut data);
        encode_str("autonomous_system_number", &mut data);
        encode_uint(6, 13335, &mut data);
        encode_str("autonomous_system_organization", &mut data);
        encode_pointer(shared_org_off, &mut data);

        let mut tree = SyntheticTree::new(6);
        // IPv4 1.1.1.0/24 inside IPv6 tree -> 96 zeros + 24 bits of 1.1.1.0
        let mut v4_in_v6 = vec![false; 96];
        v4_in_v6.extend(bits_of_ipv4(Ipv4Addr::new(1, 1, 1, 0), 24));
        tree.insert_prefix(&v4_in_v6, 0x8000_0000);
        // IPv6 2606:4700::/32
        let v6_prefix = bits_of_ipv6("2606:4700::".parse().expect("ipv6"), 32);
        tree.insert_prefix(&v6_prefix, 0x8000_0000);

        for record_size in [24u16, 28u16, 32u16] {
            let bytes = tree.nodes.clone();
            let t = SyntheticTree {
                nodes: bytes,
                ip_version: 6,
            };
            let raw = t.build(record_size, data.clone(), &[entry_off], "GeoLite2-Combined");
            let reader = MmdbReader::from_bytes(raw).expect("valid synthetic mmdb");
            assert_eq!(reader.metadata().record_size, record_size);

            let v4_res = reader
                .lookup(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
                .expect("1.1.1.1 found");
            assert_eq!(v4_res.country_code.as_deref(), Some("US"));
            assert_eq!(v4_res.country_name.as_deref(), Some("United States"));
            assert_eq!(v4_res.asn, Some(13335));
            assert_eq!(v4_res.asn_org.as_deref(), Some("Cloudflare, Inc."));

            let v6_res = reader
                .lookup("2606:4700:4700::1111".parse().expect("ipv6"))
                .expect("2606:4700::/32 found");
            assert_eq!(v6_res.country_code.as_deref(), Some("US"));
            assert_eq!(v6_res.asn, Some(13335));

            assert!(
                reader
                    .lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
                    .is_none()
            );
        }
    }

    #[test]
    fn mon08_dag_pointer_bomb_bounded_and_ipv4_mapped_cgnat_classified_private() {
        // 1. Exponential 2-element pointer DAG of depth 24 -> 2^25 nodes without total budget.
        let mut data = Vec::new();
        // Node 0: leaf Uint(1) at offset 0.
        let mut prev_off = data.len();
        data.push((5 << 5) | 1); // uint16 / uint32 tag=5, size=1
        data.push(1);
        for _ in 0..24 {
            let cur_off = data.len();
            data.push((11 << 5) | 2); // array of 2 items
            encode_pointer(prev_off, &mut data);
            encode_pointer(prev_off, &mut data);
            prev_off = cur_off;
        }
        let mut budget = MAX_DECODE_NODES;
        let err = decode_value(&data, 0, prev_off, data.len(), 0, &mut budget);
        assert!(
            err.is_err(),
            "exponential pointer DAG must fail once node budget is exhausted"
        );

        // 2. IPv4-mapped IPv6 and CGNAT 100.64.0.0/10 classification.
        assert!(is_local_or_private_ip(
            "::ffff:127.0.0.1"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ));
        assert!(is_local_or_private_ip(
            "::ffff:10.0.0.1"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ));
        assert!(is_local_or_private_ip(
            "100.64.0.1"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ));
        assert!(is_local_or_private_ip(
            "::ffff:100.127.255.254"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ));
        assert!(!is_local_or_private_ip(
            "::ffff:1.1.1.1"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ));
        assert!(!is_local_or_private_ip(
            "100.128.0.1"
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        ));
    }
}
