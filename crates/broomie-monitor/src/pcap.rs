//! Pure-Rust bounded **Synthetic Flow-Summary** libpcap (`.pcap`) writer and reader (`v0.13.0`).
//!
//! Writes and inspects standard libpcap (`0xa1b2c3d4`, version `2.4`, `LINKTYPE_RAW` `101`
//! or `LINKTYPE_ETHERNET` `1`) files with strict `max_packets` and `max_bytes` bounds and
//! zero raw socket privileges.
//!
//! **Important:** [`export_bandwidth_snapshot_to_pcap`] synthesizes flow-summary metadata
//! records from observed kernel socket telemetry (`pid`, `process_name`, remote endpoint,
//! `rx_bytes`, `tx_bytes`). It is a **Synthetic Flow-Summary PCAP**, **not** a raw on-wire
//! packet capture (`AF_PACKET` / `libpcap` / Npcap).

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::MonitorError;
use crate::network::ProcessBandwidthSnapshot;

/// Standard libpcap microsecond little-endian magic (`0xa1b2c3d4`).
pub const PCAP_MAGIC_LE: u32 = 0xa1b2_c3d4;
/// Libpcap major version (`2`).
pub const PCAP_VERSION_MAJOR: u16 = 2;
/// Libpcap minor version (`4`).
pub const PCAP_VERSION_MINOR: u16 = 4;
/// Default snaplen (`65535`).
pub const PCAP_DEFAULT_SNAPLEN: u32 = 65_535;
/// Libpcap `LINKTYPE_ETHERNET` (`1`).
pub const LINKTYPE_ETHERNET: u32 = 1;
/// Libpcap `LINKTYPE_RAW` (`101` — raw IPv4/IPv6 packet).
pub const LINKTYPE_RAW: u32 = 101;

const PCAP_GLOBAL_HEADER_LEN: usize = 24;
const PCAP_PACKET_HEADER_LEN: usize = 16;
const MAX_PCAP_INSPECT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PCAP_PACKET_LEN: usize = 4 * 1024 * 1024;

struct TempPcapGuard(Option<PathBuf>);
impl Drop for TempPcapGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            drop(std::fs::remove_file(path));
        }
    }
}

fn open_exclusive_private_pcap(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Bounded capture limits enforced by [`PcapWriter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PcapCaptureConfig {
    /// Maximum number of packet records allowed in the capture (default `10_000`).
    pub max_packets: usize,
    /// Maximum total `.pcap` byte size including headers (default `16 MiB`).
    pub max_bytes: usize,
}

impl Default for PcapCaptureConfig {
    fn default() -> Self {
        Self {
            max_packets: 10_000,
            max_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Decoded summary of a single packet record inside a `.pcap` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapPacketSummary {
    /// Packet timestamp seconds.
    pub ts_sec: u32,
    /// Packet timestamp microseconds.
    pub ts_usec: u32,
    /// Captured packet payload length in bytes.
    pub incl_len: u32,
    /// Original on-wire packet length in bytes.
    pub orig_len: u32,
    /// Decoded source IP address, if IPv4/IPv6 header was present.
    pub src_ip: Option<String>,
    /// Decoded destination IP address, if IPv4/IPv6 header was present.
    pub dst_ip: Option<String>,
    /// Decoded transport protocol (`"tcp"`, `"udp"`, `"icmp"`, etc.).
    pub protocol: Option<String>,
    /// Decoded source TCP/UDP port, if present.
    pub src_port: Option<u16>,
    /// Decoded destination TCP/UDP port, if present.
    pub dst_port: Option<u16>,
}

/// Inspection summary returned by [`inspect_pcap_bytes`] and [`inspect_pcap_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapInspectReport {
    /// Hex magic string (e.g. `"0xa1b2c3d4"`).
    pub magic: String,
    /// Libpcap format major version.
    pub version_major: u16,
    /// Libpcap format minor version.
    pub version_minor: u16,
    /// Maximum captured bytes per packet.
    pub snaplen: u32,
    /// Data link type (`1` = Ethernet, `101` = Raw IP).
    pub linktype: u32,
    /// Total valid packet records counted in the file.
    pub packet_count: usize,
    /// Total file size in bytes.
    pub total_bytes: u64,
    /// `true` if a trailing record was truncated or packet display was capped by `limit`.
    pub truncated: bool,
    /// Decoded packet summaries (up to `limit`).
    pub packets: Vec<PcapPacketSummary>,
}

/// Streaming bounded libpcap writer (`0xa1b2c3d4`, v2.4).
pub struct PcapWriter<W: Write> {
    writer: W,
    config: PcapCaptureConfig,
    snaplen: u32,
    packets_written: usize,
    bytes_written: usize,
    limit_reached: bool,
}

impl<W: Write> PcapWriter<W> {
    /// Writes the 24-byte libpcap global header and returns a bounded [`PcapWriter`].
    pub fn new(
        mut writer: W,
        config: PcapCaptureConfig,
        linktype: u32,
    ) -> Result<Self, MonitorError> {
        if config.max_bytes < PCAP_GLOBAL_HEADER_LEN {
            return Err(MonitorError::InvalidAction(format!(
                "pcap max_bytes ({}) must be >= {PCAP_GLOBAL_HEADER_LEN}",
                config.max_bytes
            )));
        }

        let snaplen = PCAP_DEFAULT_SNAPLEN;
        let mut hdr = [0u8; PCAP_GLOBAL_HEADER_LEN];
        hdr[0..4].copy_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
        hdr[4..6].copy_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
        hdr[6..8].copy_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
        // thiszone (i32) = 0, sigfigs (u32) = 0
        hdr[16..20].copy_from_slice(&snaplen.to_le_bytes());
        hdr[20..24].copy_from_slice(&linktype.to_le_bytes());
        writer.write_all(&hdr)?;

        Ok(Self {
            writer,
            config,
            snaplen,
            packets_written: 0,
            bytes_written: PCAP_GLOBAL_HEADER_LEN,
            limit_reached: false,
        })
    }

    /// Writes a packet record if `max_packets` and `max_bytes` allow it.
    ///
    /// Returns `Ok(true)` if written, or `Ok(false)` (marking `truncated() == true`) when
    /// writing the packet would exceed `max_packets` or `max_bytes`.
    pub fn write_packet(
        &mut self,
        timestamp: DateTime<Utc>,
        payload: &[u8],
    ) -> Result<bool, MonitorError> {
        if self.packets_written >= self.config.max_packets {
            self.limit_reached = true;
            return Ok(false);
        }

        let orig_len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let incl_usize = payload.len().min(self.snaplen as usize);
        let needed = PCAP_PACKET_HEADER_LEN.saturating_add(incl_usize);
        if self.bytes_written.saturating_add(needed) > self.config.max_bytes {
            self.limit_reached = true;
            return Ok(false);
        }

        let ts_sec = u32::try_from(timestamp.timestamp().max(0)).unwrap_or(0);
        let ts_usec = timestamp.timestamp_subsec_micros().min(999_999);
        let incl_len = u32::try_from(incl_usize).unwrap_or(self.snaplen);

        let mut rec_hdr = [0u8; PCAP_PACKET_HEADER_LEN];
        rec_hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        rec_hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        rec_hdr[8..12].copy_from_slice(&incl_len.to_le_bytes());
        rec_hdr[12..16].copy_from_slice(&orig_len.to_le_bytes());

        self.writer.write_all(&rec_hdr)?;
        self.writer.write_all(&payload[..incl_usize])?;

        self.packets_written += 1;
        self.bytes_written += needed;
        Ok(true)
    }

    /// Flushes the underlying writer.
    pub fn flush(&mut self) -> Result<(), MonitorError> {
        self.writer.flush()?;
        Ok(())
    }

    /// Number of packet records written.
    pub fn packet_count(&self) -> usize {
        self.packets_written
    }

    /// Total bytes written (including global header).
    pub fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    /// `true` if `max_packets` or `max_bytes` stopped further writes.
    pub fn limit_reached(&self) -> bool {
        self.limit_reached
    }

    /// Flushes and returns the underlying writer.
    pub fn finish(mut self) -> Result<W, MonitorError> {
        self.writer.flush()?;
        Ok(self.writer)
    }
}

/// Builds a valid raw IPv4 or IPv6 + TCP/UDP packet frame suitable for `LINKTYPE_RAW` (`101`).
pub fn build_synthetic_ip_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    is_udp: bool,
    payload: &[u8],
) -> Vec<u8> {
    let proto_num: u8 = if is_udp { 17 } else { 6 };
    let transport_hdr_len = if is_udp { 8 } else { 20 };
    let bounded_payload = &payload[..payload.len().min(1024)];

    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let total_len = (20 + transport_hdr_len + bounded_payload.len()) as u16;
            let mut pkt = Vec::with_capacity(usize::from(total_len));
            pkt.push(0x45); // Version 4, IHL 5
            pkt.push(0x00); // DSCP/ECN
            pkt.extend_from_slice(&total_len.to_be_bytes());
            pkt.extend_from_slice(&1u16.to_be_bytes()); // Identification
            pkt.extend_from_slice(&0u16.to_be_bytes()); // Flags/Frag
            pkt.push(64); // TTL
            pkt.push(proto_num);
            pkt.extend_from_slice(&0u16.to_be_bytes()); // Checksum placeholder
            pkt.extend_from_slice(&s4.octets());
            pkt.extend_from_slice(&d4.octets());
            let csum = ipv4_header_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&csum.to_be_bytes());
            let l4_start = pkt.len();
            append_transport_header(&mut pkt, src_port, dst_port, is_udp, bounded_payload);
            let l4_csum = ipv4_l4_checksum(s4, d4, proto_num, is_udp, &pkt[l4_start..]);
            let csum_offset = l4_start + if is_udp { 6 } else { 16 };
            pkt[csum_offset..csum_offset + 2].copy_from_slice(&l4_csum.to_be_bytes());
            pkt
        }
        (src, dst) => {
            let s6 = match src {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let d6 = match dst {
                IpAddr::V6(v6) => v6,
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            };
            let payload_len = (transport_hdr_len + bounded_payload.len()) as u16;
            let mut pkt = Vec::with_capacity(40 + usize::from(payload_len));
            pkt.extend_from_slice(&0x6000_0000u32.to_be_bytes()); // Version 6
            pkt.extend_from_slice(&payload_len.to_be_bytes());
            pkt.push(proto_num);
            pkt.push(64); // Hop limit
            pkt.extend_from_slice(&s6.octets());
            pkt.extend_from_slice(&d6.octets());
            let l4_start = pkt.len();
            append_transport_header(&mut pkt, src_port, dst_port, is_udp, bounded_payload);
            let l4_csum = ipv6_l4_checksum(s6, d6, proto_num, is_udp, &pkt[l4_start..]);
            let csum_offset = l4_start + if is_udp { 6 } else { 16 };
            pkt[csum_offset..csum_offset + 2].copy_from_slice(&l4_csum.to_be_bytes());
            pkt
        }
    }
}

fn append_transport_header(
    out: &mut Vec<u8>,
    src_port: u16,
    dst_port: u16,
    is_udp: bool,
    payload: &[u8],
) {
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    if is_udp {
        let udp_len = (8 + payload.len()) as u16;
        out.extend_from_slice(&udp_len.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    } else {
        out.extend_from_slice(&1u32.to_be_bytes()); // Seq
        out.extend_from_slice(&0u32.to_be_bytes()); // Ack
        out.push(0x50); // Data offset = 5 (20 bytes)
        out.push(0x10); // ACK flag
        out.extend_from_slice(&65535u16.to_be_bytes()); // Window
        out.extend_from_slice(&0u16.to_be_bytes()); // Checksum
        out.extend_from_slice(&0u16.to_be_bytes()); // Urgent ptr
    }
    out.extend_from_slice(payload);
}

fn sum_ones_complement_words(mut sum: u32, bytes: &[u8]) -> u32 {
    for chunk in bytes.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum = sum.saturating_add(u32::from(word));
    }
    sum
}

fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    fold_ones_complement(sum_ones_complement_words(0, hdr))
}

fn ipv4_l4_checksum(
    src: std::net::Ipv4Addr,
    dst: std::net::Ipv4Addr,
    proto: u8,
    is_udp: bool,
    l4_segment: &[u8],
) -> u16 {
    let mut sum = 0u32;
    sum = sum_ones_complement_words(sum, &src.octets());
    sum = sum_ones_complement_words(sum, &dst.octets());
    sum = sum.saturating_add(u32::from(proto));
    sum = sum.saturating_add(l4_segment.len() as u32);
    sum = sum_ones_complement_words(sum, l4_segment);
    let csum = fold_ones_complement(sum);
    if is_udp && csum == 0 { 0xffff } else { csum }
}

fn ipv6_l4_checksum(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    proto: u8,
    is_udp: bool,
    l4_segment: &[u8],
) -> u16 {
    let mut sum = 0u32;
    sum = sum_ones_complement_words(sum, &src.octets());
    sum = sum_ones_complement_words(sum, &dst.octets());
    let l4_len = (l4_segment.len() as u32).to_be_bytes();
    sum = sum_ones_complement_words(sum, &l4_len);
    sum = sum.saturating_add(u32::from(proto));
    sum = sum_ones_complement_words(sum, l4_segment);
    let csum = fold_ones_complement(sum);
    if is_udp && csum == 0 { 0xffff } else { csum }
}

/// Exports observed flow telemetry from a [`ProcessBandwidthSnapshot`] into a bounded
/// **Synthetic Flow-Summary PCAP** (`.pcap`) file without raw packet capture privileges,
/// then returns an inspection report.
///
/// Each record is a synthetic IPv4/IPv6 header encapsulating flow telemetry metadata
/// (`synthetic-flow-summary pid=... proc=... rx=... tx=...`), **not** captured wire packets.
pub fn export_bandwidth_snapshot_to_pcap(
    snapshot: &ProcessBandwidthSnapshot,
    out_path: &Path,
    config: &PcapCaptureConfig,
) -> Result<PcapInspectReport, MonitorError> {
    if let Ok(existing_meta) = std::fs::symlink_metadata(out_path) {
        let _ = existing_meta;
        return Err(MonitorError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            format!("refusing to clobber existing path: {}", out_path.display()),
        )));
    }
    let parent_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent_dir)?;

    static NEXT_PCAP_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut tmp_guard = TempPcapGuard(None);
    let mut tmp_file = None;
    for _ in 0..32 {
        let seq = NEXT_PCAP_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate_tmp =
            parent_dir.join(format!(".broomie-pcap-{}-{seq}.tmp", std::process::id()));
        match open_exclusive_private_pcap(&candidate_tmp) {
            Ok(f) => {
                tmp_guard.0 = Some(candidate_tmp.clone());
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(MonitorError::Io(e)),
        }
    }
    let file = tmp_file.ok_or_else(|| {
        MonitorError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate exclusive pcap temporary file",
        ))
    })?;
    let mut writer = PcapWriter::new(BufWriter::new(file), config.clone(), LINKTYPE_RAW)?;

    let local_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let local_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);

    for proc_entry in &snapshot.processes {
        for host in &proc_entry.top_hosts {
            let Ok(dst_ip) = host.remote_host.trim().parse::<IpAddr>() else {
                continue;
            };
            let src_ip = match dst_ip {
                IpAddr::V4(_) => local_v4,
                IpAddr::V6(_) => local_v6,
            };
            let dst_port = host.remote_port.unwrap_or(0);
            let src_port = ((proc_entry.pid % 16384) as u16).saturating_add(49152);
            let meta = format!(
                "synthetic-flow-summary pid={} proc={} rx={} tx={}",
                proc_entry.pid, proc_entry.process_name, host.rx_bytes, host.tx_bytes
            );
            let pkt = build_synthetic_ip_packet(
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                false,
                meta.as_bytes(),
            );
            if !writer.write_packet(snapshot.captured_at, &pkt)? {
                break;
            }
        }
        if writer.limit_reached() {
            break;
        }
    }

    let truncated_by_config = writer.limit_reached();
    let mut inner_writer = writer.finish()?;
    inner_writer.flush()?;
    let tmp_file = inner_writer
        .into_inner()
        .map_err(|e| MonitorError::Io(e.into_error()))?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    let tmp_path = tmp_guard.0.as_ref().ok_or_else(|| {
        MonitorError::Io(std::io::Error::other("missing temporary pcap export path"))
    })?;
    std::fs::hard_link(tmp_path, out_path)?;
    drop(tmp_guard);

    let mut report = inspect_pcap_file(out_path, config.max_packets.min(500))?;
    report.truncated = report.truncated || truncated_by_config;
    Ok(report)
}

/// Inspects a `.pcap` file on disk, decoding up to `limit` packet summaries with bounded I/O.
pub fn inspect_pcap_file(path: &Path, limit: usize) -> Result<PcapInspectReport, MonitorError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(MonitorError::InvalidAction(format!(
            "refusing to inspect symlink or non-regular file: {}",
            path.display()
        )));
    }
    let total_bytes = meta.len();
    if total_bytes < PCAP_GLOBAL_HEADER_LEN as u64 {
        return Err(MonitorError::InvalidAction(format!(
            "invalid pcap: length {total_bytes} < {PCAP_GLOBAL_HEADER_LEN} bytes"
        )));
    }

    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut global_hdr = [0u8; PCAP_GLOBAL_HEADER_LEN];
    reader.read_exact(&mut global_hdr)?;

    let raw_le = u32::from_le_bytes([global_hdr[0], global_hdr[1], global_hdr[2], global_hdr[3]]);
    let little_endian = match raw_le {
        0xa1b2_c3d4 | 0xa1b2_3c4d => true,
        0xd4c3_b2a1 | 0x4d3c_b2a1 => false,
        _ => {
            return Err(MonitorError::InvalidAction(format!(
                "invalid pcap magic: 0x{raw_le:08x}"
            )));
        }
    };

    let read_u16 = |slice: &[u8]| -> u16 {
        let arr = [slice[0], slice[1]];
        if little_endian {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        }
    };
    let read_u32 = |slice: &[u8]| -> u32 {
        let arr = [slice[0], slice[1], slice[2], slice[3]];
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };

    let version_major = read_u16(&global_hdr[4..6]);
    let version_minor = read_u16(&global_hdr[6..8]);
    let snaplen = read_u32(&global_hdr[16..20]);
    let linktype = read_u32(&global_hdr[20..24]);

    let mut pos = PCAP_GLOBAL_HEADER_LEN as u64;
    let mut packet_count = 0usize;
    let mut packets = Vec::new();
    let mut truncated = total_bytes > MAX_PCAP_INSPECT_BYTES;
    let inspect_cap = total_bytes.min(MAX_PCAP_INSPECT_BYTES);
    let mut pkt_hdr = [0u8; PCAP_PACKET_HEADER_LEN];
    let mut payload_buf = Vec::new();

    while pos < inspect_cap {
        if pos.saturating_add(PCAP_PACKET_HEADER_LEN as u64) > inspect_cap {
            truncated = true;
            break;
        }
        if reader.read_exact(&mut pkt_hdr).is_err() {
            truncated = true;
            break;
        }
        pos += PCAP_PACKET_HEADER_LEN as u64;

        let ts_sec = read_u32(&pkt_hdr[0..4]);
        let ts_usec = read_u32(&pkt_hdr[4..8]);
        let incl_len = read_u32(&pkt_hdr[8..12]);
        let orig_len = read_u32(&pkt_hdr[12..16]);
        let incl = incl_len as usize;

        if (snaplen > 0 && incl_len > snaplen)
            || incl > MAX_PCAP_PACKET_LEN
            || pos
                .checked_add(u64::from(incl_len))
                .is_none_or(|end| end > inspect_cap)
        {
            truncated = true;
            break;
        }

        if packets.len() < limit {
            payload_buf.resize(incl, 0);
            if reader.read_exact(&mut payload_buf[..incl]).is_err() {
                truncated = true;
                break;
            }
            packets.push(decode_packet_summary(
                ts_sec,
                ts_usec,
                incl_len,
                orig_len,
                linktype,
                &payload_buf[..incl],
            ));
        } else {
            truncated = true;
            if std::io::copy(
                &mut reader.by_ref().take(u64::from(incl_len)),
                &mut std::io::sink(),
            )
            .is_err()
            {
                break;
            }
        }
        pos += u64::from(incl_len);
        packet_count += 1;
    }

    Ok(PcapInspectReport {
        magic: format!("0x{raw_le:08x}"),
        version_major,
        version_minor,
        snaplen,
        linktype,
        packet_count,
        total_bytes,
        truncated,
        packets,
    })
}

/// Inspects in-memory `.pcap` bytes, decoding up to `limit` packet summaries.
pub fn inspect_pcap_bytes(data: &[u8], limit: usize) -> Result<PcapInspectReport, MonitorError> {
    if data.len() < PCAP_GLOBAL_HEADER_LEN {
        return Err(MonitorError::InvalidAction(format!(
            "invalid pcap: length {} < {PCAP_GLOBAL_HEADER_LEN} bytes",
            data.len()
        )));
    }

    let raw_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let little_endian = match raw_le {
        0xa1b2_c3d4 | 0xa1b2_3c4d => true,
        0xd4c3_b2a1 | 0x4d3c_b2a1 => false,
        _ => {
            return Err(MonitorError::InvalidAction(format!(
                "invalid pcap magic: 0x{raw_le:08x}"
            )));
        }
    };

    let read_u16 = |slice: &[u8]| -> u16 {
        let arr = [slice[0], slice[1]];
        if little_endian {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        }
    };
    let read_u32 = |slice: &[u8]| -> u32 {
        let arr = [slice[0], slice[1], slice[2], slice[3]];
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };

    let version_major = read_u16(&data[4..6]);
    let version_minor = read_u16(&data[6..8]);
    let snaplen = read_u32(&data[16..20]);
    let linktype = read_u32(&data[20..24]);

    let mut pos = PCAP_GLOBAL_HEADER_LEN;
    let mut packet_count = 0usize;
    let mut packets = Vec::new();
    let mut truncated = false;

    while pos < data.len() {
        if pos + PCAP_PACKET_HEADER_LEN > data.len() {
            truncated = true;
            break;
        }
        let ts_sec = read_u32(&data[pos..pos + 4]);
        let ts_usec = read_u32(&data[pos + 4..pos + 8]);
        let incl_len = read_u32(&data[pos + 8..pos + 12]);
        let orig_len = read_u32(&data[pos + 12..pos + 16]);
        pos += PCAP_PACKET_HEADER_LEN;

        let incl = incl_len as usize;
        if (snaplen > 0 && incl_len > snaplen)
            || pos.checked_add(incl).is_none_or(|end| end > data.len())
        {
            truncated = true;
            break;
        }
        let payload = &data[pos..pos + incl];
        pos += incl;
        packet_count += 1;

        if packets.len() < limit {
            packets.push(decode_packet_summary(
                ts_sec, ts_usec, incl_len, orig_len, linktype, payload,
            ));
        } else {
            truncated = true;
        }
    }

    Ok(PcapInspectReport {
        magic: format!("0x{:08x}", raw_le),
        version_major,
        version_minor,
        snaplen,
        linktype,
        packet_count,
        total_bytes: data.len() as u64,
        truncated,
        packets,
    })
}

fn decode_packet_summary(
    ts_sec: u32,
    ts_usec: u32,
    incl_len: u32,
    orig_len: u32,
    linktype: u32,
    payload: &[u8],
) -> PcapPacketSummary {
    let ip_slice: Option<&[u8]> = match linktype {
        LINKTYPE_RAW => Some(payload),
        LINKTYPE_ETHERNET if payload.len() >= 14 => {
            let ethertype = u16::from_be_bytes([payload[12], payload[13]]);
            if ethertype == 0x8100 && payload.len() >= 18 {
                Some(&payload[18..])
            } else if ethertype == 0x0800 || ethertype == 0x86dd {
                Some(&payload[14..])
            } else {
                None
            }
        }
        _ => None,
    };

    let mut summary = PcapPacketSummary {
        ts_sec,
        ts_usec,
        incl_len,
        orig_len,
        src_ip: None,
        dst_ip: None,
        protocol: None,
        src_port: None,
        dst_port: None,
    };

    let Some(ip_bytes) = ip_slice else {
        return summary;
    };
    if ip_bytes.is_empty() {
        return summary;
    }

    let version = ip_bytes[0] >> 4;
    match version {
        4 if ip_bytes.len() >= 20 => {
            let ihl = usize::from(ip_bytes[0] & 0x0f) * 4;
            if ihl < 20 || ihl > ip_bytes.len() {
                return summary;
            }
            let proto = ip_bytes[9];
            summary.src_ip = Some(
                Ipv4Addr::new(ip_bytes[12], ip_bytes[13], ip_bytes[14], ip_bytes[15]).to_string(),
            );
            summary.dst_ip = Some(
                Ipv4Addr::new(ip_bytes[16], ip_bytes[17], ip_bytes[18], ip_bytes[19]).to_string(),
            );
            summary.protocol = Some(proto_name(proto));
            decode_transport_ports(&ip_bytes[ihl..], proto, &mut summary);
        }
        6 if ip_bytes.len() >= 40 => {
            let next_hdr = ip_bytes[6];
            let mut s_arr = [0u8; 16];
            let mut d_arr = [0u8; 16];
            s_arr.copy_from_slice(&ip_bytes[8..24]);
            d_arr.copy_from_slice(&ip_bytes[24..40]);
            summary.src_ip = Some(Ipv6Addr::from(s_arr).to_string());
            summary.dst_ip = Some(Ipv6Addr::from(d_arr).to_string());
            summary.protocol = Some(proto_name(next_hdr));
            decode_transport_ports(&ip_bytes[40..], next_hdr, &mut summary);
        }
        _ => {}
    }

    summary
}

fn proto_name(proto: u8) -> String {
    match proto {
        1 => "icmp".to_string(),
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        58 => "icmpv6".to_string(),
        other => format!("proto-{other}"),
    }
}

fn decode_transport_ports(transport: &[u8], proto: u8, summary: &mut PcapPacketSummary) {
    if (proto == 6 || proto == 17) && transport.len() >= 4 {
        summary.src_port = Some(u16::from_be_bytes([transport[0], transport[1]]));
        summary.dst_port = Some(u16::from_be_bytes([transport[2], transport[3]]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcap_writer_enforces_max_packets_and_max_bytes_and_roundtrips() {
        let pkt = build_synthetic_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            51234,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            443,
            false,
            b"hello",
        );

        let mut buf = Vec::new();
        let cfg = PcapCaptureConfig {
            max_packets: 2,
            max_bytes: 1024,
        };
        let mut writer = PcapWriter::new(&mut buf, cfg, LINKTYPE_RAW).expect("pcap writer");
        assert!(writer.write_packet(Utc::now(), &pkt).expect("pkt 1"));
        assert!(writer.write_packet(Utc::now(), &pkt).expect("pkt 2"));
        assert!(
            !writer.write_packet(Utc::now(), &pkt).expect("pkt 3 capped"),
            "max_packets=2 must stop third packet"
        );
        assert!(writer.limit_reached());
        writer.flush().expect("flush");

        let report = inspect_pcap_bytes(&buf, 10).expect("inspect pcap");
        assert_eq!(report.magic, "0xa1b2c3d4");
        assert_eq!(report.version_major, 2);
        assert_eq!(report.version_minor, 4);
        assert_eq!(report.linktype, LINKTYPE_RAW);
        assert_eq!(report.packet_count, 2);
        assert_eq!(report.packets[0].src_ip.as_deref(), Some("10.0.0.2"));
        assert_eq!(report.packets[0].dst_ip.as_deref(), Some("1.1.1.1"));
        assert_eq!(report.packets[0].src_port, Some(51234));
        assert_eq!(report.packets[0].dst_port, Some(443));
        assert_eq!(report.packets[0].protocol.as_deref(), Some("tcp"));

        // Verify max_bytes cap as well.
        let mut byte_buf = Vec::new();
        let small_cfg = PcapCaptureConfig {
            max_packets: 100,
            max_bytes: 24 + 16 + pkt.len(), // room for exactly 1 packet
        };
        let mut bw = PcapWriter::new(&mut byte_buf, small_cfg, LINKTYPE_RAW).expect("writer");
        assert!(bw.write_packet(Utc::now(), &pkt).expect("first fits"));
        assert!(
            !bw.write_packet(Utc::now(), &pkt)
                .expect("second exceeds max_bytes")
        );
        assert_eq!(bw.packet_count(), 1);
    }

    #[test]
    fn mon19_export_pcap_refuses_clobber_and_inspect_streams_bounded()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let existing = tmp.path().join("existing.pcap");
        std::fs::write(&existing, b"do-not-overwrite")?;

        let snap = ProcessBandwidthSnapshot {
            captured_at: Utc::now(),
            capture_mode: crate::network::BandwidthCaptureMode::KernelZeroDriver,
            fallback_note: None,
            total_rx_bytes_per_sec: 0,
            total_tx_bytes_per_sec: 0,
            processes: Vec::new(),
            top_remote_hosts: Vec::new(),
        };
        assert!(
            export_bandwidth_snapshot_to_pcap(&snap, &existing, &PcapCaptureConfig::default())
                .is_err()
        );
        assert_eq!(std::fs::read(&existing)?, b"do-not-overwrite");

        // Fresh export + huge bogus incl_len record in truncated pcap must fail safely without OOM.
        let fresh = tmp.path().join("fresh.pcap");
        let rep = export_bandwidth_snapshot_to_pcap(&snap, &fresh, &PcapCaptureConfig::default())?;
        assert_eq!(rep.packet_count, 0);

        let evil = tmp.path().join("evil.pcap");
        let mut raw = Vec::new();
        raw.extend_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
        raw.extend_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
        raw.extend_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
        raw.extend_from_slice(&0i32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // snaplen
        raw.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
        raw.extend_from_slice(&[0u8; 8]); // ts_sec, ts_usec
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // huge incl_len
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&evil, raw)?;

        let inspected = inspect_pcap_file(&evil, 10)?;
        assert!(inspected.truncated);
        assert_eq!(inspected.packet_count, 0);
        Ok(())
    }

    #[test]
    fn synthetic_packets_compute_valid_rfc_768_793_l4_checksums() {
        use std::net::Ipv6Addr;

        let verify_ipv4_l4 = |pkt: &[u8]| {
            let s4 = std::net::Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let d4 = std::net::Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            let proto = pkt[9];
            let l4 = &pkt[20..];
            let mut sum = 0u32;
            sum = sum_ones_complement_words(sum, &s4.octets());
            sum = sum_ones_complement_words(sum, &d4.octets());
            sum = sum.saturating_add(u32::from(proto));
            sum = sum.saturating_add(l4.len() as u32);
            sum = sum_ones_complement_words(sum, l4);
            assert_eq!(
                fold_ones_complement(sum),
                0,
                "IPv4 proto={proto} L4 checksum verification must fold to 0"
            );
        };

        // IPv4 TCP with odd-length payload
        let tcp4 = build_synthetic_ip_packet(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            44321,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            443,
            false,
            b"abc",
        );
        assert_ne!(&tcp4[36..38], &[0, 0]);
        verify_ipv4_l4(&tcp4);

        // IPv4 UDP with even and odd payloads
        let udp4_even = build_synthetic_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            5353,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            true,
            b"even",
        );
        assert_ne!(&udp4_even[26..28], &[0, 0]);
        verify_ipv4_l4(&udp4_even);

        let udp4_odd = build_synthetic_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            5353,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            true,
            b"odd!",
        );
        assert_ne!(&udp4_odd[26..28], &[0, 0]);
        verify_ipv4_l4(&udp4_odd);

        let udp4_single = build_synthetic_ip_packet(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            5353,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            true,
            b"x",
        );
        verify_ipv4_l4(&udp4_single);

        // RFC 768 zero-checksum UDP conversion: if natural sum complements to 0x0000, store 0xFFFF.
        let s4 = Ipv4Addr::new(10, 0, 0, 1);
        let d4 = Ipv4Addr::new(10, 0, 0, 2);
        let src_port = 1000u16;
        let dst_port = 2000u16;
        let udp_base = build_synthetic_ip_packet(
            IpAddr::V4(s4),
            src_port,
            IpAddr::V4(d4),
            dst_port,
            true,
            &[0, 0],
        );
        let base_csum = u16::from_be_bytes([udp_base[26], udp_base[27]]);
        let udp_zero_sum = build_synthetic_ip_packet(
            IpAddr::V4(s4),
            src_port,
            IpAddr::V4(d4),
            dst_port,
            true,
            &base_csum.to_be_bytes(),
        );
        assert_eq!(
            u16::from_be_bytes([udp_zero_sum[26], udp_zero_sum[27]]),
            0xffff,
            "RFC 768: computed 0x0000 UDP checksum must be transmitted as 0xFFFF"
        );
        verify_ipv4_l4(&udp_zero_sum);

        // IPv6 UDP and TCP checksum verification
        let tcp6 = build_synthetic_ip_packet(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            12345,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
            false,
            b"v6-tcp!",
        );
        let s6 = Ipv6Addr::from(<[u8; 16]>::try_from(&tcp6[8..24]).expect("s6"));
        let d6 = Ipv6Addr::from(<[u8; 16]>::try_from(&tcp6[24..40]).expect("d6"));
        let l4 = &tcp6[40..];
        let mut sum6 = 0u32;
        sum6 = sum_ones_complement_words(sum6, &s6.octets());
        sum6 = sum_ones_complement_words(sum6, &d6.octets());
        sum6 = sum_ones_complement_words(sum6, &(l4.len() as u32).to_be_bytes());
        sum6 = sum6.saturating_add(u32::from(tcp6[6]));
        sum6 = sum_ones_complement_words(sum6, l4);
        assert_eq!(fold_ones_complement(sum6), 0);
    }

    #[test]
    fn exported_pcap_embeds_synthetic_flow_summary_metadata_marker()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let out = tmp.path().join("flow_summary.pcap");
        let snap = ProcessBandwidthSnapshot {
            captured_at: Utc::now(),
            capture_mode: crate::network::BandwidthCaptureMode::KernelZeroDriver,
            fallback_note: None,
            total_rx_bytes_per_sec: 1024,
            total_tx_bytes_per_sec: 512,
            processes: vec![crate::network::ProcessBandwidthEntry {
                pid: 4242,
                process_name: "curl".to_string(),
                rx_bytes_total: 2048,
                tx_bytes_total: 1024,
                rx_bytes_per_sec: 1024,
                tx_bytes_per_sec: 512,
                active_sockets: 1,
                top_hosts: vec![crate::network::RemoteHostTraffic {
                    remote_host: "1.1.1.1".to_string(),
                    remote_port: Some(443),
                    rx_bytes: 2048,
                    tx_bytes: 1024,
                    rx_bytes_per_sec: 1024,
                    tx_bytes_per_sec: 512,
                    connections: 1,
                }],
            }],
            top_remote_hosts: Vec::new(),
        };
        let rep = export_bandwidth_snapshot_to_pcap(&snap, &out, &PcapCaptureConfig::default())?;
        assert_eq!(rep.packet_count, 1);
        let raw_bytes = std::fs::read(&out)?;
        let marker = b"synthetic-flow-summary pid=4242 proc=curl rx=2048 tx=1024";
        assert!(
            raw_bytes.windows(marker.len()).any(|w| w == marker),
            "exported synthetic flow-summary PCAP must embed honest metadata marker"
        );
        Ok(())
    }
}
