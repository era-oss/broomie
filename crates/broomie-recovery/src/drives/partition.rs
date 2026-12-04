//! MBR & GPT partition table parsers, drive inspection, and bounded sector hex viewer.
//!
//! Adapted from `sudo-py-dev/reclaim` (`partition.rs`, `sector_view.rs`) under the MIT License.

use std::path::Path;

use crate::drives::{
    detect_encryption_from_header, detect_partition_scheme, is_raw_block_device_path, list_drives,
    map_open_error, open_source_readonly,
};
use crate::io_engine::{ReadAt, SourceFile};
use crate::model::{
    DriveEntry, DriveInspection, DrivePermissionNotice, EncryptionStatus, PartitionEntry,
    PartitionScheme, RecoveryError,
};

/// Maximum bytes returned by [`read_sector_hex`] per call (64 KiB).
pub const MAX_SECTOR_HEX_BYTES: usize = 64 * 1024;

/// Parses a 512-byte Master Boot Record sector into primary [`PartitionEntry`] records.
#[must_use]
pub fn parse_mbr(sector0: &[u8]) -> Option<Vec<PartitionEntry>> {
    if sector0.len() < 512 || sector0[510] != 0x55 || sector0[511] != 0xAA {
        return None;
    }

    let mut entries = Vec::new();
    for i in 0..4usize {
        let off = 446 + i * 16;
        let rec = &sector0[off..off + 16];
        let part_type = rec[4];
        let lba_start = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
        let lba_count = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]);
        if part_type == 0 || lba_count == 0 {
            continue;
        }
        entries.push(PartitionEntry {
            index: u32::try_from(i + 1).unwrap_or(1),
            name: None,
            type_name: mbr_type_name(part_type).to_string(),
            type_guid: Some(format!("0x{part_type:02X}")),
            start_offset: u64::from(lba_start) * 512,
            size_bytes: u64::from(lba_count) * 512,
            bootable: rec[0] == 0x80,
            filesystem_hint: mbr_fs_hint(part_type).map(str::to_string),
        });
    }
    Some(entries)
}

/// Parses a GUID Partition Table (header at `sector_size`, entries at `entry_lba * sector_size`)
/// and verifies both header CRC32 and partition array CRC32.
pub fn parse_gpt(data: &[u8], sector_size: u32) -> Result<Vec<PartitionEntry>, RecoveryError> {
    let sec = usize::try_from(sector_size).unwrap_or(512).max(512);
    if data.len() < sec + 92 {
        return Err(RecoveryError::InvalidFormat(
            "GPT header buffer too small".to_string(),
        ));
    }

    let hdr = &data[sec..sec + 92];
    if &hdr[0..8] != b"EFI PART" {
        return Err(RecoveryError::InvalidFormat(
            "missing EFI PART GPT header signature".to_string(),
        ));
    }

    let header_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if header_size < 92 || sec + header_size > data.len() {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid GPT header size {header_size}"
        )));
    }

    // Verify header CRC32 with bytes 16..20 zeroed.
    let expected_hdr_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut hdr_copy = data[sec..sec + header_size].to_vec();
    hdr_copy[16..20].fill(0);
    let actual_hdr_crc = crc32fast::hash(&hdr_copy);
    if actual_hdr_crc != expected_hdr_crc {
        return Err(RecoveryError::InvalidFormat(format!(
            "GPT header CRC32 mismatch: expected 0x{expected_hdr_crc:08X}, got 0x{actual_hdr_crc:08X}"
        )));
    }

    let part_entry_lba = u64::from_le_bytes(arr8(hdr, 72));
    let num_entries = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]) as usize;
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]) as usize;
    let expected_arr_crc = u32::from_le_bytes([hdr[88], hdr[89], hdr[90], hdr[91]]);

    if entry_size < 128 || num_entries > 4096 {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported GPT entry geometry: count={num_entries}, size={entry_size}"
        )));
    }

    let table_offset = usize::try_from(part_entry_lba)
        .ok()
        .and_then(|lba| lba.checked_mul(sec))
        .ok_or_else(|| {
            RecoveryError::InvalidFormat("GPT entry table offset overflow".to_string())
        })?;
    let table_len = num_entries.checked_mul(entry_size).ok_or_else(|| {
        RecoveryError::InvalidFormat("GPT entry table length overflow".to_string())
    })?;
    let table_end = table_offset
        .checked_add(table_len)
        .ok_or_else(|| RecoveryError::InvalidFormat("GPT entry table end overflow".to_string()))?;
    if table_end > data.len() {
        return Err(RecoveryError::InvalidFormat(
            "GPT partition entry array truncated".to_string(),
        ));
    }

    let table = &data[table_offset..table_end];
    let actual_arr_crc = crc32fast::hash(table);
    if actual_arr_crc != expected_arr_crc {
        return Err(RecoveryError::InvalidFormat(format!(
            "GPT partition array CRC32 mismatch: expected 0x{expected_arr_crc:08X}, got 0x{actual_arr_crc:08X}"
        )));
    }

    let mut out = Vec::new();
    for idx in 0..num_entries {
        let rec = &table[idx * entry_size..idx * entry_size + entry_size];
        if rec[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let type_guid = format_mixed_endian_guid(&rec[0..16]);
        let first_lba = u64::from_le_bytes(arr8(rec, 32));
        let last_lba = u64::from_le_bytes(arr8(rec, 40));
        if last_lba < first_lba {
            continue;
        }
        let attrs = u64::from_le_bytes(arr8(rec, 48));
        let name = decode_gpt_utf16le_name(&rec[56..128]);
        let type_name = gpt_type_name(&type_guid).to_string();

        out.push(PartitionEntry {
            index: u32::try_from(idx + 1).unwrap_or(1),
            name,
            type_name,
            type_guid: Some(type_guid),
            start_offset: first_lba.saturating_mul(u64::from(sector_size)),
            size_bytes: (last_lba - first_lba)
                .saturating_add(1)
                .saturating_mul(u64::from(sector_size)),
            bootable: (attrs & 0x04) != 0,
            filesystem_hint: None,
        });
    }

    Ok(out)
}

/// Inspects a device node or `.img` file: detects partition table, encryption, SSD/TRIM hints,
/// and reads a sector-0 hex preview.
///
/// When opening a raw block device fails with `PermissionDenied` under an unprivileged session,
/// returns a graceful [`DriveInspection`] preserving non-privileged drive metadata and populating
/// `permission_notice` instead of aborting with a hard error.
pub fn inspect_source(path: &Path) -> Result<DriveInspection, RecoveryError> {
    inspect_source_with(
        path,
        |p| {
            let source = SourceFile::open(p)?;
            let total_bytes = source.len().map_err(|e| map_open_error(p, e))?;
            let sector_size = source.sector_size();
            let probe_len = usize::try_from(total_bytes.min(256 * 1024)).unwrap_or(256 * 1024);
            let mut buf = vec![0u8; probe_len];
            let n = source
                .read_at(0, &mut buf)
                .map_err(|e| map_open_error(p, e))?;
            buf.truncate(n);
            Ok((total_bytes, sector_size, buf))
        },
        list_drives,
    )
}

/// Testable implementation of [`inspect_source`] accepting custom header-probe and drive-listing
/// closures.
pub fn inspect_source_with<P, L>(
    path: &Path,
    probe_header: P,
    list_available_drives: L,
) -> Result<DriveInspection, RecoveryError>
where
    P: FnOnce(&Path) -> Result<(u64, u32, Vec<u8>), RecoveryError>,
    L: FnOnce() -> Result<Vec<DriveEntry>, RecoveryError>,
{
    let (total_bytes, sector_size, buf) = match probe_header(path) {
        Ok(ok) => ok,
        Err(RecoveryError::PermissionDenied {
            path: denied_path,
            hint,
        }) if is_raw_block_device_path(path) => {
            let matched_drive = list_available_drives()
                .ok()
                .and_then(|list| list.into_iter().find(|d| d.device_path == path));
            let drive = matched_drive.unwrap_or_else(|| {
                fallback_drive_entry(
                    path,
                    0,
                    512,
                    EncryptionStatus::Unknown,
                    PartitionScheme::Unknown,
                )
            });
            let warnings = build_drive_safety_warnings(&drive);
            let reason = format!(
                "permission denied opening raw block device {}",
                denied_path.display()
            );
            return Ok(DriveInspection {
                drive,
                partitions: Vec::new(),
                header_hex: None,
                warnings,
                free_bytes_estimate: None,
                permission_notice: Some(DrivePermissionNotice {
                    path: denied_path,
                    hint,
                    requires_elevation: true,
                    access_denied_reason: Some(reason),
                }),
            });
        }
        Err(err) => return Err(err),
    };
    let header = buf.as_slice();
    let n = header.len();

    let encryption = detect_encryption_from_header(header);
    let scheme = detect_partition_scheme(header, sector_size);
    let partitions = match scheme {
        PartitionScheme::Gpt => parse_gpt(header, sector_size).unwrap_or_default(),
        PartitionScheme::Mbr => parse_mbr(header).unwrap_or_default(),
        PartitionScheme::Superfloppy | PartitionScheme::Unknown => Vec::new(),
    };

    let matched_drive = list_available_drives()
        .ok()
        .and_then(|list| list.into_iter().find(|d| d.device_path == path));

    let drive = matched_drive.unwrap_or_else(|| {
        fallback_drive_entry(path, total_bytes, sector_size, encryption, scheme)
    });

    let warnings = build_drive_safety_warnings(&drive);

    let hex_len = n.min(512);
    let header_hex = if hex_len > 0 {
        Some(format_hex_dump(&header[..hex_len], 0))
    } else {
        None
    };

    Ok(DriveInspection {
        drive,
        partitions,
        header_hex,
        warnings,
        free_bytes_estimate: None,
        permission_notice: None,
    })
}

fn fallback_drive_entry(
    path: &Path,
    total_bytes: u64,
    sector_size: u32,
    encryption: EncryptionStatus,
    scheme: PartitionScheme,
) -> DriveEntry {
    DriveEntry {
        id: path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string()),
        name: path.display().to_string(),
        device_path: path.to_path_buf(),
        mount_points: Vec::new(),
        total_bytes,
        sector_size,
        filesystem: None,
        removable: false,
        is_ssd: None,
        is_system_volume: false,
        encryption,
        scheme,
    }
}

fn build_drive_safety_warnings(drive: &DriveEntry) -> Vec<String> {
    let mut warnings = Vec::new();
    if drive.is_ssd == Some(true) {
        warnings.push(
            "SSD/NVMe detected: OS TRIM/UNMAP frequently zeroes deleted blocks permanently; Tier 1 (Trash) and Tier 2 (Snapshots) offer much higher success.".to_string(),
        );
    }
    if drive.is_system_volume {
        warnings.push(
            "Active system volume: strictly avoid writing recovered files to this drive."
                .to_string(),
        );
    }
    if !matches!(
        drive.encryption,
        EncryptionStatus::Unencrypted | EncryptionStatus::Unknown
    ) {
        warnings.push(
            "Encrypted volume detected: unlock the volume first and scan the unlocked mapper device.".to_string(),
        );
    }
    warnings
}

/// Reads `length` bytes (capped at 64 KiB) from `source` at `offset` and formats a hex+ASCII dump.
pub fn read_sector_hex(source: &Path, offset: u64, length: usize) -> Result<String, RecoveryError> {
    let file = open_source_readonly(source)?;
    let clamped = length.clamp(1, MAX_SECTOR_HEX_BYTES);
    let mut buf = vec![0u8; clamped];

    #[cfg(unix)]
    let n = {
        use std::os::unix::fs::FileExt;
        file.read_at(&mut buf, offset)?
    };
    #[cfg(windows)]
    let n = {
        use std::os::windows::fs::FileExt;
        file.seek_read(&mut buf, offset)?
    };

    Ok(format_hex_dump(&buf[..n], offset))
}

/// Formats bytes as canonical 16-byte-per-line hex + printable ASCII dump.
#[must_use]
pub fn format_hex_dump(bytes: &[u8], base_offset: u64) -> String {
    let mut out = String::new();
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let addr = base_offset.saturating_add((row_idx * 16) as u64);
        out.push_str(&format!("{addr:08x}  "));
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7E).contains(&b) {
                char::from(b)
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    out
}

fn decode_gpt_utf16le_name(bytes: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        units.push(code);
    }
    let name = String::from_utf16_lossy(&units).trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

/// Formats a 16-byte Microsoft/GPT mixed-endian GUID as uppercase `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`.
#[must_use]
pub fn format_mixed_endian_guid(raw: &[u8]) -> String {
    if raw.len() < 16 {
        return String::new();
    }
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

const fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x05 | 0x0F => "Extended",
        0x07 => "NTFS / exFAT / HPFS",
        0x0B | 0x0C => "FAT32",
        0x82 => "Linux Swap",
        0x83 => "Linux Filesystem",
        0x8E => "Linux LVM",
        0xAF => "Apple HFS/HFS+",
        0xEE => "GPT Protective",
        0xEF => "EFI System",
        _ => "Unknown MBR Type",
    }
}

const fn mbr_fs_hint(t: u8) -> Option<&'static str> {
    match t {
        0x01 => Some("FAT12"),
        0x04 | 0x06 | 0x0E => Some("FAT16"),
        0x07 => Some("NTFS/exFAT"),
        0x0B | 0x0C => Some("FAT32"),
        0x83 => Some("ext2/3/4"),
        0xAF => Some("HFS+"),
        _ => None,
    }
}

fn gpt_type_name(guid: &str) -> &'static str {
    match guid {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System Partition",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft Basic Data (NTFS/FAT/exFAT)",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft Reserved",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows Recovery Environment",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux Filesystem Data",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux Swap",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "Apple APFS Container",
        "48465300-0000-11AA-AA11-00306543ECAC" => "Apple HFS+",
        _ => "GPT Partition",
    }
}

const fn arr8(b: &[u8], off: usize) -> [u8; 8] {
    [
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ]
}
