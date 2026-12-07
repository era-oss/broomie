#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};

use broomie_monitor::{
    LINKTYPE_RAW, MmdbReader, PcapCaptureConfig, PcapWriter, build_synthetic_ip_packet,
    inspect_pcap_bytes,
};
use chrono::Utc;

fn mmdb_ctrl(type_id: u16, len: usize, out: &mut Vec<u8>) {
    let (base, ext) = if type_id <= 7 {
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
    out.push((base << 5) | size_bits);
    if let Some(e) = ext {
        out.push(e);
    }
    out.extend_from_slice(&extra);
}

fn mmdb_str(s: &str, out: &mut Vec<u8>) {
    mmdb_ctrl(2, s.len(), out);
    out.extend_from_slice(s.as_bytes());
}

fn mmdb_uint(type_id: u16, val: u64, out: &mut Vec<u8>) {
    let bytes = val.to_be_bytes();
    let nz = bytes.iter().position(|&b| b != 0).unwrap_or(8);
    let slice = &bytes[nz..];
    mmdb_ctrl(type_id, slice.len(), out);
    out.extend_from_slice(slice);
}

fn encode_ptr_0(rel_offset: usize, out: &mut Vec<u8>) {
    assert!(rel_offset < 2048);
    out.push(0b0010_0000 | (((rel_offset >> 8) & 0x07) as u8));
    out.push((rel_offset & 0xff) as u8);
}

fn append_valid_metadata(out: &mut Vec<u8>, node_count: u32, record_size: u16, ip_version: u16) {
    out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    mmdb_ctrl(7, 6, out);
    mmdb_str("node_count", out);
    mmdb_uint(6, u64::from(node_count), out);
    mmdb_str("record_size", out);
    mmdb_uint(5, u64::from(record_size), out);
    mmdb_str("ip_version", out);
    mmdb_uint(5, u64::from(ip_version), out);
    mmdb_str("database_type", out);
    mmdb_str("GeoLite2-Challenger", out);
    mmdb_str("binary_format_major_version", out);
    mmdb_uint(5, 2, out);
    mmdb_str("binary_format_minor_version", out);
    mmdb_uint(5, 0, out);
}

#[test]
fn challenger_mmdb_truncated_missing_marker_cyclic_pointers_and_oob() {
    // 1. Empty / missing metadata marker
    assert!(MmdbReader::from_bytes(Vec::new()).is_err());
    assert!(MmdbReader::from_bytes(vec![0u8; 256]).is_err());

    // 2. Metadata marker present, but metadata value truncated
    let mut trunc_meta = Vec::new();
    trunc_meta.extend_from_slice(&[0u8; 64]);
    trunc_meta.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    trunc_meta.push(0b111_00010); // Map(2) with no body
    assert!(MmdbReader::from_bytes(trunc_meta).is_err());

    // 3. Search tree claims more nodes than file has bytes before metadata marker
    let mut oob_tree = vec![0u8; 16];
    append_valid_metadata(&mut oob_tree, 1000, 24, 4);
    assert!(MmdbReader::from_bytes(oob_tree).is_err());

    // 4. Cyclic data-section pointers:
    //    - self-loop at offset 0 -> 0
    //    - mutual loop: offset 2 -> offset 4 -> offset 2
    //    - metadata pointer cycle right after metadata marker
    let mut meta_cycle = vec![0u8; 32];
    meta_cycle.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    encode_ptr_0(0, &mut meta_cycle); // points back to itself in metadata
    assert!(
        MmdbReader::from_bytes(meta_cycle).is_err(),
        "cyclic pointer inside metadata must terminate cleanly with Err"
    );

    // Data-section cyclic pointers: 1 node (24-bit = 6 bytes), left=record(17)=data_offset 1 -> self-loop,
    // right=record(16)=data_offset 0 -> mutual loop.
    let node_count = 1u32;
    let mut cyclic_db = Vec::new();
    let left_rec = node_count + 16; // data offset 0
    let right_rec = node_count + 18; // data offset 2
    cyclic_db.extend_from_slice(&left_rec.to_be_bytes()[1..4]);
    cyclic_db.extend_from_slice(&right_rec.to_be_bytes()[1..4]);
    cyclic_db.extend_from_slice(&[0u8; 16]); // separator
    // offset 0: self-loop pointer to offset 0
    encode_ptr_0(0, &mut cyclic_db);
    // offset 2: pointer to offset 4, offset 4: pointer to offset 2
    encode_ptr_0(4, &mut cyclic_db);
    encode_ptr_0(2, &mut cyclic_db);
    append_valid_metadata(&mut cyclic_db, node_count, 24, 4);

    let reader = MmdbReader::from_bytes(cyclic_db).expect("valid outer header with cyclic data");
    assert!(
        reader
            .lookup(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)))
            .is_none(),
        "self-loop data pointer must terminate cleanly with None"
    );
    assert!(
        reader
            .lookup(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 1)))
            .is_none(),
        "mutual cyclic data pointer must terminate cleanly with None"
    );

    // 5. Out-of-bounds record / data offset pointing past metadata_end
    let mut oob_rec_db = Vec::new();
    let bogus_rec = 0x00ff_ffffu32;
    oob_rec_db.extend_from_slice(&bogus_rec.to_be_bytes()[1..4]);
    oob_rec_db.extend_from_slice(&bogus_rec.to_be_bytes()[1..4]);
    oob_rec_db.extend_from_slice(&[0u8; 16]);
    oob_rec_db.push(0x40); // empty string
    append_valid_metadata(&mut oob_rec_db, 1, 24, 4);
    let oob_reader = MmdbReader::from_bytes(oob_rec_db).expect("header valid");
    assert!(
        oob_reader
            .lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
            .is_none()
    );
}

#[test]
fn challenger_mmdb_ipv4_in_ipv6_mapped_lookup() {
    // Build an IPv4-only DB (ip_version=4) containing 1.1.1.0/24 -> "AU"
    let mut data = Vec::new();
    mmdb_ctrl(7, 1, &mut data);
    mmdb_str("country_code", &mut data);
    mmdb_str("AU", &mut data);

    // 24 bits for 1.1.1.0/24 = 0x010101 -> insert prefix into v4 tree
    let mut nodes: Vec<[u32; 2]> = vec![[u32::MAX, u32::MAX]];
    let ip_u32 = u32::from(Ipv4Addr::new(1, 1, 1, 0));
    let mut cur = 0usize;
    for i in 0..24 {
        let bit = ((ip_u32 >> (31 - i)) & 1) != 0;
        let side = usize::from(bit);
        if i == 23 {
            nodes[cur][side] = u32::MAX - 1;
        } else {
            let next = nodes.len() as u32;
            nodes.push([u32::MAX, u32::MAX]);
            nodes[cur][side] = next;
            cur = next as usize;
        }
    }
    let node_count = nodes.len() as u32;
    let mut raw = Vec::new();
    for pair in &nodes {
        for &v in pair {
            let resolved = if v == u32::MAX {
                node_count
            } else if v == u32::MAX - 1 {
                node_count + 16
            } else {
                v
            };
            raw.extend_from_slice(&resolved.to_be_bytes());
        }
    }
    raw.extend_from_slice(&[0u8; 16]);
    raw.extend_from_slice(&data);
    append_valid_metadata(&mut raw, node_count, 32, 4);

    let reader = MmdbReader::from_bytes(raw).expect("valid v4 mmdb");
    let v4 = reader
        .lookup(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        .expect("v4 lookup succeeds");
    assert_eq!(v4.country_code.as_deref(), Some("AU"));

    // IPv4-mapped IPv6 (`::ffff:1.1.1.1`) against IPv4 DB should also resolve (not silently miss).
    let mapped_v6: IpAddr = "::ffff:1.1.1.1".parse().unwrap();
    let mapped_res = reader
        .lookup(mapped_v6)
        .expect("IPv4-mapped IPv6 lookup ::ffff:1.1.1.1 should resolve in IPv4 MMDB");
    assert_eq!(mapped_res.country_code.as_deref(), Some("AU"));
}

#[test]
fn challenger_pcap_truncated_header_oversized_incl_len_and_caps() {
    // 1. Short global header (< 24 bytes) fails cleanly
    assert!(inspect_pcap_bytes(&[0u8; 10], 10).is_err());

    // 2. Valid global header + truncated 7-byte packet header -> truncated=true, packet_count=0
    let mut trunc_pkt_hdr = Vec::new();
    trunc_pkt_hdr.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    trunc_pkt_hdr.extend_from_slice(&2u16.to_le_bytes());
    trunc_pkt_hdr.extend_from_slice(&4u16.to_le_bytes());
    trunc_pkt_hdr.extend_from_slice(&0i32.to_le_bytes());
    trunc_pkt_hdr.extend_from_slice(&0u32.to_le_bytes());
    trunc_pkt_hdr.extend_from_slice(&65535u32.to_le_bytes());
    trunc_pkt_hdr.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
    trunc_pkt_hdr.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
    let rep_hdr = inspect_pcap_bytes(&trunc_pkt_hdr, 10).expect("graceful truncated report");
    assert!(rep_hdr.truncated);
    assert_eq!(rep_hdr.packet_count, 0);

    // 3. Huge incl_len > snaplen (and u32::MAX overflow) must not panic or count corrupt packet
    let mut bogus_incl = Vec::new();
    bogus_incl.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    bogus_incl.extend_from_slice(&2u16.to_le_bytes());
    bogus_incl.extend_from_slice(&4u16.to_le_bytes());
    bogus_incl.extend_from_slice(&0i32.to_le_bytes());
    bogus_incl.extend_from_slice(&0u32.to_le_bytes());
    bogus_incl.extend_from_slice(&64u32.to_le_bytes()); // snaplen = 64
    bogus_incl.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
    // Packet header with incl_len = 128 (> snaplen=64) and 128 payload bytes present
    bogus_incl.extend_from_slice(&1u32.to_le_bytes());
    bogus_incl.extend_from_slice(&0u32.to_le_bytes());
    bogus_incl.extend_from_slice(&128u32.to_le_bytes());
    bogus_incl.extend_from_slice(&128u32.to_le_bytes());
    bogus_incl.extend_from_slice(&[0x45u8; 128]);
    let rep_snap = inspect_pcap_bytes(&bogus_incl, 10).expect("must not panic");
    assert!(
        rep_snap.truncated || rep_snap.packet_count == 0,
        "incl_len (128) > snaplen (64) must be flagged truncated or rejected, got {rep_snap:?}"
    );

    // 4. u32::MAX incl_len on small buffer -> truncated=true, packet_count=0
    let mut u32max_incl = bogus_incl[..24].to_vec();
    u32max_incl.extend_from_slice(&1u32.to_le_bytes());
    u32max_incl.extend_from_slice(&0u32.to_le_bytes());
    u32max_incl.extend_from_slice(&u32::MAX.to_le_bytes());
    u32max_incl.extend_from_slice(&u32::MAX.to_le_bytes());
    u32max_incl.extend_from_slice(&[0x45u8; 20]);
    let rep_max =
        inspect_pcap_bytes(&u32max_incl, 10).expect("must not panic on u32::MAX incl_len");
    assert!(rep_max.truncated);
    assert_eq!(rep_max.packet_count, 0);

    // 5. PcapWriter max_bytes < 24 errors cleanly; max_packets=0 caps immediately
    let mut out = Vec::new();
    assert!(
        PcapWriter::new(
            &mut out,
            PcapCaptureConfig {
                max_packets: 10,
                max_bytes: 23,
            },
            LINKTYPE_RAW,
        )
        .is_err()
    );

    let pkt = build_synthetic_ip_packet(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1234,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        53,
        true,
        b"q",
    );
    let mut writer = PcapWriter::new(
        &mut out,
        PcapCaptureConfig {
            max_packets: 0,
            max_bytes: 4096,
        },
        LINKTYPE_RAW,
    )
    .expect("writer");
    assert!(!writer.write_packet(Utc::now(), &pkt).unwrap());
    assert!(writer.limit_reached());
}
