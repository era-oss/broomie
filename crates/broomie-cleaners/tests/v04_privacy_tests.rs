use std::fs;
use std::path::Path;

#[cfg(unix)]
use broomie_cleaners::CleanerError;
use broomie_cleaners::privacy::{
    MetadataFormat, OsTraceKind, inspect_file_metadata, os_traces_to_clean_items,
    scan_os_activity_traces, scrub_file_metadata,
};
use broomie_cleaners::{CleanMethod, CleanerCategory, RiskLevel};
use broomie_platform::StandardPaths;
use tempfile::TempDir;

#[allow(clippy::expect_used)]
fn write_bytes(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write test bytes");
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn make_png_chunk(chunk_type: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(payload);
    let mut crc_input = Vec::with_capacity(4 + payload.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

fn make_jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let seg_len = (payload.len() + 2) as u16;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(0xFF);
    out.push(marker);
    out.extend_from_slice(&seg_len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Builds a minimal little-endian TIFF EXIF payload containing Make, Artist, and a GPS IFD.
fn build_le_tiff_with_gps() -> Vec<u8> {
    // Layout:
    // 0..8:   TIFF header ("II*\0", IFD0 offset = 8)
    // 8..46:  IFD0 (3 entries: 2 + 3*12 + 4 = 42 bytes -> ends at 50)
    //         Entry 0: Make (0x010F, ASCII, 6) -> offset 50
    //         Entry 1: Artist (0x013B, ASCII, 6) -> offset 56
    //         Entry 2: GPSInfoIFDPointer (0x8825, LONG, 1) -> offset 62
    // 50..56: "Canon\0"
    // 56..62: "Alice\0"
    // 62..80: GPS IFD (1 entry: 2 + 12 + 4 = 18 bytes)
    //         Entry 0: GPSLatitudeRef (0x0001, ASCII, 2) -> inline "N\0\0\0"
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II\x2A\x00");
    tiff.extend_from_slice(&8u32.to_le_bytes());

    // IFD0 count = 3
    tiff.extend_from_slice(&3u16.to_le_bytes());
    // Tag 0x010F Make
    tiff.extend_from_slice(&0x010Fu16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes()); // ASCII
    tiff.extend_from_slice(&6u32.to_le_bytes());
    tiff.extend_from_slice(&50u32.to_le_bytes());
    // Tag 0x013B Artist
    tiff.extend_from_slice(&0x013Bu16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes()); // ASCII
    tiff.extend_from_slice(&6u32.to_le_bytes());
    tiff.extend_from_slice(&56u32.to_le_bytes());
    // Tag 0x8825 GPSInfoIFDPointer
    tiff.extend_from_slice(&0x8825u16.to_le_bytes());
    tiff.extend_from_slice(&4u16.to_le_bytes()); // LONG
    tiff.extend_from_slice(&1u32.to_le_bytes());
    tiff.extend_from_slice(&62u32.to_le_bytes());
    // Next IFD = 0
    tiff.extend_from_slice(&0u32.to_le_bytes());

    assert_eq!(tiff.len(), 50);
    tiff.extend_from_slice(b"Canon\0");
    assert_eq!(tiff.len(), 56);
    tiff.extend_from_slice(b"Alice\0");
    assert_eq!(tiff.len(), 62);

    // GPS IFD: count = 1
    tiff.extend_from_slice(&1u16.to_le_bytes());
    tiff.extend_from_slice(&0x0001u16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&2u32.to_le_bytes());
    tiff.extend_from_slice(b"N\0\0\0");
    tiff.extend_from_slice(&0u32.to_le_bytes());

    tiff
}

fn build_be_tiff_software() -> Vec<u8> {
    // Big-endian TIFF with Software (0x0131) = "GIMP\0" (inline 5 -> use offset 26)
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"MM\x00\x2A");
    tiff.extend_from_slice(&8u32.to_be_bytes());
    tiff.extend_from_slice(&1u16.to_be_bytes());
    tiff.extend_from_slice(&0x0131u16.to_be_bytes());
    tiff.extend_from_slice(&2u16.to_be_bytes());
    tiff.extend_from_slice(&5u32.to_be_bytes());
    tiff.extend_from_slice(&26u32.to_be_bytes());
    tiff.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(tiff.len(), 26);
    tiff.extend_from_slice(b"GIMP\0");
    tiff
}

fn make_webp_chunk(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len() + 1);
    out.extend_from_slice(fourcc);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(0);
    }
    out
}

fn build_synthetic_pdf_with_xref() -> Vec<u8> {
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");

    let off1 = pdf.len();
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R >>\nendobj\n");

    let off2 = pdf.len();
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");

    let off3 = pdf.len();
    pdf.extend_from_slice(
        b"3 0 obj\n<< /Author (Alice Secret) /Creator (Broomie Writer) /Producer <53656372657450726F64> /Title (Confidential Doc) >>\nendobj\n",
    );

    let off4 = pdf.len();
    let xmp_body = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:exif=\"http://ns.adobe.com/exif/1.0/\"><exif:GPSLatitude>37,46.49N</exif:GPSLatitude></rdf:RDF></x:xmpmeta>";
    pdf.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n",
            xmp_body.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(xmp_body);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    let xref_off = pdf.len();
    pdf.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
    for off in [off1, off2, off3, off4] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 5 /Root 1 0 R /Info 3 0 R >>\nstartxref\n{xref_off}\n%%EOF\n")
            .as_bytes(),
    );
    pdf
}

#[test]
fn jpeg_inspect_dry_run_and_lossless_scrub_preserves_image_and_color_profiles() {
    let tmp = TempDir::new().expect("tempdir");
    let jpeg_path = tmp.path().join("photo.jpg");

    let app0 = make_jpeg_segment(0xE0, b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
    let mut app1_exif_payload = b"Exif\0\0".to_vec();
    app1_exif_payload.extend_from_slice(&build_le_tiff_with_gps());
    let app1_exif = make_jpeg_segment(0xE1, &app1_exif_payload);

    let mut app1_xmp_payload = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
    app1_xmp_payload.extend_from_slice(b"<x:xmpmeta><dc:creator>Alice</dc:creator></x:xmpmeta>");
    let app1_xmp = make_jpeg_segment(0xE1, &app1_xmp_payload);

    let app2_icc = make_jpeg_segment(0xE2, b"ICC_PROFILE\0\x01\x01sRGB-profile");
    let app13_iptc = make_jpeg_segment(0xED, b"Photoshop 3.0\08BIM\x04\x04");
    let app14_adobe = make_jpeg_segment(0xEE, b"Adobe\0d\x00\x00\x00\x00\x01");
    let com_seg = make_jpeg_segment(0xFE, b"Taken at home");

    let dqt_seg = make_jpeg_segment(0xDB, &[0x00, 0x10, 0x20, 0x30]);
    let sof0_seg = make_jpeg_segment(
        0xC0,
        &[0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00],
    );
    let dht_seg = make_jpeg_segment(0xC4, &[0x00, 0x01, 0x02]);
    let dri_seg = make_jpeg_segment(0xDD, &[0x00, 0x04]);
    let mut sos_and_stream = make_jpeg_segment(0xDA, &[0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    sos_and_stream.extend_from_slice(&[0xAA, 0xFF, 0x00, 0xBB, 0xCC, 0xFF, 0xD9]);

    let mut original = vec![0xFF, 0xD8];
    original.extend_from_slice(&app0);
    original.extend_from_slice(&app1_exif);
    original.extend_from_slice(&app1_xmp);
    original.extend_from_slice(&app2_icc);
    original.extend_from_slice(&app13_iptc);
    original.extend_from_slice(&app14_adobe);
    original.extend_from_slice(&com_seg);
    original.extend_from_slice(&dqt_seg);
    original.extend_from_slice(&sof0_seg);
    original.extend_from_slice(&dht_seg);
    original.extend_from_slice(&dri_seg);
    original.extend_from_slice(&sos_and_stream);

    write_bytes(&jpeg_path, &original);

    let report = inspect_file_metadata(&jpeg_path).expect("inspect jpeg");
    assert_eq!(report.format, MetadataFormat::Jpeg);
    assert!(report.has_gps);
    assert!(report.supported_for_scrub);
    let expected_removable =
        (app1_exif.len() + app1_xmp.len() + app13_iptc.len() + com_seg.len()) as u64;
    assert_eq!(report.removable_bytes, expected_removable);
    assert!(report.findings.iter().any(|f| f.key == "EXIF:GPS"));
    assert!(report.findings.iter().any(|f| f.key == "JPEG APP1/XMP"));
    assert!(report.findings.iter().any(|f| f.key == "JPEG APP13"));
    assert!(report.findings.iter().any(|f| f.key == "JPEG COM"));

    // Dry-run must NOT mutate the file.
    let dry = scrub_file_metadata(&jpeg_path, true).expect("dry run scrub jpeg");
    assert!(dry.dry_run);
    assert!(!dry.scrubbed);
    assert_eq!(dry.chunks_removed, 4);
    assert_eq!(dry.bytes_before, original.len() as u64);
    assert_eq!(dry.bytes_after, original.len() as u64 - expected_removable);
    assert_eq!(fs::read(&jpeg_path).expect("read after dry run"), original);

    // Real scrub.
    let res = scrub_file_metadata(&jpeg_path, false).expect("scrub jpeg");
    assert!(!res.dry_run);
    assert!(res.scrubbed);
    assert_eq!(res.chunks_removed, 4);
    assert_eq!(res.bytes_after, original.len() as u64 - expected_removable);

    let scrubbed = fs::read(&jpeg_path).expect("read scrubbed jpeg");
    let mut expected_output = vec![0xFF, 0xD8];
    expected_output.extend_from_slice(&app0);
    expected_output.extend_from_slice(&app2_icc);
    expected_output.extend_from_slice(&app14_adobe);
    expected_output.extend_from_slice(&dqt_seg);
    expected_output.extend_from_slice(&sof0_seg);
    expected_output.extend_from_slice(&dht_seg);
    expected_output.extend_from_slice(&dri_seg);
    expected_output.extend_from_slice(&sos_and_stream);
    assert_eq!(scrubbed, expected_output);

    let after_report = inspect_file_metadata(&jpeg_path).expect("re-inspect jpeg");
    assert!(after_report.findings.is_empty());
    assert!(!after_report.has_gps);
    assert_eq!(after_report.removable_bytes, 0);

    // Idempotent second scrub.
    let second = scrub_file_metadata(&jpeg_path, false).expect("second scrub");
    assert!(!second.scrubbed);
    assert_eq!(second.chunks_removed, 0);
}

#[test]
fn png_inspect_and_scrub_strips_ancillary_metadata_and_keeps_color_and_idat() {
    let tmp = TempDir::new().expect("tempdir");
    let png_path = tmp.path().join("image.png");

    let sig = [0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let ihdr = make_png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
    let srgb = make_png_chunk(b"sRGB", &[0]);
    let phys = make_png_chunk(b"pHYs", &[0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1]);
    let text = make_png_chunk(b"tEXt", b"Author\0Bob Secret");
    let itxt = make_png_chunk(
        b"iTXt",
        b"XML:com.adobe.xmp\0\0\0\0\0<xmp exif:GPSLatitude=\"40,10N\"/>",
    );
    let ztxt = make_png_chunk(b"zTXt", b"Comment\0\0\x78\x9C\x03\x00\x00\x00\x00\x01");
    let exif = make_png_chunk(b"eXIf", &build_be_tiff_software());
    let time = make_png_chunk(b"tIME", &[0x07, 0xEA, 12, 3, 15, 30, 0]);
    let idat = make_png_chunk(
        b"IDAT",
        &[0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01],
    );
    let iend = make_png_chunk(b"IEND", &[]);

    let mut original = Vec::new();
    original.extend_from_slice(&sig);
    original.extend_from_slice(&ihdr);
    original.extend_from_slice(&srgb);
    original.extend_from_slice(&phys);
    original.extend_from_slice(&text);
    original.extend_from_slice(&itxt);
    original.extend_from_slice(&ztxt);
    original.extend_from_slice(&exif);
    original.extend_from_slice(&time);
    original.extend_from_slice(&idat);
    original.extend_from_slice(&iend);

    write_bytes(&png_path, &original);

    let report = inspect_file_metadata(&png_path).expect("inspect png");
    assert_eq!(report.format, MetadataFormat::Png);
    assert!(report.has_gps);
    assert!(report.supported_for_scrub);
    let expected_removable =
        (text.len() + itxt.len() + ztxt.len() + exif.len() + time.len()) as u64;
    assert_eq!(report.removable_bytes, expected_removable);
    assert!(report.findings.iter().any(|f| f.key == "PNG tEXt:Author"));
    assert!(report.findings.iter().any(|f| f.key == "PNG tIME"));
    assert!(report.findings.iter().any(|f| f.key == "PNG eXIf:Software"));

    let res = scrub_file_metadata(&png_path, false).expect("scrub png");
    assert!(res.scrubbed);
    assert_eq!(res.chunks_removed, 5);
    assert_eq!(res.bytes_after, original.len() as u64 - expected_removable);

    let scrubbed = fs::read(&png_path).expect("read scrubbed png");
    let mut expected_output = Vec::new();
    expected_output.extend_from_slice(&sig);
    expected_output.extend_from_slice(&ihdr);
    expected_output.extend_from_slice(&srgb);
    expected_output.extend_from_slice(&phys);
    expected_output.extend_from_slice(&idat);
    expected_output.extend_from_slice(&iend);
    assert_eq!(scrubbed, expected_output);

    let after = inspect_file_metadata(&png_path).expect("re-inspect png");
    assert!(after.findings.is_empty());
    assert!(!after.has_gps);
    assert_eq!(after.removable_bytes, 0);
}

#[test]
fn webp_scrub_strips_exif_xmp_and_updates_vp8x_flags_and_riff_size() {
    let tmp = TempDir::new().expect("tempdir");
    let webp_path = tmp.path().join("photo.webp");

    // VP8X flags: Alpha (0x10) | EXIF (0x08) | XMP (0x04) = 0x1C
    let vp8x_payload = [0x1Cu8, 0, 0, 0, 0x00, 0, 0, 0x00, 0, 0];
    let vp8x = make_webp_chunk(b"VP8X", &vp8x_payload);
    // Odd-length VP8 payload (5 bytes -> padded with 1 zero byte in RIFF)
    let vp8 = make_webp_chunk(b"VP8 ", &[0x30, 0x01, 0x00, 0x9D, 0x01]);
    let exif = make_webp_chunk(b"EXIF", &build_le_tiff_with_gps());
    let xmp = make_webp_chunk(b"XMP ", b"<x:xmpmeta>hello</x:xmpmeta>");

    let mut body = Vec::new();
    body.extend_from_slice(&vp8x);
    body.extend_from_slice(&vp8);
    body.extend_from_slice(&exif);
    body.extend_from_slice(&xmp);

    let mut original = Vec::new();
    original.extend_from_slice(b"RIFF");
    original.extend_from_slice(&((4 + body.len()) as u32).to_le_bytes());
    original.extend_from_slice(b"WEBP");
    original.extend_from_slice(&body);

    write_bytes(&webp_path, &original);

    let report = inspect_file_metadata(&webp_path).expect("inspect webp");
    assert_eq!(report.format, MetadataFormat::WebP);
    assert!(report.has_gps);
    assert!(report.supported_for_scrub);
    assert_eq!(report.removable_bytes, (exif.len() + xmp.len()) as u64);

    let res = scrub_file_metadata(&webp_path, false).expect("scrub webp");
    assert!(res.scrubbed);
    assert_eq!(res.chunks_removed, 2);

    let scrubbed = fs::read(&webp_path).expect("read scrubbed webp");
    let riff_size = u32::from_le_bytes([scrubbed[4], scrubbed[5], scrubbed[6], scrubbed[7]]);
    assert_eq!(riff_size as usize, scrubbed.len() - 8);
    assert_eq!(&scrubbed[12..16], b"VP8X");
    // Alpha bit (0x10) preserved; EXIF (0x08) and XMP (0x04) cleared.
    assert_eq!(scrubbed[20], 0x10);
    // VP8 chunk preserved byte-for-byte after VP8X.
    assert_eq!(&scrubbed[30..], vp8.as_slice());

    let after = inspect_file_metadata(&webp_path).expect("re-inspect webp");
    assert!(after.findings.is_empty());
    assert!(!after.has_gps);
    assert_eq!(after.removable_bytes, 0);
}

#[test]
fn pdf_inspect_and_structural_scrub_preserves_xref_and_strips_metadata() {
    let tmp = TempDir::new().expect("tempdir");
    let pdf_path = tmp.path().join("secret.pdf");
    let original = build_synthetic_pdf_with_xref();
    write_bytes(&pdf_path, &original);

    let report = inspect_file_metadata(&pdf_path).expect("inspect pdf");
    assert_eq!(report.format, MetadataFormat::Pdf);
    assert!(report.supported_for_scrub);
    assert!(report.has_gps);
    assert!(report.findings.iter().any(|f| f.key == "PDF /Author"));
    assert!(report.findings.iter().any(|f| f.key == "PDF /Creator"));
    assert!(report.findings.iter().any(|f| f.key == "PDF /Producer"));
    assert!(report.findings.iter().any(|f| f.key == "PDF /Title"));
    assert!(report.findings.iter().any(|f| f.key == "PDF XMP"));

    let res = scrub_file_metadata(&pdf_path, false).expect("scrub pdf");
    assert!(res.scrubbed);
    assert_eq!(res.chunks_removed, 5);
    assert!(res.bytes_after >= res.bytes_before);

    let scrubbed = fs::read(&pdf_path).expect("read scrubbed pdf");
    let text = String::from_utf8_lossy(&scrubbed);
    assert!(!text.contains("Alice Secret"));
    assert!(!text.contains("Broomie Writer"));
    assert!(!text.contains("Confidential Doc"));
    assert!(!text.contains("<x:xmpmeta"));

    // Original xref & object offsets remain intact and new incremental update appends /Prev.
    let orig_text = String::from_utf8_lossy(&original);
    assert_eq!(
        orig_text.find("3 0 obj\n").expect("orig obj 3"),
        text.find("3 0 obj\n").expect("obj 3")
    );
    let last_startxref_pos = text.rfind("startxref\n").expect("last startxref");
    let after_startxref = &text[last_startxref_pos + "startxref\n".len()..];
    let xref_off: usize = after_startxref
        .lines()
        .next()
        .expect("xref offset line")
        .trim()
        .parse()
        .expect("parse xref offset");
    assert!(scrubbed[xref_off..].starts_with(b"xref\n"));
    assert!(text[xref_off..].contains("/Prev "));

    let after = inspect_file_metadata(&pdf_path).expect("re-inspect pdf");
    assert!(after.findings.is_empty());
    assert!(!after.has_gps);
    assert_eq!(after.removable_bytes, 0);

    // Idempotent second scrub.
    let second = scrub_file_metadata(&pdf_path, false).expect("second scrub");
    assert!(!second.scrubbed);
    assert_eq!(second.chunks_removed, 0);
}

#[test]
fn pdf_scrub_preserves_compressed_content_streams_and_ignores_non_info_keys() {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    let tmp = TempDir::new().expect("tempdir");
    let pdf_path = tmp.path().join("compressed_content.pdf");

    // Compressed page content stream containing literal "/Title (Keep Me)" and "/Author (Canvas)"
    let page_ops = b"BT /F1 12 Tf 72 720 Td (/Title (Keep Me) /Author (Canvas)) Tj ET\n";
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(page_ops).expect("compress page ops");
    let compressed_page = enc.finish().expect("finish zlib");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");

    let off1 = pdf.len();
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >>\nendobj\n");

    let off2 = pdf.len();
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 1 /Kids [3 0 R] >>\nendobj\n");

    let off3 = pdf.len();
    pdf.extend_from_slice(b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>\nendobj\n");

    let off4 = pdf.len();
    pdf.extend_from_slice(
        format!(
            "4 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_page.len()
        )
        .as_bytes(),
    );
    let stm4_start = pdf.len();
    pdf.extend_from_slice(&compressed_page);
    let stm4_end = pdf.len();
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    let off5 = pdf.len();
    pdf.extend_from_slice(b"5 0 obj\n<< /Title (Secret Report) /Author (Jane Doe) >>\nendobj\n");

    let off6 = pdf.len();
    let xmp = b"<x:xmpmeta><rdf:RDF><dc:creator>Jane Doe</dc:creator></rdf:RDF></x:xmpmeta>";
    let mut xmp_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    xmp_enc.write_all(xmp).expect("compress xmp");
    let compressed_xmp = xmp_enc.finish().expect("finish xmp zlib");
    pdf.extend_from_slice(
        format!(
            "6 0 obj\n<< /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_xmp.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&compressed_xmp);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    let xref_off = pdf.len();
    pdf.extend_from_slice(b"xref\n0 7\n0000000000 65535 f \n");
    for off in [off1, off2, off3, off4, off5, off6] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 7 /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref_off}\n%%EOF\n")
            .as_bytes(),
    );

    write_bytes(&pdf_path, &pdf);

    let report = inspect_file_metadata(&pdf_path).expect("inspect compressed pdf");
    assert_eq!(report.findings.len(), 3);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.key == "PDF /Title" && f.summary == "Secret Report")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.key == "PDF /Author" && f.summary == "Jane Doe")
    );
    assert!(report.findings.iter().any(|f| f.key == "PDF XMP"));

    let res = scrub_file_metadata(&pdf_path, false).expect("scrub compressed pdf");
    assert!(res.scrubbed);
    assert_eq!(res.chunks_removed, 3);

    let scrubbed = fs::read(&pdf_path).expect("read scrubbed pdf");
    // Compressed page content stream MUST remain untouched byte-for-byte!
    assert_eq!(&scrubbed[stm4_start..stm4_end], compressed_page.as_slice());

    let after = inspect_file_metadata(&pdf_path).expect("re-inspect compressed pdf");
    assert!(after.findings.is_empty());
    assert_eq!(after.removable_bytes, 0);
}

#[test]
fn pdf_15_xref_stream_with_objstm_and_compressed_xmp_scrubs_cleanly() {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    let tmp = TempDir::new().expect("tempdir");
    let pdf_path = tmp.path().join("pdf15_xrefstm.pdf");

    let page_ops = b"BT /F1 10 Tf 10 10 Td (Hello World) Tj ET\n";
    let mut enc_page = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_page.write_all(page_ops).expect("compress page");
    let compressed_page = enc_page.finish().expect("finish page");

    let xmp =
        b"<x:xmpmeta><rdf:RDF><exif:GPSLatitude>10,20N</exif:GPSLatitude></rdf:RDF></x:xmpmeta>";
    let mut enc_xmp = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_xmp.write_all(xmp).expect("compress xmp");
    let compressed_xmp = enc_xmp.finish().expect("finish xmp");

    // Object stream 4 containing obj 1 (Catalog) and obj 5 (Info)
    let obj1_body = b"<< /Type /Catalog /Pages 2 0 R /Metadata 3 0 R >>\n";
    let obj5_body = b"<< /Author (Stream Author) /Producer (Stream Prod) >>\n";
    let header_str = format!("1 0 5 {} ", obj1_body.len());
    let first_off = header_str.len();
    let mut objstm_plain = Vec::new();
    objstm_plain.extend_from_slice(header_str.as_bytes());
    objstm_plain.extend_from_slice(obj1_body);
    objstm_plain.extend_from_slice(obj5_body);
    let mut enc_stm = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_stm.write_all(&objstm_plain).expect("compress objstm");
    let compressed_objstm = enc_stm.finish().expect("finish objstm");

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");

    let off2 = pdf.len();
    pdf.extend_from_slice(
        b"2 0 obj\n<< /Type /Pages /Count 1 /Kids [] /Contents 6 0 R >>\nendobj\n",
    );

    let off3 = pdf.len();
    pdf.extend_from_slice(
        format!(
            "3 0 obj\n<< /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_xmp.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&compressed_xmp);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    let off4 = pdf.len();
    pdf.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /ObjStm /N 2 /First {first_off} /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_objstm.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&compressed_objstm);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    let off6 = pdf.len();
    pdf.extend_from_slice(
        format!(
            "6 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_page.len()
        )
        .as_bytes(),
    );
    let stm6_start = pdf.len();
    pdf.extend_from_slice(&compressed_page);
    let stm6_end = pdf.len();
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    let off7 = pdf.len();
    // Cross-reference stream (obj 7) with /W [1 4 2] and PNG Predictor 12 (Up = 2)
    let raw_entries: &[(u8, u32, u16)] = &[
        (0, 0, 65535), // obj 0: free
        (2, 4, 0),     // obj 1: compressed in objstm 4 idx 0
        (1, off2 as u32, 0),
        (1, off3 as u32, 0),
        (1, off4 as u32, 0),
        (2, 4, 1), // obj 5: compressed in objstm 4 idx 1
        (1, off6 as u32, 0),
        (1, off7 as u32, 0),
    ];
    let mut predictor_payload = Vec::new();
    let mut prev_row = [0u8; 7];
    for &(t, f1, f2) in raw_entries {
        let mut row = [0u8; 7];
        row[0] = t;
        row[1..5].copy_from_slice(&f1.to_be_bytes());
        row[5..7].copy_from_slice(&f2.to_be_bytes());
        predictor_payload.push(2u8); // PNG Up filter
        for i in 0..7 {
            predictor_payload.push(row[i].wrapping_sub(prev_row[i]));
        }
        prev_row = row;
    }
    let mut enc_xref = ZlibEncoder::new(Vec::new(), Compression::default());
    enc_xref
        .write_all(&predictor_payload)
        .expect("compress xref");
    let compressed_xref = enc_xref.finish().expect("finish xref");

    pdf.extend_from_slice(
        format!(
            "7 0 obj\n<< /Type /XRef /Size 8 /Root 1 0 R /Info 5 0 R /W [1 4 2] /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 7 >> /Length {} >>\nstream\n",
            compressed_xref.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&compressed_xref);
    pdf.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{off7}\n%%EOF\n").as_bytes());

    write_bytes(&pdf_path, &pdf);

    let report = inspect_file_metadata(&pdf_path).expect("inspect pdf 1.5");
    assert!(report.has_gps);
    assert!(report.findings.iter().any(|f| f.key == "PDF /Author"));
    assert!(report.findings.iter().any(|f| f.key == "PDF /Producer"));
    assert!(report.findings.iter().any(|f| f.key == "PDF XMP"));

    let res = scrub_file_metadata(&pdf_path, false).expect("scrub pdf 1.5");
    assert!(res.scrubbed);
    assert_eq!(res.chunks_removed, 3);

    let scrubbed = fs::read(&pdf_path).expect("read scrubbed pdf 1.5");
    assert_eq!(&scrubbed[stm6_start..stm6_end], compressed_page.as_slice());

    let after = inspect_file_metadata(&pdf_path).expect("re-inspect pdf 1.5");
    assert!(after.findings.is_empty());
    assert!(!after.has_gps);
    assert_eq!(after.removable_bytes, 0);
}

#[test]
fn unknown_format_is_reported_safely_without_mutation() {
    let tmp = TempDir::new().expect("tempdir");
    let txt_path = tmp.path().join("notes.txt");
    let content = b"plain text file without image headers";
    write_bytes(&txt_path, content);

    let report = inspect_file_metadata(&txt_path).expect("inspect unknown");
    assert_eq!(report.format, MetadataFormat::Unknown);
    assert!(!report.supported_for_scrub);
    assert!(report.findings.is_empty());

    let res = scrub_file_metadata(&txt_path, false).expect("scrub unknown");
    assert!(!res.scrubbed);
    assert_eq!(res.chunks_removed, 0);
    assert_eq!(fs::read(&txt_path).expect("read txt"), content);
}

#[cfg(unix)]
#[test]
fn symlink_refusal_and_permission_preservation_on_scrub() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().expect("tempdir");
    let real_png = tmp.path().join("real.png");
    let sig = [0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let ihdr = make_png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
    let text = make_png_chunk(b"tEXt", b"Author\0Secret");
    let idat = make_png_chunk(b"IDAT", &[1, 2, 3]);
    let iend = make_png_chunk(b"IEND", &[]);
    let mut png_bytes = Vec::new();
    png_bytes.extend_from_slice(&sig);
    png_bytes.extend_from_slice(&ihdr);
    png_bytes.extend_from_slice(&text);
    png_bytes.extend_from_slice(&idat);
    png_bytes.extend_from_slice(&iend);
    write_bytes(&real_png, &png_bytes);
    fs::set_permissions(&real_png, fs::Permissions::from_mode(0o640)).expect("chmod 0640");

    let link_png = tmp.path().join("link.png");
    symlink(&real_png, &link_png).expect("create symlink");

    let inspect_err = inspect_file_metadata(&link_png).expect_err("symlink inspect must fail");
    assert!(matches!(inspect_err, CleanerError::InvalidTarget(_)));

    let scrub_err = scrub_file_metadata(&link_png, false).expect_err("symlink scrub must fail");
    assert!(matches!(scrub_err, CleanerError::InvalidTarget(_)));
    assert_eq!(fs::read(&real_png).expect("real file intact"), png_bytes);

    // Scrubbing the real file preserves 0o640 permissions and leaves no temp siblings.
    let res = scrub_file_metadata(&real_png, false).expect("scrub real png");
    assert!(res.scrubbed);
    let mode = fs::metadata(&real_png).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);

    let sibling_count = fs::read_dir(tmp.path())
        .expect("readdir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".broomie-scrub-"))
        .count();
    assert_eq!(sibling_count, 0);
}

#[test]
fn os_activity_traces_discovers_cross_platform_artifacts_and_rejects_symlinks() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());

    // Linux XBEL
    let xbel = home.join(".local/share/recently-used.xbel");
    write_bytes(&xbel, b"<xbel version=\"1.0\"/>");

    // macOS SharedFileList
    let mac_sfl = home.join(
        "Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentDocuments.sfl2",
    );
    write_bytes(&mac_sfl, b"bplist00recent");

    // Windows Jump Lists + Recent Docs
    let win_auto = home.join(
        "AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/abc.automaticDestinations-ms",
    );
    let win_custom = home.join(
        "AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/def.customDestinations-ms",
    );
    let win_lnk = home.join("AppData/Roaming/Microsoft/Windows/Recent/secret-report.lnk");
    write_bytes(&win_auto, b"autojump");
    write_bytes(&win_custom, b"customjump");
    write_bytes(&win_lnk, b"shortcut");

    // Shell history audit note
    let bash_hist = home.join(".bash_history");
    write_bytes(&bash_hist, b"ls -la\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let target = home.join("outside-target.txt");
        write_bytes(&target, b"do-not-touch");
        let symlink_sfl =
            home.join("Library/Application Support/com.apple.sharedfilelist/trapped.sfl3");
        symlink(&target, &symlink_sfl).expect("symlink sfl3");
        let symlink_lnk = home.join("AppData/Roaming/Microsoft/Windows/Recent/trapped.lnk");
        symlink(&target, &symlink_lnk).expect("symlink lnk");
    }

    let entries = scan_os_activity_traces(&paths);
    assert!(
        entries
            .iter()
            .any(|e| e.kind == OsTraceKind::RecentFilesXbel && e.path == xbel && e.safe_to_clean)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.kind == OsTraceKind::MacOsRecentItems
                && e.path == mac_sfl
                && e.safe_to_clean)
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == OsTraceKind::WindowsJumpLists && e.safe_to_clean)
            .count(),
        2
    );
    assert!(
        entries
            .iter()
            .any(|e| e.kind == OsTraceKind::WindowsRecentDocs
                && e.path == win_lnk
                && e.safe_to_clean)
    );
    assert!(entries.iter().any(|e| {
        e.kind == OsTraceKind::ShellHistoryAuditNote && e.path == bash_hist && !e.safe_to_clean
    }));
    assert!(!entries.iter().any(|e| {
        e.path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains("trapped"))
    }));

    let items = os_traces_to_clean_items(&entries);
    // 1 xbel + 1 mac sfl2 + 2 jump list dirs + 1 win lnk = 5 cleanable items (shell history excluded)
    assert_eq!(items.len(), 5);
    for item in &items {
        assert_eq!(item.category, CleanerCategory::Privacy);
        assert_eq!(item.risk, RiskLevel::Moderate);
        assert_eq!(item.method, CleanMethod::FileDelete);
        assert!(!item.selected_by_default);
        assert!(item.path != bash_hist);
    }
}
