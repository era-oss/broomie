#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use broomie_analyzer::{
    FilenameSanitizeOptions, apply_filename_sanitization, inspect_elf_debug_sections,
    plan_filename_sanitization, sanitize_filename_str,
};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[test]
fn challenger_elf_parser_rejects_malformed_truncated_and_overflow_headers_without_panic() {
    // 1. Non-ELF / empty / truncated headers
    assert!(inspect_elf_debug_sections(&[]).is_none());
    assert!(inspect_elf_debug_sections(b"\x7fEL").is_none());
    assert!(inspect_elf_debug_sections(b"Not an ELF file at all!").is_none());

    // 52-byte buffer claiming ELF64 (needs 64 bytes)
    let mut short_elf64 = vec![0u8; 52];
    short_elf64[0..4].copy_from_slice(b"\x7fELF");
    short_elf64[4] = 2; // ELF64
    short_elf64[5] = 1; // LE
    assert!(inspect_elf_debug_sections(&short_elf64).is_none());

    // 2. Bogus e_shoff past EOF
    let mut bad_shoff = vec![0u8; 64];
    bad_shoff[0..4].copy_from_slice(b"\x7fELF");
    bad_shoff[4] = 2;
    bad_shoff[5] = 1;
    bad_shoff[40..48].copy_from_slice(&0xFFFF_FFFF_FFFF_FF00u64.to_le_bytes());
    bad_shoff[58..60].copy_from_slice(&64u16.to_le_bytes());
    bad_shoff[60..62].copy_from_slice(&2u16.to_le_bytes());
    bad_shoff[62..64].copy_from_slice(&1u16.to_le_bytes());
    assert!(inspect_elf_debug_sections(&bad_shoff).is_none());

    // 3. Bogus e_shnum = u16::MAX and bogus e_shentsize = 8 (< 64)
    let mut bad_shnum = vec![0u8; 128];
    bad_shnum[0..4].copy_from_slice(b"\x7fELF");
    bad_shnum[4] = 2;
    bad_shnum[5] = 1;
    bad_shnum[40..48].copy_from_slice(&64u64.to_le_bytes());
    bad_shnum[58..60].copy_from_slice(&64u16.to_le_bytes());
    bad_shnum[60..62].copy_from_slice(&u16::MAX.to_le_bytes());
    bad_shnum[62..64].copy_from_slice(&1u16.to_le_bytes());
    assert!(inspect_elf_debug_sections(&bad_shnum).is_none());

    bad_shnum[58..60].copy_from_slice(&8u16.to_le_bytes());
    bad_shnum[60..62].copy_from_slice(&1u16.to_le_bytes());
    assert!(inspect_elf_debug_sections(&bad_shnum).is_none());

    // 4. Extended e_shnum == 0 pointing to huge sh_size -> must reject cleanly
    let mut ext_overflow = vec![0u8; 256];
    ext_overflow[0..4].copy_from_slice(b"\x7fELF");
    ext_overflow[4] = 2;
    ext_overflow[5] = 1;
    ext_overflow[40..48].copy_from_slice(&64u64.to_le_bytes());
    ext_overflow[58..60].copy_from_slice(&64u16.to_le_bytes());
    ext_overflow[60..62].copy_from_slice(&0u16.to_le_bytes());
    ext_overflow[62..64].copy_from_slice(&0u16.to_le_bytes());
    // section 0 sh_size = u64::MAX
    ext_overflow[64 + 32..64 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(inspect_elf_debug_sections(&ext_overflow).is_none());

    // 5. Valid ELF64 table where two .debug_* sections claim u64::MAX sizes -> saturating_add, zero panic/wrap
    let shstrtab = b"\0.debug_info\0.debug_line\0.shstrtab\0";
    let shnum = 4usize; // null + 2 debug + shstrtab
    let e_shoff = 64usize;
    let shstr_off = e_shoff + shnum * 64;
    let mut elf_sat = vec![0u8; shstr_off + shstrtab.len()];
    elf_sat[0..4].copy_from_slice(b"\x7fELF");
    elf_sat[4] = 2;
    elf_sat[5] = 1;
    elf_sat[6] = 1;
    elf_sat[40..48].copy_from_slice(&(e_shoff as u64).to_le_bytes());
    elf_sat[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf_sat[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    elf_sat[62..64].copy_from_slice(&3u16.to_le_bytes());
    // section 1: .debug_info (size = u64::MAX)
    elf_sat[e_shoff + 64..e_shoff + 68].copy_from_slice(&1u32.to_le_bytes());
    elf_sat[e_shoff + 64 + 32..e_shoff + 64 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
    // section 2: .debug_line (size = u64::MAX)
    elf_sat[e_shoff + 128..e_shoff + 132].copy_from_slice(&13u32.to_le_bytes());
    elf_sat[e_shoff + 128 + 32..e_shoff + 128 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
    // section 3: .shstrtab
    elf_sat[e_shoff + 192..e_shoff + 196].copy_from_slice(&25u32.to_le_bytes());
    elf_sat[e_shoff + 192 + 24..e_shoff + 192 + 32]
        .copy_from_slice(&(shstr_off as u64).to_le_bytes());
    elf_sat[e_shoff + 192 + 32..e_shoff + 192 + 40]
        .copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
    elf_sat[shstr_off..].copy_from_slice(shstrtab);

    let parsed =
        inspect_elf_debug_sections(&elf_sat).expect("valid ELF with saturated section sizes");
    assert_eq!(parsed.debug_bytes, u64::MAX);
    assert_eq!(parsed.strippable_bytes, u64::MAX);
}

#[test]
fn challenger_filename_sanitizer_collision_bidi_and_empty_result_fail_closed() {
    let opts = FilenameSanitizeOptions::default();

    // 1. Bidi + zero-width + control chars stripped
    let (cleaned, reasons) = sanitize_filename_str("inv\u{202E}gpj.JPG", &opts);
    assert!(!cleaned.contains('\u{202E}'));
    assert!(cleaned.ends_with(".jpg"));
    assert!(!reasons.is_empty());

    // 2. Empty / "." / ".." resulting name must refuse transformation cleanly
    for hostile in [
        "\u{202E}\u{200B}   ",
        "\u{200F}.",
        "\u{2066}..\u{2069}",
        "\x07\x1B",
    ] {
        let (res, rsn) = sanitize_filename_str(hostile, &opts);
        assert_eq!(
            res, hostile,
            "empty/dot sanitized output must not produce empty or dot name"
        );
        assert!(rsn.is_empty());
    }

    // 3. Two distinct files sanitizing to the same target name must fail closed without overwriting
    let tmp = tempdir().unwrap();
    let f1 = tmp.path().join("photo \u{202E}1.JPG");
    let f2 = tmp.path().join("photo  1.JPG");
    let f_existing_target = tmp.path().join("note.txt");
    let f_bidi_note = tmp.path().join("note\u{200B}.txt");
    fs::write(&f1, b"first-content").unwrap();
    fs::write(&f2, b"second-content").unwrap();
    fs::write(&f_existing_target, b"keep-existing").unwrap();
    fs::write(&f_bidi_note, b"bidi-content").unwrap();

    let plan = plan_filename_sanitization(tmp.path(), &opts, &CancellationToken::new()).unwrap();
    assert_eq!(plan.collision_count, 3);
    assert!(plan.candidates.iter().all(|c| c.collision));

    let applied = apply_filename_sanitization(&plan, false).unwrap();
    assert_eq!(applied.renamed_count, 0);
    assert_eq!(applied.skipped_collision_count, 3);

    // Every original file and its exact bytes must remain untouched!
    assert_eq!(fs::read(&f1).unwrap(), b"first-content");
    assert_eq!(fs::read(&f2).unwrap(), b"second-content");
    assert_eq!(fs::read(&f_existing_target).unwrap(), b"keep-existing");
    assert_eq!(fs::read(&f_bidi_note).unwrap(), b"bidi-content");
}
