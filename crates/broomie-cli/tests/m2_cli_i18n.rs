#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

fn broomie_cmd_clean_locale(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("BROOMIE_NO_DAEMON", "1")
        .env("NO_COLOR", "1")
        .env_remove("BROOMIE_LANG")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG");
    cmd
}

fn write_config_lang(home: &Path, lang_toml: &str) {
    let cfg_dir = home.join(".config/broomie");
    std::fs::create_dir_all(&cfg_dir).expect("create config dir");
    std::fs::write(
        cfg_dir.join("config.toml"),
        format!("lang = \"{lang_toml}\"\n"),
    )
    .expect("write config.toml");
}

fn run_doctor_stdout(cmd: &mut Command) -> String {
    let out = cmd.arg("doctor").output().expect("run broomie doctor");
    assert!(
        out.status.success(),
        "doctor failed ({:?}): stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("doctor stdout utf8")
}

fn run_clean_paths_stdin(
    home: &Path,
    extra_args: &[&str],
    paths: &[&Path],
) -> std::process::Output {
    let mut cmd = broomie_cmd_clean_locale(home);
    cmd.args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn clean --paths-from");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        let mut payload = Vec::new();
        for p in paths {
            payload.extend_from_slice(p.to_string_lossy().as_bytes());
            payload.push(0);
        }
        stdin.write_all(&payload).expect("write stdin");
    }
    child.wait_with_output().expect("wait clean")
}

fn assert_en_doctor(stdout: &str) {
    assert!(
        stdout.contains("broomie doctor\n") || stdout.contains("broomie doctor\r\n"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("OS / Distro:"), "stdout:\n{stdout}");
    assert!(stdout.contains("Standard Paths"), "stdout:\n{stdout}");
    assert!(!stdout.contains("Hệ điều hành:"), "stdout:\n{stdout}");
}

fn assert_vi_doctor(stdout: &str) {
    assert!(
        stdout.contains("broomie doctor (Chẩn đoán hệ thống)"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("Hệ điều hành:"), "stdout:\n{stdout}");
    assert!(stdout.contains("Đường dẫn chuẩn"), "stdout:\n{stdout}");
    assert!(stdout.contains("Thư mục chính:"), "stdout:\n{stdout}");
    assert!(!stdout.contains("OS / Distro:"), "stdout:\n{stdout}");
    assert!(!stdout.contains("Standard Paths"), "stdout:\n{stdout}");
}

#[test]
fn cli_human_outputs_and_locale_precedence() {
    let home = tempfile::tempdir().expect("tempdir");

    // 1. Clean environment defaults to English.
    assert_en_doctor(&run_doctor_stdout(&mut broomie_cmd_clean_locale(
        home.path(),
    )));

    // 2. `--lang vi` selects Vietnamese human output.
    let mut cmd = broomie_cmd_clean_locale(home.path());
    cmd.args(["--lang", "vi"]);
    assert_vi_doctor(&run_doctor_stdout(&mut cmd));

    // Also verify another command (`config show`) renders Vietnamese headings.
    let cfg_show_vi = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "vi", "config", "show"])
        .output()
        .expect("run --lang vi config show");
    assert!(cfg_show_vi.status.success());
    let cfg_show_vi_s = String::from_utf8(cfg_show_vi.stdout).expect("utf8");
    assert!(
        cfg_show_vi_s.contains("Cấu hình Broomie ("),
        "expected Vietnamese config header:\n{cfg_show_vi_s}"
    );
    assert!(!cfg_show_vi_s.contains("Broomie Configuration ("));

    // 3. `BROOMIE_LANG=vi` selects Vietnamese; `--lang en` overrides `BROOMIE_LANG=vi`.
    let mut cmd = broomie_cmd_clean_locale(home.path());
    cmd.env("BROOMIE_LANG", "vi");
    assert_vi_doctor(&run_doctor_stdout(&mut cmd));

    let mut cmd = broomie_cmd_clean_locale(home.path());
    cmd.env("BROOMIE_LANG", "vi").args(["--lang", "en"]);
    assert_en_doctor(&run_doctor_stdout(&mut cmd));

    // 4. `LANG=vi_VN.UTF-8` selects Vietnamese when no config or higher overrides exist.
    let mut cmd = broomie_cmd_clean_locale(home.path());
    cmd.env("LANG", "vi_VN.UTF-8");
    assert_vi_doctor(&run_doctor_stdout(&mut cmd));

    // 5. `config.toml` `lang = "Vi"` selects Vietnamese when no env overrides exist.
    write_config_lang(home.path(), "Vi");
    assert_vi_doctor(&run_doctor_stdout(&mut broomie_cmd_clean_locale(
        home.path(),
    )));

    // 6. `LC_ALL=C` and `LC_ALL=C.UTF-8` override both `LANG=vi_VN.UTF-8` and `config.toml` `lang = "Vi"`.
    for lc_all in ["C", "C.UTF-8"] {
        let mut cmd = broomie_cmd_clean_locale(home.path());
        cmd.env("LC_ALL", lc_all).env("LANG", "vi_VN.UTF-8");
        assert_en_doctor(&run_doctor_stdout(&mut cmd));
    }

    // 7. `BROOMIE_LANG=en` overrides `LANG=vi_VN.UTF-8` and `config.toml` `lang = "Vi"`.
    let mut cmd = broomie_cmd_clean_locale(home.path());
    cmd.env("BROOMIE_LANG", "en").env("LANG", "vi_VN.UTF-8");
    assert_en_doctor(&run_doctor_stdout(&mut cmd));
}

#[test]
fn cli_json_preserves_english_schema_and_localizes_error_messages() {
    let home = tempfile::tempdir().expect("tempdir");

    // Structured data JSON keys stay 100% identical between `--lang en` and `--lang vi`.
    let en_doc = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "en", "--json", "doctor"])
        .output()
        .expect("doctor en json");
    let vi_doc = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "vi", "--json", "doctor"])
        .output()
        .expect("doctor vi json");
    assert!(en_doc.status.success() && vi_doc.status.success());

    let en_val: Value = serde_json::from_slice(&en_doc.stdout).expect("en doctor json");
    let vi_val: Value = serde_json::from_slice(&vi_doc.stdout).expect("vi doctor json");
    let en_keys: BTreeSet<&str> = en_val
        .as_object()
        .expect("en object")
        .keys()
        .map(String::as_str)
        .collect();
    let vi_keys: BTreeSet<&str> = vi_val
        .as_object()
        .expect("vi object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(en_keys, vi_keys);
    assert!(vi_keys.contains("platform"));
    assert!(vi_keys.contains("paths"));

    // Clean dry-run JSON keeps English field schema under `--lang vi`.
    let tmp_file = home.path().join("json-schema-check.tmp");
    std::fs::write(&tmp_file, b"payload").expect("write tmp_file");
    let clean_vi_json = run_clean_paths_stdin(
        home.path(),
        &[
            "--lang",
            "vi",
            "--json",
            "clean",
            "--paths-from",
            "-",
            "-0",
            "--dry-run",
            "-y",
        ],
        &[&tmp_file],
    );
    assert!(clean_vi_json.status.success());
    let clean_val: Value = serde_json::from_slice(&clean_vi_json.stdout).expect("clean vi json");
    assert_eq!(clean_val["succeeded_count"], 1);
    assert!(clean_val["outcomes"].is_array());

    // JSON error envelopes localize `.error` while keeping canonical English `.code` and exit code.
    let err_cases = [
        (
            vec![
                "--lang",
                "vi",
                "--json",
                "config",
                "get",
                "__missing_m2_key",
            ],
            5,
            "config_key_not_found",
            "không tìm thấy khóa cấu hình '__missing_m2_key'",
        ),
        (
            vec!["--lang", "vi", "--json", "status", "--prometheus"],
            2,
            "conflicting_flags",
            "--prometheus không thể dùng chung",
        ),
        (
            vec![
                "--lang",
                "vi",
                "--json",
                "analyze",
                "--delete-snapshot",
                "snap-missing-m2",
            ],
            5,
            "snapshot_not_found",
            "không tìm thấy bản chụp đĩa 'snap-missing-m2'",
        ),
    ];
    for (args, expected_exit, expected_code, expected_vi_msg) in err_cases {
        let out = broomie_cmd_clean_locale(home.path())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("run {args:?}: {e}"));
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "args={args:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let env: Value = serde_json::from_slice(&out.stderr).expect("stderr json envelope");
        assert_eq!(env["code"], expected_code);
        assert_eq!(env["exit_code"], expected_exit);
        let msg = env["error"].as_str().expect("error string");
        assert!(
            msg.contains(expected_vi_msg),
            "expected `{expected_vi_msg}` in `.error`, got `{msg}`"
        );
    }

    let missing_yes = run_clean_paths_stdin(
        home.path(),
        &["--lang", "vi", "--json", "clean", "--paths-from", "-", "-0"],
        &[&tmp_file],
    );
    assert_eq!(missing_yes.status.code(), Some(2));
    let env_yes: Value = serde_json::from_slice(&missing_yes.stderr).expect("stderr json");
    assert_eq!(env_yes["code"], "non_interactive_confirmation_required");
    assert_eq!(env_yes["exit_code"], 2);
    assert!(
        env_yes["error"]
            .as_str()
            .unwrap_or("")
            .contains("khi thiếu -y hoặc --dry-run")
    );
}

#[test]
fn cli_pluralization_and_locale_formatting() {
    let home = tempfile::tempdir().expect("tempdir");

    let file1 = home.path().join("m2-plural-1.tmp");
    let file2 = home.path().join("m2-plural-2.tmp");
    let hex_blob = home.path().join("m2-hex-source.bin");
    std::fs::write(&file1, vec![b'a'; 1536]).expect("write file1");
    std::fs::write(&file2, vec![b'b'; 512]).expect("write file2");
    std::fs::write(&hex_blob, vec![0x41u8; 2048]).expect("write hex_blob");

    // 1. Pluralization 0 / 1 / N in `history` + locale datetime formatting (`YYYY-MM-DD` vs `DD/MM/YYYY`).
    let hist0_en = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "en", "history"])
        .output()
        .expect("history 0 en");
    let hist0_en_s = String::from_utf8(hist0_en.stdout).expect("utf8");
    assert!(hist0_en.status.success());
    assert!(hist0_en_s.contains("Audit History (0 records,"));
    assert!(!hist0_en_s.contains("(s)"));

    let hist0_vi = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "vi", "history"])
        .output()
        .expect("history 0 vi");
    let hist0_vi_s = String::from_utf8(hist0_vi.stdout).expect("utf8");
    assert!(hist0_vi.status.success());
    assert!(hist0_vi_s.contains("Lịch sử kiểm tra (0 bản ghi,"));
    assert!(!hist0_vi_s.contains("(s)"));

    // Check `analytics` day-window singular/plural (`0`/`1`/`30`) in EN and VI.
    let an1_en = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "en", "analytics", "--days", "1"])
        .output()
        .expect("analytics 1d en");
    let an1_en_s = String::from_utf8(an1_en.stdout).expect("utf8");
    assert!(an1_en.status.success());
    assert!(an1_en_s.contains("window: 1 day,"), "an1_en:\n{an1_en_s}");
    assert!(!an1_en_s.contains("1 days"));
    assert!(!an1_en_s.contains("(s)"));

    let an30_en = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "en", "analytics", "--days", "30"])
        .output()
        .expect("analytics 30d en");
    let an30_en_s = String::from_utf8(an30_en.stdout).expect("utf8");
    assert!(an30_en.status.success());
    assert!(
        an30_en_s.contains("window: 30 days,"),
        "an30_en:\n{an30_en_s}"
    );
    assert!(!an30_en_s.contains("(s)"));

    let an1_vi = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "vi", "analytics", "--days", "1"])
        .output()
        .expect("analytics 1d vi");
    let an1_vi_s = String::from_utf8(an1_vi.stdout).expect("utf8");
    assert!(an1_vi.status.success());
    assert!(
        an1_vi_s.contains("khung thời gian: 1 ngày,"),
        "an1_vi:\n{an1_vi_s}"
    );
    assert!(!an1_vi_s.contains("(s)"));

    // Clean dry-run human summary renders EN and VI mode + freed byte counts.
    let clean1_en = run_clean_paths_stdin(
        home.path(),
        &[
            "--lang",
            "en",
            "clean",
            "--paths-from",
            "-",
            "-0",
            "--dry-run",
            "-y",
        ],
        &[&file1],
    );
    let clean1_en_s = String::from_utf8(clean1_en.stdout).expect("utf8");
    assert!(clean1_en.status.success());
    assert!(
        clean1_en_s.contains("Clean Summary ("),
        "clean1_en:\n{clean1_en_s}"
    );
    assert!(
        clean1_en_s.contains("mode: DryRun, freed: 1.5 KiB"),
        "clean1_en:\n{clean1_en_s}"
    );
    assert!(!clean1_en_s.contains("(s)"));

    let clean1_vi = run_clean_paths_stdin(
        home.path(),
        &[
            "--lang",
            "vi",
            "clean",
            "--paths-from",
            "-",
            "-0",
            "--dry-run",
            "-y",
        ],
        &[&file1],
    );
    let clean1_vi_s = String::from_utf8(clean1_vi.stdout).expect("utf8");
    assert!(clean1_vi.status.success());
    assert!(
        clean1_vi_s.contains("Tóm tắt dọn dẹp ("),
        "clean1_vi:\n{clean1_vi_s}"
    );
    assert!(
        clean1_vi_s.contains("chế độ: Chạy thử, giải phóng: 1.5 KiB"),
        "clean1_vi:\n{clean1_vi_s}"
    );
    assert!(!clean1_vi_s.contains("(s)"));

    // Now perform permanent clean of `file1` then `file2` to verify `history` counts 1 -> 2 and timestamp formats.
    let del1 = run_clean_paths_stdin(
        home.path(),
        &[
            "--lang",
            "en",
            "clean",
            "--paths-from",
            "-",
            "-0",
            "--permanent",
            "-y",
        ],
        &[&file1],
    );
    assert!(
        del1.status.success(),
        "del1 stderr: {}",
        String::from_utf8_lossy(&del1.stderr)
    );

    let hist1_en = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "en", "history"])
        .output()
        .expect("history 1 en");
    let hist1_en_s = String::from_utf8(hist1_en.stdout).expect("utf8");
    assert!(hist1_en.status.success());
    assert!(
        hist1_en_s.contains("Audit History (1 record,"),
        "hist1_en:\n{hist1_en_s}"
    );
    assert!(!hist1_en_s.contains("1 records"));
    assert!(
        hist1_en_s.contains("1.5 KiB"),
        "expected 1.5 KiB in:\n{hist1_en_s}"
    );

    let hist1_vi = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "vi", "history"])
        .output()
        .expect("history 1 vi");
    let hist1_vi_s = String::from_utf8(hist1_vi.stdout).expect("utf8");
    assert!(hist1_vi.status.success());
    assert!(
        hist1_vi_s.contains("Lịch sử kiểm tra (1 bản ghi,"),
        "hist1_vi:\n{hist1_vi_s}"
    );

    // Verify EN (`YYYY-MM-DD HH:MM:SS UTC`) vs VI (`DD/MM/YYYY HH:MM:SS UTC`) date formatting.
    let en_row = hist1_en_s
        .lines()
        .find(|line| line.contains("m2-plural-1.tmp"))
        .unwrap_or_else(|| panic!("missing file1 row in EN history:\n{hist1_en_s}"));
    let en_cols: Vec<&str> = en_row.split_whitespace().collect();
    assert!(en_cols.len() >= 3 && en_cols[2] == "UTC", "row={en_row}");
    let en_date = en_cols[0];
    let en_time = en_cols[1];
    assert_eq!(en_date.len(), 10, "expected YYYY-MM-DD in `{en_date}`");
    assert_eq!(&en_date[4..5], "-");
    assert_eq!(&en_date[7..8], "-");
    let vi_expected_ts = format!(
        "{}/{}/{} {} UTC",
        &en_date[8..10],
        &en_date[5..7],
        &en_date[0..4],
        en_time
    );
    assert!(
        hist1_vi_s.contains(&vi_expected_ts),
        "expected VI timestamp `{vi_expected_ts}` in:\n{hist1_vi_s}"
    );

    let del2 = run_clean_paths_stdin(
        home.path(),
        &[
            "--lang",
            "en",
            "clean",
            "--paths-from",
            "-",
            "-0",
            "--permanent",
            "-y",
        ],
        &[&file2],
    );
    assert!(del2.status.success());

    let hist2_en = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "en", "history"])
        .output()
        .expect("history 2 en");
    let hist2_en_s = String::from_utf8(hist2_en.stdout).expect("utf8");
    assert!(
        hist2_en_s.contains("Audit History (2 records,"),
        "hist2_en:\n{hist2_en_s}"
    );

    let hist2_vi = broomie_cmd_clean_locale(home.path())
        .args(["--lang", "vi", "history"])
        .output()
        .expect("history 2 vi");
    let hist2_vi_s = String::from_utf8(hist2_vi.stdout).expect("utf8");
    assert!(
        hist2_vi_s.contains("Lịch sử kiểm tra (2 bản ghi,"),
        "hist2_vi:\n{hist2_vi_s}"
    );

    // 2. Number grouping (`1,024` vs `1.024`) and singular/plural byte count (`1 byte` vs `2 bytes` vs `1.024 byte`).
    let hex1_en = broomie_cmd_clean_locale(home.path())
        .args([
            "--lang",
            "en",
            "recover",
            "hex",
            hex_blob.to_str().expect("utf8"),
            "--length",
            "1",
        ])
        .output()
        .expect("hex 1 en");
    let hex1_en_s = String::from_utf8(hex1_en.stdout).expect("utf8");
    assert!(
        hex1_en.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&hex1_en.stderr)
    );
    assert!(
        hex1_en_s.contains("(offset: 0x0, 1 byte)"),
        "hex1_en:\n{hex1_en_s}"
    );
    assert!(!hex1_en_s.contains("1 bytes"));

    let hex1024_en = broomie_cmd_clean_locale(home.path())
        .args([
            "--lang",
            "en",
            "recover",
            "hex",
            hex_blob.to_str().expect("utf8"),
            "--length",
            "1024",
        ])
        .output()
        .expect("hex 1024 en");
    let hex1024_en_s = String::from_utf8(hex1024_en.stdout).expect("utf8");
    assert!(hex1024_en.status.success());
    assert!(
        hex1024_en_s.contains("(offset: 0x0, 1,024 bytes)"),
        "hex1024_en:\n{hex1024_en_s}"
    );
    assert!(!hex1024_en_s.contains("(s)"));

    let hex1024_vi = broomie_cmd_clean_locale(home.path())
        .args([
            "--lang",
            "vi",
            "recover",
            "hex",
            hex_blob.to_str().expect("utf8"),
            "--length",
            "1024",
        ])
        .output()
        .expect("hex 1024 vi");
    let hex1024_vi_s = String::from_utf8(hex1024_vi.stdout).expect("utf8");
    assert!(hex1024_vi.status.success());
    assert!(
        hex1024_vi_s.contains("Mã Hex nguồn khôi phục [CHỈ ĐỌC]:")
            && hex1024_vi_s.contains("(vị trí: 0x0, 1.024 byte)"),
        "hex1024_vi:\n{hex1024_vi_s}"
    );
    assert!(!hex1024_vi_s.contains("(s)"));
}

/// `broomie-core` carries stable i18n keys instead of translated strings (it cannot depend on
/// `broomie-i18n`), so every catalogued hint key must exist in every supported language or the
/// GUI/TUI agent list silently renders a "Unknown" sentinel.
#[test]
fn supported_agent_hint_keys_resolve_in_all_seven_languages() {
    use broomie_i18n::{Language, has_key, tr};

    let catalog = broomie_core::supported_coding_agents_catalog();
    assert!(!catalog.is_empty(), "agent catalog must not be empty");

    for agent in &catalog {
        assert!(
            has_key(&agent.hint_key),
            "agent {:?} hint_key {:?} is not registered in broomie-i18n",
            agent.id,
            agent.hint_key
        );
        for lang in Language::ALL {
            let resolved = tr(lang, &agent.hint_key);
            assert!(
                !resolved.trim().is_empty(),
                "agent {:?} hint_key {:?} resolved empty for {lang:?}",
                agent.id,
                agent.hint_key
            );
            assert_ne!(
                resolved, "Unknown",
                "agent {:?} hint_key {:?} is missing an {lang:?} translation",
                agent.id, agent.hint_key
            );
        }
    }
}

/// `hidden_insights` guidance carries stable keys for the same reason as the agent catalog, and a
/// missing locale row would surface as the "Unknown" sentinel in Disk -> Hidden Space.
#[test]
fn hidden_space_insight_note_keys_resolve_in_all_seven_languages() {
    use broomie_core::HiddenSpaceInsightGuidance;
    use broomie_core::analyzer::HiddenSpaceInsight;
    use broomie_i18n::{Language, has_key, tr};

    let ids = [
        "ios_backups",
        "steam_library",
        "orbstack_state",
        "btrfs_metadata_bloat",
        "an_unclassified_insight",
    ];
    for id in ids {
        let insight = HiddenSpaceInsight {
            id: id.to_string(),
            label: "probe".to_string(),
            path: std::path::PathBuf::from("/tmp/probe"),
            size_bytes: 1024,
            hint: "probe".to_string(),
        };
        let HiddenSpaceInsightGuidance::ManualOnly { note_key } =
            broomie_core::classify_hidden_space_insight(&insight)
        else {
            panic!("{id} must classify as ManualOnly in this probe");
        };
        assert!(
            has_key(note_key),
            "insight {id:?} note_key {note_key:?} is not registered in broomie-i18n"
        );
        for lang in Language::ALL {
            let resolved = tr(lang, note_key);
            assert!(
                !resolved.trim().is_empty() && resolved != "Unknown",
                "insight {id:?} note_key {note_key:?} is missing an {lang:?} translation"
            );
        }
    }
}
