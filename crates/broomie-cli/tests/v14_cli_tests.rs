use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

fn broomie_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("BROOMIE_NO_DAEMON", "1")
        .env("BROOMIE_NO_UPDATE_CHECK", "1");
    cmd
}

#[test]
fn v14_smart_story_trim_rma_bundle_and_evacuation_safety_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");

    // 1. `broomie smart` legacy JSON still works
    let legacy = broomie_cmd(&home)
        .args(["smart", "--json"])
        .output()
        .expect("run smart");
    assert!(
        legacy.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&legacy.stderr)
    );
    let legacy_json: Value = serde_json::from_slice(&legacy.stdout).expect("smart json");
    assert!(legacy_json["reports"].is_array());

    // 2. `broomie smart story --json`
    let story = broomie_cmd(&home)
        .args(["smart", "story", "--json"])
        .output()
        .expect("run smart story");
    assert!(
        story.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&story.stderr)
    );
    let story_json: Value = serde_json::from_slice(&story.stdout).expect("story json");
    assert!(story_json.is_array());

    // 3. `broomie smart trim-bench --json`
    let trim = broomie_cmd(&home)
        .args(["smart", "trim-bench", "--json"])
        .output()
        .expect("run smart trim-bench");
    assert!(
        trim.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&trim.stderr)
    );
    let trim_json: Value = serde_json::from_slice(&trim.stdout).expect("trim json");
    assert!(trim_json["device_id"].is_string());

    // 4. `broomie smart rma-bundle` (.zip and .pdf)
    let rma_zip = tmp.path().join("diag_rma.zip");
    let zip_out = broomie_cmd(&home)
        .args([
            "smart",
            "rma-bundle",
            rma_zip.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run smart rma-bundle zip");
    assert!(
        zip_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&zip_out.stderr)
    );
    let zip_bytes = std::fs::read(&rma_zip).expect("read rma zip");
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));

    let rma_pdf = tmp.path().join("diag_rma.pdf");
    let pdf_out = broomie_cmd(&home)
        .args([
            "smart",
            "rma-bundle",
            rma_pdf.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run smart rma-bundle pdf");
    assert!(
        pdf_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&pdf_out.stderr)
    );
    let pdf_bytes = std::fs::read(&rma_pdf).expect("read rma pdf");
    assert!(pdf_bytes.starts_with(b"%PDF-1.4\n"));
    assert!(pdf_bytes.ends_with(b"%%EOF\n"));

    // 5. `broomie smart evacuate`: dry-run / same-drive safety check
    let src_mount = tmp.path().join("failing_mount");
    let dst_mount = tmp.path().join("safe_dest");
    std::fs::create_dir_all(src_mount.join(".ssh")).expect("mkdir .ssh");
    std::fs::create_dir_all(src_mount.join("Documents")).expect("mkdir Docs");
    std::fs::create_dir_all(&dst_mount).expect("mkdir dst");
    std::fs::write(src_mount.join(".ssh/id_test"), b"PRIVATE-TEST-MATERIAL").expect("write ssh");
    std::fs::write(src_mount.join("Documents/notes.txt"), b"important notes").expect("write doc");

    let evac_same = broomie_cmd(&home)
        .args([
            "smart",
            "evacuate",
            "--source",
            src_mount.to_str().expect("utf8"),
            "--dest",
            dst_mount.to_str().expect("utf8"),
            "-y",
        ])
        .output()
        .expect("run evacuate same-dev");
    assert!(
        !evac_same.status.success(),
        "evacuating onto the same filesystem device must be blocked"
    );
}

#[test]
fn v14_recover_search_ddrescue_raid_scan_snapper_and_unlock_stdin_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");

    // 1. `recover search` on a real raw .img file (read-only)
    let raw_img = tmp.path().join("raw_search.img");
    let mut img_bytes = vec![0u8; 32 * 1024];
    let needle = b"BROOMIE_NEEDLE_V14";
    img_bytes[8192..8192 + needle.len()].copy_from_slice(needle);
    std::fs::write(&raw_img, &img_bytes).expect("write raw img");

    let search_out = broomie_cmd(&home)
        .args([
            "recover",
            "search",
            raw_img.to_str().expect("utf8"),
            "--pattern",
            "BROOMIE_NEEDLE_V14",
            "--raw",
            "--json",
        ])
        .output()
        .expect("run recover search");
    assert!(
        search_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let search_json: Value = serde_json::from_slice(&search_out.stdout).expect("search json");
    assert_eq!(search_json["hits"][0]["offset"], 8192);
    assert_eq!(search_json["hits"][0]["matched_text"], "BROOMIE_NEEDLE_V14");
    assert_eq!(
        std::fs::read(&raw_img).expect("re-read raw img"),
        img_bytes,
        "recover search must write 0 bytes to source"
    );

    // 2. `recover ddrescue --dry-run` with new flags
    let rescue_out = tmp.path().join("rescue.img");
    let dom_map = tmp.path().join("domain.map");
    let dd_out = broomie_cmd(&home)
        .args([
            "recover",
            "ddrescue",
            raw_img.to_str().expect("utf8"),
            "--out",
            rescue_out.to_str().expect("utf8"),
            "--domain-map",
            dom_map.to_str().expect("utf8"),
            "--allocated-only",
            "--fill-mode",
            "BAD",
            "--thermal-pause",
            "55",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run recover ddrescue dry-run");
    assert!(
        dd_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dd_out.stderr)
    );
    let dd_json: Value = serde_json::from_slice(&dd_out.stdout).expect("dd json");
    assert_eq!(dd_json["ddrescue"], true);
    assert_eq!(dd_json["options"]["fill_mode_marker"], "BAD");
    assert_eq!(dd_json["options"]["use_allocated_domain_from_fs"], true);
    assert!(!rescue_out.exists());

    // 3. `recover raid-scan` degraded 3-disk RAID-5 inspection
    let d0 = tmp.path().join("raid_d0.img");
    let d2 = tmp.path().join("raid_d2.img");
    std::fs::write(&d0, vec![0x11u8; 128 * 1024]).expect("write d0");
    std::fs::write(&d2, vec![0x22u8; 128 * 1024]).expect("write d2");
    let raid_out = broomie_cmd(&home)
        .args([
            "recover",
            "raid-scan",
            "--level",
            "raid5",
            "--disk",
            d0.to_str().expect("utf8"),
            "--disk",
            "missing",
            "--disk",
            d2.to_str().expect("utf8"),
            "--inspect-only",
            "--json",
        ])
        .output()
        .expect("run recover raid-scan");
    assert!(
        raid_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&raid_out.stderr)
    );
    let raid_json: Value = serde_json::from_slice(&raid_out.stdout).expect("raid json");
    assert_eq!(raid_json["inspection"]["level"], "Raid5");
    assert_eq!(raid_json["inspection"]["degraded"], true);
    assert_eq!(raid_json["inspection"]["reconstructable"], true);
    assert_eq!(
        raid_json["inspection"]["missing_member_slots"],
        serde_json::json!([1])
    );

    // 4. `recover snapper rollback --dry-run --json`
    let snap_out = broomie_cmd(&home)
        .args([
            "recover",
            "snapper",
            "rollback",
            "--config",
            "root",
            "42",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run snapper rollback dry-run");
    assert!(
        snap_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_json: Value = serde_json::from_slice(&snap_out.stdout).expect("snap json");
    assert_eq!(snap_json["dry_run"], true);
    assert_eq!(snap_json["command_preview"], "snapper -c root rollback 42");

    // 5. `recover unlock` rejects CLI secret flags and never leaks stdin secrets
    let bad_flag = broomie_cmd(&home)
        .args([
            "recover",
            "unlock",
            raw_img.to_str().expect("utf8"),
            "--passphrase",
            "must-reject",
        ])
        .output()
        .expect("run unlock with forbidden --passphrase flag");
    assert!(!bad_flag.status.success());

    let secret = "v14-e2e-never-leak-this-secret";
    let mut child = broomie_cmd(&home)
        .args([
            "recover",
            "unlock",
            raw_img.to_str().expect("utf8"),
            "--kind",
            "luks2",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn recover unlock");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(stdin, "{secret}").expect("write stdin secret");
    }
    let unlock_res = child.wait_with_output().expect("wait unlock");
    // raw_img is not a LUKS2 container so it must fail cleanly without leaking the secret
    assert!(!unlock_res.status.success());
    let stdout_s = String::from_utf8_lossy(&unlock_res.stdout);
    let stderr_s = String::from_utf8_lossy(&unlock_res.stderr);
    assert!(!stdout_s.contains(secret));
    assert!(!stderr_s.contains(secret));
}

#[test]
fn v14_homelab_ssh_remote_upgrade_ecmp_and_prometheus_e2e() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");

    // 1. Reject injection in `analyze ssh://`, `upgrade --remote`, and `network ecmp`
    let bad_ssh = broomie_cmd(&home)
        .args(["analyze", "ssh://-oProxyCommand=id:/tmp"])
        .output()
        .expect("bad ssh");
    assert!(!bad_ssh.status.success());

    let bad_hook = broomie_cmd(&home)
        .args(["upgrade", "--remote", "nas1", "--pre-hook", "bash -c id"])
        .output()
        .expect("bad hook");
    assert!(!bad_hook.status.success());

    let no_confirm = broomie_cmd(&home)
        .args(["upgrade", "--remote", "nas1", "--apply"])
        .output()
        .expect("no confirm");
    assert!(!no_confirm.status.success());

    let bad_ecmp = broomie_cmd(&home)
        .args(["network", "ecmp", "--", "-oProxyCommand=id"])
        .output()
        .expect("bad ecmp");
    assert!(!bad_ecmp.status.success());

    // 2. Foreground `broomie status --prometheus :<PORT>` serves OpenMetrics and shuts down cleanly
    let probe_listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port probe");
    let port = probe_listener.local_addr().expect("addr").port();
    drop(probe_listener);

    let bind_arg = format!(":{port}");
    let mut prom_child = broomie_cmd(&home)
        .args(["status", "--prometheus", &bind_arg])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broomie status --prometheus");

    let target_addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut connected = None;
    while Instant::now() < deadline {
        if let Ok(stream) = TcpStream::connect(&target_addr) {
            connected = Some(stream);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut stream = connected.unwrap_or_else(|| {
        drop(prom_child.kill());
        panic!("prometheus server did not bind {target_addr} within 10s");
    });

    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write HTTP request");
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .expect("read HTTP response");
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp: {resp}");
    assert!(resp.contains("broomie_cpu_usage_percent"));
    assert!(resp.contains("# EOF"));

    drop(prom_child.kill());
    drop(prom_child.wait());

    // 3. Bare `broomie status --prometheus` (without address) falls back to config `prometheus_bind`
    let cfg_probe =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port probe 2");
    let cfg_port = cfg_probe.local_addr().expect("addr 2").port();
    drop(cfg_probe);

    let cfg_dir = home.join(".config/broomie");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir config");
    std::fs::write(
        cfg_dir.join("config.toml"),
        format!("prometheus_bind = \":{cfg_port}\"\n"),
    )
    .expect("write config.toml");

    let mut cfg_prom_child = broomie_cmd(&home)
        .args(["status", "--prometheus"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bare broomie status --prometheus");

    let cfg_target_addr = format!("127.0.0.1:{cfg_port}");
    let cfg_deadline = Instant::now() + Duration::from_secs(10);
    let mut cfg_connected = None;
    while Instant::now() < cfg_deadline {
        if let Ok(stream) = TcpStream::connect(&cfg_target_addr) {
            cfg_connected = Some(stream);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut cfg_stream = cfg_connected.unwrap_or_else(|| {
        drop(cfg_prom_child.kill());
        panic!(
            "bare --prometheus did not bind config prometheus_bind {cfg_target_addr} within 10s"
        );
    });

    cfg_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write HTTP request");
    let mut cfg_resp = String::new();
    cfg_stream
        .read_to_string(&mut cfg_resp)
        .expect("read HTTP response");
    assert!(cfg_resp.starts_with("HTTP/1.1 200 OK"), "resp: {cfg_resp}");
    assert!(cfg_resp.contains("broomie_health_score"));

    drop(cfg_prom_child.kill());
    drop(cfg_prom_child.wait());
}

#[test]
fn m4_cli_raid_solve_portable_bscan_and_remote_ssh_validation() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");

    // 1. `recover raid-solve` over 3-disk RAID-5 images (16 KiB chunks, wiped superblock)
    let cs = 16 * 1024usize;
    let mut logical = vec![0u8; 6 * cs];
    logical[3..11].copy_from_slice(b"NTFS    ");
    logical[11..13].copy_from_slice(&512u16.to_le_bytes());
    logical[13] = 8;
    logical[510] = 0x55;
    logical[511] = 0xAA;
    for (i, b) in logical[4096..].iter_mut().enumerate() {
        *b = b"BROOMIE_CLI_RAID_SOLVE_STREAM\n"[i % 30];
    }

    let mut disks = vec![vec![0u8; 3 * cs]; 3];
    for s in 0..3 {
        let p_slot = (2 + 3 - (s % 3)) % 3;
        let d0_slot = (p_slot + 1) % 3;
        let d1_slot = (p_slot + 2) % 3;
        let d0 = &logical[(s * 2) * cs..(s * 2 + 1) * cs];
        let d1 = &logical[(s * 2 + 1) * cs..(s * 2 + 2) * cs];
        disks[d0_slot][s * cs..(s + 1) * cs].copy_from_slice(d0);
        disks[d1_slot][s * cs..(s + 1) * cs].copy_from_slice(d1);
        for i in 0..cs {
            disks[p_slot][s * cs + i] = d0[i] ^ d1[i];
        }
    }
    let p0 = tmp.path().join("solve_a.img");
    let p1 = tmp.path().join("solve_b.img");
    let p2 = tmp.path().join("solve_c.img");
    std::fs::write(&p0, &disks[1]).expect("write p0");
    std::fs::write(&p1, &disks[2]).expect("write p1");
    std::fs::write(&p2, &disks[0]).expect("write p2");

    let solve_out = broomie_cmd(&home)
        .args([
            "recover",
            "raid-solve",
            "--disk",
            p0.to_str().expect("utf8"),
            "--disk",
            p1.to_str().expect("utf8"),
            "--disk",
            p2.to_str().expect("utf8"),
            "--chunk-sizes",
            "16K,32K",
            "--top",
            "3",
            "--json",
        ])
        .output()
        .expect("run recover raid-solve");
    assert!(
        solve_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&solve_out.stderr)
    );
    let solve_json: Value = serde_json::from_slice(&solve_out.stdout).expect("solve json");
    assert_eq!(solve_json["disk_count"], 3);
    assert_eq!(solve_json["candidates"][0]["level"], "Raid5");
    assert_eq!(solve_json["candidates"][0]["chunk_size_bytes"], 16384);

    // 2. `recover session export` -> `recover session import` round-trip via `@summary.json`
    let summary_json_path = tmp.path().join("summary.json");
    let summary_payload = serde_json::json!({
        "source_path": "unlocked://secret-token-redacted",
        "source_kind": "Image",
        "filesystem": "ZFS",
        "mode": "UnusedOnly",
        "total_bytes": 65536,
        "bytes_scanned": 32768,
        "candidates": [],
        "virtual_tree": null,
        "bad_ranges": [],
        "warnings": [],
        "cancelled": false
    });
    std::fs::write(
        &summary_json_path,
        serde_json::to_vec(&summary_payload).expect("json"),
    )
    .expect("write summary.json");
    let bscan_path = tmp.path().join("portable.bscan");

    let exp_out = broomie_cmd(&home)
        .args([
            "recover",
            "session",
            "export",
            &format!("@{}", summary_json_path.display()),
            "--out",
            bscan_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run recover session export");
    assert!(
        exp_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_json: Value = serde_json::from_slice(&exp_out.stdout).expect("exp json");
    assert_eq!(exp_json["sensitive_fields_redacted"], true);

    let imp_out = broomie_cmd(&home)
        .args([
            "recover",
            "session",
            "import",
            bscan_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run recover session import");
    assert!(
        imp_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    let imp_json: Value = serde_json::from_slice(&imp_out.stdout).expect("imp json");
    assert_eq!(imp_json["bundle"]["filesystem"], "ZFS");
    assert_eq!(imp_json["bundle"]["contains_decryption_keys"], false);
    assert_eq!(
        imp_json["bundle"]["source_path"],
        "<redacted-unlocked-source>"
    );

    // 3. `recover remote-scan` rejects shell-injection SSH URI cleanly
    let bad_ssh = broomie_cmd(&home)
        .args(["recover", "remote-scan", "ssh://nas.local/dev/sda;id"])
        .output()
        .expect("run recover remote-scan bad uri");
    assert!(!bad_ssh.status.success());
}
