#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use broomie_core::recovery::crypto_unlock::{aes_xts_encrypt_sector, af_split, pbkdf2_hmac_sha256};
use serde_json::Value;

fn encode_b64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn build_luks2_fat32_image(payload: &[u8], passphrase: &str) -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 1;
    disk[14..16].copy_from_slice(&32u16.to_le_bytes());
    disk[16] = 1;
    disk[32..36].copy_from_slice(&128u32.to_le_bytes());
    disk[36..40].copy_from_slice(&8u32.to_le_bytes());
    disk[44..48].copy_from_slice(&2u32.to_le_bytes());
    disk[71..82].copy_from_slice(b"V14_CHALL  ");
    disk[82..90].copy_from_slice(b"FAT32   ");
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let fat_off = 32 * 512;
    disk[fat_off + 8..fat_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    let root_off = 40 * 512;
    let file_off = root_off + 512;
    disk[file_off..file_off + payload.len()].copy_from_slice(payload);
    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(b"\xE5CHAL   TXT");
    ent[11] = 0x20;
    ent[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    disk[root_off..root_off + 32].copy_from_slice(&ent);

    let volume_key = [0x42u8; 32];
    let sector_size = 512usize;
    let data_offset = 65536usize;
    let area0_offset = 16384usize;
    let mut container = vec![0u8; data_offset + disk.len()];
    for (sec_idx, chunk) in disk.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&volume_key, sec_idx as u64, chunk).unwrap();
    }
    container[data_offset..].copy_from_slice(&disk);

    let stripes = 64usize;
    let area_len = (stripes * volume_key.len()).div_ceil(sector_size) * sector_size;
    let rng = vec![0x37u8; (stripes - 1) * volume_key.len()];
    let split = af_split(&volume_key, stripes, &rng).unwrap();
    let mut slot_key = [0u8; 32];
    let salt = b"challenger-salt!";
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, 50, &mut slot_key).unwrap();
    let mut area0 = vec![0u8; area_len];
    area0[..split.len()].copy_from_slice(&split);
    for (i, sec) in area0.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&slot_key, i as u64, sec).unwrap();
    }
    container[area0_offset..area0_offset + area0.len()].copy_from_slice(&area0);

    let dig_salt = b"challenger-dig!!";
    let mut dig_hash = [0u8; 32];
    pbkdf2_hmac_sha256(&volume_key, dig_salt, 25, &mut dig_hash).unwrap();
    let json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": { "type": "raw", "offset": area0_offset.to_string(), "size": area_len.to_string(), "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 50, "salt": encode_b64(salt) },
                "af": { "type": "luks1", "stripes": stripes, "hash": "sha256" }
            }
        },
        "segments": {
            "0": { "type": "crypt", "offset": data_offset.to_string(), "size": "dynamic", "iv_tweak": "0", "encryption": "aes-xts-plain64", "sector_size": 512 }
        },
        "digests": {
            "0": { "type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256", "iterations": 25, "salt": encode_b64(dig_salt), "digest": encode_b64(&dig_hash) }
        }
    });
    let jb = serde_json::to_vec(&json).unwrap();
    container[0..6].copy_from_slice(b"LUKS\xba\xbe");
    container[6..8].copy_from_slice(&2u16.to_be_bytes());
    container[8..16].copy_from_slice(&16384u64.to_be_bytes());
    container[24..34].copy_from_slice(b"CHALL_LUKS");
    container[4096..4096 + jb.len()].copy_from_slice(&jb);
    container
}

fn base_cli_cmd(home: &Path, sock_path: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("BROOMIE_DAEMON_SOCKET", sock_path)
        .env("BROOMIE_NO_UPDATE_CHECK", "1");
    cmd
}

#[test]
fn challenger_v14_recover_unlock_forces_standalone_and_never_leaks_stdin_secret() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    #[cfg(unix)]
    let _sock_dir = tempfile::Builder::new()
        .prefix("chal-v14-sock-")
        .tempdir_in("/tmp")
        .or_else(|_| tempfile::tempdir())
        .expect("sock tempdir");
    #[cfg(unix)]
    let decoy_sock_path = _sock_dir.path().join("decoy-daemon.sock");
    #[cfg(not(unix))]
    let decoy_sock_path = tmp.path().join("decoy-daemon.sock");

    // Create a live decoy daemon socket to prove `recover unlock` executes standalone
    // even WITHOUT `--standalone` or `BROOMIE_NO_DAEMON=1`!
    #[cfg(unix)]
    let (decoy_hits, _decoy_thread) = {
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let listener = UnixListener::bind(&decoy_sock_path).expect("bind decoy daemon socket");
        listener.set_nonblocking(true).expect("nonblocking");
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let stop_bg = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                if listener.accept().is_ok() {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
        (hits, (stop, handle))
    };

    let secret = "challenger-ultra-secret-passphrase-2026";
    let luks_bytes = build_luks2_fat32_image(b"CHALLENGER_LUKS2_PLAINTEXT", secret);
    let img_path = tmp.path().join("luks2_chall.img");
    std::fs::write(&img_path, &luks_bytes).expect("write luks img");

    // 1. Missing --passphrase-stdin / --recovery-key-stdin must fail.
    let no_stdin_flag = base_cli_cmd(&home, &decoy_sock_path)
        .args(["recover", "unlock", img_path.to_str().unwrap()])
        .output()
        .expect("run unlock without stdin flag");
    assert!(!no_stdin_flag.status.success());

    // 2. Empty stdin must fail.
    let mut empty_child = base_cli_cmd(&home, &decoy_sock_path)
        .args([
            "recover",
            "unlock",
            img_path.to_str().unwrap(),
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn empty stdin");
    drop(empty_child.stdin.take());
    let empty_out = empty_child.wait_with_output().expect("wait");
    assert!(!empty_out.status.success());

    // 3. Real standalone unlock + --scan + --json via stdin WITHOUT `--standalone` or `BROOMIE_NO_DAEMON=1`.
    let mut ok_child = base_cli_cmd(&home, &decoy_sock_path)
        .args([
            "recover",
            "unlock",
            img_path.to_str().unwrap(),
            "--kind",
            "luks2",
            "--passphrase-stdin",
            "--scan",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unlock");
    {
        let mut stdin = ok_child.stdin.take().expect("stdin");
        writeln!(stdin, "{secret}").expect("write secret to stdin");
    }
    let ok_out = ok_child.wait_with_output().expect("wait ok");
    let stdout_s = String::from_utf8_lossy(&ok_out.stdout);
    let stderr_s = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        ok_out.status.success(),
        "recover unlock standalone failed: stdout={stdout_s} stderr={stderr_s}"
    );
    assert!(!stdout_s.contains(secret), "secret leaked to stdout");
    assert!(!stderr_s.contains(secret), "secret leaked to stderr");

    let json: Value = serde_json::from_slice(&ok_out.stdout).expect("valid unlock json");
    assert_eq!(json["info"]["container_kind"], "Luks2");
    assert_eq!(json["info"]["read_only"], true);
    assert_eq!(json["session_closed"], true);
    assert_eq!(json["scan_result"]["summary"]["filesystem"], "FAT32");

    // Verify no file under BROOMIE_HOME contains the secret.
    fn check_no_secret_on_disk(dir: &Path, secret: &str) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    check_no_secret_on_disk(&p, secret);
                } else if p.is_file()
                    && let Ok(bytes) = std::fs::read(&p)
                {
                    assert!(
                        !String::from_utf8_lossy(&bytes).contains(secret),
                        "secret persisted on disk at {}",
                        p.display()
                    );
                }
            }
        }
    }
    check_no_secret_on_disk(&home, secret);

    #[cfg(unix)]
    {
        use std::sync::atomic::Ordering;
        _decoy_thread.0.store(true, Ordering::SeqCst);
        drop(_decoy_thread.1.join());
        assert_eq!(
            decoy_hits.load(Ordering::SeqCst),
            0,
            "recover unlock must run standalone and never connect to daemon socket"
        );
    }
}
