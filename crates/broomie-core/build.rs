use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string()));
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());

    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src");

    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for top in ["Cargo.toml", "build.rs"] {
        let p = manifest_dir.join(top);
        if let Ok(bytes) = fs::read(&p) {
            files.insert(top.to_string(), bytes);
        }
    }

    let src_dir = manifest_dir.join("src");
    collect_dir_sorted(&manifest_dir, &src_dir, &mut files);

    let proto_version = files
        .get("src/daemon/protocol.rs")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(extract_protocol_version)
        .unwrap_or(1);

    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;

    mix(&mut h1, &mut h2, b"broomie-core-fingerprint-v1\0");
    mix(&mut h1, &mut h2, pkg_version.as_bytes());
    mix(&mut h1, &mut h2, &[0]);
    mix(&mut h1, &mut h2, &proto_version.to_le_bytes());

    for (rel_path, contents) in &files {
        mix(&mut h1, &mut h2, &[0xff]);
        mix(&mut h1, &mut h2, rel_path.as_bytes());
        mix(&mut h1, &mut h2, &[0]);
        mix(&mut h1, &mut h2, &(contents.len() as u64).to_le_bytes());
        mix(&mut h1, &mut h2, contents);
    }

    let fingerprint = format!("core:{pkg_version}-p{proto_version}-{h1:016x}{h2:016x}");
    println!("cargo:rustc-env=BROOMIE_CORE_BUILD_FINGERPRINT={fingerprint}");
}

fn collect_dir_sorted(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if let Ok(rel) = path.strip_prefix(root) {
            let rel_slash = rel.to_string_lossy().replace('\\', "/");
            println!("cargo:rerun-if-changed={rel_slash}");
            if path.is_dir() {
                collect_dir_sorted(root, &path, out);
            } else if path.is_file()
                && let Ok(bytes) = fs::read(&path)
            {
                out.insert(rel_slash, bytes);
            }
        }
    }
}

fn extract_protocol_version(src: &str) -> Option<u32> {
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub const DAEMON_PROTOCOL_VERSION: u32 =") {
            let num_str = rest.trim().trim_end_matches(';').trim();
            if let Ok(val) = num_str.parse::<u32>() {
                return Some(val);
            }
        }
    }
    None
}

fn mix(h1: &mut u64, h2: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h1 ^= u64::from(b);
        *h1 = h1.wrapping_mul(0x0100_0000_01b3);
        *h2 = h2.rotate_left(7) ^ u64::from(b);
        *h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}
