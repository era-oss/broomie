use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LAYER_0_1_WORKSPACE_CRATES: &[&str] = &[
    "broomie-platform",
    "broomie-storage",
    "broomie-cleaners",
    "broomie-analyzer",
    "broomie-monitor",
    "broomie-recovery",
    "broomie-helper",
];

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
    collect_dir_sorted(&manifest_dir, &src_dir, "", "", false, &mut files);

    if let Some(crates_root) = manifest_dir.parent() {
        for crate_name in LAYER_0_1_WORKSPACE_CRATES {
            let crate_dir = crates_root.join(crate_name);
            let cargo_toml = crate_dir.join("Cargo.toml");
            println!("cargo:rerun-if-changed=../{crate_name}/Cargo.toml");
            if let Ok(bytes) = fs::read(&cargo_toml) {
                files.insert(format!("{crate_name}/Cargo.toml"), bytes);
            }
            let dep_src = crate_dir.join("src");
            if dep_src.is_dir() {
                println!("cargo:rerun-if-changed=../{crate_name}/src");
                collect_dir_sorted(
                    &crate_dir,
                    &dep_src,
                    &format!("{crate_name}/"),
                    &format!("../{crate_name}/"),
                    true,
                    &mut files,
                );
            }
        }
    }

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

    println!("cargo:rerun-if-env-changed=BROOMIE_GIT_SHA");
    if let Ok(target) = env::var("TARGET")
        && !target.trim().is_empty()
    {
        println!("cargo:rustc-env=BROOMIE_BUILD_TARGET={}", target.trim());
    }
    if let Some(sha) = resolve_git_sha(&manifest_dir) {
        println!("cargo:rustc-env=BROOMIE_GIT_SHA={sha}");
    }
}

fn resolve_git_sha(manifest_dir: &Path) -> Option<String> {
    if let Ok(env_sha) = env::var("BROOMIE_GIT_SHA") {
        let trimmed = env_sha.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 64
            && trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Some(trimmed.to_string());
        }
    }

    let mut cur = Some(manifest_dir);
    for _ in 0..4 {
        let Some(dir) = cur else { break };
        let git_entry = dir.join(".git");
        if git_entry.exists() {
            let head = if git_entry.is_dir() {
                git_entry.join("HEAD")
            } else {
                git_entry.clone()
            };
            if head.is_file() {
                println!("cargo:rerun-if-changed={}", head.display());
                if let Ok(head_contents) = fs::read_to_string(&head)
                    && let Some(ref_rel) = head_contents.trim().strip_prefix("ref: ")
                    && git_entry.is_dir()
                {
                    let ref_path = git_entry.join(ref_rel.trim());
                    if ref_path.is_file() {
                        println!("cargo:rerun-if-changed={}", ref_path.display());
                    }
                }
            }
            break;
        }
        cur = dir.parent();
    }

    let output = Command::new("git")
        .args(["rev-parse", "--short=8", "HEAD"])
        .current_dir(manifest_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let sha = stdout.trim();
    if !sha.is_empty() && sha.len() <= 40 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(sha.to_string())
    } else {
        None
    }
}

fn collect_dir_sorted(
    root: &Path,
    dir: &Path,
    key_prefix: &str,
    rerun_prefix: &str,
    rs_only: bool,
    out: &mut BTreeMap<String, Vec<u8>>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if let Ok(rel) = path.strip_prefix(root) {
            let rel_slash = rel.to_string_lossy().replace('\\', "/");
            if path.is_dir() {
                println!("cargo:rerun-if-changed={rerun_prefix}{rel_slash}");
                collect_dir_sorted(root, &path, key_prefix, rerun_prefix, rs_only, out);
            } else if path.is_file() {
                let include = !rs_only || path.extension().and_then(|e| e.to_str()) == Some("rs");
                if include {
                    println!("cargo:rerun-if-changed={rerun_prefix}{rel_slash}");
                    if let Ok(bytes) = fs::read(&path) {
                        out.insert(format!("{key_prefix}{rel_slash}"), bytes);
                    }
                }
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
