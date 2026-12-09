//! Static accessibility audit ensuring every interactive `IconButton`, `Switch`, and
//! `TextInput` in `crates/broomie-gui/src/` defines an accessibility `.label(...)`.

use std::fs;
use std::path::{Path, PathBuf};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => panic!("failed to read {}: {err}", dir.display()),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => panic!("failed to read dir entry under {}: {err}", dir.display()),
        };
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Returns non-test production lines from `path`, skipping `tests.rs` and `#[cfg(test)]` items.
fn production_lines(path: &Path) -> Vec<(usize, String)> {
    if path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
        return Vec::new();
    }
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    };
    let mut out = Vec::new();
    let mut pending_cfg_test = false;
    let mut cfg_depth: i32 = 0;
    let mut in_cfg_block = false;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if !in_cfg_block && !pending_cfg_test && trimmed == "#[cfg(test)]" {
            pending_cfg_test = true;
            continue;
        }
        if pending_cfg_test {
            if trimmed.starts_with("use ") || trimmed.ends_with(';') && !trimmed.contains('{') {
                pending_cfg_test = false;
                continue;
            }
            if trimmed.contains('{') {
                pending_cfg_test = false;
                in_cfg_block = true;
                cfg_depth =
                    trimmed.matches('{').count() as i32 - trimmed.matches('}').count() as i32;
                if cfg_depth <= 0 {
                    in_cfg_block = false;
                    cfg_depth = 0;
                }
                continue;
            }
            continue;
        }
        if in_cfg_block {
            cfg_depth += trimmed.matches('{').count() as i32;
            cfg_depth -= trimmed.matches('}').count() as i32;
            if cfg_depth <= 0 {
                in_cfg_block = false;
                cfg_depth = 0;
            }
            continue;
        }
        out.push((idx + 1, line.to_string()));
    }
    out
}

#[test]
fn all_icon_buttons_switches_and_text_inputs_have_accessibility_labels() {
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    files.sort();

    let kinds = ["IconButton::new", "Switch::new", "TextInput::new"];
    let mut counts = [0usize; 3];
    let mut missing = Vec::new();

    for path in files {
        let lines = production_lines(&path);
        let rel = path
            .strip_prefix(&src_dir)
            .map(Path::to_path_buf)
            .unwrap_or(path);
        for (i, (line_no, line)) in lines.iter().enumerate() {
            for (kind_idx, kind) in kinds.iter().enumerate() {
                if line.contains(kind) {
                    counts[kind_idx] += 1;
                    let end = (i + 35).min(lines.len());
                    let has_label = lines[i..end].iter().any(|(_, l)| l.contains(".label("));
                    if !has_label {
                        missing.push(format!(
                            "{}:{} ({kind}): {}",
                            rel.display(),
                            line_no,
                            line.trim()
                        ));
                    }
                }
            }
        }
    }

    assert!(
        counts[0] >= 19,
        "expected >= 19 IconButton controls, found {}",
        counts[0]
    );
    assert!(
        counts[1] >= 30,
        "expected >= 30 Switch controls, found {}",
        counts[1]
    );
    assert!(
        counts[2] >= 47,
        "expected >= 47 TextInput controls, found {}",
        counts[2]
    );
    assert!(
        missing.is_empty(),
        "found {} unlabeled controls:\n{}",
        missing.len(),
        missing.join("\n")
    );
}
