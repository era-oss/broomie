use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::AiDevCleaner;
use broomie_cleaners::dev::docker::{
    DOCKER_BUILDX_INACTIVE_ID, build_inactive_buildx_item, parse_inactive_buildx_builders,
};
use broomie_cleaners::system::common::{collect_common_candidates, should_skip_xdg_user_cache};
use broomie_cleaners::system::macos::should_skip_macos_library_cache;
use broomie_cleaners::{
    CleanMethod, CleanerCategory, CleanerModule, CleanerRegistry, DEFAULT_MIN_ATTACHMENT_AGE_DAYS,
    DEFAULT_MIN_ATTACHMENT_BYTES, HomeProjectScanner, MailAttachmentsCleaner,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter, VmDiskKind,
    cargo_sweep_items_for_target, discover_vm_disk_images, parse_wslconfig_sparse_vhd,
    scan_cargo_sweep_candidates, scan_heavy_attachments_in,
};
use broomie_platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    ProcessInfo, ProcessStatus, StandardPaths,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

fn fake_profile(os: OsKind) -> PlatformProfile {
    let elevation_tools = match &os {
        OsKind::Linux(_) => vec![ElevationTool::Pkexec, ElevationTool::Sudo],
        OsKind::MacOs { .. } => vec![ElevationTool::Osascript, ElevationTool::Sudo],
        OsKind::Windows { .. } => vec![ElevationTool::WindowsUac],
    };
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools,
    }
}

fn make_proc(pid: u32, name: &str, cmd: Vec<&str>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: cmd.into_iter().map(str::to_string).collect(),
        exe: None,
        cwd: None,
        status: ProcessStatus::Running,
        cpu_percent: 0.1,
        memory_bytes: 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }
}

#[allow(clippy::expect_used)]
fn write_bytes(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test file");
}

#[allow(clippy::expect_used)]
fn set_age_days(path: &Path, days: u64) {
    let target = SystemTime::now() - Duration::from_secs(days * 86_400);
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open file for mtime");
    file.set_modified(target).expect("set modified time");
}

#[allow(clippy::expect_used)]
fn set_old_dir_tree(dir: &Path) {
    #[cfg(unix)]
    {
        for entry in walk_dirs_and_files(dir) {
            let status = std::process::Command::new("touch")
                .args(["-t", "202001010000"])
                .arg(&entry)
                .status()
                .expect("invoke touch");
            assert!(status.success(), "touch -t failed for {}", entry.display());
        }
    }
    #[cfg(windows)]
    {
        for entry in walk_dirs_and_files(dir) {
            let escaped = entry.to_string_lossy().replace('\'', "''");
            let cmd = format!("(Get-Item -LiteralPath '{escaped}').LastWriteTime = '2020-01-01'");
            let status = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &cmd])
                .status()
                .expect("invoke powershell");
            assert!(status.success(), "powershell set LastWriteTime failed");
        }
    }
}

#[allow(clippy::expect_used)]
fn walk_dirs_and_files(root: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        out.push(dir.clone());
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
    }
    out.reverse();
    out
}

#[tokio::test]
async fn ai_dev_cleaner_separates_caution_weights_from_safe_temp_caches_and_guards_processes() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Model weights -> ALWAYS RiskLevel::Caution + selected_by_default == false
    let hf_hub_models =
        root.join(".cache/huggingface/hub/models--foo/snapshots/1/model.safetensors");
    let hf_transformers = root.join(".cache/huggingface/transformers/tokenizer.bin");
    let lmstudio_models = root.join(".lmstudio/models/qwen2.5/model.gguf");
    let lmstudio_cache_models = root.join(".cache/lm-studio/models/llama3/weights.gguf");
    let gpt4all_models = root.join(".local/share/nomic.ai/GPT4All/mistral.gguf");
    let comfy_models = root.join("ComfyUI/models/checkpoints/sdxl.safetensors");
    let comfy_outputs = root.join("ComfyUI/output/render_0001.png");

    // Temp / inference caches -> RiskLevel::Safe
    let lmstudio_tmp = root.join(".cache/lm-studio/tmp/partial.bin");
    let lmstudio_internal = root.join(".lmstudio/.internal/cache/kv.bin");
    let gpt4all_cache = root.join(".cache/gpt4all/cache.bin");
    let llamacpp_cache = root.join(".cache/llama.cpp/hf_cache.bin");
    let mlx_cache = root.join(".cache/mlx/compiled.metallib");
    let comfy_temp = root.join("ComfyUI/temp/preview.png");

    for p in [
        &hf_hub_models,
        &hf_transformers,
        &lmstudio_models,
        &lmstudio_cache_models,
        &gpt4all_models,
        &comfy_models,
        &comfy_outputs,
        &lmstudio_tmp,
        &lmstudio_internal,
        &gpt4all_cache,
        &llamacpp_cache,
        &mlx_cache,
        &comfy_temp,
    ] {
        write_bytes(p, b"payload");
    }

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let idle_inspector = MockProcessBackend::new(Vec::new(), 1);
    let ctx_idle = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &idle_inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };

    let items = AiDevCleaner
        .scan(&ctx_idle, &CancellationToken::new())
        .await
        .expect("ai_dev scan");

    // Check Caution model weights
    for weight_dir in [
        root.join(".cache/huggingface/hub"),
        root.join(".cache/huggingface/transformers"),
        root.join(".lmstudio/models"),
        root.join(".cache/lm-studio/models"),
        root.join(".local/share/nomic.ai/GPT4All"),
        root.join("ComfyUI/models"),
        root.join("ComfyUI/output"),
    ] {
        let item = items
            .iter()
            .find(|i| i.path == weight_dir)
            .unwrap_or_else(|| panic!("missing weight item {}", weight_dir.display()));
        assert_eq!(item.risk, RiskLevel::Caution);
        assert!(!item.selected_by_default);
        assert!(item.active_pids.is_empty());
    }

    // Check Safe inference / temp caches vs Moderate model caches (`llama.cpp`, `mlx`)
    for cache_dir in [
        root.join(".cache/lm-studio/tmp"),
        root.join(".lmstudio/.internal/cache"),
        root.join(".cache/gpt4all"),
        root.join("ComfyUI/temp"),
    ] {
        let item = items
            .iter()
            .find(|i| i.path == cache_dir)
            .unwrap_or_else(|| panic!("missing cache item {}", cache_dir.display()));
        assert_eq!(item.risk, RiskLevel::Safe);
        assert!(item.selected_by_default);
    }
    for moderate_dir in [root.join(".cache/llama.cpp"), root.join(".cache/mlx")] {
        let item = items
            .iter()
            .find(|i| i.path == moderate_dir)
            .unwrap_or_else(|| panic!("missing moderate AI cache item {}", moderate_dir.display()));
        assert_eq!(item.risk, RiskLevel::Moderate);
        assert!(!item.selected_by_default);
    }

    // Active process guard is scoped per app: running `llama-server` locks `llama.cpp`
    // without locking unrelated apps (LM Studio, GPT4All, ComfyUI, HuggingFace, MLX).
    let busy_inspector = MockProcessBackend::new(
        vec![make_proc(4242, "llama-server", vec!["llama-server"])],
        1,
    );
    let ctx_busy = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &busy_inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let busy_items = AiDevCleaner
        .scan(&ctx_busy, &CancellationToken::new())
        .await
        .expect("ai_dev busy scan");
    assert!(!busy_items.is_empty());
    let llama_item = busy_items
        .iter()
        .find(|i| i.path == root.join(".cache/llama.cpp"))
        .expect("llama.cpp item");
    assert_eq!(llama_item.active_pids, vec![4242]);
    assert!(!llama_item.selected_by_default);
    for item in busy_items
        .iter()
        .filter(|i| i.path != root.join(".cache/llama.cpp"))
    {
        assert!(
            item.active_pids.is_empty(),
            "running llama-server must not lock unrelated item {}",
            item.path.display()
        );
    }
    let lms_tmp_busy = busy_items
        .iter()
        .find(|i| i.path == root.join(".cache/lm-studio/tmp"))
        .expect("lm-studio tmp item");
    assert!(lms_tmp_busy.selected_by_default);
}

#[tokio::test]
async fn home_project_scanner_detects_kondo_polyglot_game_engines_and_caution_venvs() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Terraform
    let tf = root.join("infra/tf-app");
    write_bytes(&tf.join("main.tf"), b"terraform {}");
    write_bytes(&tf.join(".terraform/providers/aws.bin"), b"provider");
    set_age_days(&tf.join("main.tf"), 45);
    set_age_days(&tf.join(".terraform/providers/aws.bin"), 45);

    // Unity
    let unity = root.join("games/unity-app");
    write_bytes(
        &unity.join("ProjectSettings/ProjectVersion.txt"),
        b"m_EditorVersion: 2022.3.10f1",
    );
    write_bytes(&unity.join("Library/ArtifactDB"), b"unity-lib");
    write_bytes(&unity.join("Temp/lock"), b"unity-temp");
    write_bytes(&unity.join("Obj/Debug/a.obj"), b"unity-obj");
    set_age_days(&unity.join("ProjectSettings/ProjectVersion.txt"), 45);
    set_age_days(&unity.join("Library/ArtifactDB"), 45);
    set_age_days(&unity.join("Temp/lock"), 45);
    set_age_days(&unity.join("Obj/Debug/a.obj"), 45);

    // Non-Unity ~/Library must still be pruned (must not trigger without ProjectSettings/ProjectVersion.txt)
    write_bytes(&root.join("Library/Caches/unrelated.bin"), b"mac-library");

    // Unreal Engine
    let unreal = root.join("games/unreal-app");
    write_bytes(&unreal.join("MyGame.uproject"), b"{}");
    write_bytes(&unreal.join("Intermediate/Build/data.o"), b"obj");
    write_bytes(&unreal.join("DerivedDataCache/Boot.ddc"), b"ddc");
    set_age_days(&unreal.join("MyGame.uproject"), 45);
    set_age_days(&unreal.join("Intermediate/Build/data.o"), 45);
    set_age_days(&unreal.join("DerivedDataCache/Boot.ddc"), 45);

    // Godot
    let godot = root.join("games/godot-app");
    write_bytes(&godot.join("project.godot"), b"[application]");
    write_bytes(&godot.join(".godot/imported/sprite.ctex"), b"ctex");
    set_age_days(&godot.join("project.godot"), 45);
    set_age_days(&godot.join(".godot/imported/sprite.ctex"), 45);

    // Elixir
    let elixir = root.join("code/elixir-app");
    write_bytes(&elixir.join("mix.exs"), b"defmodule App.MixProject do end");
    write_bytes(&elixir.join("_build/dev/app.beam"), b"beam");
    write_bytes(&elixir.join("deps/plug/mix.exs"), b"plug");
    set_age_days(&elixir.join("mix.exs"), 45);
    set_age_days(&elixir.join("_build/dev/app.beam"), 45);
    set_age_days(&elixir.join("deps/plug/mix.exs"), 45);

    // Haskell (stack.yaml + .cabal)
    let hs_stack = root.join("code/hs-stack");
    write_bytes(&hs_stack.join("stack.yaml"), b"resolver: lts-22.0");
    write_bytes(&hs_stack.join(".stack-work/install/pkg.db"), b"stack");
    set_age_days(&hs_stack.join("stack.yaml"), 45);
    set_age_days(&hs_stack.join(".stack-work/install/pkg.db"), 45);

    let hs_cabal = root.join("code/hs-cabal");
    write_bytes(&hs_cabal.join("app.cabal"), b"name: app");
    write_bytes(&hs_cabal.join("dist-newstyle/build/app.o"), b"cabal");
    set_age_days(&hs_cabal.join("app.cabal"), 45);
    set_age_days(&hs_cabal.join("dist-newstyle/build/app.o"), 45);

    // SwiftPM
    let swift = root.join("code/swift-app");
    write_bytes(&swift.join("Package.swift"), b"// swift-tools-version:5.9");
    write_bytes(&swift.join(".build/debug/App.swiftmodule"), b"swift");
    set_age_days(&swift.join("Package.swift"), 45);
    set_age_days(&swift.join(".build/debug/App.swiftmodule"), 45);

    // CMake (in-source)
    let cmake = root.join("code/cmake-app");
    write_bytes(&cmake.join("CMakeLists.txt"), b"project(app)");
    write_bytes(&cmake.join("CMakeFiles/app.dir/main.o"), b"obj");
    set_age_days(&cmake.join("CMakeLists.txt"), 45);
    set_age_days(&cmake.join("CMakeFiles/app.dir/main.o"), 45);

    // CMake (out-of-source build/ containing CMakeCache.txt + CMakeFiles/)
    let cmake_oos = root.join("code/cmake-oos-app");
    write_bytes(&cmake_oos.join("CMakeLists.txt"), b"project(oos)");
    write_bytes(
        &cmake_oos.join("build/CMakeCache.txt"),
        b"CMAKE_BUILD_TYPE:STRING=Release",
    );
    write_bytes(&cmake_oos.join("build/CMakeFiles/oos.dir/main.o"), b"obj");
    write_bytes(&cmake_oos.join("subproj/CMakeLists.txt"), b"project(sub)");
    write_bytes(&cmake_oos.join("subproj/CMakeCache.txt"), b"in-source");
    write_bytes(&cmake_oos.join("subproj/CMakeFiles/sub.dir/s.o"), b"obj");
    set_old_dir_tree(&cmake_oos);

    // Rust project with stale (>30d) incremental artifacts -> surfaces both target/ and dev.rust.sweep
    let rust_sweep = root.join("code/rust-sweep-app");
    write_bytes(
        &rust_sweep.join("Cargo.toml"),
        b"[package]\nname=\"sweep\"\n",
    );
    let sweep_old_dep = rust_sweep.join("target/debug/deps/libold_dep-111.rlib");
    let sweep_fresh_dep = rust_sweep.join("target/debug/deps/libnew_dep-222.rlib");
    write_bytes(&sweep_old_dep, b"old-rlib");
    write_bytes(&sweep_fresh_dep, b"new-rlib");
    set_age_days(&sweep_old_dep, 45);

    // Python Virtualenvs (.venv and venv) -> RiskLevel::Caution, selected_by_default == false even when Stale!
    let py_dotvenv = root.join("code/py-dotvenv");
    write_bytes(&py_dotvenv.join("pyproject.toml"), b"[project]");
    write_bytes(&py_dotvenv.join(".venv/bin/python"), b"py");
    set_old_dir_tree(&py_dotvenv);

    let py_venv = root.join("code/py-venv");
    write_bytes(&py_venv.join("requirements.txt"), b"pytest");
    write_bytes(&py_venv.join("venv/bin/python"), b"py");
    set_old_dir_tree(&py_venv);

    let profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };

    let items = HomeProjectScanner::with_root(root)
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("project_scan");

    let expected_risks = [
        (tf.join(".terraform"), RiskLevel::Moderate),
        (unity.join("Library"), RiskLevel::Moderate),
        (unity.join("Temp"), RiskLevel::Moderate),
        (unity.join("Obj"), RiskLevel::Moderate),
        (unreal.join("Intermediate"), RiskLevel::Moderate),
        (unreal.join("DerivedDataCache"), RiskLevel::Moderate),
        (godot.join(".godot"), RiskLevel::Safe),
        (elixir.join("_build"), RiskLevel::Safe),
        (elixir.join("deps"), RiskLevel::Moderate),
        (hs_stack.join(".stack-work"), RiskLevel::Safe),
        (hs_cabal.join("dist-newstyle"), RiskLevel::Safe),
        (swift.join(".build"), RiskLevel::Safe),
        (cmake.join("CMakeFiles"), RiskLevel::Safe),
        (cmake_oos.join("build"), RiskLevel::Moderate),
        (cmake_oos.join("subproj/CMakeFiles"), RiskLevel::Safe),
        (rust_sweep.join("target"), RiskLevel::Moderate),
        (py_dotvenv.join(".venv"), RiskLevel::Caution),
        (py_venv.join("venv"), RiskLevel::Caution),
    ];

    for (path, expected_risk) in expected_risks {
        let item = items
            .iter()
            .find(|i| i.path == path)
            .unwrap_or_else(|| panic!("expected project artifact {}", path.display()));
        assert_eq!(
            item.risk,
            expected_risk,
            "risk mismatch for {}",
            path.display()
        );
        if expected_risk == RiskLevel::Caution {
            assert!(
                !item.selected_by_default,
                "Python virtualenv {} must NEVER be selected_by_default",
                path.display()
            );
            assert!(matches!(
                item.activity,
                Some(ProjectActivityStatus::Stale { .. })
            ));
        }
    }

    assert!(
        !items
            .iter()
            .any(|i| i.path.starts_with(root.join("Library"))),
        "macOS ~/Library without ProjectSettings/ProjectVersion.txt must remain pruned"
    );
    assert!(
        !items
            .iter()
            .any(|i| i.path == cmake_oos.join("build/CMakeFiles")),
        "out-of-source CMake build/ must not double-emit build/CMakeFiles"
    );
    assert!(
        !items.iter().any(|i| i.path == cmake_oos.join("subproj")),
        "in-source CMake subproj with CMakeLists.txt must never be emitted as build dir"
    );
    let sweep_item = items
        .iter()
        .find(|i| i.path == sweep_old_dep)
        .expect("HomeProjectScanner should surface stale dev.rust.sweep candidate");
    assert_eq!(sweep_item.cleaner_id, "dev.rust.sweep");
    assert_eq!(sweep_item.risk, RiskLevel::Moderate);
    assert!(!sweep_item.selected_by_default);
    assert!(!items.iter().any(|i| i.path == sweep_fresh_dep));
}

#[test]
fn cargo_sweep_picks_only_stale_artifacts_and_preserves_fresh_outputs() {
    let tmp = TempDir::new().expect("tempdir");
    let proj = tmp.path().join("my-rust-crate");
    write_bytes(
        &proj.join("Cargo.toml"),
        b"[package]\nname = \"my-rust-crate\"\n",
    );

    let stale_dep = proj.join("target/debug/deps/libold_dep-111.rlib");
    let fresh_dep = proj.join("target/debug/deps/libnew_dep-222.rlib");
    let stale_build = proj.join("target/release/build/old_pkg-333/out");
    let fresh_inc = proj.join("target/debug/incremental/my_rust_crate-444/s-1.bin");
    let stale_fp = proj.join("target/debug/.fingerprint/old_pkg-555/dep-lib");

    write_bytes(&stale_dep, &vec![b'a'; 2048]);
    write_bytes(&fresh_dep, &vec![b'b'; 4096]);
    write_bytes(&stale_build, &vec![b'c'; 1024]);
    write_bytes(&fresh_inc, &vec![b'd'; 1024]);
    write_bytes(&stale_fp, &vec![b'e'; 512]);

    set_age_days(&stale_dep, 45);
    set_age_days(&stale_build, 40);
    set_age_days(&stale_fp, 35);
    // fresh_dep and fresh_inc stay at mtime = now

    let cand = scan_cargo_sweep_candidates(&proj, 30).expect("sweep candidate");
    assert_eq!(cand.project_root, proj);
    assert_eq!(cand.target_dir, proj.join("target"));
    assert_eq!(cand.max_age_days, 30);
    assert!(cand.stale_paths.contains(&stale_dep));
    assert!(
        cand.stale_paths
            .contains(&proj.join("target/release/build/old_pkg-333"))
    );
    assert!(
        cand.stale_paths
            .contains(&proj.join("target/debug/.fingerprint/old_pkg-555"))
    );
    assert!(!cand.stale_paths.contains(&fresh_dep));
    assert!(
        !cand
            .stale_paths
            .contains(&proj.join("target/debug/incremental/my_rust_crate-444"))
    );
    assert!(
        cand.total_bytes >= 2048 + 1024 + 512,
        "expected allocated bytes >= apparent 3584, got {}",
        cand.total_bytes
    );

    let items = cargo_sweep_items_for_target(&proj, 30);
    assert_eq!(items.len(), 3);
    for item in &items {
        assert_eq!(item.cleaner_id, "dev.rust.sweep");
        assert_eq!(item.risk, RiskLevel::Moderate);
        assert!(!item.selected_by_default);
        assert_eq!(
            item.allowed_root.as_deref(),
            Some(proj.join("target").as_path())
        );
        assert_eq!(item.method, CleanMethod::FileDelete);
    }

    // Missing Cargo.toml -> None
    let not_cargo = tmp.path().join("not-a-cargo-project");
    write_bytes(&not_cargo.join("target/debug/deps/libold.rlib"), b"123");
    set_age_days(&not_cargo.join("target/debug/deps/libold.rlib"), 45);
    assert!(scan_cargo_sweep_candidates(&not_cargo, 30).is_none());
}

#[tokio::test]
async fn mail_attachments_cleaner_surfaces_only_heavy_aged_non_db_files() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    let apple_mail = root.join("Library/Mail Downloads");
    let old_big_zip = apple_mail.join("presentation_backup.zip");
    let recent_big_zip = apple_mail.join("recent_video.mp4");
    let old_small_pdf = apple_mail.join("tiny_receipt.pdf");
    let old_msf = apple_mail.join("INBOX.msf");
    let old_sqlite = apple_mail.join("global-messages-db.sqlite");
    let old_db = apple_mail.join("cache.db");
    let old_inbox = apple_mail.join("INBOX");
    let old_sent = apple_mail.join("Sent");
    let old_drafts = apple_mail.join("Drafts");
    let old_trash = apple_mail.join("Trash");
    let extensionless_folder = apple_mail.join("Invoices");
    let companion_msf_target = apple_mail.join("Archive.dat");
    let companion_msf_index = apple_mail.join("Archive.dat.msf");
    let mbox_header_file = apple_mail.join("ExportedMail.dat");

    // Thunderbird ImapMail tree must NEVER be scanned or returned (custom folders or attachments).
    let tb_imap = root.join(".thunderbird/abcd.default/ImapMail/imap.example.com");
    let tb_custom_invoices = tb_imap.join("Invoices");
    let tb_custom_invoices_msf = tb_imap.join("Invoices.msf");
    let tb_attachment_zip = tb_imap.join("attachments/presentation_backup.zip");

    let big_payload = vec![b'x'; (DEFAULT_MIN_ATTACHMENT_BYTES + 1024) as usize];
    let mut mbox_payload = b"From user@example.com Thu Jan 1 00:00:00 2026\n".to_vec();
    mbox_payload.resize((DEFAULT_MIN_ATTACHMENT_BYTES + 1024) as usize, b'm');

    write_bytes(&old_big_zip, &big_payload);
    write_bytes(&recent_big_zip, &big_payload);
    write_bytes(&old_small_pdf, &[b'y'; 4096]);
    write_bytes(&companion_msf_index, b"msf-index");
    write_bytes(&tb_custom_invoices_msf, b"msf-index");
    write_bytes(&mbox_header_file, &mbox_payload);
    set_age_days(&mbox_header_file, 60);

    for forbidden in [
        &old_msf,
        &old_sqlite,
        &old_db,
        &old_inbox,
        &old_sent,
        &old_drafts,
        &old_trash,
        &extensionless_folder,
        &companion_msf_target,
        &tb_custom_invoices,
        &tb_attachment_zip,
    ] {
        write_bytes(forbidden, &big_payload);
        set_age_days(forbidden, 60);
    }
    write_bytes(&tb_custom_invoices, &mbox_payload);
    set_age_days(&tb_custom_invoices, 60);
    set_age_days(&old_big_zip, 45);
    set_age_days(&old_small_pdf, 45);
    // recent_big_zip stays fresh (<30 days)

    // Direct helper check: extensionless, companion .msf, and `From ` mbox files are all excluded.
    let found = scan_heavy_attachments_in(
        &apple_mail,
        DEFAULT_MIN_ATTACHMENT_BYTES,
        DEFAULT_MIN_ATTACHMENT_AGE_DAYS,
        &CancellationToken::new(),
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].path, old_big_zip);
    assert_eq!(found[0].cleaner_id, "system.mail_attachments");
    assert_eq!(found[0].category, CleanerCategory::App);
    assert_eq!(found[0].risk, RiskLevel::Moderate);
    assert!(!found[0].selected_by_default);
    assert_eq!(found[0].method, CleanMethod::FileDelete);

    // Direct helper check on ImapMail/server/Invoices and sibling .msf: NEVER returned.
    let found_tb = scan_heavy_attachments_in(
        &tb_imap,
        DEFAULT_MIN_ATTACHMENT_BYTES,
        DEFAULT_MIN_ATTACHMENT_AGE_DAYS,
        &CancellationToken::new(),
    );
    assert!(
        !found_tb.iter().any(|i| i.path == tb_custom_invoices),
        "Thunderbird ImapMail custom folder `Invoices` must never be returned"
    );

    // Registry integration check: Thunderbird ImapMail is never scanned; Apple Mail is guarded.
    let registry = CleanerRegistry::with_builtins(&paths).expect("with_builtins");
    assert!(
        registry
            .modules()
            .iter()
            .any(|m| m.meta().id == "system.mail_attachments")
    );

    let profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let inspector = MockProcessBackend::new(vec![make_proc(5150, "Mail", vec!["Mail"])], 1);
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let items = registry
        .scan_all(
            &ctx,
            &ScanFilter {
                only_ids: Some(vec!["system.mail_attachments".to_string()]),
                ..Default::default()
            },
            &CancellationToken::new(),
        )
        .await
        .expect("mail scan");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].path, old_big_zip);
    assert_eq!(items[0].active_pids, vec![5150]);
    assert!(!items[0].selected_by_default);
    assert!(!items.iter().any(|i| i.path.starts_with(&tb_imap)));
    assert!(MailAttachmentsCleaner.meta().id == "system.mail_attachments");
}

#[test]
fn wslconfig_parser_and_vm_disk_discovery_work_on_synthetic_tempdirs() {
    assert!(parse_wslconfig_sparse_vhd(
        "[wsl2]\nmemory=8GB\nsparseVhd = true\n"
    ));
    assert!(parse_wslconfig_sparse_vhd(
        "[WSL2]\nSPARSEVHD=TRUE # enable sparse\n"
    ));
    assert!(!parse_wslconfig_sparse_vhd("[wsl2]\nsparseVhd=false\n"));
    assert!(!parse_wslconfig_sparse_vhd(
        "[experimental]\nsparseVhd=true\n"
    ));
    assert!(!parse_wslconfig_sparse_vhd("sparseVhd=true\n"));

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    write_bytes(&root.join(".wslconfig"), b"[wsl2]\nsparseVhd=true\n");

    let ubuntu_vhdx =
        root.join("AppData/Local/Packages/CanonicalGroupLimited.Ubuntu/LocalState/ext4.vhdx");
    let wsl_vhdx = root.join("AppData/Local/wsl/distro-1/ext4.vhdx");
    let docker_vhdx = root.join("AppData/Local/Docker/wsl/disk/docker_data.vhdx");
    let docker_raw = root.join("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw");
    let orbstack_img = root.join(".orbstack/data/disk.img");
    let lima_diffdisk = root.join(".lima/default/diffdisk");

    for p in [
        &ubuntu_vhdx,
        &wsl_vhdx,
        &docker_vhdx,
        &orbstack_img,
        &lima_diffdisk,
    ] {
        write_bytes(p, b"disk-header");
    }

    // Create a sparse Docker.raw file (apparent 4 MiB, physical ~0 or tiny)
    fs::create_dir_all(docker_raw.parent().expect("parent")).expect("mkdir");
    {
        let mut f = fs::File::create(&docker_raw).expect("create sparse file");
        f.write_all(b"raw").expect("write");
        f.set_len(4 * 1024 * 1024).expect("set_len");
    }

    let images = discover_vm_disk_images(&paths);
    assert_eq!(images.len(), 6);

    let ubu = images
        .iter()
        .find(|i| i.path == ubuntu_vhdx)
        .expect("ubuntu vhdx");
    assert_eq!(ubu.kind, VmDiskKind::Wsl2Vhdx);
    assert_eq!(ubu.sparse_vhd_enabled, Some(true));

    let d_vhdx = images
        .iter()
        .find(|i| i.path == docker_vhdx)
        .expect("docker vhdx");
    assert_eq!(d_vhdx.kind, VmDiskKind::DockerDesktopVhdx);
    assert_eq!(d_vhdx.sparse_vhd_enabled, Some(true));

    let d_raw = images
        .iter()
        .find(|i| i.path == docker_raw)
        .expect("docker raw");
    assert_eq!(d_raw.kind, VmDiskKind::DockerDesktopRaw);
    assert_eq!(d_raw.apparent_bytes, 4 * 1024 * 1024);
    assert_eq!(d_raw.sparse_vhd_enabled, None);
    #[cfg(unix)]
    assert!(d_raw.physical_bytes < d_raw.apparent_bytes);

    let orb = images
        .iter()
        .find(|i| i.path == orbstack_img)
        .expect("orbstack");
    assert_eq!(orb.kind, VmDiskKind::OrbStackDisk);

    let lima = images
        .iter()
        .find(|i| i.path == lima_diffdisk)
        .expect("lima");
    assert_eq!(lima.kind, VmDiskKind::LimaDisk);
}

#[test]
fn parse_inactive_buildx_builders_filters_header_nodes_default_active_and_malformed() {
    let sample = "\
NAME/NODE           DRIVER/ENDPOINT                   STATUS    BUILDKIT   PLATFORMS
passiontech         docker-container
 \\_ passiontech0     \\_ unix:///var/run/docker.sock   inactive
vibase              docker-container
  vibase0             unix:///var/run/docker.sock     stopped
testnovation        docker-container
passiontech         docker-container
mybuilder*          docker-container
  mybuilder0          unix:///var/run/docker.sock     running   v0.17.3    linux/amd64
default             docker
  default             default                         running   v0.17.3    linux/amd64

single_token_malformed
bad;builder         docker-container
../escape           docker-container
-flag-injection     docker-container
";

    let parsed = parse_inactive_buildx_builders(sample);
    assert_eq!(parsed, vec!["passiontech", "testnovation", "vibase"]);

    let item = build_inactive_buildx_item(&parsed).expect("buildx item");
    assert_eq!(item.id, DOCKER_BUILDX_INACTIVE_ID);
    assert_eq!(item.cleaner_id, "dev.docker");
    assert_eq!(item.risk, RiskLevel::Moderate);
    assert!(!item.selected_by_default);
    assert_eq!(
        item.method,
        CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec![
                "buildx".to_string(),
                "rm".to_string(),
                "-f".to_string(),
                "passiontech".to_string(),
                "testnovation".to_string(),
                "vibase".to_string(),
            ],
        }
    );
    let notes = item.notes.as_deref().unwrap_or_default();
    assert!(notes.contains("passiontech"));
    assert!(notes.contains("testnovation"));
    assert!(notes.contains("vibase"));
    assert!(build_inactive_buildx_item(&[]).is_none());
}

#[tokio::test]
async fn unity_and_unreal_build_processes_protect_game_project_artifacts() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    for (proj_name, proc_name) in [
        ("unity-win", "Unity.exe"),
        ("unity-ed", "UnityEditor"),
        ("unreal-ed", "UnrealEditor"),
        ("ue5-ed", "UE5Editor"),
        ("ubt", "UnrealBuildTool"),
    ] {
        let proj = root.join(proj_name);
        if proj_name.starts_with("unity") {
            write_bytes(&proj.join("ProjectSettings/ProjectVersion.txt"), b"2022.3");
            write_bytes(&proj.join("Library/ArtifactDB"), b"db");
        } else {
            write_bytes(&proj.join("Game.uproject"), b"{}");
            write_bytes(&proj.join("Intermediate/Build/data.bin"), b"bin");
        }
        set_old_dir_tree(&proj);

        let mut proc = make_proc(8800, proc_name, vec![proc_name]);
        proc.cwd = Some(proj.clone());
        let inspector = MockProcessBackend::new(vec![proc], 1);
        let profile = fake_profile(OsKind::Linux(LinuxDistro::Ubuntu));
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: true,
            include_recent_projects: false,
            progress_tx: None,
        };
        let items = HomeProjectScanner::with_root(&proj)
            .scan(&ctx, &CancellationToken::new())
            .await
            .expect("scan");
        assert_eq!(items.len(), 1, "expected 1 artifact for {proj_name}");
        assert_eq!(items[0].active_pids, vec![8800]);
        assert!(!items[0].selected_by_default);
        assert!(matches!(
            items[0].activity,
            Some(ProjectActivityStatus::Active { .. })
        ));
    }
}

#[test]
fn macos_skip_list_includes_llama_cpp_and_mlx() {
    assert!(should_skip_macos_library_cache("llama.cpp"));
    assert!(should_skip_macos_library_cache("mlx"));
    for name in ["orca", "node", "bazel", "nix", "mamba", "micromamba"] {
        assert!(
            should_skip_macos_library_cache(name),
            "MACOS_SKIPPED_CACHE_NAMES must include {name}"
        );
    }
}

#[tokio::test]
async fn data03_and_bug04_symlink_sqlite_temp_macos_logs_and_rayon_rust_sweep() {
    #[cfg(unix)]
    use broomie_cleaners::fs_util::{expand_glob_path, measure_path};
    use broomie_cleaners::system::CommonSystemCleaner;
    use broomie_cleaners::system::macos::{
        collect_macos_candidates, should_skip_macos_library_log,
    };
    use broomie_cleaners::system::windows::collect_windows_candidates;
    use broomie_cleaners::{cargo_sweep_items_for_target_with_cancel, execute_sqlite_domain_prune};
    #[cfg(unix)]
    use broomie_cleaners::{execute_sqlite_vacuum, load_rules};
    use rusqlite::Connection;

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // 1. Symlink safety in expand_glob_path, measure_path, load_rules, and HomeProjectScanner
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = root.join("outside_secret");
        write_bytes(&outside.join("cache2/secret.bin"), b"secret");
        let link_profile = root.join("profiles/sym_profile");
        fs::create_dir_all(root.join("profiles")).unwrap();
        symlink(&outside, &link_profile).unwrap();

        let real_profile = root.join("profiles/real_profile");
        write_bytes(&real_profile.join("cache2/ok.bin"), b"ok");

        let matched = expand_glob_path(&root.join("profiles/*/cache2")).unwrap();
        assert_eq!(matched, vec![real_profile.join("cache2")]);

        let literal_through_sym = expand_glob_path(&link_profile.join("cache2")).unwrap();
        assert!(
            literal_through_sym.is_empty(),
            "literal path through symlink must be rejected: {literal_through_sym:?}"
        );

        let sym_root = root.join("sym_measure_root");
        symlink(&outside, &sym_root).unwrap();
        assert_eq!(
            measure_path(&sym_root, &CancellationToken::new()).unwrap(),
            (0, 0)
        );

        // User rules skip symlinked TOML files
        let user_rules = paths.broomie_user_rules_dir();
        fs::create_dir_all(&user_rules).unwrap();
        let outside_toml = root.join("outside_rule.toml");
        write_bytes(
            &outside_toml,
            b"id = \"custom.symlink_rule\"\nname = \"Sym\"\ndescription = \"d\"\ncategory = \"App\"\nrisk = \"Safe\"\n",
        );
        symlink(&outside_toml, user_rules.join("sym.toml")).unwrap();
        let rules = load_rules(&paths).unwrap();
        assert!(!rules.iter().any(|r| r.id == "custom.symlink_rule"));
    }

    // 2. SQLite cleaners reject symlinks and fail closed on WAL/lock contention
    let db_path = root.join("browser_history.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT); INSERT INTO urls (url) VALUES ('https://evil.test/a');",
        )
        .unwrap();
    }
    #[cfg(unix)]
    {
        let db_sym = root.join("sym_history.sqlite");
        std::os::unix::fs::symlink(&db_path, &db_sym).unwrap();
        assert!(execute_sqlite_vacuum(&db_sym).is_err());
        assert!(execute_sqlite_domain_prune(&db_sym, &["urls".to_string()], &[]).is_err());
    }
    {
        let blocker = Connection::open(&db_path).unwrap();
        blocker
            .execute_batch(
                "BEGIN IMMEDIATE; INSERT INTO urls (url) VALUES ('https://locked.test/b');",
            )
            .unwrap();
        let prune_res = execute_sqlite_domain_prune(&db_path, &["urls".to_string()], &[]);
        assert!(
            prune_res.is_err(),
            "WAL/write lock contention must abort execute_sqlite_domain_prune before DELETE"
        );
        blocker.execute_batch("ROLLBACK;").unwrap();
        let count: i64 = blocker
            .query_row("SELECT COUNT(*) FROM urls", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            count, 1,
            "original row must remain intact after aborted prune"
        );
    }

    // 3. Temp cleanup: <24h temp files are skipped; Windows does not duplicate %TEMP% in CommonSystemCleaner
    write_bytes(&paths.temp_dir.join("fresh_item.tmp"), b"fresh");
    let old_temp = paths.temp_dir.join("stale_item.tmp");
    write_bytes(&old_temp, b"stale");
    set_age_days(&old_temp, 2);

    let linux_profile = fake_profile(OsKind::Linux(LinuxDistro::Arch));
    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let linux_ctx = ScanContext {
        profile: &linux_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let common_items = CommonSystemCleaner
        .scan(&linux_ctx, &CancellationToken::new())
        .await
        .unwrap();
    assert!(
        !common_items
            .iter()
            .any(|i| i.path.ends_with("fresh_item.tmp"))
    );
    assert!(common_items.iter().any(|i| i.path == old_temp));

    let win_profile = fake_profile(OsKind::Windows {
        build: "26100".to_string(),
    });
    let win_ctx = ScanContext {
        profile: &win_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let win_common = CommonSystemCleaner
        .scan(&win_ctx, &CancellationToken::new())
        .await
        .unwrap();
    assert!(
        !win_common.iter().any(|i| i.path == old_temp),
        "CommonSystemCleaner must not scan %TEMP% on Windows"
    );
    let win_cands = collect_windows_candidates(&win_profile, &paths);
    assert!(
        !win_cands
            .iter()
            .any(|c| c.id_suffix == "temp:fresh_item.tmp")
    );
    assert!(
        win_cands
            .iter()
            .any(|c| c.id_suffix == "temp:stale_item.tmp")
    );

    // 4. macOS Logs skip list and brew gating
    assert!(should_skip_macos_library_log("JetBrains"));
    assert!(should_skip_macos_library_log("OneDrive"));
    assert!(should_skip_macos_library_log("Zed"));
    assert!(should_skip_macos_library_log("VMware Fusion"));
    write_bytes(&root.join("Library/Logs/JetBrains/idea.log"), b"log");
    write_bytes(&root.join("Library/Logs/OneDrive/od.log"), b"log");
    write_bytes(&root.join("Library/Logs/Zed/zed.log"), b"log");
    write_bytes(&root.join("Library/Logs/VMware/vm.log"), b"log");
    write_bytes(&root.join("Library/Logs/NormalApp/app.log"), b"log");
    write_bytes(&root.join("Library/Caches/Homebrew/pkg.tar.gz"), b"brew");

    let mut mac_no_brew = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    mac_no_brew.package_managers.clear();
    let mac_cands = collect_macos_candidates(&mac_no_brew, &paths);
    assert!(!mac_cands.iter().any(|c| c.id_suffix == "brew"));
    assert!(!mac_cands.iter().any(|c| c.id_suffix == "log:JetBrains"));
    assert!(!mac_cands.iter().any(|c| c.id_suffix == "log:OneDrive"));
    assert!(!mac_cands.iter().any(|c| c.id_suffix == "log:Zed"));
    assert!(!mac_cands.iter().any(|c| c.id_suffix == "log:VMware"));
    assert!(mac_cands.iter().any(|c| c.id_suffix == "log:NormalApp"));

    // 5. BUG-04: Rust sweep cancellation, non-overlapping target/ when selected_by_default=true,
    //    and multi-project parallel Rayon scan without jwalk deadlock.
    let multi_root = root.join("rayon_rust_ws");
    for idx in 0..24 {
        let proj = multi_root.join(format!("crate_{idx:02}"));
        write_bytes(&proj.join("Cargo.toml"), b"[package]\nname=\"c\"\n");
        let old_dep = proj.join("target/debug/deps/libold.rlib");
        write_bytes(&old_dep, b"old");
        set_old_dir_tree(&proj);
        set_age_days(&old_dep, 45);
        set_age_days(&proj.join("Cargo.toml"), 45);
    }

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        cargo_sweep_items_for_target_with_cancel(&multi_root.join("crate_00"), 30, &cancelled),
        Err(broomie_cleaners::CleanerError::Cancelled)
    ));

    let scan_ctx = ScanContext {
        profile: &linux_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };
    let parallel_items = HomeProjectScanner::with_root(&multi_root)
        .scan(&scan_ctx, &CancellationToken::new())
        .await
        .expect("parallel HomeProjectScanner must not deadlock in Rayon");
    assert_eq!(parallel_items.len(), 24);
    assert!(
        parallel_items
            .iter()
            .all(|i| i.cleaner_id == "dev.projects" && i.selected_by_default),
        "stale target/ selected for full deletion must not emit overlapping dev.rust.sweep items"
    );
}

#[tokio::test]
async fn common_system_cleaner_discovers_general_xdg_user_caches_without_duplicating_dev_or_app_rules()
 {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());
    let cache_dir = root.join(".cache");

    // Unowned general user app caches -> MUST be discovered with allowed_root == ~/.cache
    write_bytes(&cache_dir.join("acme-reader/render.bin"), b"acme-cache");
    write_bytes(&cache_dir.join("gimp-2.10/tiles.raw"), b"gimp-cache");
    // Dedicated thumbnails & fontconfig -> handled once without duplicating as "User Cache:"
    write_bytes(&cache_dir.join("thumbnails/thumb.png"), b"thumb");
    write_bytes(&cache_dir.join("fontconfig/fc.cache"), b"fc");
    // Dedicated Dev / AI / Agent / Browser / App entries -> MUST be skipped
    write_bytes(&cache_dir.join("huggingface/hub/m.bin"), b"hf");
    write_bytes(&cache_dir.join("opencode/snapshot/s.bin"), b"oc");
    write_bytes(&cache_dir.join("uv/wheels/w.whl"), b"uv");
    write_bytes(&cache_dir.join("google-chrome/Default/Cache/c"), b"chrome");
    write_bytes(&cache_dir.join("zed/db.sqlite"), b"zed");
    write_bytes(&cache_dir.join(".hidden-cache/x"), b"hidden");

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside-target");
        fs::create_dir_all(&outside).expect("mkdir outside");
        std::os::unix::fs::symlink(&outside, cache_dir.join("symlinked-cache")).expect("symlink");
    }

    assert!(should_skip_xdg_user_cache("huggingface"));
    assert!(should_skip_xdg_user_cache("opencode"));
    assert!(should_skip_xdg_user_cache("uv"));
    assert!(should_skip_xdg_user_cache("thumbnails"));
    assert!(!should_skip_xdg_user_cache("acme-reader"));

    let cands = collect_common_candidates(&paths);
    let labels: Vec<&str> = cands.iter().map(|c| c.label.as_str()).collect();
    assert!(labels.contains(&"User Cache: acme-reader"));
    assert!(labels.contains(&"User Cache: gimp-2.10"));
    assert!(labels.contains(&"Thumbnail Cache"));
    assert!(labels.contains(&"Fontconfig Cache"));
    assert!(!labels.contains(&"User Cache: thumbnails"));
    assert!(!labels.contains(&"User Cache: fontconfig"));
    assert!(!labels.contains(&"User Cache: huggingface"));
    assert!(!labels.contains(&"User Cache: opencode"));
    assert!(!labels.contains(&"User Cache: uv"));
    assert!(!labels.contains(&"User Cache: google-chrome"));
    assert!(!labels.contains(&"User Cache: zed"));
    assert!(!labels.contains(&"User Cache: .hidden-cache"));
    assert!(!labels.contains(&"User Cache: symlinked-cache"));

    let acme = cands
        .iter()
        .find(|c| c.label == "User Cache: acme-reader")
        .expect("acme-reader candidate");
    assert_eq!(acme.allowed_root.as_deref(), Some(cache_dir.as_path()));

    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let profile = fake_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let items = broomie_cleaners::system::CommonSystemCleaner
        .scan(&ctx, &CancellationToken::new())
        .await
        .expect("scan CommonSystemCleaner");
    assert!(
        items
            .iter()
            .any(|i| i.label == "User Cache: acme-reader" && i.size_bytes > 0)
    );
    assert!(
        !items
            .iter()
            .any(|i| i.path == cache_dir.join("huggingface"))
    );
    assert!(!items.iter().any(|i| i.path == cache_dir.join("opencode")));
}

#[allow(clippy::expect_used)]
#[tokio::test]
async fn user_cache_cleaners_skip_unowned_dirs_with_protected_entries_while_allowing_env_templates()
{
    use broomie_cleaners::system::{CommonSystemCleaner, MacosSystemCleaner};

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());
    let xdg_cache = root.join(".cache");
    let mac_caches = root.join("Library/Caches");

    // Unowned XDG user cache dirs containing protected entries MUST be excluded at scan time.
    write_bytes(
        &xdg_cache.join("unowned-git-repo/.git/HEAD"),
        b"ref: refs/heads/main\n",
    );
    write_bytes(
        &xdg_cache.join("unowned-ssh-dir/.ssh/id_rsa"),
        b"secret-key",
    );
    write_bytes(&xdg_cache.join("unowned-env-dir/.env"), b"API_KEY=123");
    write_bytes(
        &xdg_cache.join("unowned-env-local/.env.local"),
        b"TOKEN=abc",
    );
    write_bytes(
        &xdg_cache.join("unowned-env-bak/.env.example.bak"),
        b"OLD_SECRET=xyz",
    );
    #[cfg(unix)]
    {
        fs::create_dir_all(root.join(".ssh")).expect("mkdir .ssh");
        write_bytes(&root.join(".ssh/id_ed25519"), b"private");
        fs::create_dir_all(xdg_cache.join("unowned-symlink-ssh")).expect("mkdir sym cache");
        write_bytes(
            &xdg_cache.join("unowned-symlink-ssh/cache.bin"),
            b"cache-bytes",
        );
        std::os::unix::fs::symlink(
            root.join(".ssh"),
            xdg_cache.join("unowned-symlink-ssh/ssh_link"),
        )
        .expect("symlink .ssh");
    }

    // Benign unowned cache dir containing only `.env.example` / `.env.local.example` template
    // files (no secrets, no `.git`) MUST still be discoverable.
    write_bytes(
        &xdg_cache.join("safe-with-example/app.bin"),
        b"benign-cache",
    );
    write_bytes(
        &xdg_cache.join("safe-with-example/.env.example"),
        b"PORT=8080\n",
    );
    write_bytes(
        &xdg_cache.join("safe-with-example/.env.local.example"),
        b"DEBUG=false\n",
    );

    // Same invariant for macOS ~/Library/Caches/*.
    write_bytes(
        &mac_caches.join("com.weird.git/.git/HEAD"),
        b"ref: refs/heads/main\n",
    );
    write_bytes(&mac_caches.join("com.weird.env/.env"), b"SECRET=1");
    write_bytes(&mac_caches.join("com.safe.example/data.bin"), b"ok");
    write_bytes(
        &mac_caches.join("com.safe.example/.env.sample"),
        b"SAMPLE=1\n",
    );

    // Tool caches nested >= 2 levels inside ~/.cache / ~/Library/Caches with ephemeral `.git`
    // clones (e.g. helm plugins, arbitrary new CLI tools) MUST be discoverable & cleanable.
    write_bytes(
        &xdg_cache.join("helm/plugin/https-github.com-databus23-helm-diff.git/.git/HEAD"),
        b"ref: refs/heads/main\n",
    );
    write_bytes(
        &xdg_cache.join("helm/plugins/https-github.com-databus23-helm-diff/plugin.yaml"),
        b"name: diff\n",
    );
    write_bytes(
        &mac_caches.join("com.new.tool/repos/dep/.git/HEAD"),
        b"HEAD\n",
    );

    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let mac_profile = fake_profile(OsKind::MacOs {
        version: "27.2".to_string(),
    });
    let ctx = ScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let cancel = CancellationToken::new();

    let common_items = CommonSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("CommonSystemCleaner scan");
    for forbidden in [
        "unowned-git-repo",
        "unowned-ssh-dir",
        "unowned-env-dir",
        "unowned-env-local",
        "unowned-env-bak",
        "unowned-symlink-ssh",
    ] {
        assert!(
            !common_items
                .iter()
                .any(|i| i.path == xdg_cache.join(forbidden)),
            "CommonSystemCleaner must skip unowned cache dir `{forbidden}` containing protected entry"
        );
    }
    assert!(
        common_items
            .iter()
            .any(|i| i.path == xdg_cache.join("safe-with-example")),
        "CommonSystemCleaner must still discover cache dir containing benign .env.example templates"
    );
    assert!(
        common_items
            .iter()
            .any(|i| i.path == xdg_cache.join("helm")),
        "CommonSystemCleaner must discover ~/.cache/helm containing ephemeral helm-diff .git clone"
    );

    let mac_items = MacosSystemCleaner
        .scan(&ctx, &cancel)
        .await
        .expect("MacosSystemCleaner scan");
    for forbidden in ["com.weird.git", "com.weird.env"] {
        assert!(
            !mac_items
                .iter()
                .any(|i| i.path == mac_caches.join(forbidden)),
            "MacosSystemCleaner must skip unowned cache dir `{forbidden}` containing protected entry"
        );
    }
    assert!(
        mac_items
            .iter()
            .any(|i| i.path == mac_caches.join("com.safe.example")),
        "MacosSystemCleaner must still discover Library/Caches dir containing benign .env.sample"
    );
    assert!(
        mac_items
            .iter()
            .any(|i| i.path == mac_caches.join("com.new.tool")),
        "MacosSystemCleaner must discover Library/Caches/com.new.tool containing nested cache .git"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cleaner_registry_scans_with_service_worker_and_projects_never_busy_timeout() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let paths = StandardPaths::for_home(root.to_path_buf());

    // Populate Vivaldi Service Worker CacheStorage (one of the exact v1.0.0 live failure paths).
    let vivaldi_cs =
        root.join("Library/Application Support/Vivaldi/Profile 1/Service Worker/CacheStorage");
    for i in 0..8 {
        let origin_dir = vivaldi_cs.join(format!("https_ads.tracker-{i}.example_0/cache_v1"));
        write_bytes(&origin_dir.join("data_0"), b"tracker-cache-payload");
        write_bytes(&origin_dir.join("index"), b"idx");
    }
    // Also populate Linux XDG path for Vivaldi so both OS profiles discover it.
    let vivaldi_linux_cs = root.join(".config/vivaldi/Profile 1/Service Worker/CacheStorage");
    for i in 0..4 {
        let origin_dir = vivaldi_linux_cs.join(format!("https_ads.linux-{i}.example_0/cache_v1"));
        write_bytes(&origin_dir.join("data_0"), b"linux-tracker-payload");
    }

    // Populate macOS ~/Library/Caches and Linux ~/.cache directories.
    for i in 0..8 {
        write_bytes(
            &root.join(format!("Library/Caches/com.vendor.app{i}/shard/cache.bin")),
            b"macos-cache",
        );
        write_bytes(
            &root.join(format!(".cache/vendor-app-{i}/shard/cache.bin")),
            b"xdg-cache",
        );
    }

    // Populate multiple stale Rust/Node projects so HomeProjectScanner saturates Rayon concurrently.
    for idx in 0..8 {
        let proj = root.join(format!("workspace/proj_{idx:02}"));
        write_bytes(&proj.join("Cargo.toml"), b"[package]\nname=\"p\"\n");
        write_bytes(
            &proj.join("target/debug/deps/libfoo.rlib"),
            b"compiled-rlib",
        );
        set_old_dir_tree(&proj);
        set_age_days(&proj.join("Cargo.toml"), 45);
        set_age_days(&proj.join("target/debug/deps/libfoo.rlib"), 45);
    }

    let mac_profile = fake_profile(OsKind::MacOs {
        version: "27.2".to_string(),
    });
    let inspector = MockProcessBackend::new(Vec::new(), 1);
    let mut registry = CleanerRegistry::new();
    registry.register(std::sync::Arc::new(
        broomie_cleaners::system::CommonSystemCleaner,
    ));
    registry.register(std::sync::Arc::new(
        broomie_cleaners::system::MacosSystemCleaner,
    ));
    registry.register(std::sync::Arc::new(
        broomie_cleaners::ServiceWorkerCacheCleaner,
    ));
    registry.register(std::sync::Arc::new(HomeProjectScanner::with_root(
        root.join("workspace"),
    )));
    registry.register(std::sync::Arc::new(broomie_cleaners::AgentStorageCleaner));
    registry.register(std::sync::Arc::new(AiDevCleaner));
    registry.register(std::sync::Arc::new(MailAttachmentsCleaner));

    let ctx = ScanContext {
        profile: &mac_profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: true,
        include_recent_projects: false,
        progress_tx: None,
    };
    let cancel = CancellationToken::new();
    let filter = ScanFilter::default();

    let (r1, r2, r3, r4) = tokio::join!(
        registry.scan_all(&ctx, &filter, &cancel),
        registry.scan_all(&ctx, &filter, &cancel),
        registry.scan_all(&ctx, &filter, &cancel),
        registry.scan_all(&ctx, &filter, &cancel),
    );
    for (idx, res) in [r1, r2, r3, r4].into_iter().enumerate() {
        let items = res.unwrap_or_else(|e| panic!("concurrent scan {idx} failed: {e}"));
        assert!(
            items
                .iter()
                .any(|i| i.cleaner_id == "browser.service_worker"),
            "scan {idx} must find Service Worker CacheStorage items"
        );
        assert!(
            items.iter().any(|i| i.cleaner_id == "dev.projects"),
            "scan {idx} must find HomeProjectScanner items"
        );
    }
}
