#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

// Only the `#[cfg(unix)]` symlink test below uses the header parser.
#[cfg(unix)]
use broomie_cleaners::dev::gguf::parse_gguf_header;
use broomie_cleaners::{
    AiModelDuplicateCluster, AiModelEntry, AiModelReflinkStatus, AiModelRoots, AiModelRuntime,
    AiModelsCleaner, CleanerModule, HostMemoryBudget, RiskLevel, ScanContext, VectorDbRoots,
    VmCompactCleaner, VmDiskKind, VmDiskRuntime, VramFitStatus, assess_gguf_file,
    assess_gguf_inventory, blake3_bytes_hex, blake3_file_hex, dedupe_ai_model_weights_reflink,
    detect_redundant_quantizations, discover_vm_disk_images, normalize_base_model_key,
    parse_gguf_bytes, scan_ai_models_with_roots, scan_vector_dbs_with_roots,
    scan_vm_disk_inventory, vector_db_safe_cache_clean_items,
};
use broomie_platform::{
    MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, ProcessInfo, ProcessStatus,
    StandardPaths, sha256_hex,
};
use proptest::prelude::*;
use tokio_util::sync::CancellationToken;

fn write_bytes(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, bytes).expect("write bytes");
}

fn push_gguf_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_kv_str(buf: &mut Vec<u8>, key: &str, val: &str) {
    push_gguf_str(buf, key);
    buf.extend_from_slice(&8u32.to_le_bytes()); // STRING
    push_gguf_str(buf, val);
}

fn push_kv_u32(buf: &mut Vec<u8>, key: &str, val: u32) {
    push_gguf_str(buf, key);
    buf.extend_from_slice(&4u32.to_le_bytes()); // UINT32
    buf.extend_from_slice(&val.to_le_bytes());
}

fn push_kv_u64(buf: &mut Vec<u8>, key: &str, val: u64) {
    push_gguf_str(buf, key);
    buf.extend_from_slice(&10u32.to_le_bytes()); // UINT64
    buf.extend_from_slice(&val.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_gguf(
    version: u32,
    arch: &str,
    model_name: &str,
    base_name: &str,
    file_type: u32,
    ctx_len: u64,
    block_count: u64,
    kv_heads: u64,
    tensors: &[(&str, &[u64], u32)],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"GGUF");
    buf.extend_from_slice(&version.to_le_bytes());
    buf.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
    let kv_count = 8u64;
    buf.extend_from_slice(&kv_count.to_le_bytes());

    push_kv_str(&mut buf, "general.architecture", arch);
    push_kv_str(&mut buf, "general.name", model_name);
    push_kv_str(&mut buf, "general.basename", base_name);
    push_kv_u32(&mut buf, "general.file_type", file_type);
    push_kv_u64(&mut buf, &format!("{arch}.context_length"), ctx_len);
    push_kv_u64(&mut buf, &format!("{arch}.block_count"), block_count);
    push_kv_u64(
        &mut buf,
        &format!("{arch}.attention.head_count_kv"),
        kv_heads,
    );
    push_kv_u64(&mut buf, &format!("{arch}.attention.key_length"), 128);

    let mut offset = 0u64;
    for &(name, dims, ggml_type) in tensors {
        push_gguf_str(&mut buf, name);
        buf.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for &d in dims {
            buf.extend_from_slice(&d.to_le_bytes());
        }
        buf.extend_from_slice(&ggml_type.to_le_bytes());
        buf.extend_from_slice(&offset.to_le_bytes());
        offset = offset.saturating_add(64);
    }

    buf
}

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::MacOs {
            version: "15.4".to_string(),
        },
        arch: "arm64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

#[tokio::test]
async fn m3_ai_hub_discovers_docker_model_sglang_jan_flashinfer_and_microvms() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let paths = StandardPaths::for_home(home.to_path_buf());
    let cancel = CancellationToken::new();

    // 1. Docker Model Runner OCI layout (index.json + blobs/sha256/<hex> + orphan blob)
    let docker_models = home.join(".docker/models");
    let shared_weight = vec![0x42u8; 4096];
    let shared_sha = sha256_hex(&shared_weight);
    let orphan_sha = "f".repeat(64);
    let manifest_bytes = format!(
        r#"{{"layers":[{{"mediaType":"application/vnd.docker.ai.gguf","digest":"sha256:{shared_sha}","size":4096}}]}}"#
    );
    let manifest_sha = sha256_hex(manifest_bytes.as_bytes());
    let index_bytes = format!(
        r#"{{"manifests":[{{"digest":"sha256:{manifest_sha}","annotations":{{"org.opencontainers.image.ref.name":"ai/llama3.2:3B-Q4_K_M"}}}}]}}"#
    );
    write_bytes(&docker_models.join("index.json"), index_bytes.as_bytes());
    write_bytes(
        &docker_models.join(format!("blobs/sha256/{manifest_sha}")),
        manifest_bytes.as_bytes(),
    );
    write_bytes(
        &docker_models.join(format!("blobs/sha256/{shared_sha}")),
        &shared_weight,
    );
    write_bytes(
        &docker_models.join(format!("blobs/sha256/{orphan_sha}")),
        b"orphan-docker-model-blob",
    );

    // 2. Jan, SGLang, FlashInfer
    write_bytes(
        &home.join("jan/models/llama-3.2-3b-Q4_K_M.gguf"),
        &shared_weight,
    );
    write_bytes(
        &home.join(".cache/sglang/radix_cache/model-q8_0.safetensors"),
        b"sglang-weights",
    );
    write_bytes(
        &home.join(".cache/sglang/jit_kernels/flash.cubin"),
        b"cubin-kernel",
    );
    write_bytes(
        &home.join(".cache/flashinfer/90/cached_ops/decode.so"),
        b"flashinfer-so",
    );

    let inv = scan_ai_models_with_roots(
        &AiModelRoots {
            docker_model_dirs: vec![docker_models.clone()],
            jan_dirs: vec![home.join("jan/models")],
            sglang_dirs: vec![home.join(".cache/sglang")],
            flashinfer_dirs: vec![home.join(".cache/flashinfer")],
            ..Default::default()
        },
        &cancel,
    );

    let runtimes: Vec<AiModelRuntime> = inv.models.iter().map(|m| m.runtime).collect();
    assert!(runtimes.contains(&AiModelRuntime::DockerModelRunner));
    assert!(runtimes.contains(&AiModelRuntime::Jan));
    assert!(runtimes.contains(&AiModelRuntime::SgLang));
    assert!(runtimes.contains(&AiModelRuntime::FlashInfer));

    // Docker Model Runner orphan blob detected; referenced blob must NOT be marked orphan.
    assert_eq!(inv.orphan_blobs.len(), 1);
    assert_eq!(
        inv.orphan_blobs[0].runtime,
        AiModelRuntime::DockerModelRunner
    );
    assert_eq!(
        inv.orphan_blobs[0].sha256.as_deref(),
        Some(orphan_sha.as_str())
    );

    // Cross-runtime duplicate cluster between Docker Model Runner blob and Jan GGUF.
    assert_eq!(inv.duplicate_clusters.len(), 1);
    assert_eq!(inv.duplicate_clusters[0].entries.len(), 2);
    assert_eq!(inv.duplicate_reclaimable_bytes, shared_weight.len() as u64);

    // AiModelsCleaner governs ~/.docker/models/blobs and emits ONLY orphan blobs.
    let profile = test_profile();
    let inspector = MockProcessBackend::default();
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
    assert!(
        AiModelsCleaner
            .governed_roots(&ctx)
            .contains(&docker_models.join("blobs"))
    );
    let clean_items = AiModelsCleaner.scan(&ctx, &cancel).await.expect("scan");
    assert_eq!(clean_items.len(), 1);
    assert_eq!(
        clean_items[0].path,
        docker_models.join(format!("blobs/sha256/{orphan_sha}"))
    );

    // 3. Apple `container` and Docker Sandboxes (`sbx`) MicroVM disk images.
    let apple_img =
        home.join("Library/Application Support/com.apple.container/containers/devbox/rootfs.img");
    let sbx_img = home.join(".docker/sandboxes/vms/claude-box/disk.qcow2");
    let sbx_cli_img = home.join(".sbx/vms/agent-1/overlay.img");
    write_bytes(&apple_img, b"apple-container-img");
    write_bytes(&sbx_img, b"QFI\xfb-docker-sandbox");
    write_bytes(&sbx_cli_img, b"sbx-overlay-img");

    let discovered = discover_vm_disk_images(&paths);
    assert!(
        discovered
            .iter()
            .any(|d| d.path == apple_img && d.kind == VmDiskKind::AppleContainerDisk)
    );
    assert!(
        discovered
            .iter()
            .any(|d| d.path == sbx_img && d.kind == VmDiskKind::DockerSandboxDisk)
    );
    assert!(
        discovered
            .iter()
            .any(|d| d.path == sbx_cli_img && d.kind == VmDiskKind::DockerSandboxDisk)
    );

    let vm_inv = scan_vm_disk_inventory(&paths);
    assert!(
        vm_inv
            .disks
            .iter()
            .any(|d| d.runtime == VmDiskRuntime::AppleContainer)
    );
    assert!(
        vm_inv
            .disks
            .iter()
            .any(|d| d.runtime == VmDiskRuntime::DockerSandbox)
    );
    let vm_clean = VmCompactCleaner.scan(&ctx, &cancel).await.expect("vm scan");
    assert!(vm_clean.is_empty());
}

#[test]
fn m3_vector_db_footprints_are_readonly_and_never_wipe_without_opt_in() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    let cancel = CancellationToken::new();

    let qdrant_dir = root.join("qdrant");
    let lancedb_dir = root.join("lancedb");
    let milvus_dir = root.join("milvus");
    let weaviate_dir = root.join("weaviate");

    write_bytes(
        &qdrant_dir.join("collections/docs/segments.bin"),
        b"qdrant-data",
    );
    write_bytes(&qdrant_dir.join("logs/qdrant.log"), b"qdrant-logs");
    write_bytes(
        &lancedb_dir.join("vectors.lance/data/000.lance"),
        b"lance-data",
    );
    write_bytes(&milvus_dir.join("rdb_data/meta.db"), b"milvus-data");
    write_bytes(&weaviate_dir.join("objects/shard.db"), b"weaviate-data");
    write_bytes(&weaviate_dir.join("tmp/import.tmp"), b"weaviate-tmp");

    let procs = vec![ProcessInfo {
        pid: 9001,
        ppid: Some(1),
        pgid: Some(9001),
        name: "qdrant".to_string(),
        cmd: vec!["qdrant".to_string()],
        exe: None,
        cwd: Some(qdrant_dir.clone()),
        status: ProcessStatus::Running,
        cpu_percent: 1.0,
        memory_bytes: 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 10,
        listening_ports: Vec::new(),
    }];

    let inv = scan_vector_dbs_with_roots(
        &VectorDbRoots {
            qdrant_dirs: vec![qdrant_dir.clone()],
            lancedb_dirs: vec![lancedb_dir.clone()],
            milvus_dirs: vec![milvus_dir.clone()],
            weaviate_dirs: vec![weaviate_dir.clone()],
        },
        &procs,
        &cancel,
    );

    assert_eq!(inv.entries.len(), 4);
    assert!(inv.total_bytes > 0);
    let min_safe_logical = ("qdrant-logs".len() + "weaviate-tmp".len()) as u64;
    assert!(
        inv.total_safe_cache_bytes >= min_safe_logical,
        "expected safe cache bytes >= {min_safe_logical}, got {}",
        inv.total_safe_cache_bytes
    );

    // Default (`allow_destructive_wipe = false`): ONLY logs/tmp safe caches emitted, NEVER DB stores!
    let safe_items = vector_db_safe_cache_clean_items(&inv, false);
    assert_eq!(safe_items.len(), 2);
    let safe_sum: u64 = safe_items.iter().map(|i| i.size_bytes).sum();
    assert_eq!(inv.total_safe_cache_bytes, safe_sum);
    assert!(safe_items.iter().all(|i| !i.selected_by_default));
    assert!(!safe_items.iter().any(|i| i.path == qdrant_dir));
    assert!(!safe_items.iter().any(|i| i.path == lancedb_dir));
    assert!(!safe_items.iter().any(|i| i.path == milvus_dir));
    assert!(!safe_items.iter().any(|i| i.path == weaviate_dir));

    // Even with explicit opt-in, DB store wipes stay Caution and deselected by default.
    let opt_in_items = vector_db_safe_cache_clean_items(&inv, true);
    assert_eq!(opt_in_items.len(), 6);
    assert!(
        opt_in_items
            .iter()
            .filter(|i| i.path == qdrant_dir)
            .all(|i| i.risk == RiskLevel::Caution
                && !i.selected_by_default
                && i.active_pids == vec![9001])
    );
}

#[test]
fn m3_gguf_parser_vram_fit_and_redundant_quant_detection() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Small Q4_K_M (~3.6 GiB weights via dims) -> FitsInVram on 8 GiB GPU
    // Note: Q4_K (type 12) = 144 bytes per 256 elems.
    // 1024 * 6_710_886 = 6_871_947_264 params => ~3.865 GB weights.
    let q4_bytes = build_synthetic_gguf(
        3,
        "llama",
        "Llama-3.1-8B-Instruct-Q4_K_M",
        "Llama-3.1-8B-Instruct",
        15, // MOSTLY_Q4_K_M
        8192,
        32,
        8,
        &[("blk.0.attn_q.weight", &[1024, 6_710_886], 12)],
    );
    // Q8_0 (type 8) = 34 bytes per 32 elems => ~7.30 GB weights -> PartialCpuOffload on 8 GiB VRAM + 32 GiB RAM
    let q8_bytes = build_synthetic_gguf(
        2,
        "llama",
        "Llama-3.1-8B-Instruct-Q8_0",
        "Llama-3.1-8B-Instruct",
        7, // MOSTLY_Q8_0
        8192,
        32,
        8,
        &[("blk.0.attn_q.weight", &[1024, 6_710_886], 8)],
    );
    // Giant F16 70B -> Oversized even on 8 GiB VRAM + 32 GiB RAM
    let huge_bytes = build_synthetic_gguf(
        3,
        "llama",
        "Llama-3.1-70B-F16",
        "Llama-3.1-70B",
        1, // MOSTLY_F16
        8192,
        80,
        8,
        &[("blk.0.attn_q.weight", &[100_000, 700_000], 1)],
    );

    let q4_path = tmp.path().join("Llama-3.1-8B-Instruct-Q4_K_M.gguf");
    let q8_path = tmp.path().join("Llama-3.1-8B-Instruct-Q8_0.gguf");
    let huge_path = tmp.path().join("Llama-3.1-70B-F16.gguf");
    write_bytes(&q4_path, &q4_bytes);
    write_bytes(&q8_path, &q8_bytes);
    write_bytes(&huge_path, &huge_bytes);

    let gib = 1024 * 1024 * 1024u64;
    let budget = HostMemoryBudget::from_telemetry(Some(8 * gib), Some(32 * gib), false);

    let a_q4 = assess_gguf_file(&q4_path, &budget).expect("parse q4");
    assert_eq!(a_q4.metadata.version, 3);
    assert_eq!(a_q4.metadata.architecture.as_deref(), Some("llama"));
    assert_eq!(a_q4.metadata.quantization.as_deref(), Some("Q4_K_M"));
    assert_eq!(a_q4.metadata.context_length, Some(8192));
    assert_eq!(a_q4.fit_status, VramFitStatus::FitsInVram);
    assert!(a_q4.footprint.kv_cache_bytes > 0);

    let a_q8 = assess_gguf_file(&q8_path, &budget).expect("parse q8");
    assert_eq!(a_q8.metadata.version, 2);
    assert_eq!(a_q8.metadata.quantization.as_deref(), Some("Q8_0"));
    assert_eq!(a_q8.fit_status, VramFitStatus::PartialCpuOffload);

    let a_huge = assess_gguf_file(&huge_path, &budget).expect("parse huge");
    assert_eq!(a_huge.fit_status, VramFitStatus::Oversized);

    let unknown_budget = HostMemoryBudget::default();
    let a_unknown = assess_gguf_file(&q4_path, &unknown_budget).expect("parse unknown");
    assert_eq!(a_unknown.fit_status, VramFitStatus::Unknown);

    // Apple Unified Memory (85% usable cap)
    let apple_budget = HostMemoryBudget::from_telemetry(Some(16 * gib), Some(16 * gib), true);
    let a_apple = assess_gguf_file(&q8_path, &apple_budget).expect("apple unified");
    assert_eq!(a_apple.fit_status, VramFitStatus::FitsInVram);

    // Inventory + Redundant Quantization Detection
    let models = vec![
        AiModelEntry {
            id: "1".into(),
            runtime: AiModelRuntime::LmStudio,
            model_name: "Llama-3.1-8B-Instruct-Q4_K_M.gguf".into(),
            quant: Some("q4_k_m".into()),
            size_bytes: 4 * gib,
            last_used: None,
            path: q4_path.clone(),
            blob_paths: vec![q4_path.clone()],
            sha256: None,
            is_orphan: false,
        },
        AiModelEntry {
            id: "2".into(),
            runtime: AiModelRuntime::Ollama,
            model_name: "Llama-3.1-8B-Instruct-Q8_0.gguf".into(),
            quant: Some("q8_0".into()),
            size_bytes: 8 * gib,
            last_used: None,
            path: q8_path.clone(),
            blob_paths: vec![q8_path.clone()],
            sha256: None,
            is_orphan: false,
        },
        AiModelEntry {
            id: "3".into(),
            runtime: AiModelRuntime::LmStudio,
            model_name: "Llama-3.1-70B-F16.gguf".into(),
            quant: Some("f16".into()),
            size_bytes: 130 * gib,
            last_used: None,
            path: huge_path.clone(),
            blob_paths: vec![huge_path.clone()],
            sha256: None,
            is_orphan: false,
        },
    ];
    let inv_assess = assess_gguf_inventory(&models, &budget);
    assert_eq!(inv_assess.len(), 3);

    let redundant = detect_redundant_quantizations(&models, &inv_assess);
    assert_eq!(redundant.len(), 1);
    assert_eq!(
        redundant[0].base_model_key,
        normalize_base_model_key("Llama-3.1-8B-Instruct-Q4_K_M.gguf")
    );
    assert_eq!(redundant[0].entries.len(), 2);
    assert_eq!(
        redundant[0].recommended_keep.as_deref(),
        Some(q4_path.as_path())
    );
    assert_eq!(redundant[0].reclaimable_bytes, 8 * gib);
}

#[test]
fn m3_gguf_parser_rejects_malformed_and_bounds_attacks_without_oom() {
    // Empty / truncated
    assert!(parse_gguf_bytes(b"").is_err());
    assert!(parse_gguf_bytes(b"GGUF\x03\x00\x00\x00").is_err());
    // Wrong magic
    assert!(
        parse_gguf_bytes(
            b"NOTG\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        )
        .is_err()
    );
    // Unsupported v1
    assert!(
        parse_gguf_bytes(
            b"GGUF\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        )
        .is_err()
    );

    // Massive metadata_kv_count = u64::MAX on 24-byte input
    let mut kv_bomb = Vec::new();
    kv_bomb.extend_from_slice(b"GGUF");
    kv_bomb.extend_from_slice(&3u32.to_le_bytes());
    kv_bomb.extend_from_slice(&0u64.to_le_bytes());
    kv_bomb.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_gguf_bytes(&kv_bomb).is_err());

    // Massive string len = u64::MAX
    let mut str_bomb = Vec::new();
    str_bomb.extend_from_slice(b"GGUF");
    str_bomb.extend_from_slice(&3u32.to_le_bytes());
    str_bomb.extend_from_slice(&0u64.to_le_bytes());
    str_bomb.extend_from_slice(&1u64.to_le_bytes());
    str_bomb.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_gguf_bytes(&str_bomb).is_err());

    // Symlink rejection
    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real = tmp.path().join("real.gguf");
        let link = tmp.path().join("link.gguf");
        let valid = build_synthetic_gguf(3, "llama", "m", "m", 15, 4096, 1, 1, &[]);
        write_bytes(&real, &valid);
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(parse_gguf_header(&real).is_ok());
        assert!(parse_gguf_header(&link).is_err());
    }
}

proptest! {
    #[test]
    fn m3_gguf_parser_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        drop(parse_gguf_bytes(&data));
    }
}

#[test]
fn m3_cow_reflink_model_weight_dedupe_verifies_blake3_supports_dry_run_and_preserves_unique() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let w1 = tmp.path().join("ollama/model.gguf");
    let w2 = tmp.path().join("lmstudio/model.gguf");
    let unique = tmp.path().join("jan/unique.gguf");

    let shared_payload = vec![0x5Au8; 64 * 1024];
    let unique_payload = vec![0x7Bu8; 64 * 1024]; // Same size, DIFFERENT bytes!
    write_bytes(&w1, &shared_payload);
    write_bytes(&w2, &shared_payload);
    write_bytes(&unique, &unique_payload);

    let expected_b3 = blake3_bytes_hex(&shared_payload);
    assert_eq!(blake3_file_hex(&w1).expect("b3"), expected_b3);
    assert_ne!(blake3_file_hex(&unique).expect("b3 unique"), expected_b3);

    // Construct a cluster that includes both a true duplicate (w2) AND a spoofed same-size unique weight (`unique`).
    let cluster = AiModelDuplicateCluster {
        sha256_or_key: sha256_hex(&shared_payload),
        size_bytes: shared_payload.len() as u64,
        reclaimable_bytes: shared_payload.len() as u64,
        entries: vec![
            AiModelEntry {
                id: "1".into(),
                runtime: AiModelRuntime::Ollama,
                model_name: "m".into(),
                quant: None,
                size_bytes: shared_payload.len() as u64,
                last_used: None,
                path: w1.clone(),
                blob_paths: vec![w1.clone()],
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "2".into(),
                runtime: AiModelRuntime::LmStudio,
                model_name: "m".into(),
                quant: None,
                size_bytes: shared_payload.len() as u64,
                last_used: None,
                path: w2.clone(),
                blob_paths: vec![w2.clone()],
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "3".into(),
                runtime: AiModelRuntime::Jan,
                model_name: "unique".into(),
                quant: None,
                size_bytes: unique_payload.len() as u64,
                last_used: None,
                path: unique.clone(),
                blob_paths: vec![unique.clone()],
                sha256: None,
                is_orphan: false,
            },
        ],
    };

    let cancel = CancellationToken::new();

    // 1. Dry-run verifies BLAKE3 for identical copy and rejects mismatched unique copy without mutating disk.
    let dry = dedupe_ai_model_weights_reflink(std::slice::from_ref(&cluster), true, &cancel);
    assert!(dry.dry_run);
    assert_eq!(dry.dry_run_verified_files, 1);
    assert_eq!(dry.skipped_files, 1);
    assert_eq!(dry.reclaimed_bytes, shared_payload.len() as u64);
    assert!(dry.outcomes.iter().any(|o| {
        o.target_path == unique && o.status == AiModelReflinkStatus::SkippedDigestMismatch
    }));

    // 2. Live execution: preserves `unique` untouched, and either CoW-clones `w2` (Btrfs/XFS/APFS/ReFS)
    //    or safely skips `w2` (`SkippedCowUnsupported` on ext4/tmpfs) with zero data loss!
    let live = dedupe_ai_model_weights_reflink(&[cluster], false, &cancel);
    assert_eq!(fs::read(&w1).expect("read w1"), shared_payload);
    assert_eq!(fs::read(&w2).expect("read w2"), shared_payload);
    assert_eq!(fs::read(&unique).expect("read unique"), unique_payload);
    assert!(live.outcomes.iter().any(|o| {
        o.target_path == w2
            && matches!(
                o.status,
                AiModelReflinkStatus::CowCloned | AiModelReflinkStatus::SkippedCowUnsupported
            )
    }));
    assert!(live.outcomes.iter().any(|o| {
        o.target_path == unique && o.status == AiModelReflinkStatus::SkippedDigestMismatch
    }));
}

fn build_synthetic_safetensors_bytes(
    header_json: &serde_json::Value,
    payload_len: usize,
) -> Vec<u8> {
    let header_bytes = serde_json::to_vec(header_json).expect("serialize safetensors header");
    let mut out = Vec::with_capacity(8 + header_bytes.len() + payload_len);
    out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.resize(8 + header_bytes.len() + payload_len, 0u8);
    out
}

#[test]
fn m3_kv_cache_gqa_mha_mla_quant_parallel_and_wired_headroom_formulas() {
    use broomie_cleaners::{
        GgufMetadata, KvCacheQuant, ModelWeightFormat, VramCalculationOptions,
        classify_gguf_vram_fit, estimate_gguf_vram_footprint_with_options, parse_mlx_model_dir,
        parse_safetensors_bytes,
    };

    // 1. Llama 3 8B (GQA: 32 layers, 8 kv_heads, 128 head_dim) across 8K/32K/128K, FP16/Q8_0/Q4_0, parallel slots
    let llama3 = GgufMetadata {
        architecture: Some("llama".into()),
        block_count: Some(32),
        head_count: Some(32),
        head_count_kv: Some(8),
        key_length: Some(128),
        value_length: Some(128),
        tensor_bytes: 4_500_000_000,
        ..Default::default()
    };
    let fp16_8k = estimate_gguf_vram_footprint_with_options(
        &llama3,
        VramCalculationOptions {
            context_length: Some(8192),
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        },
    );
    // 2 * 32 * 8 * 128 * 8192 * 2 = 1_073_741_824 bytes (exact 1 GiB!)
    assert_eq!(fp16_8k.kv_cache_bytes, 1_073_741_824);

    let fp16_32k = estimate_gguf_vram_footprint_with_options(
        &llama3,
        VramCalculationOptions {
            context_length: Some(32_768),
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        },
    );
    assert_eq!(fp16_32k.kv_cache_bytes, 4 * 1_073_741_824);

    let fp16_128k_p4 = estimate_gguf_vram_footprint_with_options(
        &llama3,
        VramCalculationOptions {
            context_length: Some(131_072),
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 4,
        },
    );
    assert_eq!(fp16_128k_p4.per_slot_kv_cache_bytes, 16 * 1_073_741_824);
    assert_eq!(fp16_128k_p4.kv_cache_bytes, 64 * 1_073_741_824);

    let q8_8k = estimate_gguf_vram_footprint_with_options(
        &llama3,
        VramCalculationOptions {
            context_length: Some(8192),
            kv_cache_quant: KvCacheQuant::Q8_0,
            parallel_slots: 1,
        },
    );
    let q4_8k = estimate_gguf_vram_footprint_with_options(
        &llama3,
        VramCalculationOptions {
            context_length: Some(8192),
            kv_cache_quant: KvCacheQuant::Q4_0,
            parallel_slots: 1,
        },
    );
    assert!(q4_8k.kv_cache_bytes < q8_8k.kv_cache_bytes);
    assert!(q8_8k.kv_cache_bytes < fp16_8k.kv_cache_bytes);

    // 2. Qwen2.5 7B (GQA: 28 layers, 4 kv_heads, 128 head_dim) -> 2 * 28 * 4 * 128 * 8192 * 2 = 469_762_048
    let qwen = GgufMetadata {
        architecture: Some("qwen2".into()),
        block_count: Some(28),
        head_count: Some(28),
        head_count_kv: Some(4),
        key_length: Some(128),
        value_length: Some(128),
        tensor_bytes: 4_200_000_000,
        ..Default::default()
    };
    let qwen_8k = estimate_gguf_vram_footprint_with_options(
        &qwen,
        VramCalculationOptions {
            context_length: Some(8192),
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        },
    );
    assert_eq!(qwen_8k.kv_cache_bytes, 469_762_048);

    // 3. Mistral 7B (GQA: 32 layers, 8 kv_heads, 128 head_dim) vs MHA fallback (head_count_kv = None -> 32 heads)
    let mistral_mha = GgufMetadata {
        architecture: Some("mistral".into()),
        block_count: Some(32),
        head_count: Some(32),
        embedding_length: Some(4096),
        tensor_bytes: 4_100_000_000,
        ..Default::default()
    };
    let mha_8k = estimate_gguf_vram_footprint_with_options(
        &mistral_mha,
        VramCalculationOptions {
            context_length: Some(8192),
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        },
    );
    assert_eq!(mha_8k.kv_cache_bytes, 4 * fp16_8k.kv_cache_bytes);

    // 4. DeepSeek MLA (kv_lora_rank = 512, qk_rope_head_dim = 64, 60 layers)
    let deepseek = GgufMetadata {
        architecture: Some("deepseek2".into()),
        block_count: Some(60),
        kv_lora_rank: Some(512),
        qk_rope_head_dim: Some(64),
        tensor_bytes: 12_000_000_000,
        ..Default::default()
    };
    let ds_8k = estimate_gguf_vram_footprint_with_options(
        &deepseek,
        VramCalculationOptions {
            context_length: Some(8192),
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        },
    );
    // 60 * (512 + 64) * 8192 * 2 = 566_231_040
    assert_eq!(ds_8k.kv_cache_bytes, 566_231_040);

    // 5. Apple Silicon wired unified-memory headroom
    let gib = 1024 * 1024 * 1024u64;
    let apple_high_wired = HostMemoryBudget::from_telemetry(Some(16 * gib), Some(16 * gib), true)
        .with_wired_memory(Some(12 * gib))
        .with_options(VramCalculationOptions {
            context_length: Some(8192),
            kv_cache_quant: KvCacheQuant::Fp16,
            parallel_slots: 1,
        });
    assert_eq!(apple_high_wired.wired_headroom_bytes(), Some(4 * gib));
    assert_eq!(apple_high_wired.effective_vram_bytes(), Some(4 * gib));
    let (_, fit, _) = classify_gguf_vram_fit(&llama3, &apple_high_wired);
    assert_eq!(fit, VramFitStatus::PartialCpuOffload);

    // 6. Apple Silicon MLX directory (config.json + sharded *.safetensors headers)
    let tmp = tempfile::tempdir().expect("tempdir");
    let mlx_dir = tmp.path().join("mlx-qwen2.5-7b-4bit");
    let cfg = serde_json::json!({
        "model_type": "qwen2",
        "num_hidden_layers": 28,
        "hidden_size": 3584,
        "num_attention_heads": 28,
        "num_key_value_heads": 4,
        "max_position_embeddings": 32768,
        "quantization": { "bits": 4, "group_size": 64 }
    });
    write_bytes(
        &mlx_dir.join("config.json"),
        serde_json::to_vec(&cfg).unwrap().as_slice(),
    );
    let shard1 = build_synthetic_safetensors_bytes(
        &serde_json::json!({
            "__metadata__": { "format": "mlx" },
            "model.layers.0.self_attn.q_proj.weight": {
                "dtype": "U32",
                "shape": [3584, 448],
                "data_offsets": [0, 4096]
            }
        }),
        4096,
    );
    let shard2 = build_synthetic_safetensors_bytes(
        &serde_json::json!({
            "model.layers.1.self_attn.q_proj.weight": {
                "dtype": "U32",
                "shape": [3584, 448],
                "data_offsets": [0, 4096]
            }
        }),
        4096,
    );
    write_bytes(&mlx_dir.join("model-00001-of-00002.safetensors"), &shard1);
    write_bytes(&mlx_dir.join("model-00002-of-00002.safetensors"), &shard2);

    let mlx_meta = parse_mlx_model_dir(&mlx_dir).expect("parse mlx dir");
    assert_eq!(mlx_meta.model_format, ModelWeightFormat::MlxSafetensors);
    assert_eq!(mlx_meta.architecture.as_deref(), Some("qwen2"));
    assert_eq!(mlx_meta.quantization.as_deref(), Some("MLX-4bit-g64"));
    assert_eq!(mlx_meta.shard_count, Some(2));
    assert_eq!(mlx_meta.tensor_bytes, 8192);
    assert_eq!(mlx_meta.head_count_kv, Some(4));

    // Bounds rejection on malformed safetensors bytes
    assert!(parse_safetensors_bytes(b"\xff\xff\xff\xff\xff\xff\xff\xff{}").is_err());
}
