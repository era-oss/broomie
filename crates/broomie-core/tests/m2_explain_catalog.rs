use std::sync::Arc;

use broomie_analyzer::{AppBlueprintCatalog, PupFindingCategory, scan_local_pup_threats};
use broomie_core::{
    BroomieConfig, CoreBackend, CoreCommand, CoreEvent, DatasetPackKind, ExplainerKind,
    ExplainerProvenance, RealCoreBackend, curated_dataset_catalog, embedded_explainer_stats,
    explain_entity, update_sig::compiled_release_minisign_pubkey_str,
    verify_signed_dataset_payload,
};
use broomie_platform::StandardPaths;
use broomie_platform::crypto_sign::{Ed25519Keypair, MINISIGN_KEY_ID_LEN, MinisignPublicKey};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn run_cmd(
    backend: &Arc<dyn CoreBackend>,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, String> {
    let (tx, mut rx) = mpsc::channel(64);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    Ok(out)
}

#[test]
fn explainer_dictionary_has_500_plus_structured_entries() {
    let stats = embedded_explainer_stats().expect("valid explainer.toml");
    assert!(stats.total() >= 500, "got {}", stats.total());
    assert_eq!(stats.with_provenance, stats.total());

    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let cfg = BroomieConfig::default();

    let rust_exp = explain_entity(
        ExplainerKind::Cleaner,
        "dev.rust",
        None,
        false,
        &cfg,
        &paths,
    );
    assert_eq!(rust_exp.source, "embedded");
    assert!(!rust_exp.used_network);
    assert!(rust_exp.trust.has_details());
    assert_eq!(
        rust_exp.trust.provenance,
        Some(ExplainerProvenance::BroomieRule)
    );
}

#[tokio::test]
async fn install_pup_signatures_and_homebrew_zap_packs_wire_into_scanners_and_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_with_paths(paths.clone()).unwrap());

    // 1. Install PUP signatures pack via InstallDatasetPack and verify SHA-256 IOC match.
    let ioc_bytes = b"synthetic-pup-pack-ioc-payload-m2";
    let ioc_sha = broomie_platform::sha256_hex(ioc_bytes);
    let pup_pack_toml = format!(
        r#"[[signature]]
id = "pup-m2-test-ioc"
name = "M2 Test SHA-256 IOC"
category = "dropper"
severity = "critical"
reason = "Synthetic test SHA-256 IOC."
recommended_action = "Quarantine sample."
sha256 = ["{ioc_sha}"]
"#
    );
    let pup_src = tmp.path().join("pup_pack.toml");
    std::fs::write(&pup_src, &pup_pack_toml).unwrap();
    let pup_pack_sha = broomie_platform::sha256_hex(pup_pack_toml.as_bytes());

    let evs = run_cmd(
        &backend,
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::PupSignatures,
            local_path: Some(pup_src),
            url: None,
            expected_sha256: Some(pup_pack_sha),
        },
    )
    .await
    .expect("install valid PUP pack");
    assert!(evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::DatasetStatusReady(list)
            if list.iter().any(|d| d.kind == DatasetPackKind::PupSignatures && d.installed)
    )));

    let downloads = paths.home.join("Downloads");
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::write(downloads.join("harmless_name.bin"), ioc_bytes).unwrap();
    let scan = scan_local_pup_threats(&paths, &[], &CancellationToken::new()).unwrap();
    assert!(scan.findings.iter().any(|f| {
        f.rule_id == "pup-m2-test-ioc" && f.category == PupFindingCategory::SignatureHash
    }));

    // Broad wildcard PUP pack must be rejected fail-closed.
    let bad_pup_src = tmp.path().join("bad_pup_pack.toml");
    std::fs::write(
        &bad_pup_src,
        r#"[[signature]]
id = "bad-broad"
name = "Bad"
category = "pup"
severity = "low"
reason = "Broad"
recommended_action = "None"
filename_patterns = ["*"]
"#,
    )
    .unwrap();
    assert!(
        run_cmd(
            &backend,
            CoreCommand::InstallDatasetPack {
                kind: DatasetPackKind::PupSignatures,
                local_path: Some(bad_pup_src),
                url: None,
                expected_sha256: None,
            },
        )
        .await
        .is_err()
    );

    // 2. Install Homebrew Cask zap JSON pack -> compiled & filtered via SafetyGuard -> merged in AppBlueprintCatalog.
    let cask_json = serde_json::json!([{
        "token": "m2-zap-demo",
        "name": ["M2 Zap Demo"],
        "zap": {
            "trash": [
                "~/Library/Application Support/com.m2.zapdemo",
                "$HOME",
                "~/Library/*"
            ]
        }
    }])
    .to_string();
    let cask_src = tmp.path().join("cask.json");
    std::fs::write(&cask_src, &cask_json).unwrap();

    let zap_evs = run_cmd(
        &backend,
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::HomebrewCaskZap,
            local_path: Some(cask_src),
            url: None,
            expected_sha256: None,
        },
    )
    .await
    .expect("install Homebrew Cask zap pack");
    assert!(zap_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::DatasetStatusReady(list)
            if list.iter().any(|d| d.kind == DatasetPackKind::HomebrewCaskZap && d.installed)
    )));

    let catalog = AppBlueprintCatalog::for_paths(&paths).unwrap();
    let bp = catalog
        .entries()
        .iter()
        .find(|e| e.id == "brew-cask-m2-zap-demo")
        .expect("compiled Homebrew zap blueprint must merge into AppBlueprintCatalog");
    assert_eq!(
        bp.paths_macos,
        vec!["~/Library/Application Support/com.m2.zapdemo"]
    );
}

#[test]
fn curated_catalog_and_fail_closed_signature_verification_work_offline() {
    let catalog = curated_dataset_catalog();
    assert_eq!(catalog.len(), 6);
    assert!(!compiled_release_minisign_pubkey_str().is_empty());

    let kp = Ed25519Keypair::generate().unwrap();
    let key_id: [u8; MINISIGN_KEY_ID_LEN] = [0x11; MINISIGN_KEY_ID_LEN];
    let pk = MinisignPublicKey::from_parts(key_id, kp.public_key()).to_minisign_string();
    let payload = b"curated-signed-pack-payload";
    let sha = broomie_platform::sha256_hex(payload);
    let sig = broomie_core::update_sig::sign_minisig_for_test(
        &kp,
        key_id,
        payload,
        "untrusted comment: test",
        "trusted comment: catalog-v1",
    );

    assert_eq!(
        verify_signed_dataset_payload(payload, Some(&sha), Some(&sig), Some(&pk), true).unwrap(),
        sha
    );
    // Tampered signature rejected fail-closed.
    assert!(
        verify_signed_dataset_payload(payload, Some(&sha), Some("tampered"), Some(&pk), true)
            .is_err()
    );
}
