#![allow(clippy::unwrap_used, clippy::expect_used)]

use broomie_core::platform::StandardPaths;
use broomie_core::{
    BroomieError, CoreBackend, CoreCommand, RealCoreBackend, RemoteUpgradeHostSpec,
    validate_remote_hook,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[test]
fn challenger_v14_remote_upgrade_host_and_hook_injection_probes() {
    // 1. Valid IPv6 and standard host specs.
    let v6 = RemoteUpgradeHostSpec::parse("ops@[::1]:2222").expect("ipv6 with port");
    assert_eq!(v6.user.as_deref(), Some("ops"));
    assert_eq!(v6.host, "::1");
    assert!(v6.is_ipv6);
    assert_eq!(v6.port, Some(2222));

    let v6_bare = RemoteUpgradeHostSpec::parse("[::1]").expect("bare ipv6");
    assert!(v6_bare.is_ipv6);
    assert_eq!(v6_bare.host, "::1");

    for spec in [&v6, &v6_bare] {
        let args = spec.build_ssh_args(&["apt-get", "upgrade"]);
        assert!(args.windows(2).any(|w| w == ["-o", "BatchMode=yes"]));
        assert!(args.windows(2).any(|w| w == ["-o", "ConnectTimeout=10"]));
        assert!(
            !args
                .iter()
                .any(|a| a.to_ascii_lowercase().contains("stricthostkeychecking=no")),
            "StrictHostKeyChecking=no must NEVER be passed: {args:?}"
        );
    }

    // 2. Hostile host specs: option injection, shell metachars, newlines, traversal, port 0, colon path syntax.
    for bad in [
        "-oProxyCommand=id",
        "user@-oProxyCommand=id",
        "-oProxyCommand=id@host",
        "host;id",
        "host$(whoami)",
        "$(whoami)",
        "`id`",
        "host`id`",
        "host\nid",
        "host\r\nid",
        "..",
        "a..b",
        "../etc",
        "host:0",
        "[::1]:0",
        "ssh://user@host:/path",
        "user@host:/path",
        "ssh://user@host:",
    ] {
        assert!(
            RemoteUpgradeHostSpec::parse(bad).is_err(),
            "RemoteUpgradeHostSpec::parse must reject hostile spec: {bad:?}"
        );
    }

    // 3. Hostile hooks: option injection, shell metachars, newlines, shells, and `..` traversal.
    for bad_hook in [
        "-oProxyCommand=id",
        "echo;id",
        "echo $(whoami)",
        "echo `id`",
        "echo ok\nid",
        "sh -c id",
        "/bin/bash -c id",
        "/usr/bin/env bash",
        "cat ../etc/passwd",
        "cat /var/../etc/passwd",
        "systemctl --root=../etc status",
        "rsync --out-format=../pwn /a /b",
    ] {
        assert!(
            validate_remote_hook(bad_hook).is_err(),
            "validate_remote_hook must reject hostile hook: {bad_hook:?}"
        );
    }
}

#[tokio::test]
async fn challenger_v14_read_only_backend_rejects_benchmark_writes() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let bench_dir = tmp.path().join("bench");
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(&bench_dir).expect("mkdir bench");

    let paths = StandardPaths::for_home(home);
    let ro = RealCoreBackend::new_read_only_with_paths(paths).expect("ro backend");
    assert!(ro.is_read_only());

    // run_benchmark: false is read-only and allowed.
    let (tx_ok, _rx_ok) = mpsc::channel(16);
    ro.execute(
        CoreCommand::ProbeSmartStoryAndBenchmark {
            device_id: None,
            run_benchmark: false,
            benchmark_dir: None,
        },
        tx_ok,
        CancellationToken::new(),
    )
    .await
    .expect("read-only SMART story probe should succeed");

    // run_benchmark: true writes a 4 MiB scratch file onto benchmark_dir -> MUST be rejected in read-only mode!
    let (tx_mut, _rx_mut) = mpsc::channel(16);
    let res = ro
        .execute(
            CoreCommand::ProbeSmartStoryAndBenchmark {
                device_id: None,
                run_benchmark: true,
                benchmark_dir: Some(bench_dir.clone()),
            },
            tx_mut,
            CancellationToken::new(),
        )
        .await;
    assert!(
        matches!(res, Err(BroomieError::ReadOnly(_))),
        "ProbeSmartStoryAndBenchmark {{ run_benchmark: true }} must be rejected in read-only mode, got: {res:?}"
    );
    assert_eq!(std::fs::read_dir(&bench_dir).unwrap().count(), 0);
}
