#![allow(clippy::expect_used)]

#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
fn write_mock_secret_tool(bin_dir: &Path, expected_secret: &str) {
    use std::os::unix::fs::PermissionsExt;
    let script = bin_dir.join("secret-tool");
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"lookup\" ]; then\n\
           shift\n\
           [ \"$1\" = \"--\" ] && shift\n\
           if [ \"$1\" = \"service\" ] && [ \"$2\" = \"broomie.mcp.chal\" ] && [ \"$3\" = \"account\" ] && [ \"$4\" = \"CHAL_KEY\" ]; then\n\
             printf '%s' '{expected_secret}'\n\
             exit 0\n\
           fi\n\
         fi\n\
         exit 1\n"
    );
    std::fs::write(&script, body).expect("write mock secret-tool");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod mock secret-tool");
}

#[cfg(target_os = "linux")]
#[test]
fn real_compiled_secret_run_forwards_sigint_as_sigint_not_sigterm() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("clean-home");
    let mock_bin = tmp.path().join("mock-bin");
    std::fs::create_dir_all(&mock_bin).expect("mkdir mock-bin");
    write_mock_secret_tool(&mock_bin, "sk-ant-sigint-test-12345");

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_parts = vec![mock_bin];
    path_parts.extend(std::env::split_paths(&orig_path));
    let combined_path = std::env::join_paths(path_parts).expect("join PATH");

    let ready_file = tmp.path().join("ready");
    let signal_file = tmp.path().join("signal");
    let broomie_bin = env!("CARGO_BIN_EXE_broomie");
    let child_cmd = format!(
        "trap 'printf INT > \"{}\"; exit 130' INT; \
         trap 'printf TERM > \"{}\"; exit 143' TERM; \
         printf READY > \"{}\"; \
         while [ ! -f \"{}\" ]; do sleep 0.05; done",
        signal_file.display(),
        signal_file.display(),
        ready_file.display(),
        signal_file.display(),
    );

    let child = Command::new(broomie_bin)
        .env("PATH", &combined_path)
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.chal",
            "--key",
            "CHAL_KEY",
            "--",
            "/bin/sh",
            "-c",
            &child_cmd,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broomie secret-run");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !ready_file.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "child did not install signal trap in time"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let kill_status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("run kill -INT");
    assert!(kill_status.success(), "kill -INT must succeed");

    let output = child.wait_with_output().expect("wait secret-run child");
    assert_eq!(
        output.status.code(),
        Some(130),
        "expected child exit 130 from SIGINT handler; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let recorded = std::fs::read_to_string(&signal_file).expect("read recorded signal");
    assert_eq!(
        recorded, "INT",
        "secret-run must forward SIGINT as SIGINT, not SIGTERM"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn real_compiled_secret_run_zero_leak_no_xdg_writes_raw_stdio_and_exit_codes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("clean-home");
    let xdg_cfg = tmp.path().join("xdg-cfg");
    let xdg_data = tmp.path().join("xdg-data");
    let xdg_cache = tmp.path().join("xdg-cache");
    let xdg_state = tmp.path().join("xdg-state");
    let mock_bin = tmp.path().join("mock-bin");
    std::fs::create_dir_all(&mock_bin).expect("mkdir mock-bin");

    let secret = "sk-ant-challenger-secret-9988776655";
    write_mock_secret_tool(&mock_bin, secret);

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_parts = vec![mock_bin.clone()];
    path_parts.extend(std::env::split_paths(&orig_path));
    let combined_path = std::env::join_paths(path_parts).expect("join PATH");

    let broomie_bin = env!("CARGO_BIN_EXE_broomie");

    // 1. Run child script inspecting its own env, its own argv, AND parent broomie's /proc/$PPID/cmdline!
    let ppid_cmdline_file = tmp.path().join("broomie_cmdline.txt");
    let child_argv_file = tmp.path().join("child_argv.txt");
    let child_env_file = tmp.path().join("child_env.txt");
    let out = Command::new(broomie_bin)
        .env("PATH", &combined_path)
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.chal",
            "--key",
            "CHAL_KEY",
            "--env",
            "INJECTED_SECRET",
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "printf '%s\\n' \"$0\" \"$@\" > '{}' && tr '\\0' ' ' < /proc/$PPID/cmdline > '{}' && printf '%s' \"$INJECTED_SECRET\" > '{}' && printf 'OK_NO_SECRET'",
                child_argv_file.display(),
                ppid_cmdline_file.display(),
                child_env_file.display(),
            ),
            "child-arg0",
            "--flag",
            "val",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run real broomie secret-run");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"OK_NO_SECRET");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains(secret),
        "secret must never appear on broomie stderr"
    );

    let captured_secret = std::fs::read_to_string(&child_env_file).expect("read child env");
    assert_eq!(
        captured_secret, secret,
        "secret must be injected into child env"
    );
    let ppid_cmdline = std::fs::read_to_string(&ppid_cmdline_file).expect("read parent cmdline");
    assert!(
        !ppid_cmdline.contains(secret),
        "secret leaked into broomie argv/cmdline: {ppid_cmdline}"
    );
    let child_argv = std::fs::read_to_string(&child_argv_file).expect("read child argv");
    assert!(
        !child_argv.contains(secret),
        "secret leaked into child argv: {child_argv}"
    );

    // Zero XDG / BROOMIE_HOME directories or telemetry.db / log files created
    for dir in [&home, &xdg_cfg, &xdg_data, &xdg_cache, &xdg_state] {
        assert!(
            !dir.exists(),
            "secret-run must NOT create or write to {}",
            dir.display()
        );
    }

    // 2. Binary + newline-free JSON-RPC stdio pass-through via real `broomie secret-run`
    let payload: &[u8] = b"\x00\x01\xfe\xffContent-Length: 40\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}";
    let mut cat_child = Command::new(broomie_bin)
        .env("PATH", &combined_path)
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.chal",
            "--key",
            "CHAL_KEY",
            "--",
            "/bin/cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broomie secret-run cat");

    {
        let mut stdin = cat_child.stdin.take().expect("stdin");
        stdin
            .write_all(payload)
            .expect("write binary + newline-free JSON-RPC");
    }
    let mut stdout_bytes = Vec::new();
    {
        let mut stdout = cat_child.stdout.take().expect("stdout");
        stdout.read_to_end(&mut stdout_bytes).expect("read stdout");
    }
    let cat_status = cat_child.wait().expect("wait cat");
    assert!(cat_status.success());
    assert_eq!(
        stdout_bytes, payload,
        "binary + newline-free JSON-RPC stdio was corrupted"
    );

    // 3. Exit code propagation (child exits 42 -> broomie exits 42)
    let exit42 = Command::new(broomie_bin)
        .env("PATH", &combined_path)
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.chal",
            "--key",
            "CHAL_KEY",
            "--",
            "/bin/sh",
            "-c",
            "exit 42",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run exit 42");
    assert_eq!(exit42.status.code(), Some(42));
    assert!(exit42.stdout.is_empty());

    // 4. Signal exit propagation (child kills self with SIGTERM -> 128 + 15 = 143)
    let sig_exit = Command::new(broomie_bin)
        .env("PATH", &combined_path)
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.chal",
            "--key",
            "CHAL_KEY",
            "--",
            "/bin/sh",
            "-c",
            "kill -TERM $$",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run sigterm");
    assert_eq!(sig_exit.status.code(), Some(143));

    // Re-check none of the XDG / BROOMIE_HOME dirs were created across all invocations!
    for dir in [&home, &xdg_cfg, &xdg_data, &xdg_cache, &xdg_state] {
        assert!(
            !dir.exists(),
            "secret-run created {} after invocations",
            dir.display()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn real_compiled_secret_run_forwards_sigterm_to_child_no_orphan() {
    use std::io::{BufRead, BufReader};

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("clean-home");
    let mock_bin = tmp.path().join("mock-bin");
    std::fs::create_dir_all(&mock_bin).expect("mkdir mock-bin");
    write_mock_secret_tool(&mock_bin, "sigterm-forward-secret");

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_parts = vec![mock_bin.clone()];
    path_parts.extend(std::env::split_paths(&orig_path));
    let combined_path = std::env::join_paths(path_parts).expect("join PATH");

    let marker = tmp.path().join("child_sigterm_received");
    let child_script = format!(
        "trap 'touch \"{}\"; exit 0' TERM; printf 'READY\\n'; while :; do sleep 0.05; done",
        marker.display()
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_broomie"))
        .env("PATH", &combined_path)
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.chal",
            "--key",
            "CHAL_KEY",
            "--env",
            "FWD_SECRET",
            "--",
            "/bin/sh",
            "-c",
            &child_script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn secret-run");

    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let read_bytes = reader.read_line(&mut line).expect("read READY line");
    assert!(read_bytes > 0 && line.trim() == "READY", "got: {line:?}");

    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send SIGTERM to broomie secret-run");
    assert!(status.success(), "kill -TERM failed");

    let exit = child.wait().expect("wait secret-run exit");
    assert!(
        exit.success(),
        "secret-run did not forward SIGTERM cleanly to child (status={exit:?})"
    );
    assert!(
        marker.exists(),
        "wrapped child did not receive forwarded SIGTERM (orphan risk!)"
    );
}
