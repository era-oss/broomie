#![allow(clippy::expect_used)]

#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::process::Command;
#[cfg(target_os = "linux")]
use std::process::Stdio;

fn broomie_bin() -> &'static str {
    env!("CARGO_BIN_EXE_broomie")
}

#[cfg(target_os = "linux")]
fn write_mock_secret_tool(bin_dir: &Path, expected_secret: &str) {
    use std::os::unix::fs::PermissionsExt;
    let script = bin_dir.join("secret-tool");
    let body = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"lookup\" ]; then\n\
           shift\n\
           [ \"$1\" = \"--\" ] && shift\n\
           if [ \"$1\" = \"service\" ] && [ \"$2\" = \"broomie.v100.audit\" ] && [ \"$3\" = \"account\" ] && [ \"$4\" = \"AUDIT_KEY\" ]; then\n\
             printf '%s' '{expected_secret}'\n\
             exit 0\n\
           fi\n\
           if [ \"$1\" = \"service\" ] && [ \"$2\" = \"broomie.v100.audit\" ] && [ \"$3\" = \"account\" ] && [ \"$4\" = \"NUL_KEY\" ]; then\n\
             printf 'prefix\\0suffix'\n\
             exit 0\n\
           fi\n\
         fi\n\
         exit 1\n"
    );
    std::fs::write(&script, body).expect("write mock secret-tool");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("chmod mock secret-tool");
}

#[test]
fn v100_cli_version_manpage_and_completions() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let xdg_cfg = tmp.path().join("xdg-cfg");
    let xdg_data = tmp.path().join("xdg-data");
    let xdg_cache = tmp.path().join("xdg-cache");
    let xdg_state = tmp.path().join("xdg-state");

    // 1. broomie --version == "broomie <CARGO_PKG_VERSION>"
    let expected_ver = format!("broomie {}", env!("CARGO_PKG_VERSION"));
    let ver_out = Command::new(broomie_bin())
        .arg("--version")
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .output()
        .expect("run broomie --version");
    assert!(ver_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        expected_ver
    );
    assert!(ver_out.stderr.is_empty());

    // 2. broomie manpage emits deterministic .TH BROOMIE 1 roff with all major subcommands & zero update notices
    let man_out_1 = Command::new(broomie_bin())
        .arg("manpage")
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .output()
        .expect("run broomie manpage");
    assert!(
        man_out_1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&man_out_1.stderr)
    );
    assert!(
        man_out_1.stderr.is_empty(),
        "manpage must have zero update-notice pollution on stderr: {}",
        String::from_utf8_lossy(&man_out_1.stderr)
    );

    let man_out_2 = Command::new(broomie_bin())
        .arg("manpage")
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .output()
        .expect("run broomie manpage twice");
    assert_eq!(
        man_out_1.stdout, man_out_2.stdout,
        "manpage must be deterministic"
    );

    let roff = String::from_utf8(man_out_1.stdout).expect("manpage must be valid UTF-8");
    let expected_th = format!(
        r#".TH BROOMIE 1 "" "broomie {}""#,
        env!("CARGO_PKG_VERSION")
    );
    assert!(roff.contains(&expected_th), "missing {expected_th} header");
    for section in [
        ".SH NAME",
        ".SH SYNOPSIS",
        ".SH DESCRIPTION",
        ".SH OPTIONS",
        ".SH COMMANDS",
        ".SH ENVIRONMENT",
        ".SH FILES",
        ".SH \"SEE ALSO\"",
        ".SH LICENSE",
    ] {
        assert!(roff.contains(section), "manpage missing section {section}");
    }

    for subcmd in [
        "care",
        "scan",
        "clean",
        "dev",
        "audit",
        "plan",
        "analyze",
        "dupes",
        "monitor",
        "network",
        "quarantine",
        "agents",
        "recover",
        "mcp",
        r"secret\-run",
        "helper",
        "daemon",
        "completions",
        "manpage",
        "update",
        "upgrade",
    ] {
        assert!(
            roff.contains(&format!(r"\fBbroomie {subcmd}\fR")),
            "manpage missing major subcommand '{subcmd}'"
        );
    }
    assert!(
        !roff.to_ascii_lowercase().contains("update available"),
        "manpage stdout must never contain update notices"
    );

    // 3. broomie completions {bash,zsh,fish,powershell} succeed with zero update-notice pollution
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let comp_out = Command::new(broomie_bin())
            .args(["completions", shell])
            .env("BROOMIE_HOME", &home)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("XDG_STATE_HOME", &xdg_state)
            .output()
            .expect("run broomie completions");
        assert!(
            comp_out.status.success(),
            "completions {shell} failed: {}",
            String::from_utf8_lossy(&comp_out.stderr)
        );
        assert!(
            !comp_out.stdout.is_empty(),
            "completions {shell} produced empty output"
        );
        assert!(
            comp_out.stderr.is_empty(),
            "completions {shell} polluted stderr: {}",
            String::from_utf8_lossy(&comp_out.stderr)
        );
    }

    for dir in [&home, &xdg_cfg, &xdg_data, &xdg_cache, &xdg_state] {
        assert!(
            !dir.exists(),
            "pre-runtime commands must not create {}",
            dir.display()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn v100_cli_secret_run_standalone_env_only_fail_closed_and_raw_stdio() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("clean-home");
    let xdg_cfg = tmp.path().join("xdg-cfg");
    let xdg_data = tmp.path().join("xdg-data");
    let xdg_cache = tmp.path().join("xdg-cache");
    let xdg_state = tmp.path().join("xdg-state");
    let mock_bin = tmp.path().join("mock-bin");
    std::fs::create_dir_all(&mock_bin).expect("mkdir mock-bin");

    let secret = "v100-top-secret-token-987654321";
    write_mock_secret_tool(&mock_bin, secret);

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_parts = vec![mock_bin.clone()];
    path_parts.extend(std::env::split_paths(&orig_path));
    let combined_path = std::env::join_paths(path_parts).expect("join PATH");

    // 1. Standalone execution: intentionally omit BROOMIE_NO_UPDATE_CHECK / BROOMIE_NO_DAEMON
    //    to prove `secret-run` executes pre-runtime without daemon, telemetry.db, broomie.log, or update notices.
    let ppid_cmdline_file = tmp.path().join("ppid_cmdline.txt");
    let child_argv_file = tmp.path().join("child_argv.txt");
    let child_env_file = tmp.path().join("child_env.txt");
    let ok_out = Command::new(broomie_bin())
        .env("PATH", &combined_path)
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BROOMIE_NO_DAEMON")
        .env_remove("BROOMIE_NO_UPDATE_CHECK")
        .args([
            "secret-run",
            "--service",
            "broomie.v100.audit",
            "--key",
            "AUDIT_KEY",
            "--env",
            "V100_INJECTED_SECRET",
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "printf '%s\\n' \"$0\" \"$@\" > '{}' && tr '\\0' ' ' < /proc/$PPID/cmdline > '{}' && printf '%s' \"$V100_INJECTED_SECRET\" > '{}' && printf 'CHILD_OK'",
                child_argv_file.display(),
                ppid_cmdline_file.display(),
                child_env_file.display(),
            ),
            "arg0-marker",
            "--child-flag",
            "child-val",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run broomie secret-run");

    assert!(
        ok_out.status.success(),
        "secret-run failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(ok_out.stdout, b"CHILD_OK");
    assert!(
        ok_out.stderr.is_empty(),
        "secret-run must emit zero update notices/logs to stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    assert_eq!(
        std::fs::read_to_string(&child_env_file).expect("read child env"),
        secret
    );
    let child_argv = std::fs::read_to_string(&child_argv_file).expect("read child argv");
    assert!(!child_argv.contains(secret), "secret leaked to child argv");
    assert!(child_argv.contains("arg0-marker"));
    assert!(child_argv.contains("--child-flag"));
    assert!(child_argv.contains("child-val"));

    let ppid_cmdline = std::fs::read_to_string(&ppid_cmdline_file).expect("read ppid cmdline");
    assert!(
        !ppid_cmdline.contains(secret),
        "secret leaked to broomie cmdline: {ppid_cmdline}"
    );

    // 2. Fail closed before spawning child on invalid --service, --key, --env, and \0 secrets.
    let sentinel_marker = tmp.path().join("child_should_never_run");
    let touch_cmd = format!("touch '{}'", sentinel_marker.display());

    let bad_cases: &[(&str, &str, &str)] = &[
        ("", "AUDIT_KEY", "V100_ENV"),
        ("bad service", "AUDIT_KEY", "V100_ENV"),
        ("bad;service", "AUDIT_KEY", "V100_ENV"),
        ("broomie.v100.audit", "", "V100_ENV"),
        ("broomie.v100.audit", "bad key", "V100_ENV"),
        ("broomie.v100.audit", "bad$key", "V100_ENV"),
        ("broomie.v100.audit", "AUDIT_KEY", "1BAD"),
        ("broomie.v100.audit", "AUDIT_KEY", "A;B"),
        ("broomie.v100.audit", "AUDIT_KEY", ""),
        ("broomie.v100.audit", "NUL_KEY", "V100_ENV"),
    ];

    for &(service, key, env_name) in bad_cases {
        let out = Command::new(broomie_bin())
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
                service,
                "--key",
                key,
                "--env",
                env_name,
                "--",
                "/bin/sh",
                "-c",
                &touch_cmd,
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run failing secret-run");
        assert!(
            !out.status.success(),
            "expected failure for service={service:?} key={key:?} env={env_name:?}"
        );
        assert!(
            out.stdout.is_empty(),
            "failed secret-run must never write to stdout"
        );
        assert!(
            !sentinel_marker.exists(),
            "child was spawned despite invalid service={service:?} key={key:?} env={env_name:?}"
        );
    }

    // 3. Exact raw JSON-RPC and binary stdio pass-through.
    let raw_payload: &[u8] = b"\x00\x01\x7f\x80\xfe\xffContent-Length: 45\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}";
    let mut cat_child = Command::new(broomie_bin())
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
            "broomie.v100.audit",
            "--key",
            "AUDIT_KEY",
            "--",
            "/bin/cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn secret-run cat");

    {
        let mut stdin = cat_child.stdin.take().expect("stdin");
        stdin.write_all(raw_payload).expect("write raw payload");
    }
    let mut got_stdout = Vec::new();
    {
        let mut stdout = cat_child.stdout.take().expect("stdout");
        stdout.read_to_end(&mut got_stdout).expect("read stdout");
    }
    let mut got_stderr = Vec::new();
    {
        let mut stderr = cat_child.stderr.take().expect("stderr");
        stderr.read_to_end(&mut got_stderr).expect("read stderr");
    }
    let status = cat_child.wait().expect("wait cat");
    assert!(status.success());
    assert_eq!(got_stdout, raw_payload);
    assert!(got_stderr.is_empty());

    // 4. Never created telemetry.db, broomie.log, or any XDG/BROOMIE_HOME directories.
    for dir in [&home, &xdg_cfg, &xdg_data, &xdg_cache, &xdg_state] {
        assert!(
            !dir.exists(),
            "secret-run must never create {}",
            dir.display()
        );
    }
}
