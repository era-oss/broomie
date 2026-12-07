#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Mutex;

use broomie_analyzer::{
    AnalyzerError, MAX_REMOTE_SSH_STDOUT_BYTES, RemoteSshTarget, SshCommandOutput,
    SshCommandRunner, scan_remote_disk_ssh_with_runner,
};
use tokio_util::sync::CancellationToken;

struct MockSshRunner {
    recorded_args: Mutex<Vec<Vec<String>>>,
    response: SshCommandOutput,
}

impl MockSshRunner {
    fn with_stdout(stdout: &str) -> Self {
        Self {
            recorded_args: Mutex::new(Vec::new()),
            response: SshCommandOutput {
                status_code: 0,
                stdout: stdout.as_bytes().to_vec(),
                stderr: String::new(),
                truncated: false,
            },
        }
    }

    fn with_output(output: SshCommandOutput) -> Self {
        Self {
            recorded_args: Mutex::new(Vec::new()),
            response: output,
        }
    }
}

impl SshCommandRunner for MockSshRunner {
    fn run_ssh(
        &self,
        args: &[String],
        _max_stdout_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<SshCommandOutput, AnalyzerError> {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        self.recorded_args.lock().expect("lock").push(args.to_vec());
        Ok(self.response.clone())
    }
}

#[test]
fn parses_both_ssh_uri_styles_and_ipv6_hosts() {
    let t1 = RemoteSshTarget::parse("ssh://nas.local:/mnt/pool").expect("host:/path");
    assert_eq!(t1.user, None);
    assert_eq!(t1.host, "nas.local");
    assert!(!t1.is_ipv6);
    assert_eq!(t1.port, None);
    assert_eq!(t1.remote_path, "/mnt/pool");

    let t2 =
        RemoteSshTarget::parse("ssh://admin@nas.local:/mnt/pool/media").expect("user@host:/path");
    assert_eq!(t2.user.as_deref(), Some("admin"));
    assert_eq!(t2.host, "nas.local");
    assert_eq!(t2.port, None);
    assert_eq!(t2.remote_path, "/mnt/pool/media");

    let t3 = RemoteSshTarget::parse("ssh://admin@nas.local:2222/var/backups/")
        .expect("user@host:port/path");
    assert_eq!(t3.user.as_deref(), Some("admin"));
    assert_eq!(t3.host, "nas.local");
    assert_eq!(t3.port, Some(2222));
    assert_eq!(t3.remote_path, "/var/backups");

    let t4 = RemoteSshTarget::parse("ssh://nas.local/srv").expect("host/path");
    assert_eq!(t4.port, None);
    assert_eq!(t4.remote_path, "/srv");

    let t5 = RemoteSshTarget::parse("ssh://[::1]/data").expect("ipv6 without port");
    assert_eq!(t5.host, "::1");
    assert!(t5.is_ipv6);
    assert_eq!(t5.port, None);
    assert_eq!(t5.remote_path, "/data");

    let t6 = RemoteSshTarget::parse("ssh://ops@[::1]:2200/var/log").expect("ipv6 with port");
    assert_eq!(t6.user.as_deref(), Some("ops"));
    assert_eq!(t6.host, "::1");
    assert!(t6.is_ipv6);
    assert_eq!(t6.port, Some(2200));
    assert_eq!(t6.remote_path, "/var/log");

    let t7 = RemoteSshTarget::parse("ssh://ops@[2001:db8::1]:/").expect("ipv6 colon empty port");
    assert_eq!(t7.user.as_deref(), Some("ops"));
    assert_eq!(t7.host, "2001:db8::1");
    assert!(t7.is_ipv6);
    assert_eq!(t7.port, None);
    assert_eq!(t7.remote_path, "/");

    // Non-traversal double-dot inside a filename is allowed.
    let t8 = RemoteSshTarget::parse("ssh://nas.local/var/archive..tar").expect("filename dots");
    assert_eq!(t8.remote_path, "/var/archive..tar");
}

#[test]
fn rejects_ssh_flag_injection_shell_metachars_traversal_and_port_zero() {
    let invalid = [
        "",
        "http://nas.local/var",
        "ssh://",
        "ssh://nas.local",
        "ssh://nas.local:",
        "ssh://-oProxyCommand=evil/tmp",
        "ssh://-oProxyCommand=evil@nas.local/tmp",
        "ssh://user@nas.local:0/tmp",
        "ssh://[::1]:0/tmp",
        "ssh://nas.local/tmp;rm",
        "ssh://nas.local/tmp|id",
        "ssh://nas.local/tmp$(id)",
        "ssh://nas.local/tmp`id`",
        "ssh://nas.local/tmp&id",
        "ssh://nas.local/tmp with spaces",
        "ssh://nas.local/tmp\nid",
        "ssh://nas.local/tmp\0id",
        "ssh://nas.local/var/../etc",
        "ssh://nas.local/..",
        "ssh://nas.local/var/..",
        "ssh://[::1/tmp",
        "ssh://@nas.local/tmp",
        "ssh://nas.local:99999/tmp",
    ];

    for uri in invalid {
        assert!(
            RemoteSshTarget::parse(uri).is_err(),
            "expected URI to be rejected: {uri:?}"
        );
    }
}

#[test]
fn ssh_runner_uses_hardened_non_shell_options_and_maps_find_output_to_disk_tree() {
    let target = RemoteSshTarget::parse("ssh://backup@homelab.lan:2222/srv/media").unwrap();
    let find_stdout = "\
d\t4096\t8\t1710000000\t/srv/media
d\t4096\t8\t1710000001\t/srv/media/movies
f\t2048000\t4000\t1710000002\t/srv/media/movies/alpha.mkv
f\t512000\t1000\t1710000003\t/srv/media/movies/beta.mkv
f\t1048576\t2048\t1710000004\t/srv/media/readme.iso
";
    let runner = MockSshRunner::with_stdout(find_stdout);
    let cancel = CancellationToken::new();

    let report =
        scan_remote_disk_ssh_with_runner(&target, &runner, &cancel).expect("remote scan ok");

    // Verify hardened SSH flags & strict host-key verification preservation.
    let recorded = runner.recorded_args.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    let args = &recorded[0];
    assert!(args.windows(2).any(|w| w == ["-o", "BatchMode=yes"]));
    assert!(args.windows(2).any(|w| w == ["-o", "ConnectTimeout=10"]));
    assert!(
        args.windows(2)
            .any(|w| w == ["-o", "ClearAllForwardings=yes"])
    );
    assert!(args.windows(2).any(|w| w == ["-p", "2222"]));
    assert!(args.iter().any(|a| a == "--"));
    assert!(args.iter().any(|a| a == "backup@homelab.lan"));
    assert!(!args.iter().any(|a| a.contains("StrictHostKeyChecking=no")));
    assert!(
        !args
            .iter()
            .any(|a| a.contains("UserKnownHostsFile=/dev/null"))
    );

    // Verify DiskTreeNode aggregation & sorting.
    assert_eq!(report.entry_count, 5);
    assert_eq!(report.tree.name, "media");
    assert_eq!(report.tree.path, PathBuf::from("/srv/media"));
    assert!(report.tree.is_dir);
    assert_eq!(report.tree.file_count, 3);
    assert_eq!(report.tree.dir_count, 1);
    // Total allocated bytes: (4000 + 1000 + 2048) * 512 = 7048 * 512 = 3_608_576
    assert_eq!(report.tree.size_bytes, 7048 * 512);
    assert_eq!(report.tree.apparent_bytes, 2_048_000 + 512_000 + 1_048_576);
    // Children sorted descending by size_bytes: movies (5000*512) before readme.iso (2048*512).
    assert_eq!(report.tree.children.len(), 2);
    assert_eq!(report.tree.children[0].name, "movies");
    assert_eq!(report.tree.children[1].name, "readme.iso");
    assert!(!report.extras.precompacted_allocated_flat.is_empty());
    assert!(!report.extras.precompacted_extensions.is_empty());
}

#[test]
fn parses_du_ak_without_double_counting_and_enforces_64mib_bound() {
    let target = RemoteSshTarget::parse("ssh://nas.local:/tank/backups").unwrap();
    let du_stdout = "\
1024\t/tank/backups/db/dump.sql
2048\t/tank/backups/db
512\t/tank/backups/notes.txt
2560\t/tank/backups
";
    let runner = MockSshRunner::with_stdout(du_stdout);
    let cancel = CancellationToken::new();

    let report = scan_remote_disk_ssh_with_runner(&target, &runner, &cancel).expect("du scan ok");
    assert_eq!(report.tree.size_bytes, 2560 * 1024);
    assert_eq!(report.tree.children.len(), 2);
    assert_eq!(report.tree.children[0].name, "db");
    assert_eq!(report.tree.children[0].size_bytes, 2048 * 1024);

    // Truncated / >64 MiB output must be rejected.
    let truncated_runner = MockSshRunner::with_output(SshCommandOutput {
        status_code: 0,
        stdout: b"10\t/tank/backups\n".to_vec(),
        stderr: String::new(),
        truncated: true,
    });
    let err = scan_remote_disk_ssh_with_runner(&target, &truncated_runner, &cancel)
        .expect_err("truncated output must fail");
    assert!(matches!(err, AnalyzerError::CommandFailed { .. }));

    let oversized_runner = MockSshRunner::with_output(SshCommandOutput {
        status_code: 0,
        stdout: vec![b'a'; MAX_REMOTE_SSH_STDOUT_BYTES + 1],
        stderr: String::new(),
        truncated: false,
    });
    let err2 = scan_remote_disk_ssh_with_runner(&target, &oversized_runner, &cancel)
        .expect_err("oversized stdout must fail");
    assert!(matches!(err2, AnalyzerError::CommandFailed { .. }));

    // Cancelled token aborts before running.
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let cancel_err = scan_remote_disk_ssh_with_runner(&target, &runner, &cancelled)
        .expect_err("cancelled scan must return Cancelled");
    assert!(matches!(cancel_err, AnalyzerError::Cancelled));
}
