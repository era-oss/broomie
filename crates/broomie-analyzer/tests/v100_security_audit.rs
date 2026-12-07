//! Milestone 6 (`v1.0.0 GA`) — `broomie-analyzer` Security & Safety Audit Probes.
//!
//! Verifies:
//! 1. `RemoteSshTarget::parse` rejects option/flag injection (`-oProxyCommand=...`, `-J...`),
//!    whitespace, shell metacharacters (`;|&$()`, backticks, newlines, NUL), `..` path traversal,
//!    and port `0`.
//! 2. `build_ssh_args` & `build_readonly_listing_args` NEVER emit `StrictHostKeyChecking=no`
//!    (or `UserKnownHostsFile=/dev/null`) and always pass `-o BatchMode=yes` and
//!    `-o ClearAllForwardings=yes` before `--`.

use broomie_analyzer::RemoteSshTarget;

#[test]
fn v100_remote_ssh_target_rejects_injection_traversal_and_port_zero() {
    let hostile = [
        "",
        "http://user@host/tmp",
        "ssh://",
        "ssh://-oProxyCommand=id/tmp",
        "ssh://-Jevil@jump/tmp",
        "ssh://user@-oProxyCommand=id/tmp",
        "ssh://-oProxyCommand=id@host/tmp",
        "ssh://user@host -oProxyCommand=id/tmp",
        "ssh://user@host/tmp path",
        "ssh://user@host;id/tmp",
        "ssh://user@host/tmp;id",
        "ssh://user@host/tmp|cat",
        "ssh://user@host/tmp&id",
        "ssh://user@host/tmp$(whoami)",
        "ssh://user@host/$(id)/tmp",
        "ssh://user@host/tmp`id`",
        "ssh://user@`id`/tmp",
        "ssh://user@host/tmp\nid",
        "ssh://user@host\nid/tmp",
        "ssh://user@host/tmp\r\nid",
        "ssh://user@host/tmp\0evil",
        "ssh://user@host/var/../etc",
        "ssh://user@host:/../etc",
        "ssh://user@host/..",
        "ssh://user@host/tmp/..",
        "ssh://user@host:0/tmp",
        "ssh://[::1]:0/tmp",
        "ssh://user@[::1]:0/tmp",
        "ssh://user@host::22/tmp",
        "ssh://user@host:22:/tmp",
        "ssh://user@host:",
        "ssh://[::1]",
        "ssh://[::1]:",
        "ssh://user@host:relative",
    ];

    for uri in hostile {
        assert!(
            RemoteSshTarget::parse(uri).is_err(),
            "RemoteSshTarget::parse must reject hostile URI: {uri:?}"
        );
    }
}

#[test]
fn v100_remote_ssh_args_harden_host_key_checking_and_batch_mode() {
    let valid_uris = [
        "ssh://ops@homelab.local/srv/data",
        "ssh://ops@192.168.1.50:/var/log",
        "ssh://ops@[::1]:2222/var/lib",
        "ssh://[::1]/tmp",
    ];

    for uri in valid_uris {
        let target = RemoteSshTarget::parse(uri)
            .unwrap_or_else(|err| panic!("expected valid URI {uri:?}: {err}"));

        for args in [
            target.build_readonly_listing_args(),
            target.build_ssh_args(&["ls", "/tmp"]),
        ] {
            assert!(
                args.windows(2).any(|w| w == ["-o", "BatchMode=yes"]),
                "missing -o BatchMode=yes in {args:?}"
            );
            assert!(
                args.windows(2)
                    .any(|w| w == ["-o", "ClearAllForwardings=yes"]),
                "missing -o ClearAllForwardings=yes in {args:?}"
            );
            assert!(
                args.iter().any(|a| a == "--"),
                "missing '--' option terminator in {args:?}"
            );
            assert!(
                !args
                    .iter()
                    .any(|a| a.to_ascii_lowercase().contains("stricthostkeychecking=no")),
                "StrictHostKeyChecking=no must NEVER be emitted: {args:?}"
            );
            assert!(
                !args.iter().any(|a| a
                    .to_ascii_lowercase()
                    .contains("userknownhostsfile=/dev/null")),
                "UserKnownHostsFile=/dev/null must NEVER be emitted: {args:?}"
            );
        }
    }
}
