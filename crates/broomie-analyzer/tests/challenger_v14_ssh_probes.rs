#![allow(clippy::unwrap_used, clippy::expect_used)]

use broomie_analyzer::RemoteSshTarget;

#[test]
fn challenger_v14_remote_ssh_target_injection_traversal_ipv6_and_colon_syntax() {
    // 1. Valid IPv6, colon-path syntax, and standard port syntax.
    let colon = RemoteSshTarget::parse("ssh://user@host:/path").expect("colon syntax");
    assert_eq!(colon.user.as_deref(), Some("user"));
    assert_eq!(colon.host, "host");
    assert_eq!(colon.port, None);
    assert_eq!(colon.remote_path, "/path");
    assert!(!colon.is_ipv6);

    let ipv6_plain = RemoteSshTarget::parse("ssh://[::1]/var/log").expect("ipv6 [::1]");
    assert_eq!(ipv6_plain.host, "::1");
    assert!(ipv6_plain.is_ipv6);
    assert_eq!(ipv6_plain.port, None);
    assert_eq!(ipv6_plain.remote_path, "/var/log");

    let ipv6_colon = RemoteSshTarget::parse("ssh://ops@[::1]:/srv/data").expect("ipv6 [::1]:/path");
    assert_eq!(ipv6_colon.user.as_deref(), Some("ops"));
    assert_eq!(ipv6_colon.host, "::1");
    assert!(ipv6_colon.is_ipv6);
    assert_eq!(ipv6_colon.port, None);
    assert_eq!(ipv6_colon.remote_path, "/srv/data");

    let ipv6_port =
        RemoteSshTarget::parse("ssh://ops@[::1]:2222/srv/data").expect("ipv6 [::1]:2222/path");
    assert_eq!(ipv6_port.port, Some(2222));

    // Confirm StrictHostKeyChecking=no and UserKnownHostsFile=/dev/null are NEVER emitted.
    for target in [&colon, &ipv6_plain, &ipv6_colon, &ipv6_port] {
        let args = target.build_readonly_listing_args();
        assert!(args.windows(2).any(|w| w == ["-o", "BatchMode=yes"]));
        assert!(args.windows(2).any(|w| w == ["-o", "ConnectTimeout=10"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["-o", "ClearAllForwardings=yes"])
        );
        assert!(args.iter().any(|a| a == "--"));
        assert!(
            !args
                .iter()
                .any(|a| a.to_ascii_lowercase().contains("stricthostkeychecking=no")),
            "StrictHostKeyChecking=no must NEVER be passed: {args:?}"
        );
        assert!(
            !args.iter().any(|a| a
                .to_ascii_lowercase()
                .contains("userknownhostsfile=/dev/null")),
            "UserKnownHostsFile=/dev/null must NEVER be passed: {args:?}"
        );
    }

    // 2. Adversarial injection, traversal, port 0, and malformed URIs.
    let hostile = [
        "ssh://-oProxyCommand=id/tmp",
        "ssh://user@-oProxyCommand=id/tmp",
        "ssh://-oProxyCommand=id@host/tmp",
        "ssh://user@host;id/tmp",
        "ssh://user@host/tmp;id",
        "ssh://user@host/tmp$(whoami)",
        "ssh://user@host/$(whoami)/tmp",
        "ssh://user@host/tmp`id`",
        "ssh://user@`id`/tmp",
        "ssh://user@host/tmp\nid",
        "ssh://user@host\nid/tmp",
        "ssh://user@host/tmp\r\nid",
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
        "ssh://user@host/tmp\0evil",
    ];
    for uri in hostile {
        assert!(
            RemoteSshTarget::parse(uri).is_err(),
            "RemoteSshTarget::parse must reject hostile URI: {uri:?}"
        );
    }
}
