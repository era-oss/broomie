# Security Policy

## Supported Versions

Security fixes are backported to the current GA minor series and active release branch:

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Yes |
| `1.0.x` | Security & critical fixes only |
| `< 1.0.0` | No |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report vulnerabilities privately using GitHub Security Advisories:

- **Preferred**: Open a private advisory at `https://github.com/era-oss/broomie/security/advisories/new`
- **Fallback**: Email `maintainers@era-oss.dev` with subject `[SECURITY] <short summary>`

Please include:
1. Affected crate, binary (`broomie`, `broomie-gui`, `broomie-helper`), or OS target.
2. Reproduction steps, proof-of-concept input, or configuration.
3. Expected vs. actual security boundary behavior and potential impact.

We aim to acknowledge reports within **48 hours** and provide an initial triage assessment within **5 business days**.

---

## Security Architecture & Supply-Chain Guarantees

Broomie enforces defense-in-depth across local execution, privileged helpers, AI integrations, and CI/CD:

- **Fail-Closed `SafetyGuard`**: Symlink containment (`O_NOFOLLOW`), protected system/credential root blocks, active process & SQLite WAL checks, and Trash-by-default semantics.
- **`O_RDONLY` Data Recovery**: Source drives/images are never mounted or written to; exports enforce `SameDrive` rejection, `portable_name` Unicode Bidi stripping, and atomic `0o600` non-clobber writes.
- **Encrypted `.bqv` Quarantine & In-RAM Crypto Unlock**: ChaCha20-Poly1305 AEAD quarantine files and `ZeroizeOnDrop` unlock credentials that never cross daemon IPC (`#[serde(skip)]`).
- **Strictly Read-Only `broomie-mcp`**: Zero dependency on `broomie-helper`, `trash`, `broomie-i18n`, or `ureq`; zero disk writes.
- **Peer-Authenticated `broomie-helper`**: Optional minimal-privilege service verifying peer identity via `SO_PEERCRED`/`LOCAL_PEERCRED` on Unix and SDDL DACLs + token SIDs on Windows.
- **Supply Chain & Signed Releases**: All GitHub Actions are pinned to immutable 40-character commit SHAs, dependency licenses/advisories are gated by `cargo deny check` and `cargo audit` (`deny.toml`), releases include CycloneDX + SPDX SBOMs, SLSA build provenance attestations, and `cosign` + GPG signatures, and all runtime/installer artifact downloads enforce SHA-256 verification.
