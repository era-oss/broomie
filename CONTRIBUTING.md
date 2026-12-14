# Contributing to Broomie

Thank you for contributing to **Broomie** (`era-oss/broomie`)!

Broomie is a local-first, cross-platform Rust workspace (**13 crates**, Rust Edition 2024, `GPL-3.0-only`) providing system/developer cache cleaning, Space Lens 3.0 disk analysis, live resource and coding-agent monitoring, 4-stage `O_RDONLY` data recovery, and a strictly read-only 41-tool MCP server.

---

## Development Setup

1. Install the Rust toolchain (`clippy` and `rustfmt` components) and helper tools via [mise](https://mise.jdx.dev/) (or install manually):
   ```bash
   mise install
   mise run deps
   lefthook install
   ```
2. On Debian/Ubuntu Linux, install the native GUI dependencies required by `rune` and `arboard`:
   ```bash
   sudo apt-get update && sudo apt-get install -y --no-install-recommends \
     libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libxcb-render0-dev \
     libxcb-shape0-dev libxcb-xfixes0-dev libfontconfig1-dev pkg-config
   ```

---

## Architecture & Invariants

Before modifying core modules, read [docs/architecture.md](docs/architecture.md) and [docs/safety-model.md](docs/safety-model.md):

- **Strict Layering (DAG)**: Layer 0 (`broomie-platform`, `broomie-storage`) and Layer 1 crates (`broomie-cleaners`, `broomie-monitor`, `broomie-analyzer`, `broomie-recovery`) must never depend on each other or on `broomie-core`.
- **MCP Isolation**: `broomie-mcp` must remain strictly read-only, with **zero** dependency on `broomie-helper`, `trash`, `broomie-i18n`, or `ureq`, and **zero** disk writes.
- **`O_RDONLY` Recovery Guarantee**: Every `broomie-recovery` path must open source media read-only (`O_RDONLY`) and enforce the Different-Volume Destination Guard (`SameDrive` hard-blocked).
- **Safety-First Cleaning**: All deletions flow through `SafetyGuard`; never weaken protected-path exclusions, symlink checks, or `Winapp2.ini` safety linting.
- **Workspace Lints**: `unsafe_op_in_unsafe_fn = "deny"`, `unused_must_use = "deny"`, `await_holding_lock = "deny"`, `dbg_macro = "deny"`, `let_underscore_must_use = "deny"`, `undocumented_unsafe_blocks = "deny"`, plus `unwrap_used`/`expect_used` warnings.

---

## Writing Cleaners or Rules

See [docs/writing-a-cleaner.md](docs/writing-a-cleaner.md) for declarative TOML rules under `rules/`, `CleanerModule` Rust implementations, and the `< 2 MiB` embedded dataset budget.

---

## Pre-Submission Checklist

Run the local gates on the code in the working tree:

```bash
mise run verify        # or: bash scripts/audit/verify.sh
mise run verify:fast   # same gate without the headless GUI smoke and Windows cross-check
```

CI calls the same gate scripts and Cargo commands and additionally checks native runner behavior
on Linux, macOS and Windows. The local gate cannot substitute for that matrix.

What it runs, in order:

| Gate | Command |
| :--- | :--- |
| Rust/TOML format | `cargo fmt --all -- --check`, `cargo fmt --manifest-path fuzz/Cargo.toml -- --check`, `taplo format --check $(git ls-files '*.toml')` |
| Typos | `typos` |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings`, `-p broomie-gui --no-default-features --all-targets`, `--manifest-path fuzz/Cargo.toml --all-targets` |
| Build | `cargo build --workspace --locked`, `-p broomie-gui --no-default-features --locked` |
| Test | `cargo nextest run --workspace --locked --profile ci`, `-p broomie-gui --no-default-features --profile ci`, the `v100_` audit suites |
| Audit | `cargo deny check`, `cargo audit update-db` + `cargo audit --no-fetch`, `scripts/audit/supply_chain_audit.sh`, `cargo machete` |
| Packaging | manifests `--check`, `shellcheck`, AppStream, desktop entry, YAML parse, `rpmspec -P` |
| Release plan | `dist plan` (CLI+GUI apps, `aarch64-pc-windows-msvc` artifact) |
| GUI smoke | real `broomie-gui` under Xvfb: `--list-scenes`, `--tree`/`--snap`, 4 s `--standalone` |
| Lockfiles | `Cargo.lock` and `fuzz/Cargo.lock` match what `cargo --locked` expects |
| Workflows | `actionlint` with ShellCheck validates workflow syntax, expressions, runner labels, and embedded shell |
| Windows typecheck | `scripts/audit/windows_check.sh` runs Clippy for `x86_64-pc-windows-gnu` with MinGW or Docker; the CI job always uses MinGW |

Git hooks are installed by `mise run setup` (`lefthook install`) and run `mise run verify` on every
commit and push. When a required tool is missing, the gate prints `SKIP:` and `mise run verify`
reports an incomplete check with exit 77. The same exit code fails the CI step. Run `mise install` to get the
full set (`taplo`, `typos`, `shellcheck`, `cargo-deny`, `cargo-audit`, `cargo-machete`, `cargo-dist`,
`cargo-nextest`, `rpm`). The GUI smoke needs a display or `xvfb-run` plus a Vulkan driver; on a
headless Linux host install `vulkan-swrast` (software Vulkan) and `xorg-server-xvfb`.

### Commit & PR Conventions

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(cli): ...`, `fix(recovery): ...`, `docs(vi): ...`, `ci: ...`), as `git-cliff` derives release notes and recommends SemVer bumps from commit history.
- Keep pull requests focused, include regression tests for bug fixes, and update both English (`docs/`) and Vietnamese (`docs/vi/`) documentation when user-facing behavior changes.
- Every contribution is licensed under the project license ([GNU GPL v3.0](LICENSE)).

Commit through the hooks; do not pass `--no-verify`. When a hook skips a gate for a missing tool, install
the tool and re-run `mise run verify` before pushing.

## CI and Release Gates

Protect `main` with a ruleset that requires a pull request and the **CI Required** check from
GitHub Actions, and requires the branch to be up to date or use the merge queue. Apply it without
admin/bot bypasses. The check fails if any platform, packaging or other prerequisite job does not
succeed. CI also lints workflow expressions and checks both Cargo lockfiles before native builds.

Prepare the version in a PR: update `workspace.package.version`, refresh `Cargo.lock` with
`cargo update --workspace` and `fuzz/Cargo.lock` with `cargo metadata --manifest-path fuzz/Cargo.toml`,
then run `python3 scripts/release/update_packaging_manifests.py --bump <version>`. Regenerate
`packaging/man/broomie.1` with `cargo run --locked -p broomie-cli -- manpage` and `CHANGELOG.md`
with `git-cliff --tag v<version> -o CHANGELOG.md`. Run the full gate before merging.
Apply `release-approved` to that same-repository PR for Auto Release to tag the checked-in version
after CI succeeds on the exact `main` commit. If `main` advances while CI runs, wait for green CI
on its new tip and use the manual Auto Release dispatch (`dry_run=false`, `confirm_release=true`).
The default dispatch previews release notes without changing refs. Auto Release never writes `main`.
If publishing fails after tagging, re-run the failed jobs. A confirmed dispatch on the same tested
commit can also reuse an unpublished tag; Auto Release never moves tags.

Release manifests and checksums are attached to the release. To also open a backfill PR, set
`BROOMIE_OPEN_BACKFILL_PR=true` only where GitHub Actions is permitted to create pull requests.
If the bot-opened PR asks for workflow approval, select **Approve workflows to run** on the PR.
If that setting is disabled, use the release's manifest archive for a manual backfill PR.

## Release Signing Policy

`.github/workflows/release.yml` signs Windows (Authenticode), macOS (Developer ID + notarization),
and the checksum set (Minisign `sha256.sum.minisig`, GPG `*.asc`, and Cosign `*.cosign.bundle`).
Set `BROOMIE_RELEASE_MINISIGN_PUBKEY` alongside `MINISIGN_SECRET_KEY` so release binaries compile
with the matching Minisign public key for fail-closed self-update verification. A repository
variable controls what happens without credentials:

| `BROOMIE_SIGNING_POLICY` | Missing certificate secret |
| :--- | :--- |
| `required` | The release fails. Use this where the secrets exist. |
| unset / anything else | macOS gets an **ad-hoc** signed `.dmg` (it is never skipped), Windows and the checksum set publish unsigned (`sha256.sum.minisig` is omitted and in-app self-update refuses unsigned releases), and the log carries a `warning:` line naming the missing secret. |

Verification never degrades: once a signing step runs, a failed `signtool`/`codesign` call or a failed
post-signature check still aborts the job regardless of the policy. The policy only decides whether an
**absent** certificate is fatal, so a fork or an unconfigured mirror can still cut releases it cannot
sign. Ad-hoc is the floor for macOS: an unsigned Mach-O will not execute on Apple silicon, and a DMG
that was never packaged fails the `target/distrib/broomie-gui-<tag>-<target>.dmg` existence check in
the `Package & fail-closed sign macOS DMG bundle` step. Set the variable to `required` on any
repository that publishes signed binaries.
