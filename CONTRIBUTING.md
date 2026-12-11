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

One command runs every gate CI runs, on the code in the working tree:

```bash
mise run verify        # or: bash scripts/audit/verify.sh
mise run verify:fast   # same gate without the headless GUI smoke
```

`scripts/audit/verify.sh` is the single source of truth; CI workflow steps call the same scripts
(`scripts/audit/packaging_check.sh`, `gui_smoke.sh`, `dist_plan_check.sh`) and the same cargo
commands, so a green local run and a green CI run mean the same thing.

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
| Windows typecheck | `cargo check --target x86_64-pc-windows-gnu --workspace --all-targets`; the local gate runs it in docker and skips without a daemon, the CI job always runs it |

Git hooks are installed by `mise run setup` (`lefthook install`) and run `mise run verify` on every
commit and push, so a commit that lands is one CI accepts. A gate whose tool is absent on your host
prints a `SKIP:` line and exits 77; `mise run verify` counts that as a skip, reports it in its final
line, and CI still enforces it — the same 77 fails the CI step there. Run `mise install` to get the
full set (`taplo`, `typos`, `shellcheck`, `cargo-deny`, `cargo-audit`, `cargo-machete`, `cargo-dist`,
`cargo-nextest`, `rpm`). The GUI smoke needs a display or `xvfb-run` plus a Vulkan driver; on a
headless Linux host install `vulkan-swrast` (software Vulkan) and `xorg-server-xvfb`.

### Commit & PR Conventions

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(cli): ...`, `fix(recovery): ...`, `docs(vi): ...`, `ci: ...`), as `git-cliff` derives release notes and SemVer bumps from commit history.
- Keep pull requests focused, include regression tests for bug fixes, and update both English (`docs/`) and Vietnamese (`docs/vi/`) documentation when user-facing behavior changes.
- Every contribution is licensed under the project license ([GNU GPL v3.0](LICENSE)).

Commit through the hooks; do not pass `--no-verify`. When a hook skips a gate for a missing tool, install
the tool and re-run `mise run verify` before pushing.

## Release Signing Policy

`.github/workflows/release.yml` signs Windows (Authenticode), macOS (Developer ID + notarization),
and the checksum set (GPG + Cosign). A repository variable controls what happens without credentials:

| `BROOMIE_SIGNING_POLICY` | Missing certificate secret |
| :--- | :--- |
| `required` | The release fails. Use this where the secrets exist. |
| unset / anything else | macOS gets an **ad-hoc** signed `.dmg` (it is never skipped), Windows and the checksum set publish unsigned, and the log carries a `warning:` line naming the missing secret. |

Verification never degrades: once a signing step runs, a failed `signtool`/`codesign` call or a failed
post-signature check still aborts the job regardless of the policy. The policy only decides whether an
**absent** certificate is fatal, so a fork or an unconfigured mirror can still cut releases it cannot
sign. Ad-hoc is the floor for macOS: an unsigned Mach-O will not execute on Apple silicon, and a DMG
that was never packaged fails the `target/distrib/broomie-gui-<tag>-<target>.dmg` existence check in
the `Package & fail-closed sign macOS DMG bundle` step. Set the variable to `required` on any
repository that publishes signed binaries.
