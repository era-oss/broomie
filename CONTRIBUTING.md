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

Run all local verification gates before opening a pull request:

```bash
cargo fmt --all -- --check
taplo fmt --check *.toml .config/*.toml crates/*/*.toml rules/*/*.toml
typos
cargo deny check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p broomie-gui --no-default-features --all-targets -- -D warnings
cargo nextest run --workspace --locked
cargo nextest run -p broomie-gui --no-default-features --locked
python3 scripts/release/update_packaging_manifests.py --check
```

### Commit & PR Conventions

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(cli): ...`, `fix(recovery): ...`, `docs(vi): ...`, `ci: ...`), as `git-cliff` derives release notes and SemVer bumps from commit history.
- Keep pull requests focused, include regression tests for bug fixes, and update both English (`docs/`) and Vietnamese (`docs/vi/`) documentation when user-facing behavior changes.
- Every contribution is licensed under the project license ([GNU GPL v3.0](LICENSE)).
