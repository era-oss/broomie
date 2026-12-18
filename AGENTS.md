# AGENTS.md

Instructions for coding agents working in this repository. Human-facing setup lives in
`CONTRIBUTING.md`; this file is the contract an agent must satisfy before it commits.

## The one rule

**A commit is only valid if `mise run verify` passes on the exact tree being committed.**

`scripts/audit/verify.sh` is the single source of truth and is what CI runs, step for step:
format, lockfiles, typos, clippy, build, tests, audit, packaging, cargo-dist plan, the headless GUI
smoke, and macOS/Windows target type-checks.
Never commit or push with `--no-verify`. If a gate skipped because a tool is missing, run
`mise run doctor:ci` to inspect missing host tools and exact install commands, `mise install` for
mise-managed tools, and re-run; a `SKIP:` line is not a pass. A gate that cannot run exits 77, so
`mise run verify` reports the skip in its final line and never claims every gate ran.

## Before you say a change is done

```bash
cargo clippy --workspace --all-targets -- -D warnings  # fast lint check after test edits before `git commit`
mise run verify:fast   # everything except the GUI smoke, for a fast loop
mise run verify        # the full gate; required before the final commit
```

Then state, in your reply, which gate you ran and its result. "Tests pass" without the command is
not evidence.

## What each gate protects

| Gate | Command | Fails CI when |
| :--- | :--- | :--- |
| Format | `cargo fmt --all -- --check`, `cargo fmt --manifest-path fuzz/Cargo.toml -- --check`, `taplo format --check $(git ls-files '*.toml')` | any unformatted Rust or TOML file |
| CI hygiene | `bash scripts/audit/ci_hygiene_check.sh --self-test && bash scripts/audit/ci_hygiene_check.sh` | nextest visibility/output config regresses, tight `<= 1s` `.elapsed()` assertions appear in tests, `*_for_mode` helpers call host-OS path APIs, raw `Path::starts_with` appears in safety/vault paths, or un-pinned `RealCoreBackend`/`PreMutationGuard` tests hit live VSS/OS snapshots |
| Typos | `typos` | a misspelling outside `_typos.toml` allowlist |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings`, `-p broomie-gui --no-default-features --all-targets`, `--manifest-path fuzz/Cargo.toml --all-targets` | any clippy warning, including in tests and benches |
| Build | `cargo build --workspace --locked`, `-p broomie-gui --no-default-features --locked` | the workspace or the headless GUI config does not build |
| Test | `cargo nextest run --workspace --locked --profile ci`, `-p broomie-gui --no-default-features --profile ci`, `v100_` audit suites | any test fails; the `ci` profile is the one CI uses |
| Audit | `cargo deny check`, `cargo audit update-db` + `cargo audit --no-fetch`, `scripts/audit/supply_chain_audit.sh`, `cargo machete` | an advisory, license, source, unused-dependency, crate-count or `< 2 MiB` rules-budget violation |
| Packaging | `bash scripts/audit/packaging_check.sh` | version/checksum drift in packaging manifests, a bad script, AppStream/desktop/YAML error, missing cargo-dist include, or a bad `rpmspec -P` spec expansion |
| Release plan | `bash scripts/audit/dist_plan_check.sh` | `dist plan` drops `broomie-cli`/`broomie-gui` or the Windows ARM64 artifact |
| GUI smoke | `bash scripts/audit/gui_smoke.sh` | the real GUI binary cannot list scenes, export tree/snapshot, or run 4 s standalone |
| Lockfiles | `bash scripts/audit/lockfile_check.sh` | `Cargo.lock`/`fuzz/Cargo.lock` is stale, so every later `--locked` command fails |
| macOS typecheck | `bash scripts/audit/macos_check.sh` (CI job `macOS Target Typecheck`) | a `#[cfg(target_os = "macos")]` / `#[cfg(unix)]` arm or `default-features = false` build fails to compile or trips `-D warnings` |
| Windows typecheck | `bash scripts/audit/windows_check.sh` (CI job `Windows Target Typecheck`) | a `#[cfg(windows)]` arm fails to compile or trips `-D warnings` |

## Cross-platform rules

- Keep `#[cfg(target_os = ...)]` / `#[cfg(windows)]` / `#[cfg(unix)]` blocks minimal (FFI, OS
  syscalls, and platform-specific probes only); keep all parsing, normalization, and validation
  logic in unconditional cross-platform functions tested on every OS.
- Never interpolate `Path::display()` directly into raw JSON/TOML/YAML test strings (Windows
  backslashes break string escaping); always use `serde_json::json!` or `serde_json::to_string`,
  and include Windows-style (`C:\...`) path cases in parser tests.
- Never hit live OS snapshot services in tests: tests using `RealCoreBackend` or
  `PreMutationGuard` MUST inject a mock `PreMutationCommandRunner` or
  `preferred_provider: Some(CowVault)` unless explicitly testing live OS snapshots (in which case
  they must live in a `max-threads = 1` nextest group and accept `CowVault` fallback).
- Never use raw `Path::starts_with` on user, vault, or temp paths (use `path_starts_with` for
  verbatim `\\?\` and Windows case-insensitive matching), and never assert `.contains(&path)` or
  `.contains(&id)` on raw JSON/TOML strings — always deserialize first.
- Keep `*_for_mode` helpers purely lexical/byte-level and OS-mode-independent: never call
  `Path::is_absolute()`, `Path::starts_with()`, or other host-dependent `std::path` APIs inside
  `*_for_mode`; test both POSIX and Windows inputs plus cross-OS rejection.
- Never use bare `sleep(...)` for readiness or task-execution ordering in tests: synchronize via
  `oneshot`/`Notify` readiness channels or bounded polling loops (`timeout(2-5s, ...)`), and do not
  add tight `<= 1s` wall-clock `.elapsed()` assertions outside isolated perf benchmarks (which must
  carry `// ci-hygiene:allow-timing-budget` if asserting `<= 1s`).
- Run `cargo clippy --workspace --all-targets -- -D warnings` after test edits before `git commit`
  to catch lints (such as `clippy::let-underscore-must-use`) early instead of waiting on a full
  `lefthook` run.
- Test error-truncation logic against `>= 100`-char `/private/var/folders/...`-length paths on
  Linux so macOS long-path truncation bugs fail locally.
- Run `bash scripts/audit/windows_check.sh` and `bash scripts/audit/macos_check.sh` immediately
  whenever touching any `#[cfg(...)]` block instead of deferring cross-checks to the final commit.

## GUI layout & visual audit rules

- In narrow panes (`960×620`) and across wider OS font metrics (macOS SF Pro/SF Mono, Windows Segoe
  UI), dynamically joined or multi-metric `text(...)` nodes must either wrap inside bounded width
  (`.wrap().w_full().min_w(0.0)`) or explicitly truncate (`.truncate().shrink().min_w(0.0)`), and
  pill/button bars must wrap cleanly (`.flex_wrap().shrink().min_w(0.0)`). Verify layout changes in
  `visual_layout_audit` at `ui_font_scale = 1.15` (`EN` and `VI`).
- Shard combinatorial GUI layout/matrix tests into focused, parallel-safe test functions so each
  individual test finishes well under `30s` (never stack dozens of scenes into one monolithic test
  that risks hitting the `ci` nextest per-test timeout).

## Editing these gates

Change the gate in `scripts/audit/*.sh` (local and CI run that file) or in `mise.toml` tasks, never
in two places. Keep `scripts/audit/verify.sh` and the corresponding `ci.yml` step in sync when you
add a gate. A child gate exits 77 when it could not run (missing host tool, Vulkan adapter or
display); `verify.sh` counts 77 as a skip, while CI installs every tool and therefore fails the
step. Never exit 0 after a `SKIP:` line.

## Commit and PR conventions

- Conventional Commits; `git-cliff` derives release notes and SemVer bumps from them.
- Update both `docs/` and `docs/vi/` when user-facing behavior changes.
- Regenerate `packaging/man/broomie.1` (`broomie manpage` > that file) when CLI flags change;
  `v100_packaging_and_docs_audit` compares it byte for byte.
- Never weaken `SafetyGuard`, the `O_RDONLY` recovery guarantee, MCP read-only isolation, or the
  crate DAG to make a gate pass.
