## Summary

<!-- Describe what this PR changes and why. Reference any related issue (e.g. Closes #123). -->

## Scope & Crate Boundaries

- [ ] Changes respect the 13-crate DAG (no cross-Layer-1 deps, no `broomie-core` back-edges)
- [ ] `broomie-mcp` remains strictly read-only with zero `broomie-helper` / `trash` / `broomie-i18n` / `ureq` dependency
- [ ] All deletions route through `SafetyGuard`; all recovery source opens remain `O_RDONLY`
- [ ] No new `unwrap()`/`expect()` in production paths or undocumented `unsafe` blocks

## Documentation & Localization

- [ ] Updated English (`docs/`) and Vietnamese (`docs/vi/`) documentation if user-facing behavior changed
- [ ] Updated `broomie-i18n` EN/VI keys if UI/CLI/TUI strings changed (0 missing keys, 0 `tr_pick` regressions)
- [ ] Updated `packaging/man/broomie.1` (`broomie manpage`) if CLI flags/subcommands changed

## Verification

- [ ] `cargo fmt --all -- --check` & `taplo fmt --check`
- [ ] `typos`
- [ ] `cargo deny check` & `bash scripts/audit/supply_chain_audit.sh`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo clippy -p broomie-gui --no-default-features --all-targets -- -D warnings`
- [ ] `cargo nextest run --workspace --locked` & `cargo nextest run -p broomie-gui --no-default-features --locked`
