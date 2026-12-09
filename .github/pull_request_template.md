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

- [ ] `mise run verify` passed locally (every CI gate: format, typos, clippy, build, tests, audit, packaging, dist plan, GUI smoke)
