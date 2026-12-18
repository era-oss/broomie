# Writing a Cleaner

`broomie-cleaners` uses a hybrid architecture combining declarative TOML rules (`rules/`) and community packs (`CleanerML`, `Winapp2.ini`) for standard cache paths with Rust `CleanerModule` implementations for complex discovery or tool-delegated cleanup.

## Option 1: Declarative TOML Rule

Browser, application, and coding-agent cache rules live under `rules/browsers/*.toml`, `rules/apps/*.toml`, and `rules/agents/*.toml`, and user overrides live in `~/.config/broomie/rules/` (or OS-native `StandardPaths::config_dir/rules/`).

```toml
id = "browser.firefox"
name = "Firefox Caches"
description = "Firefox cache2, startupCache, and shader caches"
category = "Browser"
risk = "Safe"
os = ["linux", "macos", "windows"]
process_names = ["firefox", "firefox-esr", "firefox.exe"]

[[targets]]
label = "Firefox Cache2"
paths = [
  "$XDG_CACHE_HOME/mozilla/firefox/*/cache2",
  "~/Library/Caches/Firefox/Profiles/*/cache2",
  "%LOCALAPPDATA%/Mozilla/Firefox/Profiles/*/cache2",
]
risk = "Safe"
```

### Path Template Variables

`StandardPaths::expand_template` expands (and rejects unresolved `$VAR` / `%VAR%` tokens):
- `~` / `$HOME` / `${HOME}`
- `$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `$XDG_CACHE_HOME`, `$XDG_STATE_HOME` (and braced `${...}` forms)
- `$TMPDIR` / `${TMPDIR}`
- `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%TMP%`, `%USERPROFILE%`

### Non-Cleaner Metadata TOMLs & `< 2 MiB` Dataset Budget

Non-cleaner curated metadata files and datasets are explicitly exempted from cleaner rule parsing via `rule_engine::is_non_cleaner_metadata_toml`. Specifically, the engine skips:
- **Entire `rules/data/` directory**: `app_blueprints.toml`, `explainer.toml`, `pup_signatures.toml`, `carving_rules.toml`, `services_ports.tsv`, and any other files placed under `rules/data/`.
- **Non-cleaner metadata files under `rules/agents/`**: `rules/agents/signatures.toml`, `rules/agents/pricing.toml`, and `rules/agents/mcp_poisoning.toml`.
- **Reserved metadata filenames** anywhere in `rules/` or user rules directories: `signatures.toml`, `pricing.toml`, `mcp_poisoning.toml`, `app_blueprints.toml`, `explainer.toml`, `pup_signatures.toml`, `triggers.toml`, and `carving_rules.toml`.

All embedded rules and datasets under `rules/` must remain strictly under `2 MiB` total with zero startup network calls.

## Option 2: Rust `CleanerModule`

Implement `broomie_cleaners::CleanerModule`:

1. `fn meta(&self) -> CleanerMeta` — unique `id`, display `name`, `description`, `CleanerCategory`, and default `RiskLevel`.
2. `fn support_status(&self, profile: &PlatformProfile) -> SupportStatus` — inspect OS, package managers, dev toolchains, or privilege level (`Supported`, `Unavailable { reason }`, or `NeedsElevation(ElevationPlan)`).
3. `async fn scan(&self, ctx: &ScanContext<'_>, cancel: &CancellationToken) -> Result<Vec<CleanItem>, CleanerError>` — perform read-only discovery, emit `CleanerProgress`, set `allowed_root` for symlink containment, honor `StandardPaths`-resolved plain-text `whitelist` exclusions (`paths.config_dir.join("whitelist")`), and attach `ElevationPlan` if elevated privileges are needed.

Never mutate the filesystem inside `scan()`. All deletions are executed through `SafetyGuard` in `broomie-core`.

## Option 3: Community Packs (`CleanerML` & `Winapp2.ini`)

- **CleanerML XML (`broomie rules import-cleanerml <XML_FILE>`)**: Statically parsed and validated by `lint_rule_definition` without executing shell actions or writing files.
- **`Winapp2.ini` (`broomie rules import-winapp2 <INI_FILE> [--sha256 <HEX>] [--trim-installed]`)**: Transpiled with optional FIPS 180-4 SHA-256 verification, optional host auto-trimming, and strict safety linting (`winapp2.rs`):
  - **Never** converts `RegKey#` entries into registry cleaners.
  - Rejects broad or unanchored user-folder globs (`C:\Users\*`, `%UserProfile%\*.*`, `$HOME/*`, `~/*`, `%UserProfile%\Documents\*`, `%UserProfile%\Desktop\*`), UNC network paths (`\\server\share\*`), and `CurDir` targets.
  - Requires application/cache subfolder specificity before emitting rules into `paths.data_dir`.
  - Supports `winapp2ool`-style installed-app auto-trimming (`Winapp2ImportOptions { trim_installed: true }`) to retain only sections whose `DetectFile#` or `FileKey#` paths exist on the host while preserving the zero-`RegKey#` invariant.
- **Homebrew Cask `zap` Blueprint Pack (`homebrew_zap.rs` / `DatasetPackKind::HomebrewCaskZap`)**: Compiles Homebrew Cask JSON `zap` `trash:` / `rmdir:` stanzas through `SafetyGuard` (rejecting `$HOME`, `~`, broad globs, and personal/credential paths) into an opt-in downloadable `[[app]]` pack under `paths.data_dir`.

## Related Guides

- **English**: [Architecture](architecture.md) · [Safety Model](safety-model.md) · [CLI Reference](cli-reference.md) · [MCP & Helper Guide](mcp-and-helper-guide.md)
- **Tiếng Việt**: [Tổng quan](vi/README.md) · [Hướng dẫn viết Cleaner](vi/writing-a-cleaner.md) · [Kiến trúc](vi/architecture.md) · [Mô hình an toàn](vi/safety-model.md)
