# Writing a Cleaner

`broomie-cleaners` uses a hybrid architecture combining declarative TOML rules for standard cache paths and Rust `CleanerModule` implementations for complex discovery or tool-delegated cleanup.

## Option 1: Declarative TOML Rule

Browser, application, and coding-agent cache rules live under `rules/browsers/*.toml`, `rules/apps/*.toml`, and `rules/agents/*.toml`, and user overrides live in `~/.config/broomie/rules/` (or OS-native config dir).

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

## Option 2: Rust `CleanerModule`

Implement `broomie_cleaners::CleanerModule`:

1. `fn meta(&self) -> CleanerMeta` — unique `id`, display `name`, `description`, `CleanerCategory`, and default `RiskLevel`.
2. `fn support_status(&self, profile: &PlatformProfile) -> SupportStatus` — inspect OS, package managers, dev toolchains, or privilege level.
3. `async fn scan(&self, ctx: &ScanContext<'_>, cancel: &CancellationToken) -> Result<Vec<CleanItem>, CleanerError>` — perform read-only discovery, emit `CleanerProgress`, set `allowed_root` for symlink containment, and attach `ElevationPlan` if elevated privileges are needed.

Never mutate the filesystem inside `scan()`. All deletions are executed through `SafetyGuard` in `broomie-core`.
