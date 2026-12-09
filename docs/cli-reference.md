# Broomie CLI Reference (`v1.0.0 GA`)

Invoking `broomie` with no subcommand launches the interactive **10-tab + `Logs`/`Jobs` overlay** TUI. Providing a subcommand runs the scriptable CLI backed by the shared per-user daemon (or in-process with `--standalone` / `BROOMIE_NO_DAEMON=1`).

---

## Global Options & Conventions

```text
broomie [--standalone] [COMMAND]
```

> **Top-Level Global vs. Subcommand Flags:** `--standalone` is the **only** top-level global flag on `broomie` (accepted before or after a subcommand). The shared convention flags below (`--json`, `--dry-run`, `-y`/`--yes`, etc.) are declared per-subcommand (or subcommand-group global on `touchid`, `smart`, `network`, `quarantine`, `sleep`, `triggers`, `hygiene-deep`, and `agents flight`) and must appear **after** the subcommand (for example `broomie scan --json`, not `broomie --json scan`).

| Flag / Pattern | Scope & Behavior |
| :--- | :--- |
| `--standalone` | *(Top-level global)* Bypass the background daemon and run directly in-process for this invocation. |
| `--json` | *(Subcommand convention)* Emit machine-readable JSON (or NDJSON with `status --watch` / `sentinel run`). Suppresses CLI update notices on stderr. |
| `--dry-run` | *(Subcommand convention)* Simulate cleanup, recovery export, upgrade, helper install, or hygiene action without mutating disk or spawning destructive tools. |
| `-y`, `--yes` | *(Subcommand convention)* Skip interactive confirmation prompts (required for non-TTY destructive commands unless `--dry-run` is set). |
| `--elevate` | *(Subcommand convention)* Include admin-required items and prompt locally for elevation (`pkexec`/`sudo`/`osascript`/UAC). Note: `clean --elevate -y` without `--permanent`/`--shred` still fails closed on elevated items in Trash mode. |
| `--password-stdin` | *(Subcommand convention)* Read admin password from stdin (requires `-y` unless `--dry-run`). |
| `--emit-script <PATH>` | *(Subcommand convention)* Write an auditable `.sh` or `.ps1` script without executing deletions (`clean`, `dupes`). |
| `--detach` | *(Subcommand convention)* Offload long-running scans/imaging (`scan`, `analyze`, `dupes`, `recover scan`, `recover image`, `recover ddrescue`) to the background daemon and return a `job-N` ID immediately. |
| `-h`, `--help` | Print command help. |
| `-V`, `--version` | Print `broomie` version (`broomie 1.1.0`). |

### Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `BROOMIE_HOME` | Override the base directory used to resolve config, data, cache, and state paths (`StandardPaths`). |
| `BROOMIE_NO_DAEMON` | When truthy (`1`, `true`, `yes`), bypasses the background daemon and runs directly in-process. |
| `BROOMIE_DAEMON_SOCKET` | Override the Unix domain socket or Windows Named Pipe path for the background daemon. |
| `BROOMIE_HELPER_SOCKET` | Override the Unix domain socket or Windows Named Pipe endpoint for the opt-in `broomie-helper` service. |
| `BROOMIE_NO_UPDATE_CHECK` | Disable background GitHub release update checks and stderr update notices when truthy. |
| `RUST_LOG` | Control `tracing` log verbosity written to `broomie.log` or stderr. |

> **Pre-Runtime Commands:** `broomie completions`, `broomie manpage`, and `broomie secret-run` execute before daemon/telemetry/tracing initialization and never emit update notices or write `telemetry.db` (`secret-run` builds only a lightweight `current_thread` Tokio runtime for signal forwarding).

---

## Smart Care, Cleaning & Rules

### `broomie care`
Run 1-Click Smart Care scan (`Safe`, non-elevated, non-active items) or apply safe cleanups.
- `--apply`: Apply safe cleanups (Trash by default).
- `--check-context`: Evaluate context-aware scheduling guards (battery, quiet hours, active coding agents, low disk). Conflicts with `--apply`.
- `--dry-run`, `-y`/`--yes`, `--json`.

### `broomie analytics`
View trailing space-reclaimed analytics across cleaning sessions.
- `--days <N>` (default: `30`), `--json`.

### `broomie hygiene`
Manage scheduled auto-hygiene profiles (`daily-safe`, `weekly-dev`, `dev-cache-sweep`, `privacy-safe`).
- `broomie hygiene list [--json]`
- `broomie hygiene run [PROFILE] [--profile <NAME>] [--dry-run] [--json]` *(defaults to `daily-safe`)*
- `broomie hygiene install-timer [--profile <NAME>] [--interval-hours <H>] [--stale-days <D>] [--json]` *(defaults to `daily-safe`)*
- `broomie hygiene uninstall-timer [--profile <NAME>] [--json]` *(defaults to `daily-safe`)*
- `broomie hygiene status [--profile <NAME>] [--json]` *(defaults to `dev-cache-sweep`)*

### `broomie rules`
Import CleanerML XML definitions, community TOML packs, or `Winapp2.ini` packs.
- `broomie rules import-cleanerml <XML_FILE> [--json]` — Static parse + safety lint preview only.
- `broomie rules install <TOML_FILE> [--dry-run] [-y] [--json]` — Validate & install community TOML pack.
- `broomie rules import-winapp2 <INI_FILE> [--sha256 <HEX>] [--dry-run] [-y] [--json]` — Transpile & strictly lint `Winapp2.ini` (blocks broad user-folder globs, UNC paths, `CurDir`, and `RegKey#` registry cleaners).

### `broomie scan` & `broomie clean`
- `broomie scan [--profile quick|dev|deep] [--detach] [--json]`
- `broomie clean [--dry-run] [--permanent | --shred] [--only <ID,...>] [--profile quick|dev|deep] [-y] [--elevate] [--password-stdin] [--external <PATH>] [--report-file <PATH>] [--apply-plan <FILE> [--verify-sha256 <HEX>]] [--emit-script <PATH>] [--json]`

### `broomie plan`
Generate deterministic `CleanupPlan` payloads (consumed by `broomie clean --apply-plan`) or verify/apply `SignedCleanupProposal` handoffs (`broomie://plan/<hash>` or proposal JSON files).
- `broomie plan [--profile quick|dev|deep] [--mode dry-run|trash|permanent|shred] [--out <FILE>] [--json]` — Generate a deterministic `CleanupPlan` JSON (apply with `broomie clean --apply-plan <FILE>`).
- `broomie plan verify <TARGET> [--file <FILE>] [--json]` — Verify a `SignedCleanupProposal` JSON file, BLAKE3 hash, or locally persisted `broomie://plan/<hash>` URI.
- `broomie plan apply <TARGET> [--dry-run] [-y] [--json]` — Verify a `SignedCleanupProposal` fail-closed and apply with explicit human confirmation (non-persisted MCP proposals must be passed via saved proposal JSON file rather than URI).

### `broomie installers`
Scan or clean downloaded OS installer packages (`.dmg`, `.pkg`, `.deb`, `.AppImage`, `.msi`, etc.).
- `broomie installers [--clean] [--dry-run] [-y] [--json]`

### `broomie scrub` & `broomie sanitize`
- `broomie scrub <PATH...> [--inspect] [--dry-run] [-y] [--json]` — Inspect or losslessly scrub embedded EXIF/XMP/PDF metadata (JPEG, PNG, WebP, PDF).
- `broomie sanitize probe <PATH> [--json]` — Probe backing volume for SSD wear-leveling, CoW filesystem, and NIST SP 800-88 Rev. 2 sanitization guidance.

---

## Developer Caches, Worktrees & Deep Hygiene

### `broomie dev`
Scan and clean developer toolchains, `$HOME` project build artifacts, AI models, agent storage, Git bloat, and CoW worktrees.
- `broomie dev [--idle-days <N>] [--sweep-days <DAYS>] [--all] [--clean] [--dry-run] [-y] [--json]`
- `broomie dev models [--json]` — Local AI/LLM models (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), orphan blobs & cross-runtime duplicates.
- `broomie dev agent-storage [--clean] [--dry-run] [-y] [--json]` — Coding-agent storage & safe SQLite `VACUUM`.
- `broomie dev git [--root <DIR>...] [--json]` — `.git/objects` bloat & orphaned worktrees.
- `broomie dev infra [--json]` — Xcode, Android/Gradle, toolchain stores, containers, VM disks.
- `broomie dev worktree-dedupe [--repo <PATH>] [--dry-run] [-y] [--json]` — CoW-reflink deduplicate identical `node_modules`, `.venv`, and `target` files across sibling worktrees (never falls back to hardlinks).
- `broomie dev worktree-create <REPO> <BRANCH> [--path <DIR>] [--base <REF>] [--existing-branch] [--no-cow] [--json]` — Create an isolated AI-agent Git worktree with CoW dependency seeding.
- `broomie dev worktree-prune <REPO> [--dry-run] [-y] [--json]` — Safely prune stale/orphaned worktrees (protects primary, locked, dirty, unpushed, and active worktrees).

### `broomie hygiene-deep`
Deep developer and media hygiene pack.
- `broomie hygiene-deep sanitize-names <PATH> [--apply] [--dry-run] [-y] [--json]` — Detect and safely rename Bidi/control-char filenames, repeated spaces, and uppercase media extensions.
- `broomie hygiene-deep scan-media-elf <PATH> [--min-elf-bytes <N>] [--json]` — Scan for corrupted videos (`ffprobe` when available) and pure-Rust non-stripped ELF32/ELF64 binaries.
- `broomie hygiene-deep wipe-free <DIR> [--max-mb <N>] [--zero-fill] [--dry-run] [-y] [--json]` — Bounded, cancellable free-space wipe with mandatory SSD/NVMe TRIM & wear warnings.

---

## Space Lens 3.0, Deduplication & Remote Analysis

### `broomie analyze`
Analyze disk usage trees, volume space breakdown, snapshots, `ncdu2`, Btrfs, Linux packages, or remote SSH targets.
- `broomie analyze [PATH_OR_SSH_URI] [OPTIONS]`
  - Accepts local paths or `ssh://[user@]host[:port]/remote/path` (non-shell `ssh -o BatchMode=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes`, strict host-key checking).
  - `--top <N>` (default `20`), `--large <SIZE>` (default `100M`), `--age-days <DAYS>`, `--basis <allocated|apparent>` (default `allocated`), `--flat`, `--extensions`, `--age-matrix`, `--breakdown`, `--color-by <type|age|size>` *(renders bracketed text tags)*.
  - Snapshots: `--save-snapshot [LABEL]`, `--list-snapshots`, `--diff <BEFORE_ID> [--after <AFTER_ID>]`, `--delete-snapshot <ID>`.
  - `ncdu` export/import: `--export-ncdu <PATH> [--snapshot <ID>]`, `--export-ncdu2 <PATH>`, `--import-ncdu2 <PATH>`.
  - Linux specifics: `--btrfs-compsize`, `--btrfs-qgroups`, `--packages [--max-files <N>]`.
  - Execution: `--detach` *(cannot be combined with snapshot, `ncdu`, `--packages`, `--btrfs-*`, or view/filter flags)*, `--json`.

### `broomie dupes`
Find exact BLAKE3 duplicates, perceptual media duplicates, broken files, bad extensions, empty directories, and broken symlinks.
- `broomie dupes [PATH] [--min-size <SIZE>] [--empty] [--broken-symlinks] [--media [--max-distance <N>] [--include-video]] [--broken-files] [--bad-extensions] [--clean] [--action <trash|reflink|hardlink|extent-dedupe>] [--dry-run] [-y] [--detach] [--emit-script <PATH>] [--json]` *(`--mode` is accepted as an alias for `--action`)*

---

## Live Telemetry, Network, Homelab & Trigger Rules

### `broomie status` & `broomie telemetry`
- `broomie status [--json] [--watch [--interval <SECS>] [--count <N>]] [--bandwidth [--packet-probe]] [--sensors] [--boot] [--prometheus [ADDR]]`
  - `--prometheus [ADDR]`: Run a foreground read-only OpenMetrics `/metrics` HTTP server (`:9100` or `9100` normalizes strictly to `127.0.0.1:9100`). Accepts `--interval`, and conflicts with `--json`, `--watch`, `--count`, `--bandwidth`, `--packet-probe`, `--sensors`, and `--boot`.
- `broomie telemetry bandwidth [--packet-probe] [--json]`
- `broomie telemetry sensors [--json]` — Apple Silicon rootless sensors, Linux PSI, GPU/VRAM, NPU.
- `broomie telemetry boot [--json]` — OS boot-time Gantt phases and critical path.

### `broomie monitor`
Launch the TUI directly on `[7] Monitor`, or inspect open file handles/locks headlessly (`File Locksmith`):
- `broomie monitor [--locks <PATH...> [--json]]`

### `broomie network`
Network Time Machine rollups, anomaly detection, bounded `.pcap` capture/inspection, and ECMP multi-flow traceroute.
- `broomie network timeline [--since <DUR>] [--country <CC>] [--process <NAME>] [--bucket-secs <SECS>] [--json]`
- `broomie network anomalies [--json]` — First-seen outbound binary, Wi-Fi Evil-Twin/security downgrade, and new LAN neighbor alerts.
- `broomie network pcap-export <OUT_PATH> [--max-packets <N>] [--json]` — Export bounded `.pcap` snapshot without raw sockets.
- `broomie network pcap-inspect <PATH> [--limit <N>] [--json]`
- `broomie network ecmp <TARGET> [--max-hops <N>] [--flows <N>] [--timeout-ms <MS>] [--json]` — Multi-flow ECMP path divergence probe.

### `broomie sleep` & `broomie triggers`
- `broomie sleep [--dry-run] [-y] [--json] list`
- `broomie sleep [--dry-run] [-y] [--json] sleep <APP_ID> [--pid <PID>...] [--name <NAME>] [--unit <UNIT>...]`
- `broomie sleep [--dry-run] [-y] [--json] wake <APP_ID>`
- `broomie triggers [--json] list`
- `broomie triggers [--json] evaluate`
- `broomie triggers [--json] add [--id <ID>] --name <NAME> --metric <METRIC> [--comparator gt|gte|lt|lte|changed] --threshold <VAL> [--sustained-secs <S>] [--action <KIND>] [--target <TARGET>] [--cooldown-secs <S>] [--disabled]`
- `broomie triggers [--json] remove <ID>`

### `broomie report`, `broomie radar` & `broomie sentinel`
- `broomie report [--since 7d] [--format table|json|md]` — Junk Radar report.
- `broomie radar snapshot [--json]` / `broomie radar install-timer [--interval 60] [--uninstall] [--json]`
- `broomie sentinel {run [--no-notify] [--json] | status [--json] | events [--limit 20] [--json] | install [--json] | uninstall [--json] | clean <EVENT_ID> [--dry-run] [-y] [--json]}`

---

## Coding Agents, Security Audits & Quarantine

### `broomie agents`
- `broomie agents list [--anomalies-only] [--duplicates] [--json]` — Inspect 40+ coding-agent harness trees & Duplicate MCP Storms.
- `broomie agents reap [PID] [--dry-run] [--force] [--tree] [--allow-non-agent] [-y] [--json]`
- `broomie agents usage [--statusline] [--harness <ID>] [--json]` — Incremental `ccusage` token, cache-hit, 5h rolling burn-rate & USD telemetry.
- `broomie agents flight [list [--limit 25] | rewind <SESSION_ID> [--terminate] [--dry-run] [-y]] [--json]` — Inspect or rewind CoW `flight_vault` checkpoints.

### `broomie audit`
- `broomie audit persistence [--all] [--vt-lookup <SHA256>] [--json]`
- `broomie audit secrets [--max-files 500] [--fix-ssh <PATH>] [--filter <CEL_EXPR>] [--verify-live] [--dry-run] [-y] [--json]` *(`--fix-ssh` conflicts with `--max-files`, `--filter`, and `--verify-live`)*
- `broomie audit mcp [--probe-live] [--pin <SERVER_ID>] [--project-root <DIR>...] [--json]`
- `broomie audit permissions [--json]`

### `broomie quarantine`
Local PUP/adware hotspot scanner and encrypted `.bqv` ChaCha20-Poly1305 quarantine vault.
- `broomie quarantine list [--status quarantined|restored|purged] [--limit 50] [--json]`
- `broomie quarantine scan [PATH...] [--json]`
- `broomie quarantine restore <ID> [--dest <DIR>] [--conflict rename|skip] [--dry-run] [-y] [--json]`
- `broomie quarantine purge <ID> [-y] [--json]`

---

## Apps, Upgrades, Bundles & System Utilities

- `broomie doctor [--json]`
- `broomie history [--limit 30] [--json]`
- `broomie optimize [--json]` / `broomie optimize apply <ID> [--dry-run] [--elevate] [--password-stdin] [-y] [--json]` / `broomie optimize wsl-compact [--prune-docker] [--distro <NAME>...] [-y] [--json]`
- `broomie uninstall [APP] [--remnants-only] [--keep-data] [--orphans] [--reset] [--force <PATH>] [--dry-run] [-y] [--json]`
- `broomie uninstall trace {start <LABEL> [--root <DIR>...] [--out <FILE>] | diff <APP_NAME> --baseline <FILE> | list [--limit 25] | delete <ID>} [--json]`
- `broomie outdated [--json]`
- `broomie upgrade [--apply] [--dry-run] [-y] [--manager <M>...] [--exclude-manager <M>...] [--pin <PKG>...] [--min-age-days <N>] [--snapshot] [--remote <HOST_SPEC>... [--pre-hook <HOOK>] [--post-hook <HOOK>]] [--json]`
- `broomie bundle {export [--out <FILE>] | diff <BASELINE_FILE> | verify <BASELINE_JSON>} [--json]`
- `broomie startup {list | enable <ID> | disable <ID>} [--json]`
- `broomie autostart {status | enable [--mode daemon|gui|sentinel] | disable} [--json]`
- `broomie cloud {summary | dehydrate [--dry-run] [-y]} [--json]`
- `broomie privacy {domains | traces [--clean] [--dry-run] [-y]} [--json]`
- `broomie extensions list [--json]`
- `broomie update [--check | --apply] [--force] [-y] [--repo era-oss/broomie] [--json]`
- `broomie touchid [status|enable|disable] [--dry-run] [--elevate] [--password-stdin] [-y] [--json]` *(macOS)*
- `broomie slim [PATH] [--apply] [--dry-run] [--password-stdin] [-y] [--json]` *(macOS Apple Silicon)*
- `broomie permissions {status [--path <PATH>] | stabilize-signing [--path <PATH>] [--trust-codesign] [--reset-tcc] [-y]} [--json]` *(macOS TCC permissions & persistent code-signing stabilization)*

---

## Pro Data Recovery (`broomie recover`), `vault` & `smart`

### `broomie smart`
- `broomie smart [--json]` — Sample predictive S.M.A.R.T. health, Backblaze counters & trends.
- `broomie smart story [--device <DEVICE>] [--json]` — Plain-English DriveDx narrative & estimated SSD lifetime left.
- `broomie smart trim-bench [--device <DEVICE>] [--benchmark-dir <DIR>] [--json]` — TRIM/discard probe + healthy-only sequential benchmark.
- `broomie smart rma-bundle <OUT_PATH> [--device <DEVICE>] [--json]` — Export RMA diagnostic bundle (`.zip`, `.pdf` 1.4, `.md`, or `.json`).
- `broomie smart evacuate --source <DIR> --dest <DIR> [--device <DEVICE>] [--allow-unknown-dest] [--include-disk-image-fallback] [--dry-run] [-y] [--json]` — Strictly `O_RDONLY` source evacuation to a separate drive.

### `broomie vault`
- `broomie vault protect <PATH> [--watched-root <DIR>] [--json]`
- `broomie vault list [--limit 25] [--json]`
- `broomie vault restore <ENTRY_ID> [--dest <PATH>] [--conflict rename|skip] [--dry-run] [-y] [--json]`
- `broomie vault prune [-y] [--json]`

### `broomie recover`
All 17 recovery subcommands operate strictly `O_RDONLY` on source media:

| Subcommand | Purpose & Key Flags |
| :--- | :--- |
| `undo` | `[--session <ID>] [--dry-run] [-y] [--json]` — 1-click undo of a Broomie Trash audit session. |
| `trash` | `[--search <Q>] [--empty] [--restore <ID,...>] [--dest <DIR>] [--conflict rename\|skip] [--dry-run] [-y] [--json]` |
| `snapshots list` | `[--json]` — List Btrfs/Snapper/Timeshift, ZFS, APFS (`tmutil`), and VSS snapshots. |
| `snapshots browse` | `<SNAPSHOT_ID> [REL_PATH] [--json]` |
| `snapshots restore` | `<SNAPSHOT_ID> <REL_PATHS...> --dest <DIR> [--conflict rename\|skip] [--dry-run] [-y] [--json]` |
| `drives` | `[--inspect <PATH>] [--unlocked-session <ID>] [--json]` |
| `scan` | `<SOURCE> [--mode unused\|full] [--types image,doc,archive,audio,video,db,other] [--resume <ID>] [--allow-failing-drive] [--unlocked-session <ID>] [--detach] [--json]` *(aliases: `document`, `database`)* |
| `export` | `<SESSION_ID> --dest <DIR> [--ids <ID,...>] [--conflict rename\|skip] [--allow-unknown-dest] [--unlocked-session <ID>] [--dry-run] [-y] [--json]` |
| `image` / `ddrescue` | `<SOURCE> --out <IMG> [--map <MAP>] [--ddrescue] [--domain-map <MAPFILE>] [--allocated-only] [--fill-mode <MARKER>] [--thermal-pause <C>] [--thermal-resume <C>] [--retries <N>] [--skip-size <B>] [--block-size <B>] [--allow-unknown-dest] [--force] [--dry-run] [-y] [--detach] [--json]` |
| `partitions` | `<SOURCE> [--scan-partition <INDEX>] [--mode unused\|full] [--unlocked-session <ID>] [--json]` |
| `sessions` | `{list [--limit 25] | show <ID> [--category <CAT>] [--limit 100] | delete <ID> [--dry-run] [-y]} [--json]` |
| `repair-mp4` *(alias `untrunc`)* | `--broken <FILE> --reference <FILE> --out <FILE> [--strategy strict\|interleaved\|headerless] [--dry-run] [-y] [--json]` |
| `macb` | `<SOURCE> [--cluster-window-secs 300] [--csv] [--unlocked-session <ID>] [--allow-failing-drive] [--json]` |
| `search` | `<SOURCE> --pattern <PAT>... [--regex] [-i] [--context-bytes 32] [--max-hits 200] [--raw] [--unlocked-session <ID>] [--json]` |
| `snapper` | `{diff [--config root] <PRE> <POST> | rollback [--config root] <ID> [--dry-run] [-y]} [--json]` |
| `unlock` | `<SOURCE> [--kind luks2\|bitlocker\|filevault] (--passphrase-stdin \| --recovery-key-stdin) [--offset <B>] [--length <B>] [--scan [--mode unused\|full]] [--json]` |
| `acr-stitch` | `<SOURCE> --out <DIR> [--include-lrv] [--allow-unknown-dest] [--max-gap-bytes 16M] [--fps 30] [--unlocked-session <ID>] [--dry-run] [-y] [--json]` |
| `raid-scan` | `--level <raid0\|raid1\|raid5\|raid6\|raid10> --disk <PATH_OR_MISSING>... [--layout <LAYOUT>] [--chunk-size 64K] [--sector-size 512] [--data-offset 0] [--raid10-copies 2] [--mode unused\|full] [--types ...] [--inspect-only] [--unlocked-session <ID>] [--json]` *(`--level` aliases `0\|1\|5\|6\|10`; `--disk` accepts `none`/`-` for missing slots)* |

---

## MCP, Secret Wrapper, Helper, Daemon & Shell Tooling

- `broomie mcp` — Run the 41-tool strictly read-only MCP stdio JSON-RPC 2.0 server.
- `broomie secret-run --service <S> --key <K> [--env <VAR>] -- <COMMAND> [ARGS...]` — Pre-runtime OS Keychain secret injection via child `Command::env`.
- `broomie helper {status | install [--dry-run] [-y] | uninstall [--dry-run] [-y]} [--json]` — Manage the opt-in minimal-privilege `broomie-helper` service.
- `broomie daemon {run [--idle-timeout <S> | --no-idle-exit] [--embed-sentinel] | start [--idle-timeout <S> | --no-idle-exit] [--embed-sentinel] [--json] | stop [--force] [--json] | status [--json] | jobs [--json] | attach <JOB_ID> [--json] | cancel <JOB_ID> [--json] | schema [--json]}`
- `broomie completions <bash|zsh|fish|powershell|elvish>` — Generate shell completions.
- `broomie manpage` — Generate deterministic `man(1)` roff manual page on stdout.

## Related Guides

- [MCP & Helper Guide](mcp-and-helper-guide.md) · [Recovery & Homelab Guide](recovery-and-homelab-guide.md) · [Safety Model](safety-model.md) · [Vietnamese CLI Reference](vi/cli-reference.md)
