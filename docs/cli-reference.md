# Broomie CLI Reference

Invoking `broomie` with no subcommand launches the interactive **5-Group / 14-Section + `Logs`/`Jobs` overlay** TUI. Providing a subcommand runs the scriptable CLI backed by the shared per-user daemon (or in-process with `--standalone` / `BROOMIE_NO_DAEMON=1`).

---

## Global Options & Conventions

```text
broomie [--standalone] [--json] [-q|--quiet] [-v...] [--no-color] [COMMAND]
```

> **Top-Level Global vs. Subcommand Flags:** `--standalone`, `--json`, `-q`/`--quiet`, `-v`/`--verbose`, and `--no-color` are true top-level **global** flags accepted anywhere (before or after a subcommand), except `--json` conflicts with `status --prometheus`. Other shared convention flags (`--dry-run`, `-y`/`--yes`, `--paths-from`, etc.) are declared per-subcommand or on command groups.

| Flag / Pattern | Scope & Behavior |
| :--- | :--- |
| `--standalone` | *(Top-level global)* Bypass the background daemon and run directly in-process for this invocation. |
| `--json` | *(Top-level global)* Emit machine-readable JSON (or NDJSON with `status --watch`, `sentinel run`, and `daemon attach`). Suppresses CLI update notices on stderr and emits a JSON error envelope to stderr on failure. |
| `-q`, `--quiet` | *(Top-level global)* Suppress non-essential notices and restrict stderr tracing to errors. |
| `-v`, `--verbose` | *(Top-level global)* Increase diagnostic stderr logging verbosity (repeatable: `-v` info, `-vv` debug, `-vvv` trace). |
| `--no-color` | *(Top-level global)* Disable ANSI color output on stdout/stderr and in `--help` output (also honored via `NO_COLOR`). |
| `--dry-run` | *(Subcommand convention)* Simulate cleanup, recovery export, upgrade, helper install, config, or hygiene action without mutating disk or spawning destructive tools. |
| `-y`, `--yes` | *(Subcommand convention)* Skip interactive confirmation prompts (required for non-TTY mutating commands unless `--dry-run` is set). |
| `--elevate` | *(Subcommand convention)* Include admin-required items and prompt locally for elevation (`pkexec`/`sudo`/`osascript`/UAC). Note: `clean --elevate -y` without `--permanent`/`--shred` still fails closed on elevated items in Trash mode. |
| `--password-stdin` | *(Subcommand convention)* Read admin password from stdin (requires `-y` unless `--dry-run`). |
| `--paths-from <FILE\|->` | *(Path-accepting commands)* Read target file/directory paths from `FILE` or `-` (stdin); pair with `-0`/`--null` for NUL-delimited (`\0`) paths. |
| `--emit-script <PATH>` | *(Subcommand convention)* Write an auditable `.sh` or `.ps1` script without executing deletions (`clean`, `dupes`). |
| `--snapshot` / `--no-snapshot` | *(Subcommand convention)* Override `PreMutationGuard` smart-default snapshot policy (`ForceSnapshot` or `NoSnapshot`) on `clean`, `uninstall`, `dupes`, and `optimize apply`. |
| `--detach` | *(Subcommand convention)* Offload long-running scans/imaging (`scan`, `analyze`, `dupes`, `recover scan`, `recover image`, `recover ddrescue`) to the background daemon and return a `job-N` ID immediately. |
| `-h`, `--help` | Print command help (top-level subcommands are organized under 7 groups: **Clean & Storage**, **Apps & Tune**, **Safety & Recovery**, **Monitor & AI Agents**, **Homelab & Fleet**, **Policy & Automation**, and **System & Config**). |
| `-V`, `--version` | Print `broomie` version (`broomie 1.1.0`). |

### Semantic Exit Codes & JSON Error Envelope

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success (including clean dry-runs and checks with no failing condition). |
| `1` | Runtime, I/O, safety guard, elevation, or daemon communication failure. |
| `2` | CLI usage or argument parse error, or missing required non-TTY confirmation (`-y` / `--dry-run`). |
| `3` | Non-empty check/validation/drift findings (`bundle verify` drift, `config validate` errors, `outdated --exit-code` updates available, `audit --fail-on-findings` findings). |
| `4` | Operation cancelled by the user or confirmation declined. |
| `5` | Target entity, job ID, snapshot, session, or path not found (`daemon cancel`, `analyze --delete-snapshot`, `recover sessions show/delete/lock`, `uninstall trace delete`, `quarantine add`, `startup enable/disable`, `optimize apply`). |

When `--json` is active and any command fails (including `clap` usage errors), `broomie` writes a compact JSON error envelope line to **stderr**:

```json
{"error":"...","code":"usage_error|findings|cancelled|not_found|runtime_error|...","exit_code":2}
```

### Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `NO_COLOR` | When set to a non-empty value, disables ANSI colors on stdout/stderr (equivalent to `--no-color`). |
| `BROOMIE_HOME` | Override the base directory used to resolve config, data, cache, and state paths (`StandardPaths`). |
| `BROOMIE_NO_DAEMON` | When truthy (`1`, `true`, `yes`), bypasses the background daemon and runs directly in-process. |
| `BROOMIE_DAEMON_SOCKET` | Override the Unix domain socket or Windows Named Pipe path for the background daemon. |
| `BROOMIE_HELPER_SOCKET` | Override the Unix domain socket or Windows Named Pipe endpoint for the opt-in `broomie-helper` service. |
| `BROOMIE_NO_UPDATE_CHECK` | Disable background GitHub release update checks and stderr update notices when truthy. |
| `RUST_LOG` | Control `tracing` log verbosity written to `broomie.log` or stderr. |

> **Pre-Runtime Commands:** `broomie completions`, `broomie manpage`, `broomie sandbox-run`, `broomie secret-run`, and internal `--apply-staged-update --manifest <PATH>` execute before daemon/telemetry/tracing initialization and never emit update notices or write `telemetry.db` by default (`sandbox-run` and `secret-run` build only a lightweight `current_thread` Tokio runtime for signal forwarding, writing to `flight_vault`/`telemetry.db` only when `--flight` is explicitly requested).

---

## Smart Care, Cleaning & Rules

### `broomie care`
Run 1-Click Smart Care scan (`Safe`, non-elevated, non-active items) or apply safe cleanups.
- `broomie care [--apply] [--check-context] [--dry-run] [-y]`
- `broomie analytics [--days 30]`

### `broomie hygiene`
Manage scheduled auto-hygiene profiles (`daily-safe`, `weekly-dev`, `dev-cache-sweep`, `privacy-safe`).
- `broomie hygiene list`
- `broomie hygiene run [PROFILE] [--profile <NAME>] [--dry-run] [-y] [--scheduled]` *(defaults to `daily-safe`; `--scheduled` enforces Smart Care deferral rules for unattended OS timer runs)*
- `broomie hygiene install-timer [--profile <NAME>] [--interval-hours <H>] [--stale-days <D>] [--at-hour <0..=23>] [--weekday <1..=7>] [--dry-run] [-y]` *(defaults to `daily-safe`)*
- `broomie hygiene uninstall-timer [--profile <NAME>] [--dry-run] [-y]` *(defaults to `daily-safe`)*
- `broomie hygiene status [--profile <NAME>]` *(defaults to `dev-cache-sweep`)*
- Every scheduled run only ever selects `Safe`, non-elevated, non-active items. Per-profile categories (`System`, `Browser`, `App`, `DevGlobal`, `DevProject`, `Privacy`, `AiAgent`) are configured in the GUI (`Optimize -> Hygiene`) or TUI (`Optimize`, `h`/`l` to move, `c` to toggle) and persisted through `CoreCommand::SetHygieneProfileCategories`; `dev-cache-sweep` cleans `mise prune`, Go build cache, stale safe project caches (`.zig-cache`, `.moon/cache`, `.nx`, `.turbo/cache`), and stale AI agent scratch (>24h), never `Moderate` Rust `target/` cargo artifacts.

### `broomie rules`
Import CleanerML XML definitions, community TOML packs, or `Winapp2.ini` packs.
- `broomie rules import-cleanerml <XML_FILE>` — Static parse + safety lint preview only.
- `broomie rules install <TOML_FILE> [--dry-run] [-y]` — Validate & install community TOML pack.
- `broomie rules import-winapp2 <INI_FILE> [--sha256 <HEX>] [--dry-run] [--trim-installed] [-y]` — Transpile & strictly lint `Winapp2.ini` (blocks broad user-folder globs, UNC paths, `CurDir`, and `RegKey#` registry cleaners; `--trim-installed` auto-trims sections to applications detected on this host).
- `broomie rules repo sync <SOURCE> [--pubkey <HEX>] [--dry-run]` — Manual opt-in sync of signed community rule pack repositories (verifies SHA-256 + Ed25519/Minisign signature fail-closed and hard-caps every imported rule at `Caution`).

### `broomie policy`, `broomie envelope` & `broomie ci-clean`
- `broomie policy validate <PATH> [--repo-root <DIR>]` — Validate a secret-free `policy.toml` or sandboxed `.broomie.toml` file (exits `3` when invalid; rejects secrets, `HighRisk`, `..`, absolute/tilde/env paths, and symlink escapes).
- `broomie policy diff <PATH> [--repo-root <DIR>]` — Diff a policy file against the active `BroomieConfig` (exits `3` when validation fails).
- `broomie envelope list` — List locally signed Two-Tier policy envelopes, Ed25519 verification/expiry/revocation status, and today's reclaimed bytes.
- `broomie envelope sign --id <ID> --categories <C1,C2> --max-gb-per-day <N> [--expires-days <D>] [--require-snapshot]` — Sign a bounded local policy envelope with the user's Ed25519 key (strictly `Safe` + Trash/PreMutationGuard reversible).
- `broomie envelope verify <PATH>` — Verify a signed policy envelope JSON file against the local trusted Ed25519 public key (exits `3` when invalid/expired/revoked).
- `broomie envelope dry-run <ID>` — Simulate policy envelope evaluation in read-only mode enforcing all 6 hard invariants (Ed25519 signature/expiry/revocation, `Safe` + category allowlist, Trash/snapshot reversibility, daily budget cap, active PID/open-FD/CWD + dirty/unpushed Git guards, and audit tagging).
- `broomie envelope revoke <ID>` — Revoke a policy envelope by ID so bounded autonomous execution is immediately blocked.
- `broomie ci-clean --target-free-gb <N> [--dry-run] [--github-summary] [--category <CAT>...]` — Deterministic early-stop CI runner cache reclaim until free disk space reaches `--target-free-gb`; appends formatted Markdown to `$GITHUB_STEP_SUMMARY` when `--github-summary` and the env var are set (or prints Markdown cleanly).

### `broomie scan` & `broomie clean`
- `broomie scan [--profile quick|dev|deep] [--detach]`
- `broomie clean [--dry-run] [--permanent | --trash | --shred] [--only <ID,...>] [--profile quick|dev|deep] [-y] [--elevate] [--password-stdin] [--paths-from <FILE|-> [-0|--null]] [--external <PATH>] [--report-file <PATH>] [--apply-plan <FILE> [--verify-sha256 <HEX>]] [--emit-script <PATH>] [--snapshot | --no-snapshot]` *(defaults to `Trash` for `quick`/`deep` and `Permanent` for `--profile dev` unless `--trash` is passed)*

### `broomie plan`
Generate deterministic `CleanupPlan` payloads (consumed by `broomie clean --apply-plan`) or verify/apply `SignedCleanupProposal` handoffs (`broomie://plan/<hash>` or proposal JSON files).
- `broomie plan [--profile quick|dev|deep] [--mode dry-run|trash|permanent|shred] [--out <FILE>]` — Generate a deterministic `CleanupPlan` JSON (apply with `broomie clean --apply-plan <FILE>`).
- `broomie plan verify <TARGET> [--file <FILE>]` — Verify a `SignedCleanupProposal` JSON file, BLAKE3 hash, or locally persisted `broomie://plan/<hash>` URI.
- `broomie plan apply <TARGET> [--dry-run] [-y]` — Verify a `SignedCleanupProposal` fail-closed and apply with explicit human confirmation (non-persisted MCP proposals must be passed via saved proposal JSON file rather than URI).

### `broomie installers`
Scan or clean downloaded OS installer packages (`.dmg`, `.pkg`, `.deb`, `.AppImage`, `.msi`, etc.).
- `broomie installers [--clean] [--dry-run] [-y]`

### `broomie scrub` & `broomie sanitize`
- `broomie scrub [PATH...] [--paths-from <FILE|-> [-0|--null]] [--inspect] [--dry-run] [-y]` — Inspect or losslessly scrub embedded EXIF/XMP/PDF metadata (JPEG, PNG, WebP, PDF).
- `broomie sanitize probe <PATH>` — Probe backing volume for SSD wear-leveling, CoW filesystem, and NIST SP 800-88 Rev. 2 sanitization guidance.

---

## Developer Caches, Worktrees & Deep Hygiene

### `broomie dev`
Scan and clean developer toolchains, `$HOME` project build artifacts, AI models, agent storage, Git bloat, and CoW worktrees.
- `broomie dev [--idle-days <N>] [--sweep-days <DAYS>] [--all] [--clean] [--dry-run] [--trash] [-y]` *(deletes regenerable build/toolchain caches permanently by default; pass `--trash` to move to OS Trash)*
- `broomie dev models [--vram-fit | --dedupe [--action reflink] [--dry-run] [-y]]` — Local AI/LLM models (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), orphan blobs, GGUF VRAM/Unified-Memory fit advisor, and zero-copy CoW reflink weight deduplication.
- `broomie dev agent-storage [--clean] [--dry-run] [--trash] [-y]` — Coding-agent storage (`Permanent` by default when `--clean` is set; `--trash` opt-in) & safe SQLite `VACUUM`. Antigravity CLI conversations are cleaned by delegating to `agy conversations clean --older-than 7d --keep-recent 10 --yes` (Broomie never unlinks those stores); open sessions are skipped by Antigravity's own presence locks.
- `broomie dev git [--root <DIR>...] [--optimize [--preset standard-safe|deep-repack|lfs-prune] [--dry-run] [-y]]` — Inspect `.git/objects` bloat & orphaned worktrees, or opt-in optimize repos safely.
- `broomie dev infra` — Xcode, Android/Gradle, toolchain stores, containers, VM disks.
- `broomie dev worktree-dedupe [--repo <PATH>] [--dry-run] [-y]` — CoW-reflink deduplicate identical `node_modules`, `.venv`, and `target` files across sibling worktrees (never falls back to hardlinks).
- `broomie dev worktree-create <REPO> <BRANCH> [--path <DIR>] [--base <REF>] [--existing-branch] [--no-cow]` — Create an isolated AI-agent Git worktree with CoW dependency seeding.
- `broomie dev worktree-prune <REPO> [--dry-run] [-y]` — Safely prune stale/orphaned worktrees (protects primary, locked, dirty, unpushed, and active worktrees).
- `broomie dev nix-pins` — Inspect `/nix/var/nix/gcroots/auto` GC-root pin attributions (`.direnv`, `.devenv`, `.devbox`, `lorri`, `result`) and `/nix/store` byte footprints.
- `broomie dev llm-status [--json]` — Opt-in live inspection of loaded local LLM runtimes (`ollama ps`, `lms ps`, `docker model ps`, `llama-server`, `vllm`, `mlx_lm.server`): resident VRAM, GPU/CPU layer split, `keep_alive` TTL, and idle duration.
- `broomie dev llm-unload <ollama|lms> <MODEL> [--dry-run]` — Safely unload a resident local LLM model (`ollama stop` / `lms unload`) with strict model-name sanitization and zero shell invocation.
- `broomie dev vram-advisor <PATH> [--ctx 8192|32768|131072] [--kv-quant fp16|q8_0|q4_0] [--parallel <N>] [--json]` — Estimate GGUF v2/v3 or Apple Silicon MLX (`config.json` + `*.safetensors`) memory footprint across context lengths, KV-cache quantizations, parallel slots, and unified-memory wired headroom.

### `broomie hygiene-deep`
Deep developer and media hygiene pack.
- `broomie hygiene-deep sanitize-names <PATH> [--apply] [--dry-run] [-y]` — Detect and safely rename Bidi/control-char filenames, repeated spaces, and uppercase media extensions.
- `broomie hygiene-deep scan-media-elf <PATH> [--min-elf-bytes <N>]` — Scan for corrupted videos (`ffprobe` when available) and pure-Rust non-stripped ELF32/ELF64 binaries.
- `broomie hygiene-deep wipe-free <DIR> [--max-mb <N>] [--zero-fill] [--dry-run] [-y]` — Bounded, cancellable free-space wipe with mandatory SSD/NVMe TRIM & wear warnings.

---

## Space Lens 3.0, Deduplication & Remote Analysis

### `broomie analyze`
Analyze disk usage trees, volume space breakdown, snapshots, `ncdu2`, Btrfs, Linux/macOS/Windows packages, remote SSH targets, or read-only `rclone` remotes.
- `broomie analyze [PATH_OR_URI] [OPTIONS]`
  - Accepts local paths, `ssh://[user@]host[:port]/remote/path` (non-shell `ssh -o BatchMode=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes`, strict host-key checking), or read-only `rclone:<remote>/<path>` (non-shell `rclone lsjson --recursive --no-mimetype --fast-list`, zero OAuth tokens stored, zero remote mutations/deletes).
  - `--top <N>` (default `20`), `--large <SIZE>` (default `100M`), `--age-days <DAYS>`, `--depth <N>` (`0` for unlimited; default `3`), `--basis <allocated|apparent>` (default `allocated`), `--flat`, `--extensions`, `--age-matrix`, `--breakdown` *(includes 3-OS Space Lens audits: Btrfs, ZFS `zfs_audit`, LVM thin-pool `lvm_thin_audit`, and Windows `windows_accounting`)*, `--color-by <type|age|size>` *(renders bracketed text tags)*.
  - Snapshots: `--save-snapshot [LABEL]`, `--list-snapshots`, `--diff <BEFORE_ID> [--after <AFTER_ID>]`, `--delete-snapshot <ID>`.
  - `ncdu` export/import: `--export-ncdu <PATH> [--snapshot <ID>]`, `--export-ncdu2 <PATH>`, `--import-ncdu2 <PATH>` *(alias `--import-ncdu`; auto-dispatches `ncdu 2.6+` `\xbfncduEX1` CBOR+Zstd, Broomie `.ncdu2`, and `.ncdu` JSON; positional `.ncdu`/`.ncdu2` files are also auto-detected)*.
  - Linux specifics: `--btrfs-compsize`, `--btrfs-qgroups`, `--packages [--max-files <N>]`.
  - Execution: `--detach` *(cannot be combined with snapshot, `ncdu`, `--packages`, `--btrfs-*`, or view/filter flags)*.

### `broomie dupes`
Find exact BLAKE3 duplicates, perceptual media duplicates, broken files, bad extensions, empty directories, and broken symlinks.
- `broomie dupes [PATH] [--min-size <SIZE>] [--empty] [--broken-symlinks] [--media [--max-distance <N>] [--include-video] [--strategy <lowest-resolution|smallest-size|oldest-modified|newest-modified|path-priority>]] [--broken-files] [--bad-extensions] [--clean] [--action <trash|reflink|hardlink|extent-dedupe>] [--dry-run] [-y] [--detach] [--emit-script <PATH>] [--snapshot | --no-snapshot]` *(`--mode` is an alias for `--action`; perceptual media results never auto-select without `--clean`, and `--media --clean` applies opt-in keeper-preserving selection).*

---

## Live Telemetry, Network, Homelab & Trigger Rules

### `broomie status` & `broomie telemetry`
- `broomie status [--json] [--watch [--interval <SECS>] [--count <N>]] [--bandwidth [--packet-probe]] [--sensors] [--boot] [--prometheus [ADDR]]`
  - `--prometheus [ADDR]`: Run a foreground read-only OpenMetrics `/metrics` HTTP server (`:9100` or `9100` normalizes strictly to `127.0.0.1:9100`). Accepts `--interval`, and conflicts with `--json`, `--watch`, `--count`, `--bandwidth`, `--packet-probe`, `--sensors`, and `--boot`.
- `broomie telemetry bandwidth [--packet-probe]` — Samples per-process & per-host socket counters (native Linux `NETLINK_SOCK_DIAG` for IPv4/IPv6 TCP + UDP with `ss -tinp` sandbox fallback, macOS `nettop` + `libproc`, Windows IP Helper EStats); `--packet-probe` adds a diagnostic note confirming zero-driver kernel socket counters are active (no raw wire packet capture).
- `broomie telemetry sensors` — Apple Silicon rootless sensors, Linux PSI, GPU/VRAM, NPU.
- `broomie telemetry boot` — OS boot-time Gantt phases and critical path.
- `broomie forecast [--mount <PATH>] [--lookback-days <N>]` — Predictive disk-exhaustion ETA (Theil-Sen + EWMA), confidence, top growing Junk Radar culprits, and *"Buy +N Days"* reclaim impact.
- `broomie pools [status]` — Strictly read-only ZFS & Btrfs pool status, capacity, scrub age, error counters, ZFS ARC stats, and Sanoid-style snapshot retention advisories.

### `broomie fleet`
Zero-port SSH homelab fleet status, proposal collection, and inventory import (`fleet.toml`):
- `broomie fleet status [--inventory <PATH>] [--tag <TAG>]` — Probe reachable hosts (`broomie --json` or agentless SSH fallback).
- `broomie fleet proposals [--inventory <PATH>] [--tag <TAG>]` — Collect `SignedCleanupProposal` summaries across fleet targets.
- `broomie fleet import-ssh [--inventory <PATH>]` — Import SSH hosts from `~/.ssh/config`.
- `broomie fleet import-tailscale [--inventory <PATH>]` — Import Tailscale peers from `tailscale status --json`.

### `broomie monitor`
Launch the TUI directly on `[8] Monitor`, or inspect open file handles/locks headlessly (`File Locksmith`):
- `broomie monitor [--locks <PATH...>]`

### `broomie network`
Network Time Machine rollups, anomaly detection, bounded Synthetic Flow-Summary `.pcap` export/inspection, and ECMP multi-flow traceroute.
- `broomie network timeline [--since <DUR>] [--country <CC>] [--process <NAME>] [--bucket-secs <SECS>]`
- `broomie network anomalies` — First-seen outbound binary, Wi-Fi Evil-Twin/security downgrade, and new LAN neighbor alerts.
- `broomie network pcap-export <OUT_PATH> [--max-packets <N>]` — Export a bounded **Synthetic Flow-Summary `.pcap`** snapshot of active socket telemetry metadata (not raw wire packet capture).
- `broomie network pcap-inspect <PATH> [--limit <N>]`
- `broomie network ecmp <TARGET> [--max-hops <N>] [--flows <N>] [--timeout-ms <MS>]` — Multi-flow ECMP path divergence probe (`paris-traceroute`/`traceroute`/`mtr`/`tracert`), falling back honestly to `SingleHopTcpFallback` (direct endpoint TCP RTT only) when external traceroute tools are absent.

### `broomie sleep` & `broomie triggers`
- `broomie sleep [--dry-run] [-y] list`
- `broomie sleep [--dry-run] [-y] sleep <APP_ID> [--pid <PID>...] [--name <NAME>] [--unit <UNIT>...]` — Suspends target PIDs and/or non-critical OS background service units (`systemd --user`, `launchd` user agents, Windows services) with critical-service blocklist protection and persistent `app_sleep_units` state.
- `broomie sleep [--dry-run] [-y] wake <APP_ID>`
- `broomie sleep [--dry-run] [-y] restore-all` — Restores all currently slept applications and persisted OS background service units across restarts.
### `broomie triggers`
- `broomie triggers list`
- `broomie triggers evaluate`
- `broomie triggers add [--id <ID>] --name <NAME> --metric <METRIC> [--comparator gt|gte|lt|lte|changed] --threshold <VAL> [--sustained-secs <S>] [--action <KIND>] [--target <TARGET>] [--cooldown-secs <S>] [--disabled] [--dry-run] [-y]`
- `broomie triggers remove <ID> [--dry-run] [-y]`

### `broomie report`, `broomie radar` & `broomie sentinel`
- `broomie report [--since 7d] [--format table|json|md]` — Junk Radar report.
- `broomie radar {snapshot | status | install-timer [--interval 60] [--uninstall] [--dry-run] [-y]}`
- `broomie sentinel {run [--no-notify] | status | events [--limit 20] | ack <ID> | install [--dry-run] [-y] | uninstall [--dry-run] [-y] | clean <EVENT_ID> [--dry-run] [-y]}`

### `broomie probalance`, `broomie forensics`, `broomie explain` & `broomie disk`
- `broomie probalance [--dry-run] [-y]` — Evaluate or apply opt-in ProBalance CPU priority restraint for runaway background processes.
- `broomie forensics [--since 24h]` — Build causal forensic incident graph correlated from telemetry, Sentinel, and audit events.
- `broomie explain <process|persistence|cleaner> <ID> [--detail <TEXT>] [--ai]` — Offline safety/security explainer (optional `--ai` local Ollama/BYOK fallback when configured).
- `broomie disk hook <NAME> [TARGET] [--dry-run] [-y]` — Execute a registered shell-free custom disk action hook from `config.custom_disk_hooks`.

---

## Coding Agents, Security Audits & Quarantine

### `broomie agents`
- `broomie agents list [--anomalies-only] [--duplicates]` — Inspect 40+ coding-agent harness trees & Duplicate MCP Storms.
- `broomie agents reap [PID] [--dry-run] [--force] [--tree] [--allow-non-agent] [-y]`
- `broomie agents usage [--statusline] [--harness <ID>]` — Incremental `ccusage` token, cache-hit, 5h rolling burn-rate & USD telemetry.
- `broomie agents flight [list [--limit 25] | rewind <SESSION_ID> [--terminate] [--dry-run] [-y]]` — Inspect or rewind CoW `flight_vault` checkpoints.
- `broomie agents quotas` — Read-only evaluation of coding-agent storage quotas, idle worktree candidates, and active-PID/dirty-Git protections.
- `broomie agents firewall` — Read-only sample of the MCP Runtime Behavioral Firewall (sensitive credential reads, unexpected public outbound sockets, and unexpected shell spawns; supports `--json`).
- `broomie agents ingest [--port 43180] [--bind 127.0.0.1]` — Opt-in loopback-only (`127.0.0.1` / `::1`) OTLP JSON (`/v1/traces`) & lifecycle hook (`/v1/hooks`) ingest server with `<= 2 MiB` body cap, rate limiting, and Stuck-Agent Loop Detection.
- `broomie agents sessions [--limit 25]` — Inspect persisted agent telemetry sessions, per-repo/branch USD attribution, context-window saturation, and active stuck-loop alerts (`--json`).

### `broomie audit`
- `broomie audit [--fail-on-findings] persistence [--all] [--vt-lookup <SHA256>]`
- `broomie audit [--fail-on-findings] secrets [--max-files 500] [--fix-ssh <PATH>] [--filter <CEL_EXPR>] [--verify-live] [--dry-run] [-y]` *(`--fix-ssh` conflicts with `--max-files`, `--filter`, and `--verify-live`)*
- `broomie audit [--fail-on-findings] mcp [--probe-live] [--pin <SERVER_ID>] [--project-root <DIR>...]`
- `broomie audit [--fail-on-findings] permissions`

### `broomie quarantine`
Local PUP/adware hotspot scanner and encrypted `.bqv` ChaCha20-Poly1305 quarantine vault.
- `broomie quarantine list [--status quarantined|restored|purged] [--limit 50]`
- `broomie quarantine scan [PATH...]`
- `broomie quarantine add <PATH> [--reason <TEXT>] [--rule <ID>] [--severity Low|Medium|High|Critical] [--dry-run] [-y]`
- `broomie quarantine restore <ID> [--dest <DIR>] [--conflict rename|skip] [--dry-run] [-y]`
- `broomie quarantine purge <ID> [-y]`

---

## Configuration, Diagnostics & Datasets

- `broomie config show` — Display effective `BroomieConfig` (keychain secrets and `alert_sinks` credentials/headers are always redacted).
- `broomie config get <KEY>` — Read a configuration value using dot notation (e.g. `idle_days`, `probalance_policy.enabled`).
- `broomie config set <KEY> <VALUE> [--dry-run]` — Update a configuration key and persist via `SaveConfig`.
- `broomie config reset [--dry-run] [-y]` — Reset configuration to built-in defaults via `SaveConfig`.
- `broomie config validate` — Validate `config.toml`, policy bounds, and SafetyGuard whitelist integrity (exits `3` when errors exist).
- `broomie config whitelist {list | add <ENTRY> [--domain] [--dry-run] | remove <ENTRY> [--domain] [--dry-run] | clear [--domain] [--dry-run] [-y]}`
- `broomie config llm {list | add <ID> --preset <PRESET> [--protocol <openai-chat|openai-responses|anthropic-messages|gemini|ollama-chat>] [--base-url <URL>] [--model <MODEL>] [--api-key-env <VAR>] [--network-policy <local-only|trusted-cloud-https|private-network-https|custom-cidrs>] [--set-default] | set-key <ID> [--stdin | --from-env <VAR> | --clear] | use <ID> [--enable] | enable | disable | models [ID] | test [ID] | remove <ID> [--keep-key]}` *(keys are read only from masked TTY prompt, `--stdin`, or `--from-env` and stored in the OS keychain; never accepts a raw `--api-key` CLI flag)*
- `broomie diagnostics {list [--limit 50] [--level <LEVEL>] | clear [--dry-run] [-y] | bundle [--out <PATH>] [--limit 200]}`
- `broomie datasets {list | install <geoip-country-mmdb|geoip-asn-mmdb|winapp2-ini|nsrl-bloom-filter> (--path <FILE> | --url <HTTPS_URL> --sha256 <HEX>) [-y]}`

---

## Apps, Upgrades, Bundles & System Utilities

- `broomie doctor`
- `broomie backups status` *(alias `broomie backup`)* — Read-only audit of Time Machine, Restic, Borg, Kopia, Snapper, Sanoid, Proxmox Backup Server, Timeshift, Carbon Copy Cloner, Duplicacy, Duplicati, Windows File History, and Backblaze freshness, stale locks, and restore readiness.
- `broomie backup drill --tool <restic|borg|kopia|time-machine|snapper|zfs> --repo <REPO_OR_VOLUME> [--snapshot <ID>] [--dry-run] [-y]` — Opt-in sandboxed restore drill restoring 3 representative samples (large file, dotfile, deep nested path) into an ephemeral `0o700` sandbox with BLAKE3 verification, decryption-key readiness check, RTO timing, zero writes to the source repository, and automatic sandbox cleanup (`backup_drill_runs` in `SCHEMA_V15`).
- `broomie backup audit` — Read-only 3-2-1 coverage gap audit cross-checking backup excludes against dev crown jewels (`~/.ssh`, `~/.gnupg`, dirty Git repos, SQLite DBs, Docker volumes).
- `broomie history [--limit 30] [--cleaner <ID>] [--outcome <OUTCOME>] [--mode <MODE>] [--session <ID>] [--verify-chain]` *(with `--verify-chain`, verifies the BLAKE3 hash-chained audit ledger and exits non-zero on tamper)*
- `broomie optimize` / `broomie optimize apply <ID> [--dry-run] [--elevate] [--password-stdin] [-y] [--snapshot | --no-snapshot]` / `broomie optimize wsl-compact [--prune-docker] [--distro <NAME>...] [-y]`
- `broomie uninstall [APP] [--remnants-only] [--keep-data] [--orphans] [--reset] [--force <PATH>] [--dry-run] [-y] [--snapshot | --no-snapshot]`
- `broomie uninstall trace {start <LABEL> [--root <DIR>...] [--out <FILE>] | diff <APP_NAME> --baseline <FILE> | list [--limit 25] | delete <ID>}`
- `broomie outdated [--exit-code]`
- `broomie upgrade [--apply] [--dry-run] [-y] [--manager <M>...] [--exclude-manager <M>...] [--pin <PKG>...] [--skip-version <PKG@VER>...] [--include-skipped] [--min-age-days <N>] [--snapshot] [--remote <HOST_SPEC>... [--pre-hook <HOOK>] [--post-hook <HOOK>]]`
- `broomie bundle {export [--out <FILE>] | diff <BASELINE_FILE> | verify <BASELINE_JSON>}`
- `broomie startup {list | enable <ID> [--dry-run] [-y] | disable <ID> [--dry-run] [-y]}`
- `broomie autostart {status | enable [--mode daemon|gui|sentinel] [--dry-run] [-y] | disable [--dry-run] [-y]}`
- `broomie cloud {summary | dehydrate [--dry-run] [-y]}`
- `broomie privacy {domains | traces [--clean] [--dry-run] [-y]}`
- `broomie extensions list`
- `broomie update [--check | --apply | --stage-only] [--channel stable|beta] [--force] [-y] [--repo era-oss/broomie]` *(verifies `SHA256SUMS.minisig` fail-closed, renders TTY progress on stderr, stages `update_handoff.json`, and dispatches the pure-Rust post-exit trampoline for pending Windows MSI installers)*
- `broomie touchid [status|enable|disable] [--dry-run] [--elevate] [--password-stdin] [-y]` *(macOS)*
- `broomie slim [PATH] [--apply] [--dry-run] [--password-stdin] [-y]` *(macOS Apple Silicon)*
- `broomie permissions {status [--path <PATH>] | stabilize-signing [--path <PATH>] [--trust-codesign] [--reset-tcc] [-y]}` *(macOS TCC permissions & persistent code-signing stabilization)*

---

## Pro Data Recovery (`broomie recover`), `vault` & `smart`

### `broomie smart`
- `broomie smart` — Sample predictive S.M.A.R.T. health, Backblaze counters & trends.
- `broomie smart story [--device <DEVICE>]` — Plain-English DriveDx narrative & estimated SSD lifetime left.
- `broomie smart trim-bench [--device <DEVICE>] [--benchmark-dir <DIR>]` — TRIM/discard probe + healthy-only sequential benchmark.
- `broomie smart rma-bundle <OUT_PATH> [--device <DEVICE>]` — Export RMA diagnostic bundle (`.zip`, `.pdf` 1.4, `.md`, or `.json`).
- `broomie smart evacuate --source <DIR> --dest <DIR> [--device <DEVICE>] [--allow-unknown-dest] [--include-disk-image-fallback] [--dry-run] [-y]` — Strictly `O_RDONLY` source evacuation to a separate drive.
- `broomie smart history [--device <DEVICE>] [--limit 90]` — Query persisted Scrutiny-class S.M.A.R.T. time-series velocity, estimated remaining lifetime (days), read-only `smartctl -l error` / `smartctl -l selftest` (NVMe 2.0 / smartmontools 7.5), and USB UASP `-d sat` bridge diagnostics.
- `broomie smart surface-scan <SOURCE> [--chunk-bytes 1048576] [--bins 64] [--max-bytes <B>] [--start-offset 0]` — Strictly `O_RDONLY` sequential sector read-latency profiler (`<50ms` healthy, `50-200ms` moderate, `200ms-1s` slow/weak, `>1s`/EIO critical) with mandatory thermal pause (`>55°C` pause / `<=48°C` resume).

### `broomie vault`
- `broomie vault protect <PATH> [--watched-root <DIR>]`
- `broomie vault list [--limit 25]`
- `broomie vault restore <ENTRY_ID> [--dest <PATH>] [--conflict rename|skip] [--dry-run] [-y]`
- `broomie vault prune [-y]`

### `broomie recover`
All 22 recovery subcommands operate strictly `O_RDONLY` on source media (`unlock` and inline `--unlock-*` flags always execute in-process with guaranteed volume closure on exit so credentials never cross daemon IPC):

| Subcommand | Purpose & Key Flags |
| :--- | :--- |
| `undo` | `[--session <ID>] [--dry-run] [-y]` — 1-click undo of a Broomie Trash audit session. |
| `trash` | `[--search <Q>] [--empty] [--restore <ID,...>] [--dest <DIR>] [--conflict rename\|skip] [--dry-run] [-y]` |
| `snapshots list` | List Btrfs/Snapper/Timeshift, ZFS, APFS (`tmutil`), and VSS snapshots. |
| `snapshots browse` | `<SNAPSHOT_ID> [REL_PATH]` |
| `snapshots restore` | `<SNAPSHOT_ID> <REL_PATHS...> --dest <DIR> [--conflict rename\|skip] [--dry-run] [-y]` |
| `snapshot-history` | `[PATTERN] [--regex] [--provider snapper\|timeshift\|zfs\|apfs\|vss] [--limit 100] [--diff-base <ID> --diff-target <ID>]` — Unified point-in-time file-history search and cross-snapshot diff across Snapper, ZFS, APFS, VSS, and Timeshift. |
| `drives` | `[--inspect <PATH>] [--unlocked-session <ID>] [--unlock-passphrase-stdin \| --unlock-recovery-key-stdin \| --unlock-key-file <FILE>] [--unlock-kind ...] [--unlock-offset <B>] [--unlock-length <B>]` |
| `scan` | `<SOURCE> [--mode unused\|full] [--types image,doc,archive,audio,video,db,other] [--resume <ID>] [--allow-failing-drive] [--nsrl-bloom] [--unlocked-session <ID>] [--unlock-*] [--detach]` *(aliases: `document`, `database`)* |
| `export` | `<SESSION_ID> --dest <DIR> [--ids <ID,...>] [--conflict rename\|skip] [--allow-unknown-dest] [--unlocked-session <ID>] [--dry-run] [-y]` |
| `image` / `ddrescue` | `<SOURCE> --out <IMG> [--map <MAP>] [--ddrescue] [--domain-map <MAPFILE>] [--allocated-only] [--fill-mode <MARKER>] [--thermal-pause <C>] [--thermal-resume <C>] [--retries <N>] [--skip-size <B>] [--block-size <B>] [--allow-unknown-dest] [--force] [--dry-run] [-y] [--detach]` |
| `partitions` | `<SOURCE> [--scan-partition <INDEX>] [--mode unused\|full] [--unlocked-session <ID>] [--unlock-*]` |
| `sessions` | `{list [--limit 25] | show <ID> [--category <CAT>] [--recoverability <LEVEL>] [--search <QUERY>] [--limit 100] [--offset 0] | delete <ID> [--dry-run] [-y]}` |
| `repair-mp4` *(alias `untrunc`)* | `--broken <FILE> --reference <FILE> --out <FILE> [--strategy strict\|interleaved\|headerless] [--dry-run] [-y]` |
| `macb` | `<SOURCE> [--cluster-window-secs 300] [--csv] [--unlocked-session <ID>] [--unlock-*] [--allow-failing-drive]` |
| `search` | `<SOURCE> --pattern <PAT>... [--regex] [-i] [--context-bytes 32] [--max-hits 200] [--raw] [--unlocked-session <ID>] [--unlock-*]` |
| `snapper` | `{diff [--config root] <PRE> <POST> | rollback [--config root] <ID> [--dry-run] [-y]}` |
| `unlock` | `<SOURCE> [--kind luks2\|bitlocker\|filevault] (--passphrase-stdin \| --recovery-key-stdin \| --key-file <FILE>) [--offset <B>] [--length <B>] [--scan [--mode unused\|full] [--nsrl-bloom]] [--exec-partitions] [--exec-search <PAT>... [--exec-regex] [--exec-ignore-case]] [--exec-macb] [--exec-hex [--hex-offset <B>] [--hex-length <N>]]` |
| `lock` | `<SESSION_ID>` — Close an in-RAM unlocked recovery volume session ID. |
| `hex` | `<SOURCE> [--offset <B>] [--length <N>] [--unlocked-session <ID>] [--unlock-*]` — Read bounded read-only hex bytes. |
| `check-dest` | `<SOURCE> <DEST_DIR> [--unlocked-session <ID>] [--unlock-*]` — Check drive isolation between source and destination. |
| `reload-rules` | `[--path <FILE>]` — Reload external custom carving signature rules. |
| `acr-stitch` | `<SOURCE> --out <DIR> [--include-lrv] [--allow-unknown-dest] [--max-gap-bytes 16M] [--fps 30] [--unlocked-session <ID>] [--dry-run] [-y]` |
| `raid-scan` | `--level <raid0\|raid1\|raid5\|raid6\|raid10> --disk <PATH_OR_MISSING>... [--layout <LAYOUT>] [--chunk-size 64K] [--sector-size 512] [--data-offset 0] [--raid10-copies 2] [--mode unused\|full] [--types ...] [--inspect-only] [--unlocked-session <ID>]` *(`--level` aliases `0\|1\|5\|6\|10`; `--disk` accepts `none`/`-` for missing slots)* |
| `raid-solve` | `--disk <PATH>... [--chunk-sizes 16K,64K,...] [--data-offset 0] [--max-permutations 720] [--top 5] [--sector-size 512]` — Blind RAID geometry solver ranking candidate levels, layouts, chunk sizes, and disk orders when `mdadm`/LVM superblocks are wiped. |
| `session` | `{export <SESSION_OR_JSON> --out <FILE.bscan> \| import <FILE.bscan> [--out-json <FILE>] [--limit 50]}` — Export/import deterministic BLAKE3-verified `.bscan` portable scan sessions (strictly excluding in-RAM decryption keys). |
| `remote-scan` | `<SSH_URI> [--mode unused\|full] [--types ...] [--identity <KEY_FILE>] [--chunk-size 1M] [--connect-timeout 15] [--max-candidates <N>] [--export-to <LOCAL_DIR>] [--save-bscan <FILE.bscan>] [--dry-run] [-y]` — Read-only remote NAS block-stream scanning over hardened `ssh://` (`StrictHostKeyChecking=yes`, local-only extraction). |
| `rollback-snapshot` | `<REF> [-y]` — Roll back or restore files from a `PreMutationGuard` `SnapshotRef` (inline JSON, `@FILE`/path, or `-` for stdin). |

---

## MCP, Secret Wrapper, Helper, Daemon & Shell Tooling

- `broomie mcp [--profile core|dev|security|recovery|full] [--transport stdio|streamable-http] [--bind 127.0.0.1:8787] [--bearer-token-env BROOMIE_MCP_TOKEN] [--allowed-origin <ORIGIN>...]` — Run the 66-tool strictly read-only MCP server over stdio (default) or opt-in authenticated Streamable HTTP (`2025-06-18`) + SSE.
- `broomie mcp install [--client all|claude|cursor|codex|windsurf|zed|antigravity] [--profile core|dev|security|recovery|full] [--dry-run] [--uninstall]` — Configure or uninstall Broomie's read-only MCP server in detected AI coding-agent client configs with automatic CoW backup.
- `broomie sandbox-run [--allow-read <PATH>] [--allow-write <PATH>] [--flight] [--deny-network] [--dry-run] [--json] -- <COMMAND> [ARGS...]` — Execute a command inside Broomie's unprivileged OS-native sandbox (Linux Landlock LSM / `bwrap` fallback, macOS Seatbelt SBPL, Windows Restricted Token + Job Object) with deny-by-default credential isolation and optional pre-session CoW `Agent Flight Recorder` checkpoint (`--flight`).
- `broomie secret-run --service <S> --key <K> [--env <VAR>] [--sandbox] [--flight] [--allow-read <PATH>] [--allow-write <PATH>] -- <COMMAND> [ARGS...]` — Pre-runtime OS Keychain secret injection via child environment, optionally chained with a pre-session CoW `Agent Flight Recorder` checkpoint (`--flight`) and Broomie's OS-native sandbox (`--sandbox`).
- `broomie helper {status | install [--dry-run] [-y] | uninstall [--dry-run] [-y]}` — Manage the opt-in minimal-privilege `broomie-helper` service.
- `broomie daemon {run [--idle-timeout <S> | --no-idle-exit] [--embed-sentinel] [--headless] | start [--idle-timeout <S> | --no-idle-exit] [--embed-sentinel] [--headless] | stop [--force] | status | jobs | attach <JOB_ID> | cancel <JOB_ID> | schema}` *(note: `daemon attach --json` streams NDJSON one event per line immediately)*
- `broomie skill install [--harness claude|codex|cursor|antigravity|all | --dir <PATH>] [--dry-run]` — Install Broomie's embedded official Agent Skill (`SKILL.md`) into standard harness skill directories or a custom directory.
- `broomie integrations context-menu {status | install [--dry-run] | uninstall [--dry-run]}` — Inspect, install, or remove strictly user-scope file-manager context menus (macOS Finder Quick Actions, Linux Dolphin/Nautilus, Windows Explorer `HKCU`).
- `broomie completions <bash|zsh|fish|powershell|elvish>` — Generate shell completions.
- `broomie manpage` — Generate deterministic `man(1)` roff manual page on stdout.

## Related Guides

- [Integrations & Launchers](integrations.md) · [MCP & Helper Guide](mcp-and-helper-guide.md) · [Recovery & Homelab Guide](recovery-and-homelab-guide.md) · [Safety Model](safety-model.md) · [Vietnamese CLI Reference](vi/cli-reference.md)
