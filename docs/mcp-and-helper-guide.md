# MCP Server (`2025-06-18`), `secret-run`, Signed Proposals & Opt-In Helper Guide

Broomie separates **untrusted AI inspection**, **credential-isolated execution**, **human-approved cleanup proposals**, and **optional privileged OS telemetry** into strictly isolated boundaries.

---

## 1. Strictly Read-Only MCP Server (`broomie mcp`)

`broomie mcp` runs over newline-delimited stdio JSON-RPC 2.0 (`MAX_JSON_RPC_LINE_BYTES = 2 MiB`) by default, or opt-in **Streamable HTTP** (`--transport streamable-http --bind 127.0.0.1:8787 --bearer-token-env BROOMIE_MCP_TOKEN [--allowed-origin <ORIGIN>...]`) against `RealCoreBackend::new_read_only()`:

- **Zero Disk Writes**: Creates, modifies, or deletes **0 bytes** across `telemetry.db`, `operations.log`, `quarantine/`, and `proposal.key`.
- **Zero `broomie-helper` Dependency**: `crates/broomie-mcp/Cargo.toml` has zero dependency on `broomie-helper` (and zero transitive `trash`, `broomie-i18n`, `ureq`, `reqwest`, `hyper`, or `axum`), and `broomie mcp` never opens or connects to helper IPC sockets or the background daemon.
- **Opt-In Streamable HTTP (`2025-06-18`) Security**: Built purely on `tokio::net::TcpListener` + HTTP/1.1 + SSE framing (`POST /mcp`, `GET /mcp`, `DELETE /mcp`, `GET /healthz`, `Mcp-Session-Id`). Refuses startup if `--bearer-token-env` is unset or empty, enforces constant-time Bearer token auth (`401`), strict `Origin` & `Host` DNS-rebinding checks (`403`), `1 MiB` body cap (`413`), and connection limits.
- **MCP Spec `2025-06-18` Protocol Negotiation & Capabilities**:
  - `initialize` advertises `protocolVersion: "2025-06-18"` (echoing `"2024-11-05"` for backward-compatible clients) and `serverInfo: { "name": "broomie", "version": "1.1.0" }`.
  - Advertises `capabilities: { "tools": {}, "resources": { "subscribe": false, "listChanged": false }, "prompts": { "listChanged": false } }`.
- **Strict Tool Annotations, `outputSchema` & `structuredContent`**: Every one of the **66 canonical tools** declares:
  - `readOnlyHint: true`
  - `destructiveHint: false`
  - `idempotentHint: true`
  - `openWorldHint: false`
  - `inputSchema.additionalProperties: false`
  - `outputSchema` (`type: "object"`), with `tools/call` returning both human-readable JSON `content` text blocks and `structuredContent` on successful calls.
- **Progress Streaming (`notifications/progress`)**: When clients provide `params._meta.progressToken` (string or integer) on `tools/call`, long-running scan/audit tools stream JSON-RPC `notifications/progress` notifications over stdout forwarding `CoreEvent::*Progress`.
- **Consistent Pagination**: Large list tools (`broomie_scan_junk`, `broomie_list_agents`, `broomie_junk_report`, `scan_media_duplicates`, `scan_broken_files`, `broomie_list_trash`, `broomie_list_snapshots`, `broomie_list_browser_extensions` including `domain_storage.domains`, `broomie_list_git_worktrees`, `broomie_audit_*`, `broomie_list_install_traces`, `broomie_list_vault_entries`, `broomie_quarantine_list`, `broomie_list_apps`, `broomie_agent_flight_sessions`, `broomie_list_audit_logs`, `broomie_find_exact_duplicates`) accept bounded `limit`/`offset` arguments and report `total` and `has_more` metadata.
- **Path Jail, Concurrency, Rate Limiting & Timeouts**:
  - **Path Jail**: Path parameters are canonicalized/normalized, reject empty strings, null bytes, and default-blocked sensitive system/credential paths (`/etc/shadow`, `~/.ssh`, etc.) unless overridden via `BROOMIE_MCP_ALLOWED_ROOTS` and `BROOMIE_MCP_ALLOW_SENSITIVE_PATHS=true`.
  - **Concurrency Limit**: `MAX_CONCURRENT_TOOL_CALLS = 8` bounded worker execution with `notifications/cancelled` support.
  - **Per-Client Rate Limiting**: Token-bucket limiter (`DEFAULT_RATE_LIMIT_BURST = 256`, `DEFAULT_RATE_LIMIT_PER_SEC = 120.0`; overridable in `1..=10000` via `BROOMIE_MCP_RATE_LIMIT_BURST` / `BROOMIE_MCP_RATE_LIMIT_RPS`). Excess calls fail closed with JSON-RPC `-32029` and `{ "retry_after_ms": ... }`.
  - **Per-Tool Execution Timeout**: `60s` default wall-clock timeout per tool/resource execution (`DEFAULT_MCP_TOOL_TIMEOUT_SECS = 60`, overridable via `BROOMIE_MCP_TOOL_TIMEOUT_SECS`; `0` disables timeouts).
- **Fail-Closed Validation**: Unknown fields, unknown tool names, malformed resource/template URIs, non-string prompt arguments, or disallowed parameters (`deletion_mode: "permanent"` or `"shred"`, `verify_live`, `probe_live_schemas: true`, etc.) return JSON-RPC `-32602` (`InvalidParams`), `-32002` (`ResourceNotFound`), or explicit error results without mutating state.

### Curated Toolset Profiles (`--profile`) & 1-Click Setup (`broomie mcp install`)

To keep AI agent context windows lean and task-scoped, `broomie mcp` supports `--profile <core|dev|security|recovery|full>` across both stdio and Streamable HTTP transports (defaulting to `full` for 100% backward compatibility):

| Profile | Tools | Focus |
| :--- |---:| :--- |
| `core` | 12 | Health, junk/smart care, cleanup planning, disk tree, large files, optimizations, offline entity explanation, single-PID inspection, sleep blockers |
| `dev` | 15 | Coding agents, token/storage/quotas, Git worktrees, dev infra, AI models/VRAM, Nix GC roots, active sockets/dev ports, file locks, universal upgrade preview |
| `security` | 14 | Persistence, secret hygiene, privacy permissions, MCP security & firewall, quarantine metadata, audit chain, causal forensics, network timeline, policy validation, PUP scan, startup entries |
| `recovery` | 12 | OS Trash, CoW snapshots & diffs, Recovery Vault, lost partitions, SMART story, backup health, ZFS/Btrfs pools, disk forecast, volume space breakdown, broken files, install traces |
| `full` | 66 | All strictly read-only MCP tools (default) |

Configure supported AI coding agents in one command with automatic `SafetyGuard` validation and Copy-on-Write timestamped backups:

```bash
broomie mcp install --dry-run                             # Preview changes across detected clients
broomie mcp install --client cursor --profile dev         # Install dev profile for Cursor
broomie mcp install --client all --profile core           # Install core profile for all detected clients
broomie mcp install --client cursor --uninstall           # Cleanly remove Broomie entry (with CoW backup)
```

Supported `--client` targets: `claude` (`~/.claude.json` & Claude Desktop), `cursor` (`~/.cursor/mcp.json`), `codex` (`~/.codex/config.toml`), `windsurf` (`~/.codeium/windsurf/mcp_config.json`), `zed` (`~/.config/zed/settings.json`), `antigravity` (`~/.gemini/antigravity/mcp_config.json`), and `all`.

### Client Configuration Example (`.mcp.json` / Claude / Cursor / Zed)

```json
{
  "mcpServers": {
    "broomie": {
      "command": "broomie",
      "args": ["mcp", "--profile", "full"]
    }
  }
}
```

### Complete Catalog of All 66 Read-Only MCP Tools

All 41 original tools remain 100% backward-compatible. The 4 legacy unprefixed tools (`find_large_files`, `scan_optimizations`, `scan_media_duplicates`, `scan_broken_files`) keep their canonical names in `tools/list` and also accept `broomie_`-prefixed aliases (`broomie_find_large_files`, `broomie_scan_optimizations`, `broomie_scan_media_duplicates`, `broomie_scan_broken_files`) in `tools/call`:

| # | Tool Name | Category | Description & Bounds |
|---:| :--- | :--- | :--- |
| 1 | `broomie_system_health` | Health & Telemetry | Platform profile, CPU/RAM/swap/disk/network/temps, `SystemHealthScore`, hidden-space insights, hardware/predictive SMART, process sockets, Sentinel, autostart. |
| 2 | `broomie_smart_care` | Health & Telemetry | Read-only Smart Care assessment (`Safe` items, optimizations, agent anomalies, `SystemHealthScore`). |
| 3 | `broomie_smart_care_context` | Health & Telemetry | Evaluate battery, quiet hours, active coding agents, and low-disk alerts (`policy_override` optional). |
| 4 | `broomie_space_reclaimed_analytics` | Health & Telemetry | Trailing daily & per-cleaner reclaimed-space aggregation (`days`: `1..=365`, default `30`). |
| 5 | `broomie_sample_process_bandwidth` | Health & Telemetry | Zero-driver per-process & per-host bandwidth (`top`: `1..=100`, default `15`; `enable_packet_probe: false`). |
| 6 | `broomie_sample_deep_sensors` | Health & Telemetry | Apple Silicon rootless sensors, Linux PSI stalls, GPU/VRAM & NPU telemetry. |
| 7 | `broomie_profile_boot_time` | Health & Telemetry | Firmware/loader/kernel/userspace boot phases, slowest services & critical path. |
| 8 | `broomie_smart_story` | Health & Telemetry | Plain-English S.M.A.R.T. health narrative & thermal diagnostics (`device_id` optional, `run_benchmark: false`). |
| 9 | `broomie_backup_health` | Health & Telemetry | Read-only backup provider inventory, freshness age, stale locks, and readiness report (`BackupHealthReport`). |
| 10 | `broomie_scan_junk` | Cleaning & Rules | Read-only junk scan (`profile`: `quick\|dev\|deep\|privacy`; `limit`: `1..=1000`, `offset`: `>= 0`). |
| 11 | `broomie_junk_report` | Cleaning & Rules | Junk Radar top disk writers & hot-directory growth (`since`: `24h\|7d\|30d`; `limit`/`offset`). |
| 12 | `broomie_plan_cleanup` | Cleaning & Rules | Deterministic SHA-256 `CleanupPlan` (`profile`: `quick\|deep\|dev\|privacy`; `deletion_mode`: `trash\|dry_run` only). |
| 13 | `broomie_propose_cleanup_plan` | Cleaning & Rules | Read-only `SignedCleanupProposal` (`profile`: `quick\|deep\|dev\|privacy`, `trash\|dry_run` only, `persisted: false`, `uri_resolvable: false`, `handoff_mode: "file"`, never creates `proposal.key`). |
| 14 | `broomie_lint_cleanerml` | Cleaning & Rules | Static CleanerML XML parser & safety linter (`xml` <= `256 KiB`, zero disk writes). |
| 15 | `scan_optimizations` | Cleaning & Rules | Host-specific system/storage optimization findings (`alias`: `broomie_scan_optimizations`). |
| 16 | `find_large_files` | Disk & Cloud | Large & optionally old files (`min_size_mb`, `min_age_days`, `top`: `1..=200`; `alias`: `broomie_find_large_files`). |
| 17 | `scan_media_duplicates` | Disk & Cloud | Perceptual image/audio/video duplicate scanner (`max_hamming_distance`: `0..=16`, `include_video`, `limit`/`offset`, `total`/`has_more`; `alias`: `broomie_scan_media_duplicates`). |
| 18 | `scan_broken_files` | Disk & Cloud | Structurally corrupted PNG/JPEG/ZIP/PDF & magic-byte extension mismatches (`limit`/`offset`, `total`/`has_more`; `alias`: `broomie_scan_broken_files`). |
| 19 | `broomie_scan_disk_tree` | Disk & Cloud | Recursive read-only directory tree sizing (`root` optional, `max_depth`: `1..=64`, default `4`, progress streaming). |
| 20 | `broomie_find_exact_duplicates` | Disk & Cloud | Exact BLAKE3 content-hash duplicate group finder (`root` optional, `min_bytes`, `limit`/`offset`, `total`/`has_more`). |
| 21 | `broomie_volume_space_breakdown` | Disk & Cloud | Total/used/available/purgeable, APFS snapshots/siblings, hidden-space reconciliation, Btrfs qgroups. |
| 22 | `broomie_cloud_storage_summary` | Disk & Cloud | Hydrated bytes/counts & dataless placeholders across iCloud, Dropbox, OneDrive, Google Drive. |
| 23 | `broomie_diff_disk_snapshots` | Disk & Cloud | List saved disk snapshots or diff `before_id` vs `after_id` / live directory (`limit`/`max_entries`: `1..=200`). |
| 24 | `broomie_package_disk_ownership` | Disk & Cloud | Map files under `root` to owning OS packages (`pacman`/`dpkg`/`rpm`) vs unpackaged (`max_files`: `1..=50000`). |
| 25 | `broomie_causal_forensics` | Disk & Cloud | Read-only causal forensics correlation graph across storage growth, processes & events (`since_hours`: `1..=720`, default `24`). |
| 26 | `broomie_list_agents` | Coding Agents | List 40+ coding-agent harness process trees (`anomalies_only`, `limit`/`offset`). |
| 27 | `broomie_agent_usage_summary` | Coding Agents | Read-only `ccusage` token, prompt-cache hit ratio, 5h burn-rate & USD summary without writing offsets. |
| 28 | `broomie_scan_agent_storage` | Coding Agents | Coding-agent storage footprints (Cursor, Claude, Cline, Roo) & cleanup advisories. |
| 29 | `broomie_agent_flight_sessions` | Coding Agents | Read-only AI agent flight-recorder session summaries (`limit`: `1..=500`, `offset`, `total`/`has_more`). |
| 30 | `broomie_agent_quotas` | Coding Agents | Read-only evaluation of configured AI agent storage & process quotas (`EvaluateAgentQuotas`). |
| 31 | `broomie_list_ai_models` | Coding Agents | Local LLM weights (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), orphan blobs & dupes (`limit`/`offset`). |
| 32 | `broomie_gguf_vram_advisor` | Coding Agents | Read-only host RAM/VRAM model fit evaluation across discovered local GGUF/AI models (`AssessAiModelsVramFit`). |
| 33 | `broomie_list_git_worktrees` | Coding Agents | Orphaned Git worktrees & `.git/objects` bloat under `roots` (`limit`/`offset`, `total`/`has_more`). |
| 34 | `broomie_dev_infra_summary` | Coding Agents | Xcode/simulators, Android/Gradle, toolchain stores, containers & VM disk usage. |
| 35 | `broomie_list_apps` | Apps, Net & Locks | Installed application inventory and sizes (`limit`/`offset`, `total`/`has_more`). |
| 36 | `broomie_list_browser_extensions` | Apps, Net & Locks | Installed browser extensions + permission risk flags (`include_domains`, `limit`/`offset`/`total`/`has_more` on extensions & domains). |
| 37 | `broomie_list_install_traces` | Apps, Net & Locks | Saved pre/post-install filesystem trace records (`limit`: `1..=200`, `offset`, `total`/`has_more`). |
| 38 | `broomie_plan_universal_upgrade` | Apps, Net & Locks | Universal upgrade preview honoring `managers`, `pinned_packages` & `min_release_age_days`. |
| 39 | `broomie_export_machine_bundle` | Apps, Net & Locks | Declarative `MachineBundle` JSON returned in-response without writing to disk. |
| 40 | `broomie_file_locks` | Apps, Net & Locks | User-space File Locksmith inspection for `target_paths` (`1..=256` paths; never connects to `broomie-helper`). |
| 41 | `broomie_network_timeline_summary` | Apps, Net & Locks | Network Time Machine rollups & anomaly alerts (`since_hours`: `1..=720`, `bucket_secs`: `60..=86400`). |
| 42 | `broomie_audit_persistence` | Security & Quarantine | Local OS persistence & code-signature/package-owner trust audit (`limit`/`offset`, `total`/`has_more`; never calls VirusTotal). |
| 43 | `broomie_audit_secret_hygiene` | Security & Quarantine | Redacted secret & weak SSH permission audit (`max_files`: `1..=2000`, `limit`/`offset`, `total`/`has_more`; `verify_live` never permitted). |
| 44 | `broomie_audit_permissions` | Security & Quarantine | OS privacy permissions audit (`limit`/`offset`, `total`/`has_more`; TCC, ConsentStore, Flatpak overrides). |
| 45 | `broomie_mcp_security_audit` | Security & Quarantine | Offline MCP BLAKE3 pinning drift, prompt-injection/steganography & toxic-flow audit (`probe_live_schemas: false`). |
| 46 | `broomie_mcp_firewall` | Security & Quarantine | Runtime MCP process/config drift & firewall alert report (`SampleMcpFirewall`). |
| 47 | `broomie_helper_status` | Security & Quarantine | Read-only helper opt-in status (`mcp_isolated: true, connected: false`; never connects to `broomie-helper`). |
| 48 | `broomie_list_audit_logs` | Security & Quarantine | Read-only cleanup/safety audit records from `telemetry.db` (`limit`/`offset`, `total`/`has_more`). |
| 49 | `broomie_verify_audit_chain` | Security & Quarantine | Cryptographic tamper-evident audit chain verification report (`VerifyAuditChain`). |
| 50 | `broomie_quarantine_list` | Security & Quarantine | Quarantine vault metadata records only (`status_filter`, `limit`: `1..=500`, `offset`, `total`/`has_more`; never decrypts `.bqv`). |
| 51 | `broomie_list_trash` | Recovery Discovery | OS Trash / Recycle Bin entries + undoable Broomie sessions (`limit`: `1..=1000`, `offset`). |
| 52 | `broomie_list_snapshots` | Recovery Discovery | Discovered CoW/shadow snapshots (Btrfs, ZFS, APFS, VSS, paginated). |
| 53 | `broomie_list_vault_entries` | Recovery Discovery | CoW Recovery Vault entries & expiry metadata (`limit`: `1..=500`, `offset`, `total`/`has_more`). |
| 54 | `broomie_search_lost_partitions` | Recovery Discovery | Read-only GPT, backup GPT, MBR & boot-sector signature discovery (`source_path` required). |
| 55 | `broomie_forecast_disk` | Health & Telemetry | Predictive disk-exhaustion ETA (Theil-Sen + EWMA), confidence, top Junk Radar culprits & Buy +N Days impact (`mount`, `lookback_days`: `1..=365`). |
| 56 | `broomie_pool_health` | Health & Telemetry | Read-only ZFS & Btrfs pool status, capacity, scrub age, error counters, ARC stats & snapshot retention advisories (`InspectStoragePools`). |
| 57 | `broomie_fleet_status` | Homelab & Policy | Read-only zero-port SSH homelab fleet status across configured targets (`inventory_path`, `tag`). |
| 58 | `broomie_policy_validate` | Homelab & Policy | Secret-free Policy-as-Code (`policy.toml` / `.broomie.toml`) validator (`path` required, `repo_root` optional). |
| 59 | `broomie_nix_gcroots` | Coding Agents | Read-only Nix `/nix/var/nix/gcroots/auto` GC-root pin attribution (`.direnv`, `.devenv`, `.devbox`, `lorri`, `result`) & store sizes. |
| 60 | `broomie_list_policy_envelopes` | Homelab & Policy | Read-only inspector listing locally signed Two-Tier policy envelopes, Ed25519 verification/expiry/revocation status, allowed categories, and daily reclaimed budget usage. |
| 61 | `broomie_list_startup` | Apps, Net & Locks | Read-only inventory of OS login startup items and user background services (`limit`/`offset`, `total`/`has_more`). |
| 62 | `broomie_sample_sockets` | Coding Agents | Live active TCP/UDP sockets, listening dev ports, and optional local network interface/WiFi/neighbor context (`include_network_context`, `limit`/`offset`). |
| 63 | `broomie_sample_sleep_blockers` | Health & Telemetry | Active OS sleep/idle power assertions blocking system sleep (`limit`/`offset`, `total`/`has_more`). |
| 64 | `broomie_inspect_process` | Apps, Net & Locks | Deep single-PID process inspection (`pid` required: cmdline, exe, cwd, CPU/RAM/disk I/O, listening ports, enriched remotes). |
| 65 | `broomie_explain_entity` | Cleaning & Rules | Strictly offline `explainer.toml` plain-English dictionary lookup (`kind`: `process\|persistence\|cleaner`, `identifier` required; zero network/LLM calls). |
| 66 | `broomie_scan_pup` | Security & Quarantine | Offline local PUP/adware hotspot & browser extension scan (`custom_roots` optional, `limit`/`offset`, `total`/`has_more`). |

### Read-Only MCP Resources & Resource Templates

All resource reads return `mimeType: "application/json"`, perform zero disk writes, and scrub all credentials:

| URI / Template | Discovery Method | Description |
| :--- | :--- | :--- |
| `broomie://health` | `resources/list` | Combined live `SystemHealthOutput` and optional `BackupHealthReport`. |
| `broomie://config` | `resources/list` | `BroomieConfig` JSON with API keys, webhook URLs, tokens, URL userinfo, and custom headers redacted (`"[REDACTED]"`). |
| `broomie://logs/recent` | `resources/list` | Up to 100 recent diagnostic log entries scrubbed via `redact_diagnostic_text`. |
| `broomie://snapshots` | `resources/list` | Combined OS/CoW recovery snapshots (`ListSnapshots`) and saved disk snapshots (`ListDiskSnapshots`). |
| `broomie://backups/status` | `resources/list` | Full `BackupHealthReport` JSON (`AuditBackups`). |
| `broomie://forecast` | `resources/list` | Current predictive disk-exhaustion forecast JSON (`DiskForecastReport`, `ForecastDiskExhaustion`). |
| `broomie://plan/{hash}` | `resources/templates/list` | Resolves an already-persisted signed cleanup proposal (`VerifySignedCleanupProposal`) by BLAKE3 hash without disk writes (`-32002` when missing, `-32602` on malformed/traversal URIs). |

### Structured Diagnostic Prompt Workflows (`prompts/list`, `prompts/get`)

Four read-only workflows guide AI assistants using strictly string-typed optional arguments:

| Prompt Name | Optional Arguments | Workflow Focus |
| :--- | :--- | :--- |
| `triage-disk-bloat` | `root`, `min_size_mb` | Correlate `broomie://health`, `broomie_scan_disk_tree`, `find_large_files`, `broomie_find_exact_duplicates`, `broomie_scan_agent_storage`, and `broomie_dev_infra_summary`. |
| `audit-agent-security` | `project_roots`, `max_files` | Audit `broomie_mcp_security_audit`, `broomie_mcp_firewall`, `broomie_audit_secret_hygiene`, `broomie_audit_persistence`, and `broomie_audit_permissions`. |
| `prepare-safe-cleanup` | `profile`, `deletion_mode` | Check `broomie://backups/status`, `broomie_scan_junk`, `broomie_file_locks`, and emit an unpersisted `SignedCleanupProposal` via `broomie_propose_cleanup_plan`. |
| `verify-backup-readiness` | `device_id` | Cross-check `broomie://backups/status`, `broomie://snapshots`, `broomie_smart_story`, and `broomie_list_vault_entries` before any maintenance. |

---

## 2. `broomie secret-run` (OS Keychain Injection)

Never store plaintext API keys inside `.mcp.json` or agent config files. Instead, migrate secrets into your OS Keychain and wrap MCP servers with `broomie secret-run`:

```bash
broomie secret-run --service broomie.mcp.github --key GITHUB_TOKEN --env GITHUB_PERSONAL_ACCESS_TOKEN --redact-output -- npx -y @modelcontextprotocol/server-github
```

### Security & Execution Guarantees
- **Pre-Runtime Bypass**: Runs directly in `main()` before Tokio/daemon startup — never spawns the daemon, never writes `telemetry.db` or `broomie.log`, and never emits update notices on stdout/stderr.
- **Strict Identifier & Env Validation**: `--service` and `--key` must be `1..=128` ASCII `[A-Za-z0-9._:/-]`; `--env` (defaults to `--key`) must match `^[A-Za-z_][A-Za-z0-9_]*$`; secrets containing `\0` fail closed before spawning.
- **Zero Argv/Disk Leakage**: Fetches secrets via `OsKeychainBackend` (`security -i` stdin on macOS, `secret-tool` stdin on Linux, native Win32 `CredReadW` on Windows) into `zeroize::Zeroizing<String>`, injects strictly via child `Command::env`, and drops/zeroizes the buffer immediately after `spawn()`.
- **Streaming Output Redaction (`--redact-output`)**: Optional pure-Rust `aho-corasick` + `zeroize` sliding tail-overlap redactor scrubs raw, Base64, and URL-encoded secret variants (4+ bytes) across arbitrary chunk boundaries on stdout/stderr to `[REDACTED]`. Without `--redact-output`, raw stdin/stdout/stderr are inherited untouched.

---

## 2a. Opt-In Inline Stdio MCP Security Shim (`broomie mcp-guard`) & Context-Tax Profiler

Wrap third-party stdio MCP servers transparently without touching `broomie mcp`'s read-only boundary:

```bash
broomie mcp-guard --pin github --block-toxic-flow --audit -- npx -y @modelcontextprotocol/server-github
broomie mcp-guard --pin custom-srv --pin-file ~/.config/broomie/mcp_pins.json --dry-run -- node server.js
```

- **Live BLAKE3 Rug-Pull Defense**: Canonicalizes `tools/list` on handshake against `--pin-file`, `telemetry.db` `mcp_baselines`, or a 64-hex BLAKE3 digest (latching TOFU within a session if unpinned) and blocks drifted schemas with JSON-RPC `-32001`.
- **Injection & Unicode Steganography Filter**: Scans `tools/call` results and manifests using `McpPoisoningRuleset` and `detect_unicode_steganography`, blocking poisoned frames with JSON-RPC `-32002`.
- **Toxic Data-Flow Block (`--block-toxic-flow`) & Metadata Audit (`--audit`)**: Blocks `DangerousSink`/`SensitiveRead` calls after untrusted or poisoned session input (`-32003`) and writes metadata-only `AuditRecord` entries to `telemetry.db` (skipped in `--dry-run`).
- **Turn-1 MCP Context-Tax Profiler**: `broomie agents usage` (and the Agents GUI/TUI hub) attributes Turn-1 tool-schema token overhead and estimated weekly USD spend per installed MCP server across Claude, Cursor, Zed, Codex, Windsurf, and Antigravity configs.

---

## 3. Signed Cleanup Proposal Handoff (`broomie://plan/<hash>`)

AI assistants can propose safe cleanups without ever gaining delete authority:

1. **AI proposes (read-only)**: Calls `broomie_propose_cleanup_plan` (only `trash` or `dry_run` permitted; `persisted: false`, `uri_resolvable: false`, `handoff_mode: "file"`). Because MCP never writes to `telemetry.db`, unpersisted MCP proposals cannot be resolved in `telemetry.db` by `broomie plan verify broomie://plan/<hash>` or MCP `resources/read` (`broomie://plan/<hash>` resolves only proposals persisted via CLI `broomie plan --propose`); callers must save unpersisted MCP proposals verbatim to `<proposal.json>` using the explicit `verify_command_hint` / `apply_command_hint` file handoff contract.
2. **Human inspects & verifies**:
   ```bash
   broomie plan verify proposal.json
   # Note: `broomie plan verify broomie://plan/<hash>` and MCP `resources/read` on `broomie://plan/<hash>` resolve proposals persisted locally via CLI `broomie plan --propose`, not unpersisted MCP proposals.
   ```
   Broomie checks canonical payload integrity (`blake3::hash`), optional local device keyed-MAC (`blake3::keyed_hash` with `proposal.key` via `constant_time_eq_bytes`), expiry TTL, and per-item `SafetyGuard` risks.
   - Tampered payloads (`HashMismatch`), bad MACs (`SignatureMismatch`), or expired TTLs (`Expired`) **fail closed**.
   - Proposals generated in read-only mode without `proposal.key` report `UnsignedNoDeviceKey` with an explicit warning; applying requires explicit verification and human confirmation.
3. **Human approves execution**:
   ```bash
   broomie plan apply proposal.json --dry-run
   broomie plan apply proposal.json
   ```

---

## 4. Opt-In Minimal-Privilege `broomie-helper`

`broomie-helper` is **100% opt-in** and never required for normal Broomie usage. When absent, Broomie degrades cleanly to unprivileged `UserSpaceFallback` probes.

### Hardened Security Boundary
- **Peer Authentication**:
  - **Unix**: `0o700` runtime directory + `0o600` socket (`BROOMIE_HELPER_SOCKET` override validated against path traversal/permissions), verified via `SO_PEERCRED` (Linux) or `LOCAL_PEERCRED` (macOS) before parsing requests.
  - **Windows**: Named Pipe (`\\.\pipe\broomie-helper`) secured with an explicit user-SID + `SY` SDDL DACL (`build_helper_pipe_sddl`) and client token SID verification.
- **Strictly 4 Operational RPCs + `Ping`** (`#[serde(tag = "op", deny_unknown_fields)]`):
  1. `Ping` — liveness & capability handshake (`HELPER_PROTOCOL_VERSION = 1`).
  2. `StreamEbpfEvents` — bounded read-only runtime telemetry (`ProcessExec`, `FileOpen`, `SocketConnect`; `max_events <= 4096`, `timeout_ms <= 30_000`):
     - **Linux (`>= 5.8` + BTF + `CAP_BPF`/`CAP_PERFMON` or `CAP_SYS_ADMIN`)**: pure-Rust CO-RE `BPF_PROG_TYPE_TRACEPOINT` programs (`sched:sched_process_exec`, `syscalls:sys_enter_openat`, `sock:inet_sock_set_state`) backed by `BPF_MAP_TYPE_RINGBUF` (`bpf(BPF_MAP_CREATE)` + `BPF_PROG_LOAD` + `perf_event_open` / `BPF_LINK_CREATE` / `PERF_EVENT_IOC_SET_BPF`) and non-blocking `poll` + `mmap` ringbuf polling (`EbpfProbeMode::CoreEbpfActive`).
     - **Windows (Elevated / Service Context)**: opt-in read-only real-time ETW consumer (`StartTraceW` / `EnableTraceEx2` / `OpenTraceW` / `ProcessTrace`, stopping cleanly via `ControlTraceW(EVENT_TRACE_CONTROL_STOP)` on drop) subscribing to `Microsoft-Windows-Kernel-Network` and `Microsoft-Windows-Kernel-File` (`EbpfProbeMode::CoreEbpfActive`), also feeding transient file-open and network observations into MCP Runtime Behavioral Firewall and Network telemetry.
     - **Automatic `UserSpaceFallback`**: seamlessly degrades without errors to `/proc` + `NETLINK_SOCK_DIAG` (Linux), `libproc`/`lsof` (macOS), or IP Helper / handle inspection (unprivileged Windows) when `CAP_BPF`/`CAP_PERFMON`, kernel `>= 5.8`, tracepoint attach, or Admin ETW privileges are unavailable.
  3. `InspectSystemLocks` — read-only open file handles/locks (`target_paths.len() <= 256`).
  4. `AdjustPrioritySafe` — lowers priority only (`cpu_nice` in `0..=19`, `cpu_nice >= current_nice` — **never boosts**), verifies `start_time_secs` against PID reuse, enforces `target_uid == peer_uid`, and blocks PID `<= 1`, self, ancestor, realtime, audio, and compositor processes.
  5. `ReadPrivilegedSensors` — read-only hardware/NVMe/thermal sensor inspection (`device_paths.len() <= 256`).
- **Zero Destructive RPCs**: Unknown `"op"` tags (`DeleteFile`, `KillProcess`, `RunShell`, etc.) and oversized frames (`> 4 MiB`) are rejected deterministically with `HelperRejectCode::OutOfScopeRpc` / `FrameError`.

### CLI Management & Service Templates
```bash
broomie helper status
broomie helper install --dry-run   # Preview hardened systemd / LaunchDaemon / Windows service plan
broomie helper install
broomie helper uninstall
```
Reference templates are also packaged at `packaging/macos/dev.broomie.helper.plist` and generated by `broomie-helper::templates` (`CAP_BPF CAP_PERFMON CAP_SYS_NICE CAP_DAC_READ_SEARCH` with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX` on Linux; `NT AUTHORITY\LocalService` with minimal privileges on Windows).
