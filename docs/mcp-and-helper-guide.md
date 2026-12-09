# MCP Server, `secret-run`, Signed Proposals & Opt-In Helper Guide (`v1.0.0 GA`)

Broomie separates **untrusted AI inspection**, **credential-isolated execution**, **human-approved cleanup proposals**, and **optional privileged OS telemetry** into strictly isolated boundaries.

---

## 1. Strictly Read-Only MCP Server (`broomie mcp`)

`broomie mcp` runs over newline-delimited stdio JSON-RPC 2.0 (`MAX_JSON_RPC_LINE_BYTES` bounded) against `RealCoreBackend::new_read_only()`:

- **Zero Disk Writes**: Creates, modifies, or deletes **0 bytes** across `telemetry.db`, `operations.log`, `quarantine/`, and `proposal.key`.
- **Zero `broomie-helper` Dependency**: `crates/broomie-mcp/Cargo.toml` has zero dependency on `broomie-helper`, and `broomie mcp` never opens or connects to helper IPC or the background daemon.
- **Strict Tool Annotations & Schemas**: Every one of the **41 tools** declares:
  - `readOnlyHint: true`
  - `destructiveHint: false`
  - `idempotentHint: true`
  - `openWorldHint: false`
  - `inputSchema.additionalProperties: false`
- **Fail-Closed Validation**: Unknown fields, unknown tool names, or disallowed parameters (such as `deletion_mode: "permanent"` or `"shred"`, or unsupported `verify_live` flags) return JSON-RPC `-32602` (`InvalidParams`) or explicit error results without mutating state.
- **`initialize` Version**: Reports `serverInfo.name == "broomie"` and `serverInfo.version == "1.1.0"`.

### Client Configuration Example (`.mcp.json` / Claude / Cursor / Zed)

```json
{
  "mcpServers": {
    "broomie": {
      "command": "broomie",
      "args": ["mcp"]
    }
  }
}
```

### Complete Catalog of All 41 Read-Only MCP Tools

| # | Tool Name | Category | Description & Bounds |
|---:| :--- | :--- | :--- |
| 1 | `broomie_system_health` | Health & Telemetry | Platform profile, CPU/RAM/swap/disk/network/temps, `SystemHealthScore`, hidden-space insights, hardware/predictive SMART, process sockets, Sentinel, autostart. |
| 2 | `broomie_smart_care` | Health & Telemetry | Read-only Smart Care assessment (`Safe` items, optimizations, agent anomalies, `SystemHealthScore`). |
| 3 | `broomie_smart_care_context` | Health & Telemetry | Evaluate battery, quiet hours, active coding agents, and low-disk alerts (`policy_override` optional). |
| 4 | `broomie_space_reclaimed_analytics` | Health & Telemetry | Trailing daily & per-cleaner reclaimed-space aggregation (`days`: `1..=365`, default `30`). |
| 5 | `broomie_sample_process_bandwidth` | Health & Telemetry | Zero-driver per-process & per-host bandwidth (`top`: `1..=100`, default `15`). |
| 6 | `broomie_sample_deep_sensors` | Health & Telemetry | Apple Silicon rootless sensors, Linux PSI stalls, GPU/VRAM & NPU telemetry. |
| 7 | `broomie_profile_boot_time` | Health & Telemetry | Firmware/loader/kernel/userspace boot phases, slowest services & critical path. |
| 8 | `broomie_scan_junk` | Cleaning & Rules | Read-only junk scan (`profile`: `quick\|dev\|deep\|privacy`; `limit`: `1..=1000`, `offset`: `>= 0`). |
| 9 | `broomie_junk_report` | Cleaning & Rules | Junk Radar top disk writers & hot-directory growth (`since`: `24h\|7d\|30d`). |
| 10 | `broomie_plan_cleanup` | Cleaning & Rules | Deterministic SHA-256 `CleanupPlan` (`profile`: `quick\|deep\|dev\|privacy`; `deletion_mode`: `trash\|dry_run` only). |
| 11 | `broomie_propose_cleanup_plan` | Cleaning & Rules | Read-only `SignedCleanupProposal` (`profile`: `quick\|dev\|deep\|privacy`, `trash\|dry_run` only, `persisted: false`, `uri_resolvable: false`, `handoff_mode: "file"`, never creates `proposal.key`). |
| 12 | `broomie_lint_cleanerml` | Cleaning & Rules | Static CleanerML XML parser & safety linter (`xml` <= `256 KiB`, zero disk writes). |
| 13 | `scan_optimizations` | Cleaning & Rules | Host-specific system/storage optimization findings with root cause, evidence & impact. |
| 14 | `find_large_files` | Disk & Cloud | Large & optionally old files (`min_size_mb`, `min_age_days`, `top`: `1..=200`). |
| 15 | `scan_media_duplicates` | Disk & Cloud | Perceptual image/audio/video duplicate scanner (`max_hamming_distance`: `0..=16`, `include_video`). |
| 16 | `scan_broken_files` | Disk & Cloud | Structurally corrupted PNG/JPEG/ZIP/PDF & magic-byte extension mismatches. |
| 17 | `broomie_volume_space_breakdown` | Disk & Cloud | Total/used/available/purgeable, APFS snapshots/siblings, hidden-space reconciliation, Btrfs qgroups. |
| 18 | `broomie_cloud_storage_summary` | Disk & Cloud | Hydrated bytes/counts & dataless placeholders across iCloud, Dropbox, OneDrive, Google Drive. |
| 19 | `broomie_diff_disk_snapshots` | Disk & Cloud | List saved disk snapshots or diff `before_id` vs `after_id` / live directory (`limit`/`max_entries`: `1..=200`). |
| 20 | `broomie_package_disk_ownership` | Disk & Cloud | Map files under `root` to owning OS packages (`pacman`/`dpkg`/`rpm`) vs unpackaged (`max_files`: `1..=50000`). |
| 21 | `broomie_list_agents` | Coding Agents | List 40+ coding-agent harness process trees (`anomalies_only` filter). |
| 22 | `broomie_agent_usage_summary` | Coding Agents | Read-only `ccusage` token, prompt-cache hit ratio, 5h burn-rate & USD summary without writing offsets. |
| 23 | `broomie_scan_agent_storage` | Coding Agents | Coding-agent storage footprints (Cursor, Claude, Cline, Roo) & cleanup advisories. |
| 24 | `broomie_list_ai_models` | Coding Agents | Local LLM weights (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), orphan blobs & dupes (`limit`/`offset`). |
| 25 | `broomie_list_git_worktrees` | Coding Agents | Orphaned Git worktrees & `.git/objects` bloat under `roots`. |
| 26 | `broomie_dev_infra_summary` | Coding Agents | Xcode/simulators, Android/Gradle, toolchain stores, containers & VM disk usage. |
| 27 | `broomie_list_browser_extensions` | Apps, Net & Locks | Installed browser extensions + permission risk flags (`include_domains`, `limit`/`offset`). |
| 28 | `broomie_list_install_traces` | Apps, Net & Locks | Saved pre/post-install filesystem trace records (`limit`: `1..=200`). |
| 29 | `broomie_plan_universal_upgrade` | Apps, Net & Locks | Universal upgrade preview honoring `managers`, `pinned_packages` & `min_release_age_days`. |
| 30 | `broomie_export_machine_bundle` | Apps, Net & Locks | Declarative `MachineBundle` JSON returned in-response without writing to disk. |
| 31 | `broomie_file_locks` | Apps, Net & Locks | User-space File Locksmith inspection for `target_paths` (`1..=256` paths; never connects to `broomie-helper`). |
| 32 | `broomie_network_timeline_summary` | Apps, Net & Locks | Network Time Machine rollups & anomaly alerts (`since_hours`: `1..=720`, `bucket_secs`: `60..=86400`). |
| 33 | `broomie_audit_persistence` | Security & Quarantine | Local OS persistence & code-signature/package-owner trust audit (never calls VirusTotal). |
| 34 | `broomie_audit_secret_hygiene` | Security & Quarantine | Redacted secret & weak SSH permission audit (`max_files`: `1..=2000`; `verify_live` never permitted). |
| 35 | `broomie_audit_permissions` | Security & Quarantine | OS privacy permissions audit (macOS TCC, Windows ConsentStore, Linux Flatpak overrides). |
| 36 | `broomie_mcp_security_audit` | Security & Quarantine | Offline MCP BLAKE3 pinning drift, prompt-injection/steganography & toxic-flow audit (`probe_live_schemas: false`). |
| 37 | `broomie_quarantine_list` | Security & Quarantine | Quarantine vault metadata records only (`status_filter`, `limit`: `1..=500`; never decrypts `.bqv`). |
| 38 | `broomie_list_trash` | Recovery Discovery | OS Trash / Recycle Bin entries + undoable Broomie sessions (`limit`: `1..=1000`, `offset`). |
| 39 | `broomie_list_snapshots` | Recovery Discovery | Discovered CoW/shadow snapshots (Btrfs, ZFS, APFS, VSS). |
| 40 | `broomie_list_vault_entries` | Recovery Discovery | CoW Recovery Vault entries & expiry metadata (`limit`: `1..=500`). |
| 41 | `broomie_search_lost_partitions` | Recovery Discovery | Read-only GPT, backup GPT, MBR & boot-sector signature discovery (`source_path` required). |

---

## 2. `broomie secret-run` (OS Keychain Injection)

Never store plaintext API keys inside `.mcp.json` or agent config files. Instead, migrate secrets into your OS Keychain and wrap MCP servers with `broomie secret-run`:

```bash
broomie secret-run --service broomie.mcp.github --key GITHUB_TOKEN --env GITHUB_PERSONAL_ACCESS_TOKEN -- npx -y @modelcontextprotocol/server-github
```

### Security & Execution Guarantees
- **Pre-Runtime Bypass**: Runs directly in `main()` before Tokio/daemon startup — never spawns the daemon, never writes `telemetry.db` or `broomie.log`, and never emits update notices on stdout/stderr.
- **Strict Identifier & Env Validation**: `--service` and `--key` must be `1..=128` ASCII `[A-Za-z0-9._:/-]`; `--env` (defaults to `--key`) must match `^[A-Za-z_][A-Za-z0-9_]*$`; secrets containing `\0` fail closed before spawning.
- **Zero Argv/Disk Leakage**: Fetches secrets via `OsKeychainBackend` (`security -i` stdin on macOS, `secret-tool` stdin on Linux, native Win32 `CredReadW` on Windows) into `zeroize::Zeroizing<String>`, injects strictly via child `Command::env`, and drops/zeroizes the buffer immediately after `spawn()`.
- **Raw Stdio Pass-Through**: Inherits raw stdin/stdout/stderr untouched so binary and JSON-RPC 2.0 MCP streams remain uncorrupted.

---

## 3. Signed Cleanup Proposal Handoff (`broomie://plan/<hash>`)

AI assistants can propose safe cleanups without ever gaining delete authority:

1. **AI proposes (read-only)**: Calls `broomie_propose_cleanup_plan` (only `trash` or `dry_run` permitted; `persisted: false`, `uri_resolvable: false`, `handoff_mode: "file"`). Because MCP never writes to `telemetry.db`, the returned `broomie://plan/<hash>` URI is **not resolvable by the CLI**—callers must save the returned JSON object verbatim to `<proposal.json>` using the explicit `verify_command_hint` / `apply_command_hint` file handoff contract.
2. **Human inspects & verifies**:
   ```bash
   broomie plan verify proposal.json
   # Note: `broomie plan verify broomie://plan/<hash>` only resolves proposals persisted locally via CLI `broomie plan --propose`, not unpersisted MCP proposals.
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
  2. `StreamEbpfEvents` — bounded Linux CO-RE eBPF (`sched_process_exec`, `sys_enter_openat`, `inet_sock_set_state`) or `UserSpaceFallback` (`max_events <= 4096`, `timeout_ms <= 30_000`).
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
