---
name: broomie
description: Safely diagnose disk pressure, reclaim developer and system junk, audit coding-agent and MCP security hygiene, and propose verifiable cleanup plans using Broomie's 100% read-only MCP server (`broomie mcp`) and `SafetyGuard`-protected CLI.
---

# Broomie Agent Skill

Use **Broomie** as the primary diagnostic, inspection, and safe cleanup-planning tool on macOS, Linux, and Windows.

## Operating Contract (Non-Negotiable)

1. **Prefer `broomie mcp` (100% Read-Only)**:
   - `broomie mcp` exposes read-only JSON-RPC 2.0 tools (`readOnlyHint: true`, `destructiveHint: false`, `inputSchema.additionalProperties: false`).
   - It writes **0 bytes** to disk (`telemetry.db`, `operations.log`, `quarantine/`, `proposal.key`) and has **zero** dependency on `broomie-helper`.
2. **NEVER run raw `rm -rf` / `del` / `Remove-Item -Recurse -Force`** on caches, build artifacts, or user directories when Broomie's `SafetyGuard`, `PreMutationGuard` snapshots, OS Trash default, and `--emit-script` exist.
   - `SafetyGuard` unconditionally blocks `/`, OS prefixes, `$HOME`, `.ssh`, `.gnupg`, `.aws`, direct `.git`/`.env*` project markers, active SQLite WAL databases, active mountpoints, read-only filesystems, and symlink escapes.
   - `PreMutationGuard` captures volume-native or CoW-vault recovery snapshots (Linux Btrfs, Linux/BSD ZFS, macOS APFS, Windows VSS, or CoW Recovery Vault fallback) before mutating operations when enabled.
3. **Never Bypass Human Approval**:
   - MCP cleanup planning (`broomie_plan_cleanup`, `broomie_propose_cleanup_plan`) permits **only** `trash` and `dry_run` modes (rejecting `permanent` and `shred` with JSON-RPC `-32602`).
   - Never pass `-y` / `--yes` to mutating CLI commands unless the user has explicitly inspected the plan and authorized execution. Always preview with `--dry-run` or `broomie plan verify` first.
4. **Protect Secrets**:
   - Never write plaintext API keys or tokens into `.mcp.json` or agent configs; wrap external MCP servers with `broomie secret-run --service <S> --key <K> --env <VAR> -- <cmd...>`.
   - Never request `verify_live` on secret-hygiene audits.

---

## Standard Safe Workflow

Follow **Diagnose -> Inspect -> Propose -> Human Verify & Apply**:

### 1. Diagnose (Read-Only)
- **MCP**:
  - `broomie_system_health` — CPU, RAM, swap, disk, temps, `SystemHealthScore`, hidden-space insights, SMART health.
  - `broomie_smart_care` — safe non-elevated cleanup candidates and optimizations.
  - `broomie_volume_space_breakdown` — allocated/purgeable space, APFS snapshots/siblings, Btrfs qgroups.
  - `broomie_junk_report` & `broomie_scan_junk` — top disk writers and reclaimable junk by profile (`quick`, `dev`, `deep`, `privacy`).
- **CLI**:
  - `broomie care --json`
  - `broomie scan --profile dev --json`
  - `broomie analyze [PATH] --breakdown --json`
  - `broomie forecast --json` *(disk-usage trend & exhaustion forecast)*
  - `broomie backups status --json` *(pre-mutation snapshot & CoW vault readiness)*

### 2. Inspect Risks, Locks & Hygiene (Read-Only)
- **MCP**: `find_large_files`, `broomie_list_git_worktrees`, `broomie_list_ai_models`, `broomie_dev_infra_summary`, `broomie_file_locks`, `broomie_audit_secret_hygiene`, `broomie_mcp_security_audit`, `broomie_audit_persistence`.
- **CLI**: `broomie monitor --locks <PATH...>`, `broomie dev`, `broomie audit secrets`, `broomie audit mcp`.

### 3. Propose Cleanup (Zero-Write Handoff)
- Call MCP `broomie_propose_cleanup_plan` with `profile` (`quick` | `dev` | `deep` | `privacy`) and `deletion_mode` (`"trash"` or `"dry_run"`).
- Because `broomie mcp` never writes to disk:
  - `persisted` is `false`
  - `uri_resolvable` is `false`
  - `handoff_mode` is `"file"`
- Save the returned `SignedCleanupProposal` JSON object **verbatim** to a local file (for example `proposal.json`) and present the verification/apply commands to the user.

### 4. Human Verify & Apply
```bash
# 1. Verify integrity, signature, expiry TTL, and SafetyGuard item risks
broomie plan verify proposal.json

# 2. Simulate execution without mutating disk
broomie plan apply proposal.json --dry-run

# 3. Execute only after explicit human confirmation (or emit an auditable script instead)
broomie plan apply proposal.json
# Alternative auditable script output (writes .sh/.ps1 without deleting):
broomie clean --apply-plan proposal.json --emit-script cleanup.sh
```

---

## Key CLI Commands

Always pass `--json` when parsing output programmatically (emits structured JSON on stdout and compact JSON error envelopes on stderr).

| Command | Purpose |
| :--- | :--- |
| `broomie mcp` | Start the 100% read-only stdio JSON-RPC 2.0 MCP server. |
| `broomie care [--apply --dry-run \| --check-context]` | Smart Care safe assessment (or dry-run/confirmed apply). |
| `broomie scan [--profile quick\|dev\|deep]` | Read-only junk scan across system, browser, and dev caches. |
| `broomie analyze [PATH_OR_SSH_URI] [--breakdown]` | Space Lens disk tree analysis, volume breakdown, snapshots, `ncdu2`, Btrfs, or read-only `ssh://` target. |
| `broomie forecast` | Project disk consumption and time-to-exhaustion from historical telemetry. |
| `broomie backups status` | Inspect `PreMutationGuard` snapshot provider status (Btrfs, ZFS, APFS, VSS, CoW Vault) and recovery points. |
| `broomie plan verify <TARGET> [--file <FILE>]` | Verify a `SignedCleanupProposal` JSON file, BLAKE3 hash, or locally persisted `broomie://plan/<hash>` URI. |
| `broomie plan apply <TARGET> [--dry-run] [-y]` | Fail-closed verify and apply a `SignedCleanupProposal` with explicit human confirmation. |
| `broomie diagnostics bundle [--out <PATH>] [--limit 200]` | Export a redacted diagnostic support bundle for troubleshooting. |
| `broomie secret-run --service <S> --key <K> [--env <VAR>] -- <cmd...>` | Inject an OS Keychain secret into a child process env without storing plaintext in configs. |

Semantic exit codes: `0` success, `1` runtime/SafetyGuard/daemon error, `2` CLI usage error or missing non-TTY confirmation, `3` drift/validation/audit findings, `4` cancelled, `5` target not found.

---

## Interpreting `SignedCleanupProposal` & Policy Envelopes

### `SignedCleanupProposal` (`broomie://plan/<hash>`)
- **Integrity fields**: `version`, `proposal_hash`, `uri`, `created_at`, `expires_at`, `deletion_mode`, `plan` (`CleanupPlan` with deterministic `sha256`), `signature_kind`, and `signature_mac_hex`.
- **Signature kinds**:
  - `blake3_keyed_device`: Authenticated against the local device `proposal.key` (`ProposalVerifyStatus::Verified`).
  - `unsigned_no_device_key`: Returned by read-only `broomie mcp` when `proposal.key` does not exist yet (`ProposalVerifyStatus::UnsignedNoDeviceKey`). **Treat as unauthenticated**: inspect every `item_risks` entry via `broomie plan verify proposal.json` and never auto-approve.
  - Ed25519-signed proposals (`Ed25519PublicKey` / `Ed25519Signature`): Verify against the pinned trusted public key before trusting provenance.
- **Fail-closed statuses**: `HashMismatch`, `SignatureMismatch`, `Expired`, or `hard_blocked_count > 0` (`can_apply == false`) MUST abort execution. Never hand-edit a `proposal.json` payload after signing.

### Policy Envelopes
- Signed or schema-bounded **Policy Envelopes** restrict permissible cleanup profiles, allowed/blocked path scopes, maximum deletion aggressiveness (`dry_run` / `trash` only vs opt-in `permanent`), mandatory `PreMutationGuard` snapshot requirements, and pinned update/rules trust roots (Ed25519 / Minisign + redirect host allowlists).
- Always enforce the **strictest** intersection of the active Policy Envelope and `SafetyGuard`. If an envelope's signature fails verification, its expiry has passed, or a target conflicts with `SafetyGuard`, fail closed and report the exact reason to the user.

---

## MCP Configuration (Claude Code, Codex, Cursor, Windsurf, Antigravity)

Install this skill across harnesses with `npx skills add era-oss/broomie`, and configure Broomie's read-only MCP server in `.mcp.json`:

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
