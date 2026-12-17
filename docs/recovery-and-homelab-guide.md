# Pro Data Recovery & Homelab Guide (`v1.6.1`)

Broomie pairs an `O_RDONLY` 4-tier / 3-stage Pro Data Recovery Suite (`broomie-recovery`) with read-only homelab diagnostics and non-shell remote automation.

---

## Part 1: Pro Data Recovery Safety Guarantees

Every Stage A, B, and C recovery engine enforces fail-closed invariants:
1. **Strictly `O_RDONLY` Source Access**: Recovery opens source devices and disk images read-only (`SourceFile::open` with `O_NONBLOCK` on Unix; `GENERIC_READ` + `FSCTL_ALLOW_EXTENDED_DASD_IO` on Windows) and writes **0 bytes** to any source media.
2. **Different-Volume Destination Guard**: `check_destination` resolves backing physical drives (`sysfs`/`dm-crypt`, `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, Disk Arbitration) and **hard-blocks `SameDrive`** exports/imaging. `Unknown` backing relationships fail closed unless `--allow-unknown-dest` is explicitly supplied.
3. **Untrusted Metadata & No-Clobber Writes**: `portable_name` strips control characters and Unicode Bidi overrides (`U+202A..=U+202E`, `U+2066..=U+2069`, etc.), `validate_recovery_target` blocks `..` and protected OS/credential roots, and `write_atomic_noclobber` writes `0o600` temp files with `sync_all()` + non-overwriting `stem (1).ext` naming.
4. **SSD TRIM & Locked Encryption Gates**: Warns upfront when SSD `TRIM`/`UNMAP` may have zeroed freed blocks (`Recoverability::TrimSuspected`) and refuses raw scans on encrypted volumes (`LUKS2`, `BitLocker`, `FileVault`) until unlocked in RAM.

---

## Part 2: Recovery Workflows (Stages A, B & C)

### Stage A — Trash, Vault, Snapshots, `ddrescue`, `untrunc`, MACB & Carving

- **1-Click Undo & OS Trash (`Tier 1`)**:
  ```bash
  broomie recover undo --dry-run
  broomie recover trash --search invoice
  broomie recover trash --restore <ID> --dest /mnt/recovery
  ```
  - **Quick Empty Trash Actions (GUI & TUI)**: Trash-capable clean views (`Cleaner`, `Disk` `Large & Old` / `Duplicates & Media` / `Collector Basket`, `Apps & Startup` `Uninstaller` / `Orphans`, and `DevCaches > Git Hygiene`; plus `JunkRadar` in TUI — omitted on Permanent-only Dev/AI/Agent views) surface an `Empty Trash` pill/hint (scanned on demand or during confirmation pre-flight in GUI so tab switches never auto-scan; lazily scanned in TUI) (`[E]` on `Cleaner` / `Recovery`, non-conflicting `[X]` or `[Alt+E]` on clean tabs, keeping `[E]` as `ExportDiskSnapshotNcdu` on `Disk`). Confirmation performs a pre-flight scan when unloaded, warns explicitly that **ALL OS Trash items (including files deleted outside Broomie)** will be permanently destroyed, requires checkbox/`[Space]` confirmation and a 5 s GUI undo bar before live `EmptyTrash` (`operations.log` + SQLite `recovery.empty_trash`), stays blocked in read-only mode, and supports non-destructive `DryRun` preview.
- **Opt-In CoW Recovery Vault**:
  ```bash
  broomie vault protect ~/Important/contract.pdf
  broomie vault list
  broomie vault restore <ENTRY_ID>
  ```
- **CoW / Shadow Snapshots & Snapper (`Tier 2`)**:
  ```bash
  broomie recover snapshots list
  broomie recover snapshots restore snapper:42 home/user/doc.txt --dest /mnt/recovery
  broomie recover snapper diff --config root 41 42
  broomie recover snapper rollback --config root 41 --dry-run
  ```
  On macOS, **Recovery → Snapshots** uses an existing read-only view or attempts to mount the
  local Time Machine snapshot read-only, without asking for administrator privileges. If macOS
  denies access, check Full Disk Access for Broomie and its daemon or browse in Time Machine.
  If macOS has removed the snapshot, refresh the list.
- **4-Phase GNU `ddrescue` with `-m` Domain Mapfiles & Thermal Pause (`Tier 4`)**:
  - `--allocated-only` derives a domain mapfile from filesystem allocation bitmaps so only active clusters are imaged first; `--domain-map <MAPFILE>` imports an existing GNU `ddrescue` domain mapfile.
  - `--thermal-pause 55 --thermal-resume 48` pauses and checkpoints `.img` + `.map` when drive temperature exceeds `55°C` and resumes at `<= 48°C`.
  - `--fill-mode <MARKER>` writes exclusively to bad-sector offsets in the destination `.img` (refusing raw devices and source paths).
  ```bash
  broomie recover image /dev/sdb --ddrescue --allocated-only \
    --thermal-pause 55 --thermal-resume 48 \
    --out /mnt/backup/sdb.img --map /mnt/backup/sdb.map --detach
  ```
- **Streaming `untrunc` MP4/MOV Repair**:
  ```bash
  broomie recover repair-mp4 --broken corrupted.mp4 --reference healthy.mp4 --out repaired.mp4 --strategy interleaved
  ```
- **MACB Forensic Timeline, Unallocated Search & NSRL**:
  ```bash
  broomie recover macb /mnt/backup/sdb.img --csv > timeline.csv
  broomie recover search /mnt/backup/sdb.img --pattern "BEGIN OPENSSH" --ignore-case
  ```
  Optional `BNSRLB01` NSRL Bloom filters (`nsrl_bloom.bin` installed via `Settings → Datasets`) skip known-good OS/vendor files during deep scans. External carving signatures can be appended via `~/.config/broomie/data/carving_rules.toml`.

### Stage B — 7-Filesystem-Family Undelete & Pure-Rust In-RAM Unlock

- **7 Filesystem Families (`Tier 3`)**: `NTFS` (`$MFT` + `$Bitmap`), `FAT12/16/32` & `exFAT`, `ext2/3/4` (nested HTree + JBD2 journal), `HFS+`/`HFSX` (Catalog B-tree), `APFS` (`NXSB`/`APSB`), `Btrfs` (`_BHRfS_M`), and `XFS` (`XFSB`/`XAGF`/`XAGI`).
  ```bash
  broomie recover drives --inspect /dev/sdb1
  broomie recover partitions /mnt/backup/sdb.img --scan-partition 1
  broomie recover scan /mnt/backup/sdb.img --mode unused --types image,doc --detach
  broomie recover export <SESSION_ID> --dest /mnt/recovery/out
  ```
- **Pure-Rust In-RAM Volume Unlock (`LUKS2`, `BitLocker`, `FileVault`)**:
  - Credentials are read strictly from stdin (`--passphrase-stdin` or `--recovery-key-stdin`), wrapped in `SecretRecoveryKey(Zeroizing<String>)` (`Debug == "[REDACTED]"`), and never written to CLI args, logs, `config.toml`, or `telemetry.db`.
  - Enforces DoS caps on KDF/AF headers (`argon2_memory_kib <= 1 GiB`, `argon2_parallel <= 16`, `argon2_iterations <= 64`, `pbkdf2_iterations <= 10_000_000`, `af_stripes <= 16_384`) and supports pure-Rust in-RAM BitLocker AES-XTS and legacy AES-CBC-128/256 + **Elephant Diffuser** (`AesCbcBitlockerElephant`) decryption alongside LUKS1/LUKS2, APFS FileVault, and Apple CoreStorage.
  ```bash
  printf '%s\n' "$PASSPHRASE" | broomie recover unlock /dev/sdb1 --kind luks2 --passphrase-stdin --scan
  ```

### Stage C — ACR Camera Stitcher, Virtual RAID & DriveDx Evacuation

- **Reference-Free ACR Camera Video Stitcher**:
  - Reassembles fragmented GoPro, DJI, Sony, and Insta360 H.264/HEVC GOP clusters + AAC ADTS audio + `GPMF`/`djmd` telemetry without a reference file, separating LRV proxies unless `--include-lrv` is passed:
  ```bash
  broomie recover acr-stitch /mnt/backup/sd_card.img --out /mnt/recovery/stitched
  ```
- **Strictly Read-Only Virtual Software RAID / NAS (`0`, `1`, `5`, `6`, `10`, `mdadm` v1.2, Synology SHR)**:
  - Reconstructs degraded RAID-5 (1 missing disk, XOR) and RAID-6 (up to 2 missing disks via `GF(2^8)` `0x11D` Reed-Solomon), auto-orders `mdadm` v1.2 superblocks, and composes heterogeneous Synology SHR `SliceBand`s:
  ```bash
  broomie recover raid-scan --level raid5 --layout left-symmetric --chunk-size 64K \
    --disk d0.img --disk d1.img --disk missing --disk d3.img
  ```
- **DriveDx SMART Storytelling, RMA PDF Bundle & Emergency Pre-Failure Evacuation**:
  ```bash
  broomie smart story --device /dev/nvme0n1
  broomie smart trim-bench --device /dev/nvme0n1
  broomie smart rma-bundle ./nvme0n1-rma.pdf --device /dev/nvme0n1
  broomie smart evacuate --source /mnt/failing --dest /mnt/safe_backup
  ```
  - `probe_ssd_trim_and_benchmark` refuses to write benchmark scratch files to drives in `Warning` or `Failing` SMART state.
  - `evacuate` prioritizes `.ssh`, `.gnupg`, and dirty Git repositories before user documents while enforcing `SameDrive` blocking and atomic no-clobber writes.

---

## Part 3: Homelab & Network Workflows

- **Read-Only Remote SSH Disk Analysis**:
  ```bash
  broomie analyze ssh://ops@homelab.local:2222/var/lib/docker --top 30
  ```
  Executes `Command::new("ssh")` directly with `-o BatchMode=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes`, preserving strict host-key verification and rejecting option/shell injection and `..` traversal.
- **Cascading Multi-Host Remote Upgrades**:
  ```bash
  broomie upgrade --remote ops@node1 ops@node2 --pre-hook "/usr/local/bin/pre_snap"
  broomie upgrade --remote ops@node1 ops@node2 --apply
  ```
  Always probes read-only first, validates host specs and non-shell hook paths, and requires explicit confirmation before applying.
- **Opt-In Localhost-Default Prometheus `/metrics`, OTLP Push & Alert Sinks**:
  ```bash
  broomie status --prometheus :9100
  ```
  Binds strictly on user opt-in; `:9100` / `9100` normalizes to `127.0.0.1:9100` (never `0.0.0.0` unless explicitly specified), serving read-only `GET /metrics` OpenMetrics telemetry (CPU, RAM, disk, SMART health/temps, NPU, agent USD/tokens, `SystemHealthScore`) and returning `405` on non-`GET` methods. In both GUI (`Automation & Boot -> Exporters` / `Triggers`) and TUI (`Monitor -> Automation` `[O]` / `[W]`), configured OpenTelemetry (`[[otlp]]`) endpoints and secret-redacted `[[alert_sinks]]` (ntfy, Gotify, Slack, Discord, Telegram, webhook) support on-demand test pushes without exposing embedded tokens or credentials.
- **ECMP Multi-Flow Traceroute, Native Linux `NETLINK_SOCK_DIAG`, Synthetic Flow-Summary PCAP, Live Wi-Fi, Network Interfaces, Listening Ports & Socket Inspector**:
  ```bash
  broomie network ecmp 1.1.1.1 --flows 8 --max-hops 20
  ```
  Detects divergent Equal-Cost Multi-Path hops across distinct 5-tuple flows using `paris-traceroute`/`traceroute`/`tracert`/`mtr`, or falls back honestly to `SingleHopTcpFallback` (direct endpoint TCP RTT only — never fabricating intermediate hops) when external traceroute tools are absent. On Linux, live socket & bandwidth telemetry queries the kernel directly via native `NETLINK_SOCK_DIAG` (`AF_NETLINK`, `NETLINK_INET_DIAG`) across IPv4/IPv6 TCP and UDP (capturing QUIC/HTTP3/DNS with zero per-poll `ss` spawns, plus clean `ss -tinp` fallback in restricted sandboxes). GUI & TUI `Monitor -> Network` and Process Inspector also enrich active sockets with the embedded 6,000+ service/port catalog and opt-in `.mmdb` Country/ASN badges, plus on-demand live Wi-Fi SSID/RSSI/channel, LAN neighbor discovery, live interface IPv4/IPv6/gateway/DNS summary cards, a Dev Listening Ports Explorer (`Copy URL`, `:port` filter jump, and confirmation-guarded `Safe Stop`), and an Active Socket Connection Inspector (`All | Listen | Established`) probed only when `Monitor -> Network` is active (`[L]`/`[s]`/`[y]`/`[x]` in TUI).
- **Network Time Machine, `.mmdb` GeoIP, Anomaly Alerts & Synthetic Flow-Summary PCAP**:
  ```bash
  broomie network timeline --since 7d --country US
  broomie network anomalies
  broomie network pcap-export ./flows.pcap --max-packets 500
  ```
  Note: `broomie network pcap-export` exports a bounded **Synthetic Flow-Summary `.pcap`** containing flow telemetry metadata synthesized from observed socket counters (not a raw on-wire packet capture).
- **System Spec Strip, VM Paging, Sleep Blockers, Battery Telemetry, Process Pinning, Automation Timeline & Boot Diff**:
  Reported automatically across `broomie status --json`, `broomie-gui`, and `broomie` TUI (`Monitor -> Overview`, `Processes`, `Hardware & Sensors`, and `Automation & Boot`): cached CPU/core topology, OS/kernel & uptime strip, live VM page-in/swap-in telemetry, pinned `★` process sorting & filtering (`*`/`M`), on-demand OS sleep blockers (`pmset`/`systemd-inhibit`/`powercfg`) with clickable PID inspection, battery power draw/ETA/adapter wattage/temperature, Top Energy Culprits (`PowerScore`), safe read-only sequential SSD bench (`[B]`), unified Automation & Alert Timeline linked to `Junk Radar -> Causal Forensics`, and 5-run `boot_history.json` baseline deltas (`+ms/-ms`) with `SafetyGuard`-validated CSV export (`[X]`).

## Related Guides

- [Safety Model](safety-model.md) · [CLI Reference](cli-reference.md) · [MCP & Helper Guide](mcp-and-helper-guide.md) · [Vietnamese Recovery & Homelab Guide](vi/recovery-and-homelab-guide.md)
