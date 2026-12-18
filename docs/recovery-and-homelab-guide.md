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
- **Opt-In CoW Recovery Vault (with Same-Volume Hardlink Mode)**:
  ```bash
  broomie vault protect ~/Important/contract.pdf
  broomie vault list
  broomie vault restore <ENTRY_ID>
  ```
  Supports native `FICLONE` / `clonefile` CoW cloning plus an opt-in same-volume hardlink retention mode (`VaultConfig::allow_hardlink_mode`) on non-CoW filesystems (ext4/NTFS) with strict cross-volume fallback blocking and quota/thinning preview (`vault_preview_thinning`).
- **Unified Snapshot History, Cross-Provider Diff & Snapper (`Tier 2`)**:
  ```bash
  broomie recover snapshots list
  broomie recover snapshot-history "*.conf" --diff-base snapper:41 --diff-target snapper:42
  broomie recover snapshots restore snapper:42 home/user/doc.txt --dest /mnt/recovery
  broomie recover snapper diff --config root 41 42
  broomie recover snapper rollback --config root 41 --dry-run
  ```
  Unifies Snapper, ZFS, APFS (`tmutil`), Windows VSS, and Timeshift in **Recovery → Snapshots** for glob/regex point-in-time file-history search, diffing, and 1-click single-file restore.
- **Backup Restore-Drill & 3-2-1 Coverage Audit**:
  ```bash
  broomie backup status
  broomie backup audit
  broomie backup drill --tool restic --repo /mnt/backups/restic --dry-run
  ```
  Detects Time Machine, Restic, Borg, Kopia, Snapper, Sanoid, Proxmox Backup Server, Timeshift, Carbon Copy Cloner, Duplicacy, Duplicati, Windows File History, and Backblaze; cross-checks exclude rules against developer crown jewels (`~/.ssh`, `~/.gnupg`, dirty Git repos, local SQLite DBs, Docker volumes); and executes opt-in zero-source-write sandboxed restore drills (`backup_drill_runs` in `SCHEMA_V15`) into an ephemeral `0o700` directory with BLAKE3 verification and RTO measurement.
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
- **Strictly Read-Only Virtual Software RAID / NAS (`0`, `1`, `5`, `6`, `10`, `mdadm` v1.2, Synology SHR, RAID-Z1/2/3, LVM2 `thin-pool`, Windows Storage Spaces)**:
  - Reconstructs degraded RAID-5 (1 missing disk, XOR), RAID-6 (up to 2 missing disks via `GF(2^8)` `0x11D` Reed-Solomon), ZFS RAID-Z1/2/3 (up to 3 missing disks), LVM2 `dm-thin` metadata B-trees, and Windows Storage Spaces (`SDBC` Simple/Mirror/Parity slabs), auto-orders `mdadm` v1.2 superblocks, and composes heterogeneous Synology SHR `SliceBand`s.
  - Deep read-only metadata recovery also supports **ZFS raw pools** (active + historical uberblock `txg` selection, LZ4/LZJB decompression, ZAP walk), **ReFS v3.x** (`SUPB`/`CHKP`/`MSB+` B+trees), **F2FS** (Checkpoint/NAT/SIT/inline+indirect blocks), and **XFS v5 `nrext64`** dinodes.
  ```bash
  broomie recover raid-scan --level raid5 --layout left-symmetric --chunk-size 64K \
    --disk d0.img --disk d1.img --disk missing --disk d3.img
  # Automatically rank RAID geometries when mdadm/LVM superblocks are wiped:
  broomie recover raid-solve --disk a.img --disk b.img --disk c.img
  # Pause & move scan sessions across hosts with BLAKE3-verified .bscan (excludes in-RAM keys):
  broomie recover session export <SESSION_ID> --out /mnt/safe/scan.bscan
  broomie recover session import /mnt/safe/scan.bscan
  # Read-only remote NAS block-stream recovery over hardened ssh:// (StrictHostKeyChecking=yes):
  broomie recover remote-scan ssh://admin@nas.lan/dev/md0 --export-to /mnt/local_safe
  ```
- **DriveDx SMART Storytelling, Scrutiny Time-Series, NVMe 2.0 Logs, `O_RDONLY` Surface Latency & Fleet Storage Matrix**:
  ```bash
  broomie smart story --device /dev/nvme0n1
  broomie smart history --device /dev/nvme0n1
  broomie smart surface-scan /dev/nvme0n1 --bins 64
  broomie smart trim-bench --device /dev/nvme0n1
  broomie smart rma-bundle ./nvme0n1-rma.pdf --device /dev/nvme0n1
  broomie smart evacuate --source /mnt/failing --dest /mnt/safe_backup
  ```
  - Persists longitudinal SMART/NVMe samples into `smart_history_samples` (`SCHEMA_V15`), computing multi-month temp/wear/TBW degradation velocity and estimated remaining lifetime (days).
  - Parses read-only `smartctl -l error` and `smartctl -l selftest` JSON (smartmontools 7.5 / NVMe 2.0) and detects USB-to-NVMe/SATA UASP bridge passthrough issues with `-d sat` remediation hints (never issuing active `smartctl -t` writes/self-tests).
  - `broomie smart surface-scan` (`surface_scan.rs`) opens targets strictly `O_RDONLY` to bucket sequential read latencies (`<50ms` healthy, `50-200ms` moderate, `200ms-1s` slow/weak, `>1s`/EIO critical) with mandatory thermal pause (`>55°C` pause / `<=48°C` resume) and instant cancellation.
  - `Monitor -> Automation -> Homelab & Fleet` aggregates remote SSH nodes' SMART wear/temp, ZFS/Btrfs pools, and backup restore-drill readiness with per-disk Mute and Archive controls.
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

## Rich Pre-Recovery Preview, Interactive Hex Inspector, Virtual Disks & Forensic Salvage

- **Rich Zero-Write Pre-Recovery Preview & Live On-the-Fly Preview**:
  Cursor-independent `ReadAt` previews work even while Deep Scan is still running, extracting embedded JPEG previews from Camera RAW (`CR3`/`CR2`/`NEF`/`ARW`/`DNG`) plus EXIF metadata, `ZIP`/`TAR`/OOXML (`.docx`/`.xlsx`/`.pptx`) directory listings and document snippets, PDF text/page/metadata summaries, pure-Rust read-only SQLite 3 schemas and bounded sample rows (never opening the source via `rusqlite`), and audio/video codec metadata (`MP4`/`MOV`/`MKV`/`MP3`/`FLAC`/`WAV`/`AVI`/`OGG`).
- **Triage-First Recovery UX, Heatmap Impact, Inline Unlock & Custody Manifest**:
  Recovery leads with a 4-card *"What Happened?"* entry routing directly to Trash/Undo, Lost Partition Search, 4-phase `ddrescue` Imaging, or Deep Scan/Repair while preserving all 6 recovery tabs and strict Clean ↔ Recovery separation. Clicking any Bad-Sector Heatmap bin inspects affected files via `analyze_bad_sector_impact`; encrypted volumes expose an inline In-RAM Unlock drawer; a 1-click *"Hide OS/NSRL noise & <50% corrupt"* filter declutters results; and `broomie recover export --manifest` (or the GUI checkbox) emits `recovery_manifest.json` with BLAKE3 digests, byte extents, and `O_RDONLY` attestation.
- **Interactive Read-Only Hex & Structure Inspector**:
  ```bash
  broomie recover hex-inspect ./evidence.vhd --offset 0 --length 512 --search-hex "50 4B 03 04"
  ```
  Computes bounded byte-entropy sparklines (distinguishing encrypted/compressed vs zeroed/TRIMmed regions) and decodes MBR, GPT, NTFS MFT records, ext4 inodes/superblocks, ZIP, MP4, and SQLite headers strictly read-only.
- **Pure-Rust `O_RDONLY` Virtual Disk `ReadAt` Adapters & Streaming Btrfs Decompression**:
  `SourceFile::open` transparently translates **VHD** (fixed/dynamic), **VHDX**, **QCOW2** (L1/L2 + raw deflate clusters), **VMDK** (monolithicSparse, streamOptimized, and descriptor extent chains), **macOS DMG (`koly` UDIF) & `.sparsebundle`**, **split raw (`.001`, `.002`, ...)**, and **E01 (Expert Witness Format)** containers across Tier 3/4/RAID/Unlock/Preview/Hex Inspector pipelines. Compressed Btrfs files (`ZLIB`/`LZO`/`ZSTD`) stream chunk-by-chunk with bounded constant memory (`<= 4 MiB` peak buffer) without the legacy 16 MiB RAM cap.
- **Pure-Rust `O_RDONLY` SQLite & Git Forensic Salvage**:
  ```bash
  broomie recover sqlite ./corrupt.db --out /mnt/separate/salvaged.sqlite
  broomie recover git-salvage ./deleted_repo.img --out /mnt/separate/git_out
  ```
  `recover sqlite` parses corrupt B-tree pages, freelist trunk/leaf pages, and companion `-wal`/`-shm` sidecars strictly `O_RDONLY` (never checkpointing the source) and writes a clean `.sqlite` or `.sql` file on a separate volume (`SameDrive` hard-blocked). `recover git-salvage` carves loose zlib Git objects and `PACK` v2/v3 streams (including `OFS_DELTA`/`REF_DELTA`) and reconstructs sanitized working trees onto a separate destination volume.

## Related Guides

- [Safety Model](safety-model.md) · [CLI Reference](cli-reference.md) · [MCP & Helper Guide](mcp-and-helper-guide.md) · [Vietnamese Recovery & Homelab Guide](vi/recovery-and-homelab-guide.md)
