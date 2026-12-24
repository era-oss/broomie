use std::path::{Path, PathBuf};

use broomie_monitor::{HardwareHealthSnapshot, sample_hardware_health};
use broomie_platform::{OsKind, PlatformProfile, ProcessInspector, SysProcessBackend};

use crate::safety::SafetyGuard;

use super::{
    OptimizationAction, OptimizationCategory, OptimizationRecommendation, OptimizationRisk,
    OptimizationRule, OptimizationSeverity, OptimizationSummary, OptimizeContext, PROBE_TIMEOUT,
    elevation_if_user, format_mib, has_in_path, probe_command_output,
};

const SQLITE_VACUUM_MAX_BYTES: u64 = 100 * 1024 * 1024;
const SQLITE_VACUUM_MIN_FREELIST_RATIO: f64 = 0.05;

fn is_vpn_interface_name(token: &str) -> bool {
    let lower = token.trim().trim_end_matches(',').to_ascii_lowercase();
    lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("ppp")
        || lower.starts_with("wg")
        || lower.starts_with("tailscale")
}

/// Returns `true` when routing table output (`route -n get default`, `netstat -rn`, or `ip route`)
/// indicates a default route over a VPN tunnel (`utun*`, `tun*`, `ppp*`, `wg*`, `tailscale*`).
pub fn is_vpn_active_from_routes(routes_output: &str) -> bool {
    for raw_line in routes_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // macOS `route -n get default` format: `interface: utun3`
        if let Some((key, val)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("interface")
            && val
                .split_whitespace()
                .next()
                .is_some_and(is_vpn_interface_name)
        {
            return true;
        }
        // Tabular `netstat -rn` / `ip route` default route lines
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if matches!(first, "default" | "0.0.0.0/0" | "::/0") && tokens.any(is_vpn_interface_name) {
            return true;
        }
    }
    false
}

/// Returns `true` when a SQLite database is eligible for safe `VACUUM` optimization:
/// `0 < size_bytes <= 100 MiB` and `freelist_ratio >= 0.05`.
pub fn should_vacuum_sqlite(size_bytes: u64, freelist_ratio: f64) -> bool {
    size_bytes > 0
        && size_bytes <= SQLITE_VACUUM_MAX_BYTES
        && freelist_ratio.is_finite()
        && freelist_ratio >= SQLITE_VACUUM_MIN_FREELIST_RATIO
}

/// Returns `true` when `systemctl is-active systemd-resolved` or `resolvectl statistics` output
/// indicates `systemd-resolved` is actively managing DNS.
pub fn parse_systemd_resolved_active(output: &str) -> bool {
    let trimmed = output.trim();
    if trimmed.eq_ignore_ascii_case("active") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("current cache size") || lower.contains("cache hits")
}

/// Evaluates NVMe/SSD S.M.A.R.T. wear/thermal/health and battery wear/cycle telemetry and returns
/// an [`OptimizationRecommendation`] (`opt.hardware.health`, `Advisory`) if degradation or thermal
/// stress is detected.
pub fn evaluate_hardware_health_recommendation(
    hw: &HardwareHealthSnapshot,
) -> Option<OptimizationRecommendation> {
    let mut findings = Vec::new();
    let mut critical = false;

    for disk in &hw.smart_disks {
        let model_label = disk
            .model
            .as_deref()
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        if disk.healthy == Some(false) {
            critical = true;
            findings.push(format!(
                "Disk {}{model_label}: S.M.A.R.T. health check FAILED",
                disk.device
            ));
        }
        if let Some(wear) = disk.wear_percent_used
            && wear >= 80
        {
            if wear >= 90 {
                critical = true;
            }
            findings.push(format!(
                "Disk {}{model_label}: endurance wear at {wear}% used (>= 80%)",
                disk.device
            ));
        }
        if let Some(temp) = disk.temperature_celsius
            && temp.is_finite()
            && temp >= 70.0
        {
            if temp >= 80.0 {
                critical = true;
            }
            findings.push(format!(
                "Disk {}{model_label}: elevated temperature {temp:.1} °C (>= 70 °C)",
                disk.device
            ));
        }
    }

    if let Some(battery) = &hw.battery
        && battery.present
    {
        if let Some(health_pct) = battery.max_capacity_percent
            && health_pct.is_finite()
            && health_pct < 80.0
        {
            findings.push(format!(
                "Battery: full-charge capacity degraded to {health_pct:.1}% (< 80%)"
            ));
        }
        if let Some(cycles) = battery.cycle_count
            && cycles >= 800
        {
            findings.push(format!(
                "Battery: high cycle count ({cycles} cycles >= 800)"
            ));
        }
    }

    if findings.is_empty() {
        return None;
    }

    let severity = if critical {
        OptimizationSeverity::Critical
    } else {
        OptimizationSeverity::Warning
    };

    Some(OptimizationRecommendation {
        id: "opt.hardware.health".to_string(),
        title: "Inspect Hardware Storage S.M.A.R.T. & Battery Health Warnings".to_string(),
        category: OptimizationCategory::System,
        severity,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Hardware telemetry reported SSD S.M.A.R.T. wear/thermal/health warnings or battery degradation.".to_string(),
            evidence: findings,
            why_it_matters: "Failing or heavily worn NVMe/SSD drives risk sudden data loss, thermal throttling degrades I/O stability, and degraded batteries can cause unexpected power-offs or swelling.".to_string(),
            expected_outcome: "Back up critical data immediately if S.M.A.R.T. wear or failure is flagged, improve cooling if drive temperature is >= 70 °C, and plan battery service when capacity drops below 80%.".to_string(),
            rollback_note: Some("Read-only hardware health advisory; broomie never modifies firmware or hardware settings.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Verify full backups of important user data before heavy disk writes or OS upgrades.".to_string(),
                "Inspect detailed NVMe/S.M.A.R.T. counters (`sudo smartctl -a /dev/nvme0` or `sudo nvme smart-log /dev/nvme0` on Linux, Disk Utility / `system_profiler SPNVMeDataType` on macOS).".to_string(),
                "If drive temperature is >= 70 °C, check airflow, heatsink contact, and dusty vents.".to_string(),
                "For battery health < 80% or >= 800 cycles, review System Settings / power report (`powercfg /batteryreport` on Windows, `upower -i` on Linux, System Information -> Power on macOS).".to_string(),
            ],
            docs_hint: Some("Hardware health telemetry is read-only; consult vendor diagnostics for warranty replacement.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct HardwareHealthRule;

impl OptimizationRule for HardwareHealthRule {
    fn id(&self) -> &'static str {
        "opt.hardware.health"
    }

    fn is_supported(&self, _profile: &PlatformProfile) -> bool {
        true
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let hw = sample_hardware_health();
        evaluate_hardware_health_recommendation(&hw)
            .into_iter()
            .collect()
    }
}

pub(super) struct MacosDnsFlushRule;

impl OptimizationRule for MacosDnsFlushRule {
    fn id(&self) -> &'static str {
        "opt.macos.dns_flush"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("dscacheutil") {
            return Vec::new();
        }
        let mut route_outputs = Vec::new();
        if has_in_path("route")
            && let Some((_, out, _)) =
                probe_command_output("route", &["-n", "get", "default"], PROBE_TIMEOUT)
        {
            route_outputs.push(out);
        }
        if has_in_path("netstat")
            && let Some((_, out, _)) =
                probe_command_output("netstat", &["-rn", "-f", "inet"], PROBE_TIMEOUT)
        {
            route_outputs.push(out);
        }
        let combined_routes = route_outputs.join("\n");
        if is_vpn_active_from_routes(&combined_routes) {
            return Vec::new();
        }

        let cmd_str = "dscacheutil -flushcache && killall -HUP mDNSResponder";
        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Flush macOS DNS Resolver Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "No active VPN default route detected; stale DNS entries in mDNSResponder can cause slow or outdated domain resolution.".to_string(),
                evidence: vec![
                    "No active VPN default route (`utun*`/`ppp*`/`tun*`) detected".to_string(),
                    "dscacheutil and mDNSResponder are available on host".to_string(),
                ],
                why_it_matters: "Flushing stale DNS cache entries resolves outdated host records after network/router changes without disrupting VPN tunnels.".to_string(),
                expected_outcome: "Clears Directory Service cache (`dscacheutil -flushcache`) and sends `HUP` to `mDNSResponder`.".to_string(),
                rollback_note: Some("Safe and temporary; macOS repopulates DNS records automatically on the next lookup.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "sh".to_string(),
                args: vec!["-c".to_string(), cmd_str.to_string()],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "sh",
                    &["-c", cmd_str],
                    "Flush macOS DNS cache and signal mDNSResponder",
                ),
            },
            reversible: true,
        }]
    }
}

pub(super) struct MacosSqliteVacuumRule;

impl MacosSqliteVacuumRule {
    fn candidate_dbs(home: &Path) -> Vec<(String, &'static str, &'static [&'static str], PathBuf)> {
        let mut dbs = vec![
            (
                "safari_history".to_string(),
                "Safari History",
                ["Safari", "com.apple.Safari"].as_slice(),
                home.join("Library/Safari/History.db"),
            ),
            (
                "messages_database".to_string(),
                "Messages Database",
                ["Messages", "imagent"].as_slice(),
                home.join("Library/Messages/chat.db"),
            ),
        ];
        let mail_dir = home.join("Library/Mail");
        if let Ok(entries) = std::fs::read_dir(&mail_dir) {
            let mut version_dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with('V'))
                })
                .collect();
            version_dirs.sort();
            for vdir in version_dirs {
                let ver_slug: String = vdir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("v")
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                            c.to_ascii_lowercase()
                        } else {
                            '_'
                        }
                    })
                    .collect();
                dbs.push((
                    format!("apple_mail_envelope_index_{ver_slug}"),
                    "Apple Mail Envelope Index",
                    ["Mail"].as_slice(),
                    vdir.join("MailData/Envelope Index"),
                ));
            }
        }
        dbs
    }

    fn inspect_db_freelist(db_path: &Path) -> Option<(u64, f64)> {
        use rusqlite::{Connection, OpenFlags};

        let meta = std::fs::symlink_metadata(db_path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let size_bytes = meta.len();
        if size_bytes == 0 || size_bytes > SQLITE_VACUUM_MAX_BYTES {
            return None;
        }

        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .ok()?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return None;
        }
        let page_count: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .ok()?;
        let freelist_count: i64 = conn
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .ok()?;
        if page_count <= 0 || freelist_count <= 0 {
            return None;
        }
        let ratio = freelist_count as f64 / page_count as f64;
        if should_vacuum_sqlite(size_bytes, ratio) {
            Some((size_bytes, ratio))
        } else {
            None
        }
    }
}

impl OptimizationRule for MacosSqliteVacuumRule {
    fn id(&self) -> &'static str {
        "opt.macos.sqlite_vacuum"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let Ok(procs) = SysProcessBackend::new().list_processes_light() else {
            // Fail-closed: if process table cannot be read, do not recommend vacuuming app DBs.
            return Vec::new();
        };
        let guard = SafetyGuard::new(ctx.paths, ctx.profile.privilege);
        let mut recs = Vec::new();

        for (idx, (id_slug, label, proc_names, db_path)) in
            Self::candidate_dbs(&ctx.paths.home).into_iter().enumerate()
        {
            let app_running = procs.iter().any(|p| {
                proc_names
                    .iter()
                    .any(|target| p.name.eq_ignore_ascii_case(target))
            });
            if app_running || guard.check_sqlite_wal_in_use(&db_path, false).is_err() {
                continue;
            }
            let Some((size_bytes, ratio)) = Self::inspect_db_freelist(&db_path) else {
                continue;
            };

            let id = if idx == 0 {
                self.id().to_string()
            } else {
                format!("{}:{id_slug}", self.id())
            };
            let db_str = db_path.to_string_lossy().into_owned();
            let pct = ratio * 100.0;

            let action = if has_in_path("sqlite3") {
                OptimizationAction::Command {
                    program: "sqlite3".to_string(),
                    args: vec![db_str.clone(), "VACUUM;".to_string()],
                    requires_elevation: None,
                }
            } else {
                OptimizationAction::Advisory {
                    manual_steps: vec![format!(
                        "Ensure {label}'s owning app is closed, then run `sqlite3 \"{db_str}\" \"VACUUM;\"`."
                    )],
                    docs_hint: Some("`sqlite3` binary was not found in PATH.".to_string()),
                }
            };

            recs.push(OptimizationRecommendation {
                id,
                title: format!("Compact Fragmented {label} SQLite Database"),
                category: OptimizationCategory::Storage,
                severity: OptimizationSeverity::Info,
                risk: OptimizationRisk::Safe,
                summary: OptimizationSummary {
                    root_cause: format!(
                        "{label} database has {pct:.1}% free pages while <= 100 MiB and owning app is idle."
                    ),
                    evidence: vec![
                        format!("Database: {db_str} ({})", format_mib(size_bytes)),
                        format!("Freelist ratio: {pct:.1}% (>= 5.0%)"),
                        "PRAGMA integrity_check == ok; owning app is not running".to_string(),
                    ],
                    why_it_matters: "Deleted messages, emails, and history leave unused freelist pages inside SQLite files, slowing queries and wasting disk space.".to_string(),
                    expected_outcome: "Runs `VACUUM` to rebuild the database compactly without deleting any user records.".to_string(),
                    rollback_note: Some("Safe non-destructive compaction; verifies integrity_check == ok and skips if app or WAL is active.".to_string()),
                },
                action,
                reversible: false,
            });
        }

        recs
    }
}

pub(super) struct LinuxDnsFlushRule;

impl OptimizationRule for LinuxDnsFlushRule {
    fn id(&self) -> &'static str {
        "opt.linux.dns_flush"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Linux(_))
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("resolvectl") {
            return Vec::new();
        }
        let mut route_outputs = Vec::new();
        if has_in_path("ip") {
            if let Some((true, out, _)) =
                probe_command_output("ip", &["route", "show", "default"], PROBE_TIMEOUT)
            {
                route_outputs.push(out);
            }
            if let Some((true, out, _)) =
                probe_command_output("ip", &["-6", "route", "show", "default"], PROBE_TIMEOUT)
            {
                route_outputs.push(out);
            }
        }
        if is_vpn_active_from_routes(&route_outputs.join("\n")) {
            return Vec::new();
        }

        let resolved_active = probe_command_output("resolvectl", &["statistics"], PROBE_TIMEOUT)
            .is_some_and(|(ok, out, _)| ok && parse_systemd_resolved_active(&out));
        if !resolved_active {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Flush systemd-resolved DNS Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "systemd-resolved is active and no VPN default route (`tun*`/`wg*`/`tailscale*`) is active.".to_string(),
                evidence: vec![
                    "systemd-resolved active (`resolvectl statistics` succeeded)".to_string(),
                    "No active VPN default route detected".to_string(),
                ],
                why_it_matters: "Clearing stale cached DNS records resolves outdated endpoints after network or `/etc/hosts` changes without affecting VPN split-DNS.".to_string(),
                expected_outcome: "Runs `resolvectl flush-caches` to clear the local systemd-resolved DNS cache.".to_string(),
                rollback_note: Some("Safe and temporary; cache repopulates automatically on subsequent DNS queries.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "resolvectl".to_string(),
                args: vec!["flush-caches".to_string()],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

pub(super) struct WindowsDnsFlushRule;

impl OptimizationRule for WindowsDnsFlushRule {
    fn id(&self) -> &'static str {
        "opt.windows.dns_flush"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("ipconfig") {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Flush Windows DNS Resolver Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Windows DNS Client service caches positive and negative name lookups that can become stale across network transitions.".to_string(),
                evidence: vec!["ipconfig.exe is available on Windows host".to_string()],
                why_it_matters: "Flushing the DNS resolver cache clears stale records after router, VPN, or hosts-file updates.".to_string(),
                expected_outcome: "Runs `ipconfig /flushdns` at user level to reset the Windows DNS resolver cache.".to_string(),
                rollback_note: Some("Safe and temporary; Windows repopulates DNS records automatically on subsequent lookups.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "ipconfig".to_string(),
                args: vec!["/flushdns".to_string()],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

/// Re-verifies at `ApplyOptimization` time that a target SQLite database for
/// `opt.macos.sqlite_vacuum` has no active owning process, no active `-wal`/`-shm` activity,
/// and passes [`SafetyGuard::validate_path`].
pub(crate) fn verify_sqlite_vacuum_safe_at_apply(
    db_path: &Path,
    inspector: &dyn ProcessInspector,
    guard: &SafetyGuard,
) -> Result<(), String> {
    guard
        .validate_path(db_path, None)
        .map_err(|err| format!("SQLite VACUUM target rejected by safety guard: {err}"))?;

    let procs = inspector.list_processes().map_err(|err| {
        format!("Process probe inconclusive (fail-closed) before SQLite VACUUM: {err}")
    })?;

    let path_lower = db_path.to_string_lossy().to_ascii_lowercase();
    let mut owning_proc_names: Vec<&str> = Vec::new();
    if path_lower.contains("safari") {
        owning_proc_names.extend(["Safari", "com.apple.Safari"]);
    }
    if path_lower.contains("messages") || path_lower.ends_with("chat.db") {
        owning_proc_names.extend(["Messages", "imagent"]);
    }
    if path_lower.contains("/mail/") || path_lower.ends_with("envelope index") {
        owning_proc_names.push("Mail");
    }

    if let Some(running) = procs.iter().find(|p| {
        owning_proc_names
            .iter()
            .any(|target| p.name.eq_ignore_ascii_case(target))
    }) {
        return Err(format!(
            "Skipped SQLite VACUUM: owning application `{}` (PID {}) is currently running",
            running.name, running.pid
        ));
    }

    guard
        .check_sqlite_wal_in_use(db_path, false)
        .map_err(|err| format!("Skipped SQLite VACUUM: {err}"))?;

    Ok(())
}
