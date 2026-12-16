//! Cross-platform boot-time Gantt profiler (`systemd-analyze`, macOS `kern.boottime`/launchd,
//! and Windows Diagnostics-Performance Event Log XML).

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const BOOT_PROBE_TIMEOUT: Duration = Duration::from_millis(1600);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const BOOT_PROBE_MAX_BYTES: u64 = 1024 * 1024;
#[cfg(target_os = "linux")]
const DEFAULT_BLAME_LIMIT: usize = 15;

/// Classification of a boot-time Gantt phase or unit span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootPhaseKind {
    /// UEFI / BIOS firmware initialization.
    Firmware,
    /// Bootloader (GRUB, systemd-boot, iBoot, Windows Boot Manager).
    Bootloader,
    /// OS kernel initialization.
    Kernel,
    /// Initial ramdisk / initramfs stage.
    Initrd,
    /// Early userspace / service manager initialization.
    Userspace,
    /// Individual service, daemon, app, or driver unit.
    Service,
    /// Desktop / graphical target readiness.
    Graphical,
    /// Other miscellaneous boot milestone.
    Other,
}

/// Single Gantt span representing a boot phase or slow service/driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootPhaseSpan {
    /// Phase or unit name.
    pub name: String,
    /// Categorized phase kind.
    pub kind: BootPhaseKind,
    /// Offset from boot start in milliseconds.
    pub start_ms: u64,
    /// Duration of this phase or unit in milliseconds.
    pub duration_ms: u64,
    /// Whether this span lies on the critical boot path.
    pub is_critical_path: bool,
    /// Optional supplemental context (e.g. degradation ms, event ID, target info).
    pub detail: Option<String>,
}

/// Cross-platform boot-time Gantt report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootProfileReport {
    /// Host operating system identifier (`linux`, `macos`, `windows`, etc.).
    pub platform: String,
    /// Total observed boot duration in milliseconds.
    pub total_boot_ms: u64,
    /// Firmware stage duration in milliseconds, if reported.
    pub firmware_ms: Option<u64>,
    /// Bootloader stage duration in milliseconds, if reported.
    pub loader_ms: Option<u64>,
    /// Kernel stage duration in milliseconds, if reported.
    pub kernel_ms: Option<u64>,
    /// Userspace stage duration in milliseconds, if reported.
    pub userspace_ms: Option<u64>,
    /// Ordered Gantt phase spans.
    pub phases: Vec<BootPhaseSpan>,
    /// Slowest services, drivers, or startup apps ranked by duration descending.
    pub slowest_services: Vec<BootPhaseSpan>,
    /// Critical-path unit chain lines.
    pub critical_chain: Vec<String>,
    /// Informational notes about partial or unavailable probes.
    pub notes: Vec<String>,
}

fn parse_single_duration_part_ms(part: &str) -> Option<f64> {
    let trimmed = part.trim();
    if trimmed.is_empty() {
        return None;
    }

    let unit_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    if unit_idx == 0 || unit_idx == trimmed.len() {
        return None;
    }

    let num_str = &trimmed[..unit_idx];
    let unit = &trimmed[unit_idx..];
    let val = num_str.parse::<f64>().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }

    let factor_ms = match unit {
        "h" | "hr" | "hrs" => 3_600_000.0,
        "min" | "m" => 60_000.0,
        "s" | "sec" => 1_000.0,
        "ms" => 1.0,
        "us" | "µs" | "μs" => 0.001,
        _ => return None,
    };

    Some(val * factor_ms)
}

/// Parses a `systemd-analyze` duration token (e.g. `1min 2.345s`, `12.345s`, `842ms`, `450us`) into milliseconds.
pub fn parse_systemd_duration_ms(token: &str) -> Option<u64> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut total_ms = 0.0f64;
    let mut count = 0usize;
    for part in trimmed.split_whitespace() {
        let part_ms = parse_single_duration_part_ms(part)?;
        total_ms += part_ms;
        count += 1;
    }

    if count == 0 || !total_ms.is_finite() {
        return None;
    }
    Some(total_ms.round() as u64)
}

fn classify_systemd_phase(label: &str) -> BootPhaseKind {
    let lower = label.trim().to_ascii_lowercase();
    if lower.contains("firmware") {
        BootPhaseKind::Firmware
    } else if lower.contains("loader") {
        BootPhaseKind::Bootloader
    } else if lower.contains("kernel") {
        BootPhaseKind::Kernel
    } else if lower.contains("initrd") || lower.contains("initramfs") {
        BootPhaseKind::Initrd
    } else if lower.contains("userspace") {
        BootPhaseKind::Userspace
    } else {
        BootPhaseKind::Other
    }
}

/// Parses `systemd-analyze` summary text into a [`BootProfileReport`] with sequential Gantt phases.
pub fn parse_systemd_analyze_summary(raw: &str) -> Option<BootProfileReport> {
    let mut summary_line: Option<&str> = None;
    let mut extra_notes = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Startup finished in ") {
            summary_line = Some(trimmed);
        } else if trimmed.contains("reached after ") {
            extra_notes.push(trimmed.to_string());
        }
    }

    let summary = summary_line?;
    let body = summary.strip_prefix("Startup finished in ")?;
    let (lhs, rhs) = body.split_once('=')?;

    let mut phases = Vec::new();
    let mut cursor_ms = 0u64;
    let mut firmware_ms = None;
    let mut loader_ms = None;
    let mut kernel_ms = None;
    let mut userspace_ms = None;

    for segment in lhs.split('+') {
        let seg = segment.trim();
        let Some(open_paren) = seg.rfind('(') else {
            continue;
        };
        let Some(close_paren) = seg[open_paren..].find(')') else {
            continue;
        };
        let dur_str = seg[..open_paren].trim();
        let label = seg[open_paren + 1..open_paren + close_paren].trim();
        let Some(dur_ms) = parse_systemd_duration_ms(dur_str) else {
            continue;
        };
        let kind = classify_systemd_phase(label);
        match kind {
            BootPhaseKind::Firmware => firmware_ms = Some(dur_ms),
            BootPhaseKind::Bootloader => loader_ms = Some(dur_ms),
            BootPhaseKind::Kernel => kernel_ms = Some(dur_ms),
            BootPhaseKind::Userspace => userspace_ms = Some(dur_ms),
            _ => {}
        }
        phases.push(BootPhaseSpan {
            name: label.to_string(),
            kind,
            start_ms: cursor_ms,
            duration_ms: dur_ms,
            is_critical_path: true,
            detail: None,
        });
        cursor_ms = cursor_ms.saturating_add(dur_ms);
    }

    if phases.is_empty() {
        return None;
    }

    let total_boot_ms = parse_systemd_duration_ms(rhs).unwrap_or(cursor_ms);

    Some(BootProfileReport {
        platform: "linux".to_string(),
        total_boot_ms,
        firmware_ms,
        loader_ms,
        kernel_ms,
        userspace_ms,
        phases,
        slowest_services: Vec::new(),
        critical_chain: Vec::new(),
        notes: extra_notes,
    })
}

/// Parses `systemd-analyze blame` output into service [`BootPhaseSpan`] items sorted slowest first.
pub fn parse_systemd_analyze_blame(raw: &str, max_items: usize) -> Vec<BootPhaseSpan> {
    if max_items == 0 {
        return Vec::new();
    }

    let mut items = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((dur_part, unit_part)) = trimmed.rsplit_once(char::is_whitespace) else {
            continue;
        };
        let unit_name = unit_part.trim();
        let dur_str = dur_part.trim();
        if unit_name.is_empty() || dur_str.is_empty() {
            continue;
        }
        let Some(duration_ms) = parse_systemd_duration_ms(dur_str) else {
            continue;
        };
        items.push(BootPhaseSpan {
            name: unit_name.to_string(),
            kind: BootPhaseKind::Service,
            start_ms: 0,
            duration_ms,
            is_critical_path: false,
            detail: None,
        });
    }

    items.sort_by(|a, b| {
        b.duration_ms
            .cmp(&a.duration_ms)
            .then_with(|| a.name.cmp(&b.name))
    });
    items.truncate(max_items);
    items
}

/// Parses `systemd-analyze critical-chain` tree output into cleaned chain lines.
pub fn parse_systemd_analyze_critical_chain(raw: &str) -> Vec<String> {
    let mut chain = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("The time when ") || trimmed.starts_with("The time the unit ") {
            continue;
        }
        let cleaned = trimmed
            .trim_start_matches([' ', '\t', '│', '├', '└', '─', '|', '`'])
            .trim();
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.contains('@')
            || cleaned.ends_with(".target")
            || cleaned.ends_with(".service")
            || cleaned.ends_with(".mount")
            || cleaned.ends_with(".socket")
            || cleaned.ends_with(".device")
            || cleaned.ends_with(".slice")
        {
            chain.push(cleaned.to_string());
        }
    }
    chain
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MacOsBootTime {
    sec: u64,
    usec: u64,
}

impl MacOsBootTime {
    fn epoch_ms(self) -> u64 {
        self.sec
            .saturating_mul(1_000)
            .saturating_add(self.usec / 1_000)
    }
}

fn extract_kern_boottime(boottime_sysctl: &str) -> Option<MacOsBootTime> {
    let trimmed = boottime_sysctl.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(idx) = trimmed.find("sec") {
        let after = &trimmed[idx + 3..];
        let after_eq = after.trim_start().strip_prefix('=')?;
        let sec_digits: String = after_eq
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let sec = sec_digits.parse::<u64>().ok()?;
        let usec = trimmed
            .find("usec")
            .and_then(|u_idx| trimmed[u_idx + 4..].trim_start().strip_prefix('='))
            .map(|rest| {
                rest.trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
            })
            .and_then(|digits| digits.parse::<u64>().ok())
            .unwrap_or(0)
            .min(999_999);
        return Some(MacOsBootTime { sec, usec });
    }

    // Handle plain numeric `<sec>` or `<sec>.<usec>` forms.
    if let Some((sec_part, usec_part)) = trimmed.split_once('.')
        && let Ok(sec) = sec_part.parse::<u64>()
    {
        let padded = format!("{usec_part:0<6}");
        let usec = padded[..6].parse::<u64>().unwrap_or(0).min(999_999);
        return Some(MacOsBootTime { sec, usec });
    }

    trimmed
        .split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<u64>().ok())
        .map(|sec| MacOsBootTime { sec, usec: 0 })
}

fn parse_macos_syslog_timestamp_ms(line: &str) -> Option<u64> {
    let token = line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    if token.len() < 19 {
        return None;
    }
    // Common `log show --style syslog` prefix: `2026-12-03 10:00:05.123456+0000`
    let first_tok = line.split_whitespace().next()?;
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(first_tok) {
        return u64::try_from(dt.timestamp_millis()).ok();
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(dt) = chrono::DateTime::parse_from_str(&token, fmt) {
            return u64::try_from(dt.timestamp_millis()).ok();
        }
        if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(&token, fmt) {
            return u64::try_from(ndt.and_utc().timestamp_millis()).ok();
        }
    }
    None
}

fn find_duration_token_ms(text: &str) -> Option<u64> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        let clean = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
        if let Some(ms) = parse_systemd_duration_ms(clean) {
            return Some(ms);
        }
        // Handle `<num> ms` / `<num> s` separated by whitespace.
        if idx + 1 < tokens.len() {
            let next = tokens[idx + 1]
                .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
            if matches!(next, "ms" | "s" | "sec" | "min" | "us") {
                let combined = format!("{clean}{next}");
                if let Some(ms) = parse_systemd_duration_ms(&combined) {
                    return Some(ms);
                }
            }
        }
    }
    None
}

/// Parses macOS `sysctl -n kern.boottime` and launchd/kernel boot log lines into a [`BootProfileReport`].
pub fn parse_macos_boot_profile(boottime_sysctl: &str, launchd_log: &str) -> BootProfileReport {
    let mut notes = Vec::new();
    let boot_time = extract_kern_boottime(boottime_sysctl);
    if let Some(bt) = boot_time {
        if bt.usec > 0 {
            notes.push(format!("kern.boottime sec={} usec={}", bt.sec, bt.usec));
        } else {
            notes.push(format!("kern.boottime sec={}", bt.sec));
        }
    } else if !boottime_sysctl.trim().is_empty() {
        notes.push(format!("kern.boottime={}", boottime_sysctl.trim()));
    }

    let boot_epoch_ms = boot_time.map(MacOsBootTime::epoch_ms);

    let mut firmware_ms: Option<u64> = None;
    let mut loader_ms: Option<u64> = None;
    let mut kernel_ms: Option<u64> = None;
    let mut userspace_ms: Option<u64> = None;
    let mut graphical_ms: Option<u64> = None;
    let mut explicit_total_ms: Option<u64> = None;
    let mut slowest_services = Vec::new();
    let mut critical_chain = Vec::new();

    for line in launchd_log.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_ts_ms = parse_macos_syslog_timestamp_ms(trimmed);
        // Filter out stale log entries from prior boots before `kern.boottime`.
        if let (Some(b_ms), Some(ts_ms)) = (boot_epoch_ms, line_ts_ms)
            && ts_ms.saturating_add(2_000) < b_ms
        {
            continue;
        }

        let lower = trimmed.to_ascii_lowercase();
        let dur_ms_opt = find_duration_token_ms(trimmed).or_else(|| {
            let (b_ms, ts_ms) = (boot_epoch_ms?, line_ts_ms?);
            let rel_ms = ts_ms.saturating_sub(b_ms);
            if rel_ms > 0
                && rel_ms <= 300_000
                && (lower.contains("loginwindow")
                    || lower.contains("graphical")
                    || lower.contains("userspace")
                    || lower.contains("launchd_init"))
            {
                Some(rel_ms)
            } else {
                None
            }
        });
        let Some(dur_ms) = dur_ms_opt else {
            continue;
        };

        if lower.contains("total boot") || lower.contains("total_boot") {
            explicit_total_ms = Some(dur_ms);
        } else if lower.contains("firmware") || lower.contains("iboot_fw") {
            firmware_ms = Some(dur_ms);
        } else if lower.contains("bootloader")
            || lower.contains("iboot")
            || lower.contains("loader")
        {
            loader_ms = Some(dur_ms);
        } else if lower.contains("kernel") {
            kernel_ms = Some(dur_ms);
        } else if lower.contains("userspace") || lower.contains("launchd_init") {
            userspace_ms = Some(dur_ms);
        } else if lower.contains("loginwindow") || lower.contains("graphical") {
            graphical_ms = Some(dur_ms);
        } else {
            // Treat remaining duration-bearing launchd entries as service milestones.
            let svc_name = trimmed
                .split_whitespace()
                .find(|t| {
                    t.contains('.')
                        && !t.contains(':')
                        && !t.contains('+')
                        && !t.ends_with("s")
                        && !t.ends_with("ms")
                        && t.chars().any(|c| c.is_ascii_alphabetic())
                })
                .map(|t| t.trim_matches(':').to_string())
                .unwrap_or_else(|| trimmed.to_string());
            critical_chain.push(format!("{svc_name} +{dur_ms}ms"));
            slowest_services.push(BootPhaseSpan {
                name: svc_name,
                kind: BootPhaseKind::Service,
                start_ms: 0,
                duration_ms: dur_ms,
                is_critical_path: false,
                detail: Some(trimmed.to_string()),
            });
        }
    }

    let mut phases = Vec::new();
    let mut cursor_ms = 0u64;
    let stage_specs = [
        ("firmware", BootPhaseKind::Firmware, firmware_ms),
        ("bootloader", BootPhaseKind::Bootloader, loader_ms),
        ("kernel", BootPhaseKind::Kernel, kernel_ms),
        ("userspace", BootPhaseKind::Userspace, userspace_ms),
        ("graphical", BootPhaseKind::Graphical, graphical_ms),
    ];
    for (name, kind, maybe_dur) in stage_specs {
        if let Some(dur_ms) = maybe_dur {
            phases.push(BootPhaseSpan {
                name: name.to_string(),
                kind,
                start_ms: cursor_ms,
                duration_ms: dur_ms,
                is_critical_path: true,
                detail: None,
            });
            cursor_ms = cursor_ms.saturating_add(dur_ms);
        }
    }

    slowest_services.sort_by(|a, b| {
        b.duration_ms
            .cmp(&a.duration_ms)
            .then_with(|| a.name.cmp(&b.name))
    });

    let total_boot_ms = explicit_total_ms.unwrap_or(cursor_ms);
    if phases.is_empty() && slowest_services.is_empty() {
        notes.push(
            "macOS rootless boot phase breakdown unavailable from launchd logs; kern.boottime recorded."
                .to_string(),
        );
    }

    BootProfileReport {
        platform: "macos".to_string(),
        total_boot_ms,
        firmware_ms,
        loader_ms,
        kernel_ms,
        userspace_ms,
        phases,
        slowest_services,
        critical_chain,
        notes,
    }
}

fn decode_xml_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_xml_tag_text(block: &str, tag_name: &str) -> Option<String> {
    let open_prefix = format!("<{tag_name}");
    let close_tag = format!("</{tag_name}>");
    let start = block.find(&open_prefix)?;
    let after_prefix = &block[start + open_prefix.len()..];
    let first_ch = after_prefix.chars().next()?;
    if first_ch != '>' && !first_ch.is_whitespace() {
        return None;
    }
    let gt_pos = after_prefix.find('>')?;
    let content_start = &after_prefix[gt_pos + 1..];
    let end_pos = content_start.find(&close_tag)?;
    Some(decode_xml_entities(content_start[..end_pos].trim()))
}

fn extract_xml_data_fields(block: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let mut rest = block;

    while let Some(data_pos) = rest.find("<Data") {
        let after_data = &rest[data_pos + 5..];
        let Some(gt_pos) = after_data.find('>') else {
            break;
        };
        let attrs = &after_data[..gt_pos];
        let after_gt = &after_data[gt_pos + 1..];

        // Self-closing `<Data .../>` has no value.
        if attrs.trim_end().ends_with('/') {
            rest = after_gt;
            continue;
        }
        let Some(close_pos) = after_gt.find("</Data>") else {
            break;
        };
        let val = decode_xml_entities(after_gt[..close_pos].trim());

        if let Some(name_pos) = attrs.find("Name=") {
            let after_eq = &attrs[name_pos + 5..];
            let mut chars = after_eq.chars();
            if let Some(quote) = chars.next()
                && (quote == '\'' || quote == '"')
            {
                let inner = chars.as_str();
                if let Some(end_q) = inner.find(quote) {
                    let name = inner[..end_q].trim().to_string();
                    fields.push((name, val));
                }
            }
        }

        rest = &after_gt[close_pos + 7..];
    }

    fields
}

fn find_data_u64(fields: &[(String, String)], keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some((_, val)) = fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(key))
            && let Ok(parsed) = val.trim().parse::<u64>()
        {
            return Some(parsed);
        }
    }
    None
}

fn find_data_str<'a>(fields: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some((_, val)) = fields.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

struct ParsedWindowsBootEvent {
    event_id: u32,
    boot_session_id: Option<String>,
    system_time_ms: Option<i64>,
    fields: Vec<(String, String)>,
}

fn extract_xml_attr(block: &str, tag_prefix: &str, attr_name: &str) -> Option<String> {
    let start = block.find(tag_prefix)?;
    let after_tag = &block[start + tag_prefix.len()..];
    let gt_pos = after_tag.find('>')?;
    let tag_attrs = &after_tag[..gt_pos];
    let needle = format!("{attr_name}=");
    let attr_pos = tag_attrs.find(&needle)?;
    let after_eq = &tag_attrs[attr_pos + needle.len()..];
    let mut chars = after_eq.chars();
    let quote = chars.next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let inner = chars.as_str();
    let end_q = inner.find(quote)?;
    let val = decode_xml_entities(inner[..end_q].trim());
    (!val.is_empty()).then_some(val)
}

fn parse_xml_system_time_ms(block: &str) -> Option<i64> {
    let raw = extract_xml_attr(block, "<TimeCreated", "SystemTime")?;
    chrono::DateTime::parse_from_rfc3339(&raw)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

/// Parses Windows Diagnostics-Performance Event Log XML (`EventID` 100 and 101..=109) into [`BootProfileReport`],
/// filtering events to the latest boot's `BootSessionId` (or latest `EventID` 100 time window) so
/// telemetry from prior boots is never mixed.
pub fn parse_windows_boot_events_xml(raw: &str) -> BootProfileReport {
    let mut events = Vec::new();

    let mut rest = raw;
    while let Some(ev_start) = find_xml_event_start(rest) {
        let after_tag = &rest[ev_start..];
        let Some(ev_end_rel) = after_tag.find("</Event>") else {
            break;
        };
        let event_xml = &after_tag[..ev_end_rel + 8];
        rest = &after_tag[ev_end_rel + 8..];

        let Some(event_id) =
            extract_xml_tag_text(event_xml, "EventID").and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let fields = extract_xml_data_fields(event_xml);
        let boot_session_id =
            find_data_str(&fields, &["SystemBootInstance", "BootSessionId", "BootId"])
                .map(ToString::to_string)
                .or_else(|| extract_xml_attr(event_xml, "<Correlation", "ActivityID"));
        let system_time_ms = parse_xml_system_time_ms(event_xml);

        events.push(ParsedWindowsBootEvent {
            event_id,
            boot_session_id,
            system_time_ms,
            fields,
        });
    }

    // Select the latest EventID 100 (by SystemTime when present, else first-seen since `wevtutil /rd:true`
    // emits newest first), or fall back to the newest 101..=109 event anchor.
    let anchor_idx = events
        .iter()
        .enumerate()
        .filter(|(_, e)| e.event_id == 100)
        .max_by(|(idx_a, a), (idx_b, b)| {
            a.system_time_ms
                .cmp(&b.system_time_ms)
                .then_with(|| idx_b.cmp(idx_a))
        })
        .map(|(idx, _)| idx)
        .or_else(|| {
            events
                .iter()
                .enumerate()
                .filter(|(_, e)| (101..=109).contains(&e.event_id))
                .max_by(|(idx_a, a), (idx_b, b)| {
                    a.system_time_ms
                        .cmp(&b.system_time_ms)
                        .then_with(|| idx_b.cmp(idx_a))
                })
                .map(|(idx, _)| idx)
        });

    let target_session = anchor_idx.and_then(|i| events[i].boot_session_id.clone());
    let target_time_ms = anchor_idx.and_then(|i| events[i].system_time_ms);

    let mut phases = Vec::new();
    let mut slowest_services = Vec::new();
    let mut critical_chain = Vec::new();
    let mut notes = Vec::new();

    let mut total_boot_ms = 0u64;
    let mut kernel_ms: Option<u64> = None;
    let mut userspace_ms: Option<u64> = None;
    let mut parsed_event_100 = false;
    let mut filtered_other_boots = 0usize;

    const BOOT_WINDOW_MS: i64 = 10 * 60 * 1_000;

    for (idx, ev) in events.into_iter().enumerate() {
        let same_boot = if let Some(ref target_sid) = target_session {
            match ev.boot_session_id {
                Some(ref sid) => sid == target_sid,
                None => match (target_time_ms, ev.system_time_ms) {
                    (Some(t0), Some(t1)) => (t0 - t1).abs() <= BOOT_WINDOW_MS,
                    _ => false,
                },
            }
        } else if let (Some(t0), Some(t1)) = (target_time_ms, ev.system_time_ms) {
            (t0 - t1).abs() <= BOOT_WINDOW_MS
        } else {
            // Neither BootSessionId nor SystemTime present: accept up to the first EventID 100's cluster.
            anchor_idx.is_none_or(|a_idx| ev.event_id != 100 || idx == a_idx)
        };

        if !same_boot {
            filtered_other_boots += 1;
            continue;
        }

        let event_id = ev.event_id;
        let fields = ev.fields;

        if event_id == 100 && !parsed_event_100 {
            parsed_event_100 = true;
            let boot_time = find_data_u64(&fields, &["BootTime"]);
            let main_path = find_data_u64(&fields, &["MainPathBootTime"]);
            let post_boot = find_data_u64(&fields, &["BootPostBootTime"]);
            let k_init = find_data_u64(&fields, &["BootKernelInitTime", "BootKernelInitDuration"]);
            let drv_init =
                find_data_u64(&fields, &["BootDriverInitTime", "BootDriverInitDuration"]);
            let smss_init = find_data_u64(&fields, &["BootSmssInitTime", "BootSmssInitDuration"]);
            let winlogon_init = find_data_u64(
                &fields,
                &[
                    "BootCriticalServicesInitTime",
                    "BootWinlogonInitTime",
                    "BootWinlogonInitDuration",
                ],
            );
            let explorer_init = find_data_u64(
                &fields,
                &["BootExplorerInitTime", "BootExplorerInitDuration"],
            );

            kernel_ms = k_init;
            let mut cursor_ms = 0u64;

            if let Some(k_ms) = k_init {
                phases.push(BootPhaseSpan {
                    name: "kernel-init".to_string(),
                    kind: BootPhaseKind::Kernel,
                    start_ms: cursor_ms,
                    duration_ms: k_ms,
                    is_critical_path: true,
                    detail: None,
                });
                cursor_ms = cursor_ms.saturating_add(k_ms);
            }
            if let Some(d_ms) = drv_init {
                phases.push(BootPhaseSpan {
                    name: "driver-init".to_string(),
                    kind: BootPhaseKind::Other,
                    start_ms: cursor_ms,
                    duration_ms: d_ms,
                    is_critical_path: true,
                    detail: None,
                });
                cursor_ms = cursor_ms.saturating_add(d_ms);
            }

            let mut explicit_sub_userspace = 0u64;
            for (label, kind, maybe_dur) in [
                ("smss-init", BootPhaseKind::Userspace, smss_init),
                ("winlogon-init", BootPhaseKind::Userspace, winlogon_init),
                ("explorer-init", BootPhaseKind::Graphical, explorer_init),
            ] {
                if let Some(dur) = maybe_dur {
                    phases.push(BootPhaseSpan {
                        name: label.to_string(),
                        kind,
                        start_ms: cursor_ms,
                        duration_ms: dur,
                        is_critical_path: true,
                        detail: None,
                    });
                    cursor_ms = cursor_ms.saturating_add(dur);
                    explicit_sub_userspace = explicit_sub_userspace.saturating_add(dur);
                }
            }

            if let Some(mp_ms) = main_path {
                if cursor_ms == 0 {
                    phases.push(BootPhaseSpan {
                        name: "main-path".to_string(),
                        kind: BootPhaseKind::Userspace,
                        start_ms: 0,
                        duration_ms: mp_ms,
                        is_critical_path: true,
                        detail: None,
                    });
                    cursor_ms = mp_ms;
                } else if mp_ms > cursor_ms {
                    let rem = mp_ms.saturating_sub(cursor_ms);
                    phases.push(BootPhaseSpan {
                        name: "session-userspace".to_string(),
                        kind: BootPhaseKind::Userspace,
                        start_ms: cursor_ms,
                        duration_ms: rem,
                        is_critical_path: true,
                        detail: None,
                    });
                    cursor_ms = mp_ms;
                }
            }

            if let Some(pb_ms) = post_boot {
                phases.push(BootPhaseSpan {
                    name: "post-boot".to_string(),
                    kind: BootPhaseKind::Graphical,
                    start_ms: cursor_ms,
                    duration_ms: pb_ms,
                    is_critical_path: true,
                    detail: None,
                });
                cursor_ms = cursor_ms.saturating_add(pb_ms);
            }

            total_boot_ms = boot_time.unwrap_or_else(|| {
                main_path
                    .unwrap_or(0)
                    .saturating_add(post_boot.unwrap_or(0))
                    .max(cursor_ms)
            });

            let computed_userspace = main_path
                .map(|mp| {
                    mp.saturating_sub(k_init.unwrap_or(0).saturating_add(drv_init.unwrap_or(0)))
                })
                .unwrap_or(explicit_sub_userspace)
                .saturating_add(post_boot.unwrap_or(0));
            if computed_userspace > 0 {
                userspace_ms = Some(computed_userspace);
            }
        } else if (101..=109).contains(&event_id) {
            let name = find_data_str(
                &fields,
                &[
                    "FriendlyName",
                    "ServiceFriendlyName",
                    "DriverFriendlyName",
                    "Name",
                    "ServiceName",
                    "DriverName",
                    "FileName",
                ],
            )
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("diagnostics-event-{event_id}"));

            let duration_ms = find_data_u64(
                &fields,
                &[
                    "TotalTime",
                    "ServiceTotalTime",
                    "DriverTotalTime",
                    "TimeTaken",
                    "DegradationTime",
                    "ServiceDegradationTime",
                    "DriverDegradationTime",
                ],
            )
            .unwrap_or(0);

            let deg_ms = find_data_u64(
                &fields,
                &[
                    "DegradationTime",
                    "ServiceDegradationTime",
                    "DriverDegradationTime",
                ],
            );

            let detail = Some(match deg_ms {
                Some(d) => format!("event_id={event_id}, degradation_ms={d}"),
                None => format!("event_id={event_id}"),
            });

            critical_chain.push(format!("{name} +{duration_ms}ms (EventID {event_id})"));
            slowest_services.push(BootPhaseSpan {
                name,
                kind: BootPhaseKind::Service,
                start_ms: 0,
                duration_ms,
                is_critical_path: false,
                detail,
            });
        }
    }

    slowest_services.sort_by(|a, b| {
        b.duration_ms
            .cmp(&a.duration_ms)
            .then_with(|| a.name.cmp(&b.name))
    });

    if filtered_other_boots > 0 {
        notes.push(format!(
            "Filtered {filtered_other_boots} event(s) from prior Windows boot sessions."
        ));
    }

    if !parsed_event_100 && slowest_services.is_empty() {
        notes.push(
            "No Windows Diagnostics-Performance boot events (EventID 100-109) found.".to_string(),
        );
    }

    BootProfileReport {
        platform: "windows".to_string(),
        total_boot_ms,
        firmware_ms: None,
        loader_ms: None,
        kernel_ms,
        userspace_ms,
        phases,
        slowest_services,
        critical_chain,
        notes,
    }
}

/// Per-service boot-time delta against the previous recorded boot profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootServiceDelta {
    /// Service / unit or phase name.
    pub name: String,
    /// Duration in the current boot sample (ms).
    pub current_ms: u64,
    /// Duration in the baseline / previous boot sample (ms).
    pub previous_ms: u64,
    /// Signed change (`current_ms - previous_ms`). Positive means slower.
    pub delta_ms: i64,
}

/// Computes per-service duration deltas comparing `current` against a `previous` boot profile.
#[must_use]
pub fn compute_boot_service_deltas(
    current: &BootProfileReport,
    previous: &BootProfileReport,
) -> Vec<BootServiceDelta> {
    let mut prev_map: std::collections::HashMap<&str, u64> = std::collections::HashMap::new();
    for s in &previous.slowest_services {
        prev_map.entry(s.name.as_str()).or_insert(s.duration_ms);
    }
    for p in &previous.phases {
        prev_map.entry(p.name.as_str()).or_insert(p.duration_ms);
    }

    let mut deltas = Vec::new();
    for svc in &current.slowest_services {
        if let Some(&prev_ms) = prev_map.get(svc.name.as_str()) {
            let delta_ms = (svc.duration_ms as i64).saturating_sub(prev_ms as i64);
            deltas.push(BootServiceDelta {
                name: svc.name.clone(),
                current_ms: svc.duration_ms,
                previous_ms: prev_ms,
                delta_ms,
            });
        }
    }
    deltas
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Formats a [`BootProfileReport`] and optional baseline [`BootServiceDelta`] slice into CSV.
#[must_use]
pub fn format_boot_profile_csv(report: &BootProfileReport, deltas: &[BootServiceDelta]) -> String {
    let mut out = String::from(
        "section,name,kind,start_ms,duration_ms,previous_ms,delta_ms,critical_path,detail\n",
    );
    let delta_map: std::collections::HashMap<&str, &BootServiceDelta> =
        deltas.iter().map(|d| (d.name.as_str(), d)).collect();

    for span in &report.phases {
        let delta = delta_map.get(span.name.as_str());
        let prev = delta.map(|d| d.previous_ms.to_string()).unwrap_or_default();
        let dms = delta.map(|d| d.delta_ms.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "phase,{},{:?},{},{},{},{},{},{}\n",
            csv_escape(&span.name),
            span.kind,
            span.start_ms,
            span.duration_ms,
            prev,
            dms,
            span.is_critical_path,
            csv_escape(span.detail.as_deref().unwrap_or("")),
        ));
    }
    for svc in &report.slowest_services {
        let delta = delta_map.get(svc.name.as_str());
        let prev = delta.map(|d| d.previous_ms.to_string()).unwrap_or_default();
        let dms = delta.map(|d| d.delta_ms.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "service,{},{:?},{},{},{},{},{},{}\n",
            csv_escape(&svc.name),
            svc.kind,
            svc.start_ms,
            svc.duration_ms,
            prev,
            dms,
            svc.is_critical_path,
            csv_escape(svc.detail.as_deref().unwrap_or("")),
        ));
    }
    out
}

/// Captures a bounded cross-platform boot-time Gantt profile for the current host.
pub fn profile_boot_time() -> BootProfileReport {
    #[cfg(target_os = "linux")]
    {
        profile_linux_boot_time()
    }

    #[cfg(target_os = "macos")]
    {
        profile_macos_boot_time()
    }

    #[cfg(target_os = "windows")]
    {
        profile_windows_boot_time()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        BootProfileReport {
            platform: std::env::consts::OS.to_string(),
            total_boot_ms: 0,
            firmware_ms: None,
            loader_ms: None,
            kernel_ms: None,
            userspace_ms: None,
            phases: Vec::new(),
            slowest_services: Vec::new(),
            critical_chain: Vec::new(),
            notes: vec!["Boot-time profiling is not implemented for this OS.".to_string()],
        }
    }
}

#[cfg(target_os = "linux")]
fn profile_linux_boot_time() -> BootProfileReport {
    let mut notes = Vec::new();
    let mut report = match run_command_bounded(
        "systemd-analyze",
        &[],
        BOOT_PROBE_TIMEOUT,
        BOOT_PROBE_MAX_BYTES,
    ) {
        Some(raw) => match parse_systemd_analyze_summary(&raw) {
            Some(rep) => rep,
            None => {
                notes.push(
                    "systemd-analyze did not report a completed boot summary (boot may still be in progress or running inside a container)."
                        .to_string(),
                );
                BootProfileReport {
                    platform: "linux".to_string(),
                    total_boot_ms: 0,
                    firmware_ms: None,
                    loader_ms: None,
                    kernel_ms: None,
                    userspace_ms: None,
                    phases: Vec::new(),
                    slowest_services: Vec::new(),
                    critical_chain: Vec::new(),
                    notes: Vec::new(),
                }
            }
        },
        None => {
            notes.push("systemd-analyze command unavailable or timed out.".to_string());
            BootProfileReport {
                platform: "linux".to_string(),
                total_boot_ms: 0,
                firmware_ms: None,
                loader_ms: None,
                kernel_ms: None,
                userspace_ms: None,
                phases: Vec::new(),
                slowest_services: Vec::new(),
                critical_chain: Vec::new(),
                notes: Vec::new(),
            }
        }
    };

    if let Some(blame_raw) = run_command_bounded(
        "systemd-analyze",
        &["blame"],
        BOOT_PROBE_TIMEOUT,
        BOOT_PROBE_MAX_BYTES,
    ) {
        report.slowest_services = parse_systemd_analyze_blame(&blame_raw, DEFAULT_BLAME_LIMIT);
    }

    if let Some(chain_raw) = run_command_bounded(
        "systemd-analyze",
        &["critical-chain"],
        BOOT_PROBE_TIMEOUT,
        BOOT_PROBE_MAX_BYTES,
    ) {
        report.critical_chain = parse_systemd_analyze_critical_chain(&chain_raw);
    }

    report.notes.extend(notes);
    report
}

#[cfg(target_os = "macos")]
fn profile_macos_boot_time() -> BootProfileReport {
    let boottime = run_command_bounded(
        "sysctl",
        &["-n", "kern.boottime"],
        Duration::from_millis(500),
        4096,
    )
    .unwrap_or_default();

    let launchd_log = run_command_bounded(
        "log",
        &[
            "show",
            "--predicate",
            "process == \"launchd\"",
            "--last",
            "1d",
            "--style",
            "syslog",
        ],
        BOOT_PROBE_TIMEOUT,
        BOOT_PROBE_MAX_BYTES,
    )
    .unwrap_or_default();

    parse_macos_boot_profile(&boottime, &launchd_log)
}

#[cfg(target_os = "windows")]
fn profile_windows_boot_time() -> BootProfileReport {
    let query_arg = "/q:*[System[(EventID>=100 and EventID<=109)]]";
    let Some(raw) = run_command_bounded(
        "wevtutil",
        &[
            "qe",
            "Microsoft-Windows-Diagnostics-Performance/Operational",
            query_arg,
            "/c:20",
            "/rd:true",
            "/f:xml",
        ],
        BOOT_PROBE_TIMEOUT,
        BOOT_PROBE_MAX_BYTES,
    ) else {
        return BootProfileReport {
            platform: "windows".to_string(),
            total_boot_ms: 0,
            firmware_ms: None,
            loader_ms: None,
            kernel_ms: None,
            userspace_ms: None,
            phases: Vec::new(),
            slowest_services: Vec::new(),
            critical_chain: Vec::new(),
            notes: vec![
                "wevtutil Diagnostics-Performance query unavailable or timed out.".to_string(),
            ],
        };
    };

    parse_windows_boot_events_xml(&raw)
}

fn find_xml_event_start(haystack: &str) -> Option<usize> {
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find("<Event") {
        let pos = offset + rel;
        let next = haystack[pos + 6..].chars().next();
        if next.is_some_and(|c| c == '>' || c.is_ascii_whitespace()) {
            return Some(pos);
        }
        offset = pos + 6;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_kern_boottime_parses_usec_and_filters_stale_prior_boot_logs() {
        let bt = " { sec = 1764756000, usec = 420000 } ";
        let logs = "\
2025-12-02 10:00:01.000000+0000 launchd[1]: com.apple.old.service 9500ms
2025-12-03 10:00:05.000000+0000 launchd[1]: kernel 1200ms
2025-12-03 10:00:07.500000+0000 launchd[1]: com.apple.curr.service 310ms
2025-12-03 10:00:10.420000+0000 launchd[1]: loginwindow ready
";
        let report = parse_macos_boot_profile(bt, logs);
        assert_eq!(report.kernel_ms, Some(1200));
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("sec=1764756000 usec=420000"))
        );
        assert_eq!(report.slowest_services.len(), 1);
        assert_eq!(report.slowest_services[0].name, "com.apple.curr.service");
        assert!(
            report
                .phases
                .iter()
                .any(|p| p.kind == BootPhaseKind::Graphical && p.duration_ms == 10_000),
            "expected graphical phase derived from stabilized kern.boottime + syslog ts, got {:?}",
            report.phases
        );
    }

    #[test]
    fn windows_boot_events_filter_by_latest_boot_session_id() {
        let xml = r#"
<Events>
  <Event>
    <System>
      <EventID>100</EventID>
      <TimeCreated SystemTime="2026-12-06T09:00:10.000Z"/>
    </System>
    <EventData>
      <Data Name="BootSessionId">42</Data>
      <Data Name="BootTime">14500</Data>
      <Data Name="MainPathBootTime">9500</Data>
      <Data Name="BootPostBootTime">5000</Data>
      <Data Name="BootKernelInitDuration">1800</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>101</EventID>
      <TimeCreated SystemTime="2026-12-06T09:00:12.000Z"/>
    </System>
    <EventData>
      <Data Name="BootSessionId">42</Data>
      <Data Name="FriendlyName">CurrentBootDriver</Data>
      <Data Name="TotalTime">650</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>100</EventID>
      <TimeCreated SystemTime="2026-12-05T08:00:10.000Z"/>
    </System>
    <EventData>
      <Data Name="BootSessionId">41</Data>
      <Data Name="BootTime">99000</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>102</EventID>
      <TimeCreated SystemTime="2026-12-05T08:00:15.000Z"/>
    </System>
    <EventData>
      <Data Name="BootSessionId">41</Data>
      <Data Name="FriendlyName">StalePrevBootService</Data>
      <Data Name="TotalTime">12000</Data>
    </EventData>
  </Event>
</Events>
"#;
        let report = parse_windows_boot_events_xml(xml);
        assert_eq!(report.total_boot_ms, 14_500);
        assert_eq!(report.kernel_ms, Some(1_800));
        assert_eq!(report.slowest_services.len(), 1);
        assert_eq!(report.slowest_services[0].name, "CurrentBootDriver");
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("Filtered 2 event(s)"))
        );
    }

    #[test]
    fn mon12_parses_real_windows_eventid_100_time_fields_and_exact_event_tags() {
        let xml = r#"<EventRecordList>
  <Events>
    <EventData><Data Name="Noise">1</Data></EventData>
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>100</EventID><TimeCreated SystemTime="2026-12-06T09:00:10.000Z"/></System>
      <EventData>
        <Data Name="SystemBootInstance">99</Data>
        <Data Name="BootTime">11200</Data>
        <Data Name="MainPathBootTime">7200</Data>
        <Data Name="BootPostBootTime">4000</Data>
        <Data Name="BootKernelInitTime">1400</Data>
        <Data Name="BootDriverInitTime">1900</Data>
        <Data Name="BootSmssInitTime">850</Data>
        <Data Name="BootCriticalServicesInitTime">1300</Data>
        <Data Name="BootExplorerInitTime">1750</Data>
      </EventData>
    </Event>
  </Events>
</EventRecordList>"#;
        let report = parse_windows_boot_events_xml(xml);
        assert_eq!(report.total_boot_ms, 11_200);
        assert_eq!(report.kernel_ms, Some(1_400));
        assert!(
            report
                .phases
                .iter()
                .any(|p| p.name == "kernel-init" && p.duration_ms == 1400)
        );
        assert!(
            report
                .phases
                .iter()
                .any(|p| p.name == "driver-init" && p.duration_ms == 1900)
        );
        assert!(
            report
                .phases
                .iter()
                .any(|p| p.name == "smss-init" && p.duration_ms == 850)
        );
        assert!(
            report
                .phases
                .iter()
                .any(|p| p.name == "explorer-init" && p.duration_ms == 1750)
        );
    }

    #[test]
    fn phase4_boot_delta_and_csv_export() {
        let prev = BootProfileReport {
            platform: "linux".into(),
            total_boot_ms: 12_000,
            firmware_ms: None,
            loader_ms: None,
            kernel_ms: None,
            userspace_ms: None,
            phases: vec![],
            slowest_services: vec![BootPhaseSpan {
                name: "NetworkManager-wait-online.service".into(),
                kind: BootPhaseKind::Service,
                start_ms: 0,
                duration_ms: 3_000,
                is_critical_path: true,
                detail: None,
            }],
            critical_chain: vec![],
            notes: vec![],
        };
        let cur = BootProfileReport {
            platform: "linux".into(),
            total_boot_ms: 13_400,
            firmware_ms: None,
            loader_ms: None,
            kernel_ms: None,
            userspace_ms: None,
            phases: vec![BootPhaseSpan {
                name: "kernel".into(),
                kind: BootPhaseKind::Kernel,
                start_ms: 0,
                duration_ms: 2_100,
                is_critical_path: true,
                detail: Some("note, \"quoted\"".into()),
            }],
            slowest_services: vec![BootPhaseSpan {
                name: "NetworkManager-wait-online.service".into(),
                kind: BootPhaseKind::Service,
                start_ms: 2_100,
                duration_ms: 4_250,
                is_critical_path: true,
                detail: None,
            }],
            critical_chain: vec![],
            notes: vec![],
        };
        let deltas = compute_boot_service_deltas(&cur, &prev);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].delta_ms, 1_250);

        let csv = format_boot_profile_csv(&cur, &deltas);
        assert!(csv.starts_with("section,name,kind,start_ms,duration_ms,previous_ms,delta_ms,"));
        assert!(csv.contains(
            "service,NetworkManager-wait-online.service,Service,2100,4250,3000,1250,true,"
        ));
        assert!(csv.contains("\"note, \"\"quoted\"\"\""));
    }
}
