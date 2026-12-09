use broomie_core::analyzer::{AppSource, InstalledApp, PersistenceCategory, PersistenceScope};
use broomie_core::cleaners::{AgentStorageKind, CleanerCategory, ProjectActivityStatus, RiskLevel};
use broomie_core::monitor::{AgentRole, AgentState, BootPhaseKind};
use broomie_core::platform::{
    DevToolchain, ElevationPlan, LinuxDistro, OsKind, PackageManager, PrivilegeLevel, TrustStatus,
};
use broomie_core::recovery::{
    EncryptionStatus, PartitionScheme, Recoverability, SnapshotProvider, ValidationLevel,
};
use broomie_core::{
    AutoStartBackend, AutoStartMode, BackendMode, DeletionMode, Language, OptimizationCategory,
    OptimizationOutcome, OptimizationRisk, ScanProfile, ThemeKind,
};
use broomie_i18n::{tr, tr_pick};

use super::GuiState;

/// Returns the current UNIX epoch timestamp in milliseconds.
pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Formats an OS kind into a concise human-readable label.
pub fn format_os(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => match distro {
            LinuxDistro::Arch => "Linux (Arch Linux)".to_string(),
            LinuxDistro::Omarchy => "Linux (Omarchy)".to_string(),
            LinuxDistro::Debian => "Linux (Debian)".to_string(),
            LinuxDistro::Ubuntu => "Linux (Ubuntu)".to_string(),
            LinuxDistro::Fedora => "Linux (Fedora)".to_string(),
            LinuxDistro::NixOs => "Linux (NixOS)".to_string(),
            LinuxDistro::OpenSuse => "Linux (openSUSE)".to_string(),
            LinuxDistro::Alpine => "Linux (Alpine Linux)".to_string(),
            LinuxDistro::Other(name) => format!("Linux ({name})"),
        },
        OsKind::MacOs { version } => {
            if version.is_empty() {
                "macOS".to_string()
            } else {
                format!("macOS {version}")
            }
        }
        OsKind::Windows { build } => {
            if build.is_empty() {
                "Windows".to_string()
            } else {
                format!("Windows {build}")
            }
        }
    }
}

/// Formats a [`PrivilegeLevel`] into a human-readable label.
pub fn format_privilege_level(privilege: PrivilegeLevel) -> &'static str {
    match privilege {
        PrivilegeLevel::User => "Standard User",
        PrivilegeLevel::Root => "Root (Elevated)",
        PrivilegeLevel::Administrator => "Administrator",
    }
}

/// Formats a [`PrivilegeLevel`] into a localized label via `broomie-i18n`.
pub fn format_privilege_level_localized(lang: Language, privilege: PrivilegeLevel) -> &'static str {
    match privilege {
        PrivilegeLevel::User => broomie_i18n::tr(lang, "tui.widget.standard_user"),
        PrivilegeLevel::Root => broomie_i18n::tr(lang, "tui.widget.root_elevated"),
        PrivilegeLevel::Administrator => broomie_i18n::tr(lang, "tui.widget.administrator"),
    }
}

/// Formats a [`ScanProfile`] into a human-readable label.
pub fn format_scan_profile(profile: ScanProfile) -> &'static str {
    match profile {
        ScanProfile::Quick => "Quick",
        ScanProfile::Dev => "Developer",
        ScanProfile::Deep => "Deep",
    }
}

/// Formats a [`DeletionMode`] into a human-readable label.
pub fn format_deletion_mode(mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => "Dry Run",
        DeletionMode::Trash => "Trash",
        DeletionMode::Permanent => "Permanent",
        DeletionMode::Shred => "Shred",
    }
}

/// Formats a [`DeletionMode`] into a localized label via `broomie-i18n`.
pub fn format_deletion_mode_localized(lang: Language, mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => tr(lang, "delete_mode.dry_run"),
        DeletionMode::Trash => tr(lang, "delete_mode.trash"),
        DeletionMode::Permanent => tr(lang, "delete_mode.permanent"),
        DeletionMode::Shred => tr(lang, "delete_mode.shred"),
    }
}

/// Formats a [`ThemeKind`] into its `broomie-i18n` key.
pub fn theme_i18n_key(theme: ThemeKind) -> &'static str {
    match theme {
        ThemeKind::Adaptive => "theme.adaptive",
        ThemeKind::StudioLight => "theme.studio_light",
        ThemeKind::Catppuccin => "theme.catppuccin",
        ThemeKind::TokyoNight => "theme.tokyo_night",
        ThemeKind::Gruvbox => "theme.gruvbox",
        ThemeKind::Dracula => "theme.dracula",
        ThemeKind::Nord => "theme.nord",
        ThemeKind::HighContrast => "theme.high_contrast",
    }
}

/// Formats a [`CleanerCategory`] into a human-readable label.
pub fn format_cleaner_category(category: CleanerCategory) -> &'static str {
    match category {
        CleanerCategory::System => "System",
        CleanerCategory::Browser => "Browser",
        CleanerCategory::App => "Application",
        CleanerCategory::DevGlobal => "Dev Toolchain",
        CleanerCategory::DevProject => "Project Artifact",
        CleanerCategory::Privacy => "Privacy",
        CleanerCategory::AiAgent => "AI Agent",
        CleanerCategory::Remnant => "App Remnant",
        CleanerCategory::Duplicate => "Duplicate",
        CleanerCategory::Disk => "Disk",
    }
}

/// Formats a [`RiskLevel`] into a human-readable label.
pub fn format_risk_level(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "Safe",
        RiskLevel::Moderate => "Moderate",
        RiskLevel::Caution => "Caution",
    }
}

/// Formats an [`AgentRole`] into a human-readable label.
pub fn format_agent_role(role: AgentRole) -> &'static str {
    match role {
        AgentRole::Harness => "Agent Harness",
        AgentRole::McpServer => "MCP Server",
        AgentRole::HeadlessBrowser => "Headless Browser",
        AgentRole::Lsp => "Language Server",
        AgentRole::DevServer => "Dev Server",
        AgentRole::Helper => "Helper",
        AgentRole::AcpAdapter => "ACP Adapter",
        AgentRole::SandboxRuntime => "Sandbox Runtime",
        AgentRole::AgentDaemon => "Agent Daemon",
    }
}

/// Structured live status labels rendered into the OS system tray menu and tooltip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayMenuSummary {
    pub health_text: String,
    pub reclaimed_30d_text: String,
    pub low_disk_text: Option<String>,
    pub daemon_text: String,
    pub sentinel_text: String,
    pub open_label: String,
    pub smart_care_label: String,
    pub quit_label: String,
}

/// Formats the live OS system tray tooltip reflecting Health Score, 30-day Space Reclaimed,
/// and Low-Disk Alert status.
pub fn format_tray_tooltip(gui: &GuiState) -> String {
    let lang = gui.active_lang();
    let health = gui
        .health_score()
        .map(|h| {
            format!(
                " • {}: {}/100",
                broomie_i18n::tr(lang, "tray.health_label"),
                h.score
            )
        })
        .unwrap_or_default();
    let reclaimed = gui
        .space_reclaimed_analytics
        .as_ref()
        .map(|a| {
            format!(
                " • {}: {}",
                broomie_i18n::tr(lang, "analytics.total_reclaimed"),
                format_bytes(a.total_bytes)
            )
        })
        .unwrap_or_default();
    let low_disk = gui
        .smart_care_context
        .as_ref()
        .and_then(|ctx| ctx.low_disk_alerts.first())
        .map(|alert| {
            format!(
                " • {}: {} ({:.0}%)",
                broomie_i18n::tr(lang, "smart_care.low_disk_alert"),
                alert.mount_point,
                alert.free_percent
            )
        })
        .unwrap_or_default();
    format!(
        "{}{health}{reclaimed}{low_disk}",
        broomie_i18n::tr(lang, "tray.tooltip")
    )
}

/// Builds localized status and action labels for the OS system tray menu.
pub fn format_tray_menu_summary(gui: &GuiState) -> TrayMenuSummary {
    let lang = gui.active_lang();
    let health_text = gui
        .health_score()
        .map(|h| {
            format!(
                "{}: {}/100",
                broomie_i18n::tr(lang, "tray.health_label"),
                h.score
            )
        })
        .unwrap_or_else(|| format!("{}: —", broomie_i18n::tr(lang, "tray.health_label")));
    let reclaimed_30d_text = gui
        .space_reclaimed_analytics
        .as_ref()
        .map(|a| {
            format!(
                "{} ({}d): {}",
                broomie_i18n::tr(lang, "analytics.total_reclaimed"),
                a.days,
                format_bytes(a.total_bytes)
            )
        })
        .unwrap_or_else(|| {
            format!(
                "{} (30d): —",
                broomie_i18n::tr(lang, "analytics.total_reclaimed")
            )
        });
    let low_disk_text = gui
        .smart_care_context
        .as_ref()
        .filter(|ctx| !ctx.low_disk_alerts.is_empty())
        .map(|ctx| {
            let first = &ctx.low_disk_alerts[0];
            format!(
                "{}: {} ({:.0}% free)",
                broomie_i18n::tr(lang, "smart_care.low_disk_alert"),
                first.mount_point,
                first.free_percent
            )
        });
    let daemon_text = match &gui.runtime_info.mode {
        BackendMode::Daemon { .. } => broomie_i18n::tr(lang, "tray.status_daemon").to_string(),
        BackendMode::Standalone => broomie_i18n::tr(lang, "tray.status_standalone").to_string(),
    };
    let sentinel_text = if gui
        .sentinel_status
        .as_ref()
        .is_some_and(|s| s.service_installed)
    {
        broomie_i18n::tr(lang, "tray.sentinel_active").to_string()
    } else {
        broomie_i18n::tr(lang, "tray.sentinel_off").to_string()
    };

    TrayMenuSummary {
        health_text,
        reclaimed_30d_text,
        low_disk_text,
        daemon_text,
        sentinel_text,
        open_label: broomie_i18n::tr(lang, "tray.open").to_string(),
        smart_care_label: broomie_i18n::tr(lang, "tray.smart_care_scan").to_string(),
        quit_label: broomie_i18n::tr(lang, "tray.quit").to_string(),
    }
}

/// Formats an [`OptimizationCategory`] into a human-readable label.
pub fn format_optimization_category(category: OptimizationCategory) -> &'static str {
    match category {
        OptimizationCategory::Storage => "Storage",
        OptimizationCategory::Filesystem => "Filesystem",
        OptimizationCategory::Virtualization => "Virtualization",
        OptimizationCategory::System => "System",
        OptimizationCategory::Memory => "Memory",
        OptimizationCategory::Container => "Container",
        OptimizationCategory::Developer => "Developer",
    }
}

/// Formats an [`OptimizationRisk`] into a human-readable label.
pub fn format_optimization_risk(risk: OptimizationRisk) -> &'static str {
    match risk {
        OptimizationRisk::Safe => "Safe",
        OptimizationRisk::Moderate => "Moderate",
        OptimizationRisk::Caution => "Caution",
    }
}

/// Formats an [`OptimizationOutcome`] into a human-readable label.
pub fn format_optimization_outcome(outcome: OptimizationOutcome) -> &'static str {
    match outcome {
        OptimizationOutcome::Applied => "Applied",
        OptimizationOutcome::DryRun => "Dry Run",
        OptimizationOutcome::Unchanged => "Unchanged",
        OptimizationOutcome::Skipped => "Skipped",
        OptimizationOutcome::Unavailable => "Unavailable",
        OptimizationOutcome::Attention => "Attention",
        OptimizationOutcome::Failed => "Failed",
    }
}

/// Formats a [`broomie_core::analyzer::RemnantKind`] into a human-readable label.
pub fn format_remnant_kind(kind: broomie_core::analyzer::RemnantKind) -> &'static str {
    match kind {
        broomie_core::analyzer::RemnantKind::Config => "Config",
        broomie_core::analyzer::RemnantKind::Cache => "Cache",
        broomie_core::analyzer::RemnantKind::Data => "Data",
        broomie_core::analyzer::RemnantKind::Log => "Log",
        broomie_core::analyzer::RemnantKind::LaunchAgent => "LaunchAgent",
    }
}

/// Formats a [`broomie_core::analyzer::RemnantKind`] into a localized short badge label.
pub fn format_remnant_kind_localized(
    lang: Language,
    kind: broomie_core::analyzer::RemnantKind,
) -> &'static str {
    match kind {
        broomie_core::analyzer::RemnantKind::Config => tr(lang, "gui.state.config"),
        broomie_core::analyzer::RemnantKind::Cache => tr_pick(lang, "Cache", "Bộ nhớ đệm"),
        broomie_core::analyzer::RemnantKind::Data => tr(lang, "gui.state.data"),
        broomie_core::analyzer::RemnantKind::Log => tr(lang, "gui.state.log"),
        broomie_core::analyzer::RemnantKind::LaunchAgent => tr(lang, "gui.state.launchagent"),
    }
}

/// Formats a [`broomie_core::analyzer::RemnantKind`] into a localized descriptive category label.
pub fn format_remnant_kind_detail(
    lang: Language,
    kind: broomie_core::analyzer::RemnantKind,
) -> &'static str {
    match kind {
        broomie_core::analyzer::RemnantKind::Config => {
            tr(lang, "gui.state.preferences_configuration")
        }
        broomie_core::analyzer::RemnantKind::Cache => tr(lang, "gui.state.application_cache"),
        broomie_core::analyzer::RemnantKind::Data => tr(lang, "gui.state.application_data_support"),
        broomie_core::analyzer::RemnantKind::Log => tr(lang, "gui.state.diagnostic_logs"),
        broomie_core::analyzer::RemnantKind::LaunchAgent => {
            tr(lang, "gui.state.background_launch_agent")
        }
    }
}

/// Formats a [`broomie_core::analyzer::RemnantConfidence`] into a human-readable label.
pub fn format_remnant_confidence(
    confidence: broomie_core::analyzer::RemnantConfidence,
) -> &'static str {
    match confidence {
        broomie_core::analyzer::RemnantConfidence::Low => "Low",
        broomie_core::analyzer::RemnantConfidence::Medium => "Medium",
        broomie_core::analyzer::RemnantConfidence::High => "High",
        broomie_core::analyzer::RemnantConfidence::Definite => "Definite",
    }
}

/// Formats a [`broomie_core::analyzer::RemnantConfidence`] into a localized badge label.
pub fn format_remnant_confidence_localized(
    lang: Language,
    confidence: broomie_core::analyzer::RemnantConfidence,
) -> &'static str {
    match confidence {
        broomie_core::analyzer::RemnantConfidence::Low => tr(lang, "tools.confidence_low"),
        broomie_core::analyzer::RemnantConfidence::Medium => tr(lang, "gui.state.medium"),
        broomie_core::analyzer::RemnantConfidence::High => tr(lang, "tools.confidence_high"),
        broomie_core::analyzer::RemnantConfidence::Definite => tr(lang, "uninstaller.bcu_definite"),
    }
}

/// Abbreviates `/Users/<name>/...` or `/home/<name>/...` prefixes to `~/...` for readable subtitles.
pub fn abbreviate_home_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    for prefix in ["/Users/", "/home/"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            if let Some(slash) = rest.find('/') {
                return format!("~{}", &rest[slash..]);
            }
            return "~".to_string();
        }
    }
    raw.into_owned()
}

/// Extracts a concise human-readable location bucket (e.g. `~/Library/Application Support`) for a path.
pub fn orphan_location_root(path: &std::path::Path) -> String {
    let abbrev = abbreviate_home_path(path);
    let known_roots = [
        "~/Library/Application Support",
        "~/Library/Containers",
        "~/Library/Group Containers",
        "~/Library/Preferences",
        "~/Library/Caches",
        "~/Library/Logs",
        "~/Library/LaunchAgents",
        "~/Library/Saved Application State",
        "~/Library/WebKit",
        "~/Library/HTTPStorages",
        "~/.config",
        "~/.cache",
        "~/.local/share",
        "~/.local/state",
        "/Library/Application Support",
        "/Library/Preferences",
        "/Library/Caches",
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
    ];
    for root in known_roots {
        if abbrev == root || abbrev.starts_with(&format!("{root}/")) {
            return root.to_string();
        }
    }
    path.parent().map(abbreviate_home_path).unwrap_or(abbrev)
}

/// Formats an inferred orphan app identifier (including reverse-DNS bundle IDs) into a crisp display title.
pub fn friendly_orphan_title(app_guess: &str) -> String {
    friendly_orphan_title_localized(Language::En, app_guess)
}

/// Formats an inferred orphan app identifier (including reverse-DNS bundle IDs) into a crisp
/// localized display title, translating the empty fallback in EN/VI.
pub fn friendly_orphan_title_localized(lang: Language, app_guess: &str) -> String {
    let trimmed = app_guess.trim();
    if trimmed.is_empty() {
        return tr(lang, "gui.apps.orphans_unknown_app").to_string();
    }
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    let is_rdns_tld = parts.first().is_some_and(|first| {
        matches!(
            first.to_ascii_lowercase().as_str(),
            "com"
                | "org"
                | "net"
                | "io"
                | "app"
                | "dev"
                | "us"
                | "co"
                | "me"
                | "uk"
                | "de"
                | "fr"
                | "jp"
                | "cn"
                | "ai"
                | "tv"
                | "gg"
                | "ch"
                | "eu"
        )
    });
    if parts.len() >= 3 && is_rdns_tld {
        let mut words: Vec<String> = Vec::new();
        for part in &parts[1..] {
            if words
                .last()
                .is_some_and(|prev| prev.eq_ignore_ascii_case(part))
            {
                continue;
            }
            let has_upper = part.chars().any(|c| c.is_ascii_uppercase());
            if has_upper {
                words.push((*part).to_string());
            } else {
                let mut chars = part.chars();
                let mut cap = String::with_capacity(part.len());
                if let Some(first) = chars.next() {
                    cap.push(first.to_ascii_uppercase());
                    cap.push_str(chars.as_str());
                }
                words.push(cap);
            }
        }
        if !words.is_empty() {
            return words.join(" ");
        }
    }
    trimmed.to_string()
}

/// Formats a byte count into human-readable IEC units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a signed byte delta with explicit sign prefix.
pub fn format_signed_bytes(delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    } else if delta > 0 {
        format!("+{}", format_bytes(delta.unsigned_abs()))
    } else {
        "0 B".to_string()
    }
}

/// Formats a signed 128-bit byte delta with explicit sign prefix.
pub fn format_signed_i128_bytes(delta: i128) -> String {
    if delta < 0 {
        let mag = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
        format!("-{}", format_bytes(mag))
    } else if delta > 0 {
        let mag = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
        format!("+{}", format_bytes(mag))
    } else {
        "0 B".to_string()
    }
}

/// Formats a byte rate per second into human-readable units.
pub fn format_rate(bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    format!("{}/s", format_bytes(clamped as u64))
}

/// Formats a [`ProjectActivityStatus`] badge when present.
pub fn format_activity(activity: Option<&ProjectActivityStatus>) -> &'static str {
    match activity {
        Some(ProjectActivityStatus::Stale { .. }) => "Stale",
        Some(ProjectActivityStatus::Recent { .. }) => "Recent",
        Some(ProjectActivityStatus::Active { .. }) => "Active",
        None => "Standard",
    }
}

/// Matches a dropped `.app` bundle path against discovered [`InstalledApp`] entries.
pub(crate) fn match_installed_app_for_bundle(
    apps: &[InstalledApp],
    app_path: &std::path::Path,
) -> Option<String> {
    let stem = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .trim();
    let lower_stem = stem.to_ascii_lowercase();
    apps.iter()
        .find(|a| {
            a.install_path.as_deref() == Some(app_path)
                || (!lower_stem.is_empty() && a.name.to_ascii_lowercase() == lower_stem)
                || (!lower_stem.is_empty() && a.name.to_ascii_lowercase().contains(&lower_stem))
        })
        .map(|a| a.identifier.clone())
}

fn format_cli_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\' | '$' | '`'))
    {
        let escaped = arg.replace('\'', "'\\''");
        format!("'{escaped}'")
    } else {
        arg.to_string()
    }
}

/// Formats an [`ElevationPlan`] into its full command preview (`target_program` + `target_args`,
/// falling back to `command` + `args`) so previews never truncate to bare `"pkexec"` / `"sudo"`.
pub fn format_elevation_plan_command(plan: &ElevationPlan) -> String {
    let (prog, args): (&str, &[String]) = if !plan.target_program.trim().is_empty() {
        (&plan.target_program, &plan.target_args)
    } else if let Some((t_prog, t_args)) = plan.target_command() {
        (t_prog, t_args)
    } else {
        (&plan.command, &plan.args)
    };
    let prog = prog.trim();
    if prog.is_empty() {
        return String::new();
    }
    if args.is_empty() {
        prog.to_string()
    } else {
        let rendered_args: Vec<String> = args.iter().map(|a| format_cli_arg(a)).collect();
        format!("{prog} {}", rendered_args.join(" "))
    }
}

/// Formats an [`AppSource`] into a human-readable source badge label.
pub fn format_app_source(source: AppSource) -> &'static str {
    match source {
        AppSource::Pacman => "Pacman",
        AppSource::Apt => "APT",
        AppSource::Dnf => "DNF",
        AppSource::Flatpak => "Flatpak",
        AppSource::Brew => "Homebrew",
        AppSource::MacAppBundle => "macOS App",
        AppSource::WindowsUninstall => "Windows App",
        AppSource::Other => "Other",
    }
}

/// Formats a [`PersistenceCategory`] into a readable localized label.
pub fn format_persistence_category(cat: PersistenceCategory, lang: Language) -> &'static str {
    match cat {
        PersistenceCategory::LoginItem => tr(lang, "gui.state.login_item"),
        PersistenceCategory::LaunchAgent => "LaunchAgent",
        PersistenceCategory::LaunchDaemon => "LaunchDaemon",
        PersistenceCategory::SystemExtension => tr(lang, "gui.state.system_extension"),
        PersistenceCategory::BackgroundTaskBtm => tr(lang, "gui.state.background_task"),
        PersistenceCategory::WindowsRunKey => tr(lang, "gui.state.registry_run"),
        PersistenceCategory::WindowsScheduledTask => tr(lang, "gui.state.scheduled_task"),
        PersistenceCategory::WindowsService => tr(lang, "gui.state.windows_service"),
        PersistenceCategory::WindowsShellContextMenu => tr(lang, "gui.state.shell_menu"),
        PersistenceCategory::SystemdUserUnit => tr(lang, "gui.state.systemd_user"),
        PersistenceCategory::SystemdSystemUnit => tr(lang, "gui.state.systemd_system"),
        PersistenceCategory::SystemdTimer => "systemd Timer",
        PersistenceCategory::XdgAutostart => "XDG Autostart",
        PersistenceCategory::CronJob => "Cron Job",
        PersistenceCategory::AgentHook => "Agent Hook",
    }
}

/// Formats a [`PersistenceScope`] into a localized label.
pub fn format_persistence_scope(scope: PersistenceScope, lang: Language) -> &'static str {
    match scope {
        PersistenceScope::User => tr(lang, "gui.state.user"),
        PersistenceScope::System => tr(lang, "gui.cleaner.cat_system"),
    }
}

/// Formats a [`TrustStatus`] into a localized label.
pub fn format_trust_status(status: TrustStatus, lang: Language) -> &'static str {
    match status {
        TrustStatus::VerifiedOs => tr(lang, "persistence.verified_os"),
        TrustStatus::VerifiedThirdParty => tr(lang, "gui.state.signed"),
        TrustStatus::Unsigned => tr(lang, "persistence.unsigned"),
        TrustStatus::InvalidSignature => tr(lang, "persistence.invalid_sig"),
        TrustStatus::MissingBinary => tr(lang, "gui.state.missing_binary"),
        TrustStatus::Unknown => tr(lang, "monitor.smart_unknown"),
    }
}

/// Formats a [`BootPhaseKind`] into a localized label.
pub fn format_boot_phase_kind(kind: BootPhaseKind, lang: Language) -> &'static str {
    match kind {
        BootPhaseKind::Firmware => "Firmware",
        BootPhaseKind::Bootloader => "Bootloader",
        BootPhaseKind::Kernel => "Kernel",
        BootPhaseKind::Initrd => "Initrd",
        BootPhaseKind::Userspace => tr(lang, "gui.state.userspace"),
        BootPhaseKind::Service => tr(lang, "tools.col_service"),
        BootPhaseKind::Graphical => tr(lang, "gui.state.graphical"),
        BootPhaseKind::Other => tr(lang, "dev.eco.other"),
    }
}

/// Formats a [`DevToolchain`] into a clean human-readable tool name.
pub fn format_dev_toolchain(tc: DevToolchain) -> &'static str {
    match tc {
        DevToolchain::Rust => "Rust",
        DevToolchain::Go => "Go",
        DevToolchain::Node => "Node.js",
        DevToolchain::Npm => "npm",
        DevToolchain::Pnpm => "pnpm",
        DevToolchain::Yarn => "Yarn",
        DevToolchain::Bun => "Bun",
        DevToolchain::Python => "Python",
        DevToolchain::Pip => "pip",
        DevToolchain::Uv => "uv",
        DevToolchain::Poetry => "Poetry",
        DevToolchain::Conda => "Conda",
        DevToolchain::Docker => "Docker",
        DevToolchain::Podman => "Podman",
        DevToolchain::Gradle => "Gradle",
        DevToolchain::Maven => "Maven",
        DevToolchain::XcodeBuild => "Xcode",
        DevToolchain::Dotnet => ".NET",
        DevToolchain::Composer => "Composer",
        DevToolchain::Bazel => "Bazel",
        DevToolchain::Ccache => "ccache",
    }
}

/// Formats a [`PackageManager`] into a clean package manager name.
pub fn format_package_manager(pm: PackageManager) -> &'static str {
    match pm {
        PackageManager::Pacman => "pacman",
        PackageManager::Yay => "yay",
        PackageManager::Paru => "paru",
        PackageManager::Apt => "apt",
        PackageManager::Dnf => "dnf",
        PackageManager::Flatpak => "Flatpak",
        PackageManager::Snap => "Snap",
        PackageManager::Nix => "Nix",
        PackageManager::Brew => "Homebrew",
        PackageManager::Winget => "winget",
        PackageManager::Scoop => "Scoop",
        PackageManager::Choco => "Chocolatey",
    }
}

/// Formats an [`AgentStorageKind`] into a localized category label.
pub fn format_agent_storage_kind(kind: AgentStorageKind, lang: Language) -> &'static str {
    match kind {
        AgentStorageKind::CursorStateDb => tr(lang, "gui.state.cursor_sqlite_db"),
        AgentStorageKind::ClaudeTranscripts => tr(lang, "gui.state.session_transcripts"),
        AgentStorageKind::ClaudeFileHistory => tr(lang, "gui.state.file_snapshots"),
        AgentStorageKind::ClineCheckpoints => tr(lang, "gui.state.cline_checkpoints"),
        AgentStorageKind::RooCheckpoints => tr(lang, "gui.state.roo_checkpoints"),
        AgentStorageKind::CodexLogs => tr(lang, "gui.state.codex_logs"),
        AgentStorageKind::AiderCache => tr(lang, "gui.state.aider_cache"),
        AgentStorageKind::Other => tr(lang, "gui.state.agent_storage"),
    }
}

/// Formats a [`Recoverability`] enum into a localized human-readable label.
pub fn format_recoverability(rec: Recoverability, lang: Language) -> String {
    match rec {
        Recoverability::High => tr(lang, "recovery.score.high").to_string(),
        Recoverability::Partial { intact_pct } => {
            format!("{} ({intact_pct}%)", tr(lang, "recovery.score.partial"))
        }
        Recoverability::Overwritten => tr(lang, "recovery.score.overwritten").to_string(),
        Recoverability::TrimSuspected => tr(lang, "recovery.score.trim_suspected").to_string(),
        Recoverability::Unverified => tr(lang, "recovery.score.unverified").to_string(),
    }
}

/// Formats a [`ValidationLevel`] into a localized label.
pub fn format_validation_level(val: ValidationLevel, lang: Language) -> &'static str {
    match val {
        ValidationLevel::Validated => tr(lang, "gui.state.validated"),
        ValidationLevel::Heuristic => tr(lang, "gui.state.heuristic"),
        ValidationLevel::Unverified => tr(lang, "recovery.score.unverified"),
    }
}

/// Formats a [`SnapshotProvider`] into a human-readable backend label.
pub fn format_snapshot_provider(prov: SnapshotProvider) -> &'static str {
    match prov {
        SnapshotProvider::Snapper => "Btrfs Snapper",
        SnapshotProvider::Timeshift => "Timeshift",
        SnapshotProvider::Zfs => "ZFS Snapshot",
        SnapshotProvider::ApfsTimeMachine => "APFS Time Machine",
        SnapshotProvider::WindowsVss => "Windows VSS",
    }
}

/// Formats a [`PartitionScheme`] into a readable partition table label.
pub fn format_partition_scheme(scheme: PartitionScheme) -> &'static str {
    match scheme {
        PartitionScheme::Gpt => "GPT",
        PartitionScheme::Mbr => "MBR",
        PartitionScheme::Superfloppy => "Unpartitioned",
        PartitionScheme::Unknown => "Unknown Scheme",
    }
}

/// Formats an [`EncryptionStatus`] into a localized label.
pub fn format_encryption_status(enc: EncryptionStatus, lang: Language) -> String {
    match enc {
        EncryptionStatus::Unencrypted => tr(lang, "gui.state.unencrypted").to_string(),
        EncryptionStatus::Luks { version } => format!("LUKS v{version}"),
        EncryptionStatus::BitLocker => "BitLocker".to_string(),
        EncryptionStatus::FileVault => "FileVault".to_string(),
        EncryptionStatus::DmCrypt => "dm-crypt".to_string(),
        EncryptionStatus::Unknown => tr(lang, "gui.state.unknown_encryption").to_string(),
    }
}

/// Formats an [`AgentState`] into a readable badge string.
pub fn format_agent_state(state: AgentState) -> &'static str {
    match state {
        AgentState::Active => "Active",
        AgentState::TrueZombie => "True Zombie",
        AgentState::OrphanedHelper => "Orphaned Helper",
        AgentState::Runaway => "Runaway",
    }
}

/// Formats an [`AutoStartBackend`] into an OS-native human-readable mechanism label.
pub fn format_autostart_backend(backend: AutoStartBackend) -> &'static str {
    match backend {
        AutoStartBackend::LinuxXdgAutostart => "Linux XDG Autostart",
        AutoStartBackend::LinuxSystemdUser => "Linux systemd --user",
        AutoStartBackend::MacOsLaunchAgent => "macOS LaunchAgent",
        AutoStartBackend::WindowsRegistryRun => "Windows Registry Run",
    }
}

/// Formats an [`AutoStartMode`] into a human-readable launch mode label.
pub fn format_autostart_mode(mode: AutoStartMode) -> &'static str {
    match mode {
        AutoStartMode::Daemon => "Daemon (Background)",
        AutoStartMode::Gui => "Desktop App",
        AutoStartMode::Sentinel => "Sentinel Watcher",
    }
}

/// Formats a [`BackendMode`] into a compact human-readable runtime mode badge label.
pub fn format_runtime_mode_badge(mode: &BackendMode) -> String {
    match mode {
        BackendMode::Standalone => "Standalone".to_string(),
        BackendMode::Daemon {
            pid, active_jobs, ..
        } => {
            if *active_jobs == 0 {
                format!("Daemon • PID {pid}")
            } else {
                let job_word = if *active_jobs == 1 { "job" } else { "jobs" };
                format!("Daemon • PID {pid} • {active_jobs} {job_word}")
            }
        }
    }
}

/// Formats an elapsed duration in seconds into a compact human-readable string.
pub fn format_elapsed_secs(elapsed_secs: u64) -> String {
    if elapsed_secs < 60 {
        format!("{elapsed_secs}s")
    } else if elapsed_secs < 3600 {
        format!("{}m {}s", elapsed_secs / 60, elapsed_secs % 60)
    } else {
        format!("{}h {}m", elapsed_secs / 3600, (elapsed_secs % 3600) / 60)
    }
}
