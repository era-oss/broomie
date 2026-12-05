use broomie_core::analyzer::{AppSource, RemnantKind, StartupBackend};
use broomie_core::cleaners::{CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel};
use broomie_core::monitor::{AgentRole, AgentState, HealthGrade};
use broomie_core::platform::{ElevationTool, LinuxDistro, OsKind, PrivilegeLevel};
use broomie_core::{
    AutoStartBackend, AutoStartMode, DeletionMode, IconSet, InstallPackaging, Language,
    OptimizationCategory, OptimizationRisk, OptimizationSeverity, ScanProfile,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Sparkline, Wrap};

use crate::action::Action;
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Three-tier responsive layout classification based on terminal width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LayoutTier {
    #[default]
    Compact, // < 100 cols
    Medium, // 100..=119 cols
    Wide,   // >= 120 cols (Hybrid Left Rail!)
}

impl LayoutTier {
    /// Classifies a terminal width into [`LayoutTier`].
    pub fn from_width(width: u16) -> Self {
        if width >= 120 {
            Self::Wide
        } else if width >= 100 {
            Self::Medium
        } else {
            Self::Compact
        }
    }

    /// Returns `true` when the Hybrid Left Rail sidebar is active (`width >= 120`).
    pub fn is_rail(self) -> bool {
        matches!(self, Self::Wide)
    }

    /// Returns `true` when split master-detail inspector panes should be shown (`width >= 100`).
    pub fn shows_inspector(self) -> bool {
        matches!(self, Self::Medium | Self::Wide)
    }

    /// Returns `true` for wide multi-column layouts (`width >= 120` tier / `>= 136` cols check).
    pub fn shows_wide_inspector(self) -> bool {
        matches!(self, Self::Wide)
    }
}

/// Fixed-width icon glyph set for tabs, status indicators, and checkboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Glyphs {
    // 11 tabs
    pub dashboard: &'static str,
    pub cleaner: &'static str,
    pub dev: &'static str,
    pub disk: &'static str,
    pub monitor: &'static str,
    pub agents: &'static str,
    pub radar: &'static str,
    pub tools: &'static str,
    pub logs: &'static str,
    pub update: &'static str,
    pub recovery: &'static str,
    // Status & UI
    pub ok: &'static str,
    pub warn: &'static str,
    pub error: &'static str,
    pub info: &'static str,
    pub lock: &'static str,
    pub active: &'static str,
    pub search: &'static str,
    pub trash: &'static str,
    pub folder: &'static str,
    pub file: &'static str,
    pub arrow: &'static str,
    pub expanded: &'static str,
    pub collapsed: &'static str,
    pub rail_bar: &'static str,
    // Checkboxes
    pub checked: &'static str,
    pub unchecked: &'static str,
    pub admin_mark: &'static str,
}

const NERD_FONT_GLYPHS: Glyphs = Glyphs {
    dashboard: "󰕮",
    cleaner: "󰃢",
    dev: "󰆧",
    disk: "󰋊",
    monitor: "󰍛",
    agents: "󰚩",
    radar: "󰐷",
    tools: "󰒓",
    logs: "󰌱",
    update: "󰚰",
    recovery: "󰁯",
    ok: "✓",
    warn: "▲",
    error: "✖",
    info: "ℹ",
    lock: "󰌾",
    active: "●",
    search: "󰍉",
    trash: "󰩺",
    folder: "󰉋",
    file: "󰈔",
    arrow: "▸",
    expanded: "▾",
    collapsed: "▸",
    rail_bar: "▌",
    checked: "[✓]",
    unchecked: "[ ]",
    admin_mark: "󰌾",
};

const UNICODE_SAFE_GLYPHS: Glyphs = Glyphs {
    dashboard: "◈",
    cleaner: "✦",
    dev: "⌘",
    disk: "◔",
    monitor: "▤",
    agents: "◎",
    radar: "◉",
    tools: "⚙",
    logs: "≡",
    update: "⬆",
    recovery: "↺",
    ok: "✓",
    warn: "▲",
    error: "✖",
    info: "ℹ",
    lock: "⛨",
    active: "●",
    search: "/",
    trash: "×",
    folder: "▸",
    file: "·",
    arrow: "▸",
    expanded: "▾",
    collapsed: "▸",
    rail_bar: "▌",
    checked: "[✓]",
    unchecked: "[ ]",
    admin_mark: "A",
};

const ASCII_GLYPHS: Glyphs = Glyphs {
    dashboard: "#",
    cleaner: "*",
    dev: ">",
    disk: "%",
    monitor: "=",
    agents: "@",
    radar: "~",
    tools: "+",
    logs: "!",
    update: "^",
    recovery: "&",
    ok: "+",
    warn: "!",
    error: "x",
    info: "i",
    lock: "A",
    active: "*",
    search: "/",
    trash: "x",
    folder: "+",
    file: "-",
    arrow: ">",
    expanded: "v",
    collapsed: ">",
    rail_bar: "|",
    checked: "[x]",
    unchecked: "[ ]",
    admin_mark: "A",
};

/// Returns the [`Glyphs`] table for the requested [`IconSet`].
pub fn glyphs(set: IconSet) -> Glyphs {
    match set {
        IconSet::NerdFont => NERD_FONT_GLYPHS,
        IconSet::UnicodeSafe => UNICODE_SAFE_GLYPHS,
        IconSet::Ascii => ASCII_GLYPHS,
    }
}

/// Human-readable name for [`IconSet`].
pub fn icon_set_name(set: IconSet) -> &'static str {
    match set {
        IconSet::NerdFont => "NerdFont",
        IconSet::UnicodeSafe => "Unicode",
        IconSet::Ascii => "ASCII",
    }
}

/// Cycles to the next [`IconSet`].
pub fn next_icon_set(current: IconSet) -> IconSet {
    match current {
        IconSet::NerdFont => IconSet::UnicodeSafe,
        IconSet::UnicodeSafe => IconSet::Ascii,
        IconSet::Ascii => IconSet::NerdFont,
    }
}

/// Renders an 8-level fractional horizontal progress bar of exact character width `width`.
pub fn fractional_bar(ratio: f64, width: usize, icon_set: IconSet) -> String {
    if width == 0 {
        return String::new();
    }
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    if matches!(icon_set, IconSet::Ascii) {
        let filled = ((clamped * width as f64).round() as usize).min(width);
        let mut out = String::with_capacity(width);
        for _ in 0..filled {
            out.push('#');
        }
        for _ in filled..width {
            out.push('-');
        }
        return out;
    }

    const BLOCKS: [char; 9] = [' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉', '█'];
    let total_eighths = ((clamped * (width as f64) * 8.0).round() as usize).min(width * 8);
    let full = total_eighths / 8;
    let rem = total_eighths % 8;

    let mut out = String::with_capacity(width * 3);
    for _ in 0..full {
        out.push('█');
    }
    if full < width {
        if rem > 0 {
            out.push(BLOCKS[rem]);
            for _ in (full + 1)..width {
                out.push(' ');
            }
        } else {
            for _ in full..width {
                out.push(' ');
            }
        }
    }
    out
}

/// Formats a byte count into human-readable SI/IEC units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a byte count compactly for rail badges and dense telemetry bars (e.g. `4.2G`, `512M`).
pub fn format_compact_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1}T", b / TIB)
    } else if b >= GIB {
        format!("{:.1}G", b / GIB)
    } else if b >= MIB {
        format!("{:.0}M", b / MIB)
    } else if b >= KIB {
        format!("{:.0}K", b / KIB)
    } else {
        format!("{bytes}B")
    }
}

/// Formats a signed byte delta with `+` / `-` sign.
pub fn format_signed_bytes(delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    } else {
        format!("+{}", format_bytes(delta.unsigned_abs()))
    }
}

/// Formats a byte-per-second throughput rate.
pub fn format_rate(bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    format!("{}/s", format_bytes(clamped as u64))
}

/// Returns a styled [`Span`] badge for a [`RiskLevel`].
pub fn risk_badge(risk: RiskLevel, palette: &ThemePalette) -> Span<'static> {
    match risk {
        RiskLevel::Safe => Span::styled(
            "[Safe]",
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
        RiskLevel::Moderate => Span::styled(
            "[Moderate]",
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        RiskLevel::Caution => Span::styled(
            "[Caution]",
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
    }
}

/// Returns a styled [`Span`] badge for an [`AgentState`].
pub fn agent_state_badge(state: AgentState, palette: &ThemePalette) -> Span<'static> {
    match state {
        AgentState::Active => Span::styled(
            "[Active]",
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
        AgentState::TrueZombie => Span::styled(
            "[TrueZombie]",
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
        AgentState::OrphanedHelper => Span::styled(
            "[Orphan]",
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        AgentState::Runaway => Span::styled(
            "[Runaway]",
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
    }
}

/// Returns a styled [`Span`] badge for a [`ProjectActivityStatus`].
pub fn activity_badge(
    activity: Option<&ProjectActivityStatus>,
    lang: Language,
    palette: &ThemePalette,
) -> Span<'static> {
    match activity {
        Some(ProjectActivityStatus::Stale { idle_days }) => Span::styled(
            format!("[{} {idle_days}d]", tr(lang, "dev.stale")),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Some(ProjectActivityStatus::Recent { idle_days }) => Span::styled(
            format!("[{} {idle_days}d]", tr(lang, "dev.recent")),
            Style::default().fg(palette.info),
        ),
        Some(ProjectActivityStatus::Active { pids }) => Span::styled(
            format!("[{} PIDs:{}]", tr(lang, "dev.active"), pids.len()),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
        None => Span::styled("[Global]", Style::default().fg(palette.fg_muted)),
    }
}

/// Renders a reusable sparkline card with title and summary value.
pub fn render_sparkline_card(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    summary_text: &str,
    data: &[u64],
    accent: Color,
    palette: &ThemePalette,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {title} "),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    let header = Paragraph::new(Line::from(Span::styled(
        summary_text.to_string(),
        Style::default().fg(accent).add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(header, chunks[0]);

    let spark_data: Vec<u64> = if data.is_empty() {
        vec![0]
    } else {
        data.to_vec()
    };
    let sparkline = Sparkline::default()
        .data(&spark_data)
        .style(Style::default().fg(accent));
    frame.render_widget(sparkline, chunks[1]);
}

/// Renders a fixed-width checkbox prefix using the active [`IconSet`] so columns never jitter.
pub fn checkbox_span_with(
    selected: bool,
    locked: bool,
    icon_set: IconSet,
    palette: &ThemePalette,
) -> Span<'static> {
    let g = glyphs(icon_set);
    match (selected, locked) {
        (true, true) => Span::styled(
            format!("{}{}", g.checked, g.admin_mark),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        (false, true) => Span::styled(
            format!("[{}] ", g.admin_mark),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        (true, false) => Span::styled(
            format!("{} ", g.checked),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
        (false, false) => Span::styled(
            format!("{} ", g.unchecked),
            Style::default().fg(palette.fg_muted),
        ),
    }
}

/// Backward-compatible checkbox helper using [`IconSet::NerdFont`].
pub fn checkbox_span(selected: bool, locked: bool, palette: &ThemePalette) -> Span<'static> {
    checkbox_span_with(selected, locked, IconSet::NerdFont, palette)
}

/// Renders a clean 1-row borderless subview strip with clickable tab areas and optional right badge.
pub fn render_subview_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    labels: &[&str],
    active_idx: usize,
    right_badge: Option<Span<'static>>,
    palette: &ThemePalette,
    areas_out: &mut Vec<(usize, Rect)>,
) {
    areas_out.clear();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let badge_w = right_badge.as_ref().map_or(0, |s| s.width() as u16);
    let left_limit = if badge_w > 0 && area.width > badge_w + 6 {
        area.right().saturating_sub(badge_w + 1)
    } else {
        area.right()
    };

    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut cursor_x = area.x;

    for (idx, label) in labels.iter().enumerate() {
        if cursor_x >= left_limit {
            break;
        }
        let text = format!(" {label} ");
        let w = Span::raw(text.as_str()).width() as u16;
        let visible_w = w.min(left_limit.saturating_sub(cursor_x));
        if visible_w == 0 {
            break;
        }
        areas_out.push((idx, Rect::new(cursor_x, area.y, visible_w, 1)));
        cursor_x = cursor_x.saturating_add(visible_w);

        let style = if idx == active_idx {
            palette.pill_secondary_style()
        } else {
            palette.muted_style()
        };
        spans.push(Span::styled(text, style));

        if idx + 1 < labels.len() && cursor_x.saturating_add(3) <= left_limit {
            spans.push(Span::styled(" │ ", palette.subtle_border_style()));
            cursor_x = cursor_x.saturating_add(3);
        }
    }

    if let Some(badge) = right_badge
        && area.width > badge_w + 4
    {
        let pad = left_limit.saturating_sub(cursor_x) as usize;
        if pad > 0 {
            spans.push(Span::raw(" ".repeat(pad)));
        }
        spans.push(badge);
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.base_style()),
        area,
    );
}

/// Renders a crisp 1-row inline `/search` bar with live cursor, `(matched/total)` count, and `[Esc] Clear`.
#[allow(clippy::too_many_arguments)]
pub fn render_inline_search_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    query: &str,
    active: bool,
    matched: usize,
    total: usize,
    icon_set: IconSet,
    lang: Language,
    palette: &ThemePalette,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let g = glyphs(icon_set);
    let cursor = if active { "_" } else { "" };
    let count_badge = format!("({matched}/{total})");
    let clear_hint = tr(lang, "search.clear_hint");

    let spans = vec![
        Span::styled(
            format!(" {} /", g.search),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            query.to_string(),
            Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            cursor,
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(count_badge, Style::default().fg(palette.info)),
        Span::raw("  "),
        Span::styled(clear_hint, palette.muted_style()),
    ];

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.surface_style()),
        area,
    );
}

/// Returns a centered [`Rect`] sized by percentages of `area`.
pub fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

// ---------------------------------------------------------------------------
// Human-readable enum/value formatters (no `{:?}` leaks!)
// ---------------------------------------------------------------------------

pub fn format_os_label(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => match distro {
            LinuxDistro::Arch => "Arch Linux".to_string(),
            LinuxDistro::Omarchy => "Omarchy".to_string(),
            LinuxDistro::Debian => "Debian".to_string(),
            LinuxDistro::Ubuntu => "Ubuntu".to_string(),
            LinuxDistro::Fedora => "Fedora".to_string(),
            LinuxDistro::NixOs => "NixOS".to_string(),
            LinuxDistro::OpenSuse => "openSUSE".to_string(),
            LinuxDistro::Alpine => "Alpine Linux".to_string(),
            LinuxDistro::Other(name) => name.clone(),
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

pub fn format_privilege_label(priv_level: PrivilegeLevel, lang: Language) -> &'static str {
    match (priv_level, lang) {
        (PrivilegeLevel::User, Language::En) => "Standard User",
        (PrivilegeLevel::User, Language::Vi) => "Người dùng thường",
        (PrivilegeLevel::Root, Language::En) => "Root (Elevated)",
        (PrivilegeLevel::Root, Language::Vi) => "Root (Quản trị)",
        (PrivilegeLevel::Administrator, Language::En) => "Administrator",
        (PrivilegeLevel::Administrator, Language::Vi) => "Quản trị viên",
    }
}

pub fn format_category_label(cat: CleanerCategory, lang: Language) -> &'static str {
    match (cat, lang) {
        (CleanerCategory::System, Language::En) => "System",
        (CleanerCategory::System, Language::Vi) => "Hệ thống",
        (CleanerCategory::Browser, Language::En) => "Browser",
        (CleanerCategory::Browser, Language::Vi) => "Trình duyệt",
        (CleanerCategory::App, Language::En) => "Application",
        (CleanerCategory::App, Language::Vi) => "Ứng dụng",
        (CleanerCategory::DevGlobal, Language::En) => "Dev Toolchain",
        (CleanerCategory::DevGlobal, Language::Vi) => "Công cụ Dev",
        (CleanerCategory::DevProject, Language::En) => "Project Artifact",
        (CleanerCategory::DevProject, Language::Vi) => "Thư mục dự án",
        (CleanerCategory::Privacy, Language::En) => "Privacy",
        (CleanerCategory::Privacy, Language::Vi) => "Riêng tư",
        (CleanerCategory::AiAgent, Language::En) => "AI Agent",
        (CleanerCategory::AiAgent, Language::Vi) => "AI Agent",
        (CleanerCategory::Remnant, Language::En) => "App Remnant",
        (CleanerCategory::Remnant, Language::Vi) => "Dữ liệu thừa",
        (CleanerCategory::Duplicate, Language::En) => "Duplicate",
        (CleanerCategory::Duplicate, Language::Vi) => "Trùng lặp",
        (CleanerCategory::Disk, Language::En) => "Disk",
        (CleanerCategory::Disk, Language::Vi) => "Ổ đĩa",
    }
}

pub fn format_method_label(method: &CleanMethod, lang: Language) -> String {
    match method {
        CleanMethod::FileDelete => match lang {
            Language::En => "Move to Trash / Delete".to_string(),
            Language::Vi => "Chuyển Thùng rác / Xóa".to_string(),
        },
        CleanMethod::CliCommand { program, .. } => match lang {
            Language::En => format!("CLI command ({program})"),
            Language::Vi => format!("Lệnh CLI ({program})"),
        },
        CleanMethod::SqliteVacuum => "SQLite VACUUM".to_string(),
        CleanMethod::SqliteDomainPrune { tables, .. } => match lang {
            Language::En => format!("SQLite domain prune ({} tables)", tables.len()),
            Language::Vi => format!("Lọc miền SQLite ({} bảng)", tables.len()),
        },
        CleanMethod::CloudDehydrate => tr(lang, "cloud.dehydrate").to_string(),
    }
}

pub fn format_profile_label(profile: ScanProfile, lang: Language) -> &'static str {
    match (profile, lang) {
        (ScanProfile::Quick, Language::En) => "Quick",
        (ScanProfile::Quick, Language::Vi) => "Nhanh",
        (ScanProfile::Dev, Language::En) => "Developer",
        (ScanProfile::Dev, Language::Vi) => "Nhà phát triển",
        (ScanProfile::Deep, Language::En) => "Deep",
        (ScanProfile::Deep, Language::Vi) => "Quét sâu",
    }
}

pub fn format_mode_label(mode: DeletionMode, lang: Language) -> &'static str {
    match (mode, lang) {
        (DeletionMode::DryRun, Language::En) => "Dry Run",
        (DeletionMode::DryRun, Language::Vi) => "Chạy thử",
        (DeletionMode::Trash, Language::En) => "Trash",
        (DeletionMode::Trash, Language::Vi) => "Thùng rác",
        (DeletionMode::Permanent, Language::En) => "Permanent",
        (DeletionMode::Permanent, Language::Vi) => "Xóa vĩnh viễn",
        (DeletionMode::Shred, Language::En) => "Shred",
        (DeletionMode::Shred, Language::Vi) => "Hủy an toàn",
    }
}

pub fn format_elevation_tool_label(tool: ElevationTool) -> &'static str {
    match tool {
        ElevationTool::Pkexec => "pkexec",
        ElevationTool::Sudo => "sudo",
        ElevationTool::Osascript => "osascript",
        ElevationTool::WindowsUac => "Windows UAC",
    }
}

pub fn format_ports_label(ports: &[u16]) -> String {
    if ports.is_empty() {
        "—".to_string()
    } else {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn format_pids_label(pids: &[u32]) -> String {
    if pids.is_empty() {
        "—".to_string()
    } else {
        pids.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

pub fn format_app_source_label(source: AppSource) -> &'static str {
    match source {
        AppSource::Pacman => "pacman",
        AppSource::Apt => "APT",
        AppSource::Dnf => "DNF",
        AppSource::Flatpak => "Flatpak",
        AppSource::Brew => "Homebrew",
        AppSource::MacAppBundle => "macOS App",
        AppSource::WindowsUninstall => "Windows Registry",
        AppSource::Other => "Desktop / Other",
    }
}

pub fn format_remnant_kind_label(kind: RemnantKind, lang: Language) -> &'static str {
    match (kind, lang) {
        (RemnantKind::Config, Language::En) => "Config",
        (RemnantKind::Config, Language::Vi) => "Cấu hình",
        (RemnantKind::Cache, Language::En) => "Cache",
        (RemnantKind::Cache, Language::Vi) => "Bộ nhớ đệm",
        (RemnantKind::Data, Language::En) => "Data",
        (RemnantKind::Data, Language::Vi) => "Dữ liệu",
        (RemnantKind::Log, Language::En) => "Log",
        (RemnantKind::Log, Language::Vi) => "Nhật ký",
        (RemnantKind::LaunchAgent, Language::En) => "LaunchAgent",
        (RemnantKind::LaunchAgent, Language::Vi) => "LaunchAgent",
    }
}

pub fn format_startup_backend_label(backend: StartupBackend, lang: Language) -> &'static str {
    match (backend, lang) {
        (StartupBackend::SystemdUser, Language::En) => "systemd --user",
        (StartupBackend::SystemdUser, Language::Vi) => "systemd --user",
        (StartupBackend::XdgAutostart, Language::En) => "XDG Autostart",
        (StartupBackend::XdgAutostart, Language::Vi) => "XDG Tự khởi động",
        (StartupBackend::LaunchAgent, Language::En) => "LaunchAgent",
        (StartupBackend::LaunchAgent, Language::Vi) => "LaunchAgent",
        (StartupBackend::WindowsRunKey, Language::En) => "Windows Run Key",
        (StartupBackend::WindowsRunKey, Language::Vi) => "Khóa Run Windows",
        (StartupBackend::WindowsStartupFolder, Language::En) => "Startup Folder",
        (StartupBackend::WindowsStartupFolder, Language::Vi) => "Thư mục Startup",
    }
}

/// Human-readable OS-native label for [`AutoStartBackend`] (zero `{:?}` leaks).
pub fn format_autostart_backend_label(backend: AutoStartBackend) -> &'static str {
    match backend {
        AutoStartBackend::LinuxXdgAutostart => "Linux XDG Autostart",
        AutoStartBackend::MacOsLaunchAgent => "macOS LaunchAgent",
        AutoStartBackend::WindowsRegistryRun => "Windows Registry Run",
    }
}

/// Human-readable localized label for [`InstallPackaging`] (zero `{:?}` leaks).
pub fn format_install_packaging_label(packaging: InstallPackaging, lang: Language) -> &'static str {
    match (packaging, lang) {
        (InstallPackaging::StandaloneBinary, Language::En) => {
            "Standalone Binary (in-place atomic swap)"
        }
        (InstallPackaging::StandaloneBinary, Language::Vi) => {
            "Nhị phân độc lập (thay thế nguyên tử)"
        }
        (InstallPackaging::PackagedBundle, Language::En) => "Packaged Bundle",
        (InstallPackaging::PackagedBundle, Language::Vi) => "Gói ứng dụng đóng gói",
    }
}

/// Human-readable localized label for [`AutoStartMode`] (zero `{:?}` leaks).
pub fn format_autostart_mode_label(mode: AutoStartMode, lang: Language) -> &'static str {
    match (mode, lang) {
        (AutoStartMode::Daemon, Language::En) => "Daemon (Background)",
        (AutoStartMode::Daemon, Language::Vi) => "Daemon (Chạy nền)",
        (AutoStartMode::Gui, _) => "GUI",
        (AutoStartMode::Sentinel, _) => "Sentinel",
    }
}

/// Fallback OS-native auto-start backend label derived from [`OsKind`] before status loads.
pub fn format_default_autostart_backend_label(os: &OsKind) -> &'static str {
    match os {
        OsKind::Linux(_) => "Linux XDG Autostart",
        OsKind::MacOs { .. } => "macOS LaunchAgent",
        OsKind::Windows { .. } => "Windows Registry Run",
    }
}

pub fn format_agent_role_label(role: AgentRole, lang: Language) -> &'static str {
    match (role, lang) {
        (AgentRole::Harness, Language::En) => "Agent Harness",
        (AgentRole::Harness, Language::Vi) => "Agent chính",
        (AgentRole::McpServer, Language::En) => "MCP Server",
        (AgentRole::McpServer, Language::Vi) => "Máy chủ MCP",
        (AgentRole::HeadlessBrowser, Language::En) => "Headless Browser",
        (AgentRole::HeadlessBrowser, Language::Vi) => "Trình duyệt ẩn",
        (AgentRole::Lsp, Language::En) => "Language Server",
        (AgentRole::Lsp, Language::Vi) => "Máy chủ LSP",
        (AgentRole::DevServer, Language::En) => "Dev Server",
        (AgentRole::DevServer, Language::Vi) => "Máy chủ Dev",
        (AgentRole::AcpAdapter, _) => tr(lang, "agents.role_acp"),
        (AgentRole::SandboxRuntime, _) => tr(lang, "agents.role_sandbox"),
        (AgentRole::AgentDaemon, _) => tr(lang, "agents.role_daemon"),
        (AgentRole::Helper, Language::En) => "Helper",
        (AgentRole::Helper, Language::Vi) => "Tiến trình phụ",
    }
}

/// Human-readable localized label for [`OptimizationCategory`] (zero `{:?}` leaks).
pub fn format_optimization_category_label(
    cat: OptimizationCategory,
    lang: Language,
) -> &'static str {
    match (cat, lang) {
        (OptimizationCategory::Storage, Language::En) => "Storage",
        (OptimizationCategory::Storage, Language::Vi) => "Lưu trữ",
        (OptimizationCategory::Filesystem, Language::En) => "Filesystem",
        (OptimizationCategory::Filesystem, Language::Vi) => "Hệ thống tệp",
        (OptimizationCategory::Virtualization, Language::En) => "Virtualization",
        (OptimizationCategory::Virtualization, Language::Vi) => "Ảo hóa",
        (OptimizationCategory::System, Language::En) => "System",
        (OptimizationCategory::System, Language::Vi) => "Hệ thống",
        (OptimizationCategory::Memory, Language::En) => "Memory",
        (OptimizationCategory::Memory, Language::Vi) => "Bộ nhớ",
        (OptimizationCategory::Container, Language::En) => "Container",
        (OptimizationCategory::Container, Language::Vi) => "Container",
        (OptimizationCategory::Developer, Language::En) => "Developer",
        (OptimizationCategory::Developer, Language::Vi) => "Lập trình",
    }
}

/// Human-readable localized label for [`OptimizationRisk`].
pub fn format_optimization_risk_label(risk: OptimizationRisk, lang: Language) -> &'static str {
    match (risk, lang) {
        (OptimizationRisk::Safe, Language::En) => "Safe",
        (OptimizationRisk::Safe, Language::Vi) => "An toàn",
        (OptimizationRisk::Moderate, Language::En) => "Moderate",
        (OptimizationRisk::Moderate, Language::Vi) => "Trung bình",
        (OptimizationRisk::Caution, Language::En) => "Caution",
        (OptimizationRisk::Caution, Language::Vi) => "Thận trọng",
    }
}

/// Compact severity badge tag for [`OptimizationSeverity`].
pub fn format_optimization_severity_tag(sev: OptimizationSeverity) -> &'static str {
    match sev {
        OptimizationSeverity::Critical => "[CRIT]",
        OptimizationSeverity::Warning => "[WARN]",
        OptimizationSeverity::Info => "[INFO]",
    }
}

/// Semantic style for a [`HealthGrade`] badge.
pub fn health_grade_style(grade: HealthGrade, palette: &ThemePalette) -> Style {
    match grade {
        HealthGrade::Healthy => Style::default()
            .fg(palette.success)
            .add_modifier(Modifier::BOLD),
        HealthGrade::Fair => Style::default()
            .fg(palette.info)
            .add_modifier(Modifier::BOLD),
        HealthGrade::Warning => Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD),
        HealthGrade::Critical => Style::default()
            .fg(palette.danger)
            .add_modifier(Modifier::BOLD),
    }
}

/// Localized label for a [`HealthGrade`] (zero `{:?}` leaks).
pub fn format_health_grade_label(grade: HealthGrade, lang: Language) -> &'static str {
    match grade {
        HealthGrade::Healthy => tr(lang, "health.healthy"),
        HealthGrade::Fair => tr(lang, "health.fair"),
        HealthGrade::Warning => tr(lang, "health.warning"),
        HealthGrade::Critical => tr(lang, "health.critical"),
    }
}

fn count_word_wrapped_rows(text: &str, max_width: usize) -> usize {
    if max_width == 0 {
        return 0;
    }
    if display_width(text) <= max_width {
        return 1;
    }
    let mut rows = 1usize;
    let mut col = 0usize;
    let mut pending_ws = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let mut ws_w = 0usize;
            while let Some(&c) = chars.peek() {
                if !c.is_whitespace() {
                    break;
                }
                chars.next();
                ws_w += unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
            }
            pending_ws += ws_w;
        } else {
            let mut word_w = 0usize;
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                chars.next();
                word_w += unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
            }
            if col > 0 && col + pending_ws + word_w > max_width {
                rows += 1;
                col = 0;
                pending_ws = 0;
            } else {
                col += pending_ws;
                pending_ws = 0;
            }
            if word_w > max_width {
                let extra = (word_w - 1) / max_width;
                rows += extra;
                let rem = word_w % max_width;
                col = if rem == 0 { max_width } else { rem };
            } else {
                col += word_w;
            }
        }
    }
    rows
}

/// Estimates rendered line count for word-wrapped lines at `width` columns.
pub fn wrapped_line_count(lines: &[Line<'_>], width: u16) -> usize {
    if width == 0 {
        return 0;
    }
    let w = width as usize;
    lines
        .iter()
        .map(|line| {
            let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
            count_word_wrapped_rows(&text, w)
        })
        .sum()
}

/// Renders a wrapped, scrollable [`Paragraph`] inside `area`, clamping `scroll` against the
/// wrapped line count and returning the computed `max_scroll` for the frame.
pub fn render_scrollable_paragraph(
    frame: &mut Frame<'_>,
    area: Rect,
    lines: Vec<Line<'static>>,
    scroll: &mut u16,
    style: Option<Style>,
) -> u16 {
    if area.width == 0 || area.height == 0 {
        *scroll = 0;
        return 0;
    }
    let total_lines = wrapped_line_count(&lines, area.width);
    let max_scroll = total_lines
        .saturating_sub(area.height as usize)
        .min(u16::MAX as usize) as u16;
    *scroll = (*scroll).min(max_scroll);
    let mut para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((*scroll, 0));
    if let Some(st) = style {
        para = para.style(st);
    }
    frame.render_widget(para, area);
    max_scroll
}

/// Returns the terminal display column width of `s` using `unicode-width`.
pub(crate) fn display_width(s: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(s)
}

/// Truncates `s` to at most `max_width` display columns, appending `'…'` when shortened.
pub(crate) fn truncate_display(s: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if display_width(s) <= max_width {
        return s.to_string();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let budget = max_width - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

pub(crate) struct FilterPillSpec {
    pub label: String,
    pub active: bool,
    pub action: Action,
}

pub(crate) struct SortBarSpec {
    pub cycle_key: &'static str,
    pub sort_label: String,
    pub desc: bool,
    pub cycle_action: Action,
    pub toggle_dir_action: Action,
}

/// Renders a single-row filter + sort strip, keeping the sort control visible even on narrow panes
/// and recording exact clickable pill rectangles in `action_areas_out`.
pub(crate) fn render_filter_and_sort_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    filters: &[FilterPillSpec],
    sort: SortBarSpec,
    lang: Language,
    palette: &ThemePalette,
    action_areas_out: &mut Vec<(Action, Rect)>,
) {
    if area.width < 8 || area.height == 0 {
        return;
    }

    let max_w = area.width as usize;
    let arrow = if sort.desc { "↓" } else { "↑" };
    let sort_word = match lang {
        Language::En => "Sort",
        Language::Vi => "Sắp xếp",
    };
    let use_full_sort = max_w >= 54 || (filters.is_empty() && max_w >= 34);
    let sort_pill = if use_full_sort {
        format!(" [{}] {sort_word}: {} ", sort.cycle_key, sort.sort_label)
    } else {
        format!(" [{}] {} ", sort.cycle_key, sort.sort_label)
    };
    let dir_pill = if use_full_sort {
        format!(" [O] {arrow} ")
    } else {
        format!(" [O]{arrow} ")
    };

    let sort_pill_w = display_width(&sort_pill);
    let dir_pill_w = display_width(&dir_pill);
    let sort_group_w = sort_pill_w + 1 + dir_pill_w;

    // Ultra-narrow safety fallback (< ~24 cols in probe tests)
    if sort_group_w > max_w {
        let compact = truncate_display(
            &format!("[{}] {} {arrow}", sort.cycle_key, sort.sort_label),
            max_w,
        );
        let w = display_width(&compact) as u16;
        action_areas_out.push((
            sort.cycle_action,
            Rect::new(area.x, area.y, w.min(area.width), 1),
        ));
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                compact,
                palette.pill_secondary_style(),
            ))),
            area,
        );
        return;
    }

    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut cursor_x = area.x;
    let mut used_left = 0usize;

    if !filters.is_empty() {
        let left_budget = max_w.saturating_sub(sort_group_w + 1);
        if left_budget >= 8 {
            spans.push(Span::styled("[f] ", palette.muted_style()));
            cursor_x = cursor_x.saturating_add(4);
            used_left = 4;

            // Check if all pills fit naturally; otherwise guarantee the active pill is rendered first.
            let total_pills_w: usize = filters.iter().map(|f| display_width(&f.label) + 3).sum();
            let ordered_indices: Vec<usize> = if used_left + total_pills_w <= left_budget {
                (0..filters.len()).collect()
            } else {
                let mut idxs = Vec::with_capacity(filters.len());
                if let Some(active_pos) = filters.iter().position(|f| f.active) {
                    idxs.push(active_pos);
                }
                for (i, filter) in filters.iter().enumerate() {
                    if !filter.active {
                        idxs.push(i);
                    }
                }
                idxs
            };

            for idx in ordered_indices {
                let f = &filters[idx];
                let pill_text = format!(" {} ", f.label);
                let pill_w = display_width(&pill_text);
                if used_left + pill_w + 1 > left_budget {
                    continue;
                }
                let style = if f.active {
                    palette.pill_accent_style()
                } else {
                    palette.muted_style()
                };
                action_areas_out.push((
                    f.action.clone(),
                    Rect::new(cursor_x, area.y, pill_w as u16, 1),
                ));
                spans.push(Span::styled(pill_text, style));
                spans.push(Span::raw(" "));
                cursor_x = cursor_x.saturating_add(pill_w as u16 + 1);
                used_left += pill_w + 1;
            }
        }
    }

    let gap = max_w.saturating_sub(used_left + sort_group_w);
    if gap > 0 {
        spans.push(Span::raw(" ".repeat(gap)));
        cursor_x = cursor_x.saturating_add(gap as u16);
    }

    action_areas_out.push((
        sort.cycle_action,
        Rect::new(cursor_x, area.y, sort_pill_w as u16, 1),
    ));
    spans.push(Span::styled(sort_pill, palette.pill_secondary_style()));
    cursor_x = cursor_x.saturating_add(sort_pill_w as u16);

    spans.push(Span::raw(" "));
    cursor_x = cursor_x.saturating_add(1);

    action_areas_out.push((
        sort.toggle_dir_action,
        Rect::new(cursor_x, area.y, dir_pill_w as u16, 1),
    ));
    spans.push(Span::styled(dir_pill, palette.pill_accent_style()));

    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// Renders a single-row clickable sort options bar when no category/ecosystem filter pills share
/// the row, falling back cleanly to compact `[key] Sort [O] ↓` on narrow panes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_sort_options_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    cycle_key: &'static str,
    options: &[(String, bool, Action)],
    desc: bool,
    cycle_action: Action,
    toggle_dir_action: Action,
    lang: Language,
    palette: &ThemePalette,
    action_areas_out: &mut Vec<(Action, Rect)>,
) {
    if area.width < 8 || area.height == 0 {
        return;
    }

    let arrow = if desc { "↓" } else { "↑" };
    let sort_word = match lang {
        Language::En => "Sort",
        Language::Vi => "Sắp xếp",
    };
    let prefix = format!("[{cycle_key}] {sort_word}: ");
    let prefix_w = display_width(&prefix);
    let dir_pill = format!(" [O] {arrow} ");
    let dir_w = display_width(&dir_pill);

    let pills: Vec<(String, bool, &Action)> = options
        .iter()
        .map(|(lbl, active, act)| {
            let txt = if *active {
                format!(" {lbl} {arrow} ")
            } else {
                format!(" {lbl} ")
            };
            (txt, *active, act)
        })
        .collect();
    let total_pills_w: usize = pills.iter().map(|(t, _, _)| display_width(t) + 1).sum();

    if prefix_w + total_pills_w + dir_w <= area.width as usize {
        let mut spans = vec![Span::styled(prefix, palette.muted_style())];
        let mut cursor_x = area.x.saturating_add(prefix_w as u16);
        for (pill_txt, active, act) in pills {
            let w = display_width(&pill_txt);
            let style = if active {
                palette.pill_accent_style()
            } else {
                palette.pill_secondary_style()
            };
            action_areas_out.push((act.clone(), Rect::new(cursor_x, area.y, w as u16, 1)));
            spans.push(Span::styled(pill_txt, style));
            spans.push(Span::raw(" "));
            cursor_x = cursor_x.saturating_add(w as u16 + 1);
        }
        let used = prefix_w + total_pills_w;
        let gap = (area.width as usize).saturating_sub(used + dir_w);
        if gap > 0 {
            spans.push(Span::raw(" ".repeat(gap)));
            cursor_x = cursor_x.saturating_add(gap as u16);
        }
        action_areas_out.push((
            toggle_dir_action,
            Rect::new(cursor_x, area.y, dir_w as u16, 1),
        ));
        spans.push(Span::styled(dir_pill, palette.pill_accent_style()));
        frame.render_widget(Paragraph::new(Line::from(spans)), area);
        return;
    }

    let active_label = options
        .iter()
        .find(|(_, active, _)| *active)
        .map(|(lbl, _, _)| lbl.clone())
        .unwrap_or_default();
    render_filter_and_sort_strip(
        frame,
        area,
        &[],
        SortBarSpec {
            cycle_key,
            sort_label: active_label,
            desc,
            cycle_action,
            toggle_dir_action,
        },
        lang,
        palette,
        action_areas_out,
    );
}

#[cfg(test)]
mod tests {
    use super::{display_width, truncate_display};

    #[test]
    fn truncate_display_handles_vietnamese_cjk_and_emoji_widths() {
        assert_eq!(truncate_display("hello", 0), "");
        assert_eq!(truncate_display("hello", 1), "…");
        assert_eq!(truncate_display("dọn dẹp rác", 5), "dọn …");

        // Decomposed Vietnamese combining dot below (`o\u{0323}` = width 1)
        let nfd = "do\u{0323}n de\u{0323}p";
        assert_eq!(display_width(nfd), 7);
        assert_eq!(truncate_display(nfd, 7), nfd);
        let trunc_nfd = truncate_display(nfd, 4);
        assert_eq!(trunc_nfd, "do\u{0323}n…");
        assert!(display_width(&trunc_nfd) <= 4);

        // CJK wide characters (each 2 columns)
        let cjk = "日本語テスト";
        assert_eq!(display_width(cjk), 12);
        assert_eq!(truncate_display(cjk, 5), "日本…");
        assert_eq!(truncate_display(cjk, 2), "…");

        // Emoji (width 2) mixed with ASCII
        let emoji = "🧹broomie";
        assert_eq!(truncate_display(emoji, 4), "🧹b…");
        assert!(display_width(&truncate_display(emoji, 4)) <= 4);
    }
}
