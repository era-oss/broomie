use broomie_core::ThemeKind;
use ratatui::style::{Color, Modifier, Style};

/// Semantic color palette for rendering all TUI views and overlays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    pub kind: ThemeKind,
    pub bg: Color,
    pub surface: Color,
    pub border: Color,
    pub border_focused: Color,
    pub fg: Color,
    pub fg_muted: Color,
    pub accent: Color,
    pub accent_secondary: Color,
    pub success: Color,
    pub warning: Color,
    pub danger: Color,
    pub info: Color,
    pub highlight_bg: Color,
    pub highlight_fg: Color,
}

impl ThemePalette {
    /// Builds a [`ThemePalette`] matching the requested [`ThemeKind`].
    pub fn from_kind(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::Adaptive => Self {
                kind,
                bg: Color::Reset,
                surface: Color::Reset,
                border: Color::DarkGray,
                border_focused: Color::Cyan,
                fg: Color::Reset,
                fg_muted: Color::Gray,
                accent: Color::Cyan,
                accent_secondary: Color::Blue,
                success: Color::Green,
                warning: Color::Yellow,
                danger: Color::Red,
                info: Color::LightCyan,
                highlight_bg: Color::Cyan,
                highlight_fg: Color::Black,
            },
            ThemeKind::Catppuccin => Self {
                kind,
                bg: Color::Rgb(30, 30, 46),                  // Mocha Base
                surface: Color::Rgb(49, 50, 68),             // Surface0
                border: Color::Rgb(88, 91, 112),             // Surface2
                border_focused: Color::Rgb(137, 180, 250),   // Blue
                fg: Color::Rgb(205, 214, 244),               // Text
                fg_muted: Color::Rgb(166, 173, 200),         // Subtext0
                accent: Color::Rgb(203, 166, 247),           // Mauve
                accent_secondary: Color::Rgb(137, 180, 250), // Blue
                success: Color::Rgb(166, 227, 161),          // Green
                warning: Color::Rgb(249, 226, 175),          // Yellow
                danger: Color::Rgb(243, 139, 168),           // Red
                info: Color::Rgb(137, 220, 235),             // Sky
                highlight_bg: Color::Rgb(69, 71, 90),        // Surface1
                highlight_fg: Color::Rgb(205, 214, 244),     // Text
            },
            ThemeKind::TokyoNight => Self {
                kind,
                bg: Color::Rgb(26, 27, 38),      // Storm/Night BG
                surface: Color::Rgb(36, 40, 59), // BG Highlight
                border: Color::Rgb(65, 72, 104), // Terminal Black
                border_focused: Color::Rgb(122, 162, 247), // Blue
                fg: Color::Rgb(192, 202, 245),   // FG
                fg_muted: Color::Rgb(169, 177, 214), // FG Dark
                accent: Color::Rgb(187, 154, 247), // Magenta
                accent_secondary: Color::Rgb(125, 207, 255), // Cyan
                success: Color::Rgb(158, 206, 106), // Green
                warning: Color::Rgb(224, 175, 104), // Yellow
                danger: Color::Rgb(247, 118, 142), // Red
                info: Color::Rgb(125, 207, 255), // Cyan
                highlight_bg: Color::Rgb(51, 70, 124), // Selection
                highlight_fg: Color::Rgb(192, 202, 245), // FG
            },
            ThemeKind::Gruvbox => Self {
                kind,
                bg: Color::Rgb(40, 40, 40),                  // Dark0
                surface: Color::Rgb(60, 56, 54),             // Dark1
                border: Color::Rgb(102, 92, 84),             // Dark3
                border_focused: Color::Rgb(250, 189, 47),    // Bright Yellow
                fg: Color::Rgb(235, 219, 178),               // Light1
                fg_muted: Color::Rgb(168, 153, 132),         // Gray
                accent: Color::Rgb(254, 128, 25),            // Bright Orange
                accent_secondary: Color::Rgb(131, 165, 152), // Bright Aqua
                success: Color::Rgb(184, 187, 38),           // Bright Green
                warning: Color::Rgb(250, 189, 47),           // Bright Yellow
                danger: Color::Rgb(251, 73, 52),             // Bright Red
                info: Color::Rgb(131, 165, 152),             // Bright Aqua
                highlight_bg: Color::Rgb(80, 73, 69),        // Dark2
                highlight_fg: Color::Rgb(251, 241, 199),     // Light0
            },
        }
    }

    pub fn base_style(&self) -> Style {
        Style::default().fg(self.fg).bg(self.bg)
    }

    pub fn surface_style(&self) -> Style {
        Style::default().fg(self.fg).bg(self.surface)
    }

    pub fn border_style(&self) -> Style {
        Style::default().fg(self.border)
    }

    pub fn focused_border_style(&self) -> Style {
        Style::default().fg(self.border_focused)
    }

    pub fn title_style(&self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }

    pub fn muted_style(&self) -> Style {
        Style::default().fg(self.fg_muted)
    }

    pub fn highlight_style(&self) -> Style {
        Style::default()
            .bg(self.highlight_bg)
            .fg(self.highlight_fg)
            .add_modifier(Modifier::BOLD)
    }
}

/// Cycles to the next [`ThemeKind`].
pub fn next_theme(current: ThemeKind) -> ThemeKind {
    match current {
        ThemeKind::Adaptive => ThemeKind::Catppuccin,
        ThemeKind::Catppuccin => ThemeKind::TokyoNight,
        ThemeKind::TokyoNight => ThemeKind::Gruvbox,
        ThemeKind::Gruvbox => ThemeKind::Adaptive,
    }
}

/// Human-readable display name for [`ThemeKind`].
pub fn theme_name(kind: ThemeKind) -> &'static str {
    match kind {
        ThemeKind::Adaptive => "Adaptive",
        ThemeKind::Catppuccin => "Catppuccin",
        ThemeKind::TokyoNight => "TokyoNight",
        ThemeKind::Gruvbox => "Gruvbox",
    }
}
