use std::ffi::OsStr;

use broomie_core::ThemeKind;
use ratatui::style::{Color, Modifier, Style};

/// Returns `true` when monochrome mode is active based on `NO_COLOR` env var semantics
/// (present and non-empty per `no-color.org`) or a `--no-color` process argument.
#[must_use]
pub fn is_no_color_from<'a>(
    no_color_env: Option<&'a OsStr>,
    args: impl IntoIterator<Item = &'a OsStr>,
) -> bool {
    no_color_env.is_some_and(|v| !v.is_empty()) || args.into_iter().any(|a| a == "--no-color")
}

/// Probes process environment (`NO_COLOR`) and argv (`--no-color`) for monochrome mode.
#[must_use]
pub fn is_no_color_enabled() -> bool {
    let no_color_env = std::env::var_os("NO_COLOR");
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    is_no_color_from(
        no_color_env.as_deref(),
        args.iter().map(std::ffi::OsString::as_os_str),
    )
}

/// Semantic color palette for rendering all TUI views and overlays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    pub kind: ThemeKind,
    pub no_color: bool,
    // Surfaces
    pub bg: Color,
    pub surface: Color,
    pub surface_elevated: Color,
    pub scrim: Color,
    // Borders
    pub border: Color,
    pub border_subtle: Color,
    pub border_focused: Color,
    pub border_warning: Color,
    pub border_danger: Color,
    // Foreground & semantic colors
    pub fg: Color,
    pub fg_muted: Color,
    pub accent: Color,
    pub accent_secondary: Color,
    pub success: Color,
    pub warning: Color,
    pub danger: Color,
    pub info: Color,
    // List/table row selection
    pub highlight_bg: Color,
    pub highlight_fg: Color,
    // Contrast-safe inks for text placed directly on bright fills
    pub on_accent: Color,
    pub on_accent_secondary: Color,
    pub on_warning: Color,
    pub on_danger: Color,
    pub on_success: Color,
}

impl ThemePalette {
    /// Builds a [`ThemePalette`] matching `kind`, optionally stripped of ANSI colors for `NO_COLOR`.
    #[must_use]
    pub fn from_kind_with_no_color(kind: ThemeKind, no_color: bool) -> Self {
        if no_color {
            Self::no_color_palette(kind)
        } else {
            Self::from_kind(kind)
        }
    }

    /// Builds a pure monochrome [`ThemePalette`] using `Color::Reset` and terminal modifiers.
    #[must_use]
    pub fn no_color_palette(kind: ThemeKind) -> Self {
        Self {
            kind,
            no_color: true,
            bg: Color::Reset,
            surface: Color::Reset,
            surface_elevated: Color::Reset,
            scrim: Color::Reset,
            border: Color::Reset,
            border_subtle: Color::Reset,
            border_focused: Color::Reset,
            border_warning: Color::Reset,
            border_danger: Color::Reset,
            fg: Color::Reset,
            fg_muted: Color::Reset,
            accent: Color::Reset,
            accent_secondary: Color::Reset,
            success: Color::Reset,
            warning: Color::Reset,
            danger: Color::Reset,
            info: Color::Reset,
            highlight_bg: Color::Reset,
            highlight_fg: Color::Reset,
            on_accent: Color::Reset,
            on_accent_secondary: Color::Reset,
            on_warning: Color::Reset,
            on_danger: Color::Reset,
            on_success: Color::Reset,
        }
    }

    /// Builds a [`ThemePalette`] matching the requested [`ThemeKind`].
    pub fn from_kind(kind: ThemeKind) -> Self {
        match kind {
            ThemeKind::Adaptive => Self {
                kind,
                no_color: false,
                bg: Color::Reset,
                surface: Color::Reset,
                surface_elevated: Color::Reset,
                scrim: Color::Reset,
                border: Color::DarkGray,
                border_subtle: Color::DarkGray,
                border_focused: Color::Cyan,
                border_warning: Color::Yellow,
                border_danger: Color::Red,
                fg: Color::Reset,
                fg_muted: Color::DarkGray,
                accent: Color::Cyan,
                accent_secondary: Color::Blue,
                success: Color::Green,
                warning: Color::Yellow,
                danger: Color::Red,
                info: Color::Cyan,
                highlight_bg: Color::Cyan,
                highlight_fg: Color::Black,
                on_accent: Color::Black,
                on_accent_secondary: Color::White,
                on_warning: Color::Black,
                on_danger: Color::White,
                on_success: Color::Black,
            },
            ThemeKind::StudioLight => Self {
                kind,
                no_color: false,
                bg: Color::Rgb(244, 246, 249),      // #F4F6F9 Canvas
                surface: Color::Rgb(255, 255, 255), // #FFFFFF Card
                surface_elevated: Color::Rgb(241, 244, 248), // #F1F4F8 Control
                scrim: Color::Rgb(236, 239, 244),   // #ECEFF4 Recessed
                border: Color::Rgb(184, 194, 210),  // Crisp Slate Border
                border_subtle: Color::Rgb(218, 224, 234), // Hairline Border
                border_focused: Color::Rgb(14, 116, 144), // Deep Teal Accent
                border_warning: Color::Rgb(161, 98, 7), // Deep Amber
                border_danger: Color::Rgb(185, 28, 28), // Deep Crimson
                fg: Color::Rgb(20, 24, 31),         // Crisp Ink (>14:1)
                fg_muted: Color::Rgb(75, 85, 99),   // Slate Muted (>6.5:1)
                accent: Color::Rgb(14, 116, 144),   // Cyan-700 (>5.1:1 on white)
                accent_secondary: Color::Rgb(3, 105, 161), // Sky-700 (>5.8:1)
                success: Color::Rgb(21, 128, 61),   // Green-700 (>5.0:1)
                warning: Color::Rgb(161, 98, 7),    // Amber-700 (>5.3:1)
                danger: Color::Rgb(185, 28, 28),    // Red-700 (>6.4:1)
                info: Color::Rgb(3, 105, 161),      // Sky-700 (>5.8:1)
                highlight_bg: Color::Rgb(14, 116, 144), // Deep Teal Selection
                highlight_fg: Color::Rgb(255, 255, 255), // Pure White Ink
                on_accent: Color::Rgb(255, 255, 255), // White on Teal
                on_accent_secondary: Color::Rgb(255, 255, 255),
                on_warning: Color::Rgb(255, 255, 255),
                on_danger: Color::Rgb(255, 255, 255),
                on_success: Color::Rgb(255, 255, 255),
            },
            ThemeKind::Catppuccin => Self {
                kind,
                no_color: false,
                bg: Color::Rgb(30, 30, 46),                  // Mocha Base
                surface: Color::Rgb(49, 50, 68),             // Surface0
                surface_elevated: Color::Rgb(69, 71, 90),    // Surface1
                scrim: Color::Rgb(17, 17, 27),               // Crust
                border: Color::Rgb(88, 91, 112),             // Surface2
                border_subtle: Color::Rgb(69, 71, 90),       // Surface1
                border_focused: Color::Rgb(137, 180, 250),   // Blue
                border_warning: Color::Rgb(249, 226, 175),   // Yellow
                border_danger: Color::Rgb(243, 139, 168),    // Red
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
                on_accent: Color::Rgb(17, 17, 27),           // Crust
                on_accent_secondary: Color::Rgb(17, 17, 27), // Crust
                on_warning: Color::Rgb(17, 17, 27),          // Crust
                on_danger: Color::Rgb(17, 17, 27),           // Crust
                on_success: Color::Rgb(17, 17, 27),          // Crust
            },
            ThemeKind::TokyoNight => Self {
                kind,
                no_color: false,
                bg: Color::Rgb(26, 27, 38),               // Storm/Night BG
                surface: Color::Rgb(36, 40, 59),          // BG Highlight
                surface_elevated: Color::Rgb(47, 51, 77), // Elevated Surface
                scrim: Color::Rgb(16, 17, 26),            // Scrim
                border: Color::Rgb(65, 72, 104),          // Terminal Black
                border_subtle: Color::Rgb(51, 57, 84),    // Subtle Border
                border_focused: Color::Rgb(122, 162, 247), // Blue
                border_warning: Color::Rgb(224, 175, 104), // Yellow
                border_danger: Color::Rgb(247, 118, 142), // Red
                fg: Color::Rgb(192, 202, 245),            // FG
                fg_muted: Color::Rgb(169, 177, 214),      // FG Dark
                accent: Color::Rgb(187, 154, 247),        // Magenta
                accent_secondary: Color::Rgb(125, 207, 255), // Cyan
                success: Color::Rgb(158, 206, 106),       // Green
                warning: Color::Rgb(224, 175, 104),       // Yellow
                danger: Color::Rgb(247, 118, 142),        // Red
                info: Color::Rgb(125, 207, 255),          // Cyan
                highlight_bg: Color::Rgb(51, 70, 124),    // Selection
                highlight_fg: Color::Rgb(224, 230, 255),  // Bright FG
                on_accent: Color::Rgb(26, 27, 38),        // Dark Ink
                on_accent_secondary: Color::Rgb(26, 27, 38), // Dark Ink
                on_warning: Color::Rgb(26, 27, 38),       // Dark Ink
                on_danger: Color::Rgb(26, 27, 38),        // Dark Ink
                on_success: Color::Rgb(26, 27, 38),       // Dark Ink
            },
            ThemeKind::Gruvbox => Self {
                kind,
                no_color: false,
                bg: Color::Rgb(40, 40, 40),                  // Dark0
                surface: Color::Rgb(60, 56, 54),             // Dark1
                surface_elevated: Color::Rgb(80, 73, 69),    // Dark2
                scrim: Color::Rgb(29, 32, 33),               // Dark0 Hard
                border: Color::Rgb(102, 92, 84),             // Dark3
                border_subtle: Color::Rgb(80, 73, 69),       // Dark2
                border_focused: Color::Rgb(250, 189, 47),    // Bright Yellow
                border_warning: Color::Rgb(250, 189, 47),    // Bright Yellow
                border_danger: Color::Rgb(251, 73, 52),      // Bright Red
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
                on_accent: Color::Rgb(29, 32, 33),           // Dark0 Hard
                on_accent_secondary: Color::Rgb(29, 32, 33), // Dark0 Hard
                on_warning: Color::Rgb(29, 32, 33),          // Dark0 Hard
                on_danger: Color::Rgb(29, 32, 33),           // Dark0 Hard
                on_success: Color::Rgb(29, 32, 33),          // Dark0 Hard
            },
            ThemeKind::Dracula => Self {
                kind,
                no_color: false,
                bg: Color::Rgb(40, 42, 54),      // Background #282A36
                surface: Color::Rgb(52, 55, 70), // Surface
                surface_elevated: Color::Rgb(68, 71, 90), // Current Line #44475A
                scrim: Color::Rgb(25, 26, 33),   // Scrim
                border: Color::Rgb(98, 114, 164), // Comment #6272A4
                border_subtle: Color::Rgb(68, 71, 90), // Current Line
                border_focused: Color::Rgb(189, 147, 249), // Purple
                border_warning: Color::Rgb(241, 250, 140), // Yellow
                border_danger: Color::Rgb(255, 85, 85), // Red
                fg: Color::Rgb(248, 248, 242),   // Foreground #F8F8F2
                fg_muted: Color::Rgb(164, 176, 219), // Readable Muted
                accent: Color::Rgb(189, 147, 249), // Purple #BD93F9
                accent_secondary: Color::Rgb(139, 233, 253), // Cyan #8BE9FD
                success: Color::Rgb(80, 250, 123), // Green #50FA7B
                warning: Color::Rgb(241, 250, 140), // Yellow #F1FA8C
                danger: Color::Rgb(255, 85, 85), // Red #FF5555
                info: Color::Rgb(139, 233, 253), // Cyan #8BE9FD
                highlight_bg: Color::Rgb(68, 71, 90), // Current Line
                highlight_fg: Color::Rgb(248, 248, 242), // Foreground
                on_accent: Color::Rgb(25, 26, 33), // Dark Ink
                on_accent_secondary: Color::Rgb(25, 26, 33), // Dark Ink
                on_warning: Color::Rgb(25, 26, 33), // Dark Ink
                on_danger: Color::Rgb(25, 26, 33), // Dark Ink
                on_success: Color::Rgb(25, 26, 33), // Dark Ink
            },
            ThemeKind::Nord => Self {
                kind,
                no_color: false,
                bg: Color::Rgb(46, 52, 64),                // nord0 #2E3440
                surface: Color::Rgb(59, 66, 82),           // nord1 #3B4252
                surface_elevated: Color::Rgb(67, 76, 94),  // nord2 #434C5E
                scrim: Color::Rgb(32, 36, 44),             // Deep Polar Night
                border: Color::Rgb(76, 86, 106),           // nord3 #4C566A
                border_subtle: Color::Rgb(67, 76, 94),     // nord2
                border_focused: Color::Rgb(136, 192, 208), // nord8 #88C0D0
                border_warning: Color::Rgb(235, 203, 139), // nord13 #EBCB8B
                border_danger: Color::Rgb(224, 118, 126),  // Brightened nord11
                fg: Color::Rgb(236, 239, 244),             // nord6 #ECEFF4
                fg_muted: Color::Rgb(176, 185, 204),       // Readable Frost Muted
                accent: Color::Rgb(136, 192, 208),         // nord8 #88C0D0
                accent_secondary: Color::Rgb(129, 161, 193), // nord9 #81A1C1
                success: Color::Rgb(163, 190, 140),        // nord14 #A3BE8C
                warning: Color::Rgb(235, 203, 139),        // nord13 #EBCB8B
                danger: Color::Rgb(224, 118, 126),         // Brightened nord11
                info: Color::Rgb(143, 188, 187),           // nord7 #8FBCBB
                highlight_bg: Color::Rgb(67, 76, 94),      // nord2
                highlight_fg: Color::Rgb(236, 239, 244),   // nord6
                on_accent: Color::Rgb(24, 28, 36),         // Polar Dark Ink
                on_accent_secondary: Color::Rgb(24, 28, 36), // Polar Dark Ink
                on_warning: Color::Rgb(24, 28, 36),        // Polar Dark Ink
                on_danger: Color::Rgb(24, 28, 36),         // Polar Dark Ink
                on_success: Color::Rgb(24, 28, 36),        // Polar Dark Ink
            },
            ThemeKind::HighContrast => Self {
                kind,
                no_color: false,
                bg: Color::Rgb(0, 0, 0),                   // Pure Black
                surface: Color::Rgb(16, 16, 20),           // Near-Black Surface
                surface_elevated: Color::Rgb(28, 28, 36),  // Elevated Surface
                scrim: Color::Rgb(0, 0, 0),                // Pure Black
                border: Color::Rgb(210, 210, 210),         // Bright Border
                border_subtle: Color::Rgb(140, 140, 140),  // Subtle High-Contrast Border
                border_focused: Color::Rgb(0, 255, 255),   // Cyan
                border_warning: Color::Rgb(255, 255, 0),   // Yellow
                border_danger: Color::Rgb(255, 96, 96),    // Bright Red
                fg: Color::Rgb(255, 255, 255),             // Pure White
                fg_muted: Color::Rgb(208, 208, 208),       // Light Gray (>=10:1)
                accent: Color::Rgb(0, 255, 255),           // Cyan
                accent_secondary: Color::Rgb(255, 255, 0), // Yellow
                success: Color::Rgb(0, 255, 0),            // Lime Green
                warning: Color::Rgb(255, 255, 0),          // Yellow
                danger: Color::Rgb(255, 96, 96),           // Bright Red (>=7:1 on black)
                info: Color::Rgb(128, 255, 255),           // Light Cyan
                highlight_bg: Color::Rgb(255, 255, 0),     // Yellow Selection
                highlight_fg: Color::Rgb(0, 0, 0),         // Black Text
                on_accent: Color::Rgb(0, 0, 0),            // Black Ink
                on_accent_secondary: Color::Rgb(0, 0, 0),  // Black Ink
                on_warning: Color::Rgb(0, 0, 0),           // Black Ink
                on_danger: Color::Rgb(0, 0, 0),            // Black Ink
                on_success: Color::Rgb(0, 0, 0),           // Black Ink
            },
        }
    }

    pub fn base_style(&self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(self.fg).bg(self.bg)
        }
    }

    /// Foreground color guaranteed to contrast cleanly on [`Self::surface`] and [`Self::surface_elevated`].
    pub fn surface_fg(&self) -> Color {
        self.fg
    }

    pub fn surface_style(&self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(self.surface_fg()).bg(self.surface)
        }
    }

    pub fn elevated_surface_style(&self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default()
                .fg(self.surface_fg())
                .bg(self.surface_elevated)
        }
    }

    pub fn border_style(&self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(self.border)
        }
    }

    pub fn subtle_border_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(self.border_subtle)
        }
    }

    pub fn focused_border_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(self.border_focused)
        }
    }

    pub fn title_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(self.accent)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn muted_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(self.fg_muted)
        }
    }

    pub fn highlight_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .bg(self.highlight_bg)
                .fg(self.highlight_fg)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn pill_accent_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(self.on_accent)
                .bg(self.accent)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn pill_secondary_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default()
                .fg(self.on_accent_secondary)
                .bg(self.accent_secondary)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn pill_warning_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(self.on_warning)
                .bg(self.warning)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn pill_danger_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(self.on_danger)
                .bg(self.danger)
                .add_modifier(Modifier::BOLD)
        }
    }

    pub fn pill_success_style(&self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(self.on_success)
                .bg(self.success)
                .add_modifier(Modifier::BOLD)
        }
    }
}

/// Cycles to the next [`ThemeKind`].
pub fn next_theme(current: ThemeKind) -> ThemeKind {
    match current {
        ThemeKind::Adaptive => ThemeKind::Catppuccin,
        ThemeKind::Catppuccin => ThemeKind::TokyoNight,
        ThemeKind::TokyoNight => ThemeKind::Gruvbox,
        ThemeKind::Gruvbox => ThemeKind::Dracula,
        ThemeKind::Dracula => ThemeKind::Nord,
        ThemeKind::Nord => ThemeKind::HighContrast,
        ThemeKind::HighContrast => ThemeKind::StudioLight,
        ThemeKind::StudioLight => ThemeKind::Adaptive,
    }
}

/// Human-readable display name for [`ThemeKind`].
pub fn theme_name(kind: ThemeKind) -> &'static str {
    match kind {
        ThemeKind::Adaptive => "Adaptive",
        ThemeKind::StudioLight => "StudioLight",
        ThemeKind::Catppuccin => "Catppuccin",
        ThemeKind::TokyoNight => "TokyoNight",
        ThemeKind::Gruvbox => "Gruvbox",
        ThemeKind::Dracula => "Dracula",
        ThemeKind::Nord => "Nord",
        ThemeKind::HighContrast => "HighContrast",
    }
}
