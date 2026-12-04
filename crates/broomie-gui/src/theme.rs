//! Design system and 7-palette theme mapping built on `rune_kit::Kit`.

use broomie_core::ThemeKind;
use broomie_core::cleaners::RiskLevel;
use broomie_core::monitor::{AgentState, HealthGrade};
use broomie_core::{DiagnosticLevel, OptimizationSeverity};
use rune::{Color, ColorScheme, Family, TextStyle};
use rune_kit::{Kit, PaletteFocus, PaletteSeed, StateColors};

/// Complete Broomie design tokens wrapping [`rune_kit::Kit`] plus semantic typography scale,
/// status, chart, and squarified treemap palettes.
#[derive(Clone, Debug)]
pub struct BroomieTheme {
    pub kind: ThemeKind,
    pub dark: bool,
    pub kit: Kit,
    pub ty_hero: TextStyle,
    pub ty_kpi: TextStyle,
    pub ty_page_title: TextStyle,
    pub ty_section: TextStyle,
    pub ty_mono_num: TextStyle,
    pub chart_palette: [Color; 8],
    pub treemap_palette: [Color; 8],
}

fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color {
        r: rune::theme::srgb_decode(r as f32 / 255.0),
        g: rune::theme::srgb_decode(g as f32 / 255.0),
        b: rune::theme::srgb_decode(b as f32 / 255.0),
        a: 1.0,
    }
}

fn state_role(bg: Color, fg: Color) -> StateColors {
    StateColors {
        bg: bg.mix(fg, 0.14),
        fg,
        border: bg.mix(fg, 0.40),
        icon: fg,
    }
}

impl BroomieTheme {
    /// Resolves a [`BroomieTheme`] for `kind`, honoring `system_dark` when `kind` is
    /// [`ThemeKind::Adaptive`].
    pub fn resolve(kind: ThemeKind, system_dark: bool) -> Self {
        let (seed, dark, success_fg, warn_fg, danger_fg, info_fg, focus) = match kind {
            ThemeKind::Adaptive if !system_dark => (
                PaletteSeed {
                    bg: rgb(246, 247, 249),
                    fg: rgb(23, 27, 34),
                    accent: rgb(14, 116, 144),
                },
                false,
                rgb(22, 163, 74),
                rgb(202, 138, 4),
                rgb(220, 38, 38),
                rgb(2, 132, 199),
                PaletteFocus::Accent,
            ),
            ThemeKind::Adaptive => (
                PaletteSeed {
                    bg: rgb(17, 20, 26),
                    fg: rgb(233, 237, 243),
                    accent: rgb(56, 189, 248),
                },
                true,
                rgb(74, 222, 128),
                rgb(250, 204, 21),
                rgb(248, 113, 113),
                rgb(56, 189, 248),
                PaletteFocus::Accent,
            ),
            ThemeKind::Catppuccin => (
                PaletteSeed {
                    bg: rgb(30, 30, 46),
                    fg: rgb(205, 214, 244),
                    accent: rgb(137, 180, 250),
                },
                true,
                rgb(166, 227, 161),
                rgb(249, 226, 175),
                rgb(243, 139, 168),
                rgb(137, 220, 235),
                PaletteFocus::Accent,
            ),
            ThemeKind::TokyoNight => (
                PaletteSeed {
                    bg: rgb(26, 27, 38),
                    fg: rgb(192, 202, 245),
                    accent: rgb(122, 162, 247),
                },
                true,
                rgb(158, 206, 106),
                rgb(224, 175, 104),
                rgb(247, 118, 142),
                rgb(125, 207, 255),
                PaletteFocus::Accent,
            ),
            ThemeKind::Gruvbox => (
                PaletteSeed {
                    bg: rgb(40, 40, 40),
                    fg: rgb(235, 219, 178),
                    accent: rgb(250, 189, 47),
                },
                true,
                rgb(184, 187, 38),
                rgb(250, 189, 47),
                rgb(251, 73, 52),
                rgb(131, 165, 152),
                PaletteFocus::Accent,
            ),
            ThemeKind::Dracula => (
                PaletteSeed {
                    bg: rgb(40, 42, 54),
                    fg: rgb(248, 248, 242),
                    accent: rgb(189, 147, 249),
                },
                true,
                rgb(80, 250, 123),
                rgb(241, 250, 140),
                rgb(255, 85, 85),
                rgb(139, 233, 253),
                PaletteFocus::Accent,
            ),
            ThemeKind::Nord => (
                PaletteSeed {
                    bg: rgb(46, 52, 64),
                    fg: rgb(236, 239, 244),
                    accent: rgb(136, 192, 208),
                },
                true,
                rgb(163, 190, 140),
                rgb(235, 203, 139),
                rgb(191, 97, 106),
                rgb(129, 161, 193),
                PaletteFocus::Accent,
            ),
            ThemeKind::HighContrast => (
                PaletteSeed {
                    bg: rgb(0, 0, 0),
                    fg: rgb(255, 255, 255),
                    accent: rgb(0, 229, 255),
                },
                true,
                rgb(0, 255, 128),
                rgb(255, 230, 0),
                rgb(255, 72, 72),
                rgb(0, 229, 255),
                PaletteFocus::Ink,
            ),
        };

        let mut kit = Kit::from_palette_focus(seed, focus);
        // `Kit::from_palette_focus` maps both `layer_01` and `bg_button_neutral` to `l1`;
        // lift neutral buttons onto `layer_02` so they stay distinct inside `layer_01` bars/cards.
        kit.c.bg_button_neutral = kit.c.layer_02;
        kit.c.success = state_role(seed.bg, success_fg);
        kit.c.warning = state_role(seed.bg, warn_fg);
        kit.c.danger = state_role(seed.bg, danger_fg);
        kit.c.info = state_role(seed.bg, info_fg);

        let chart_palette = [
            seed.accent,
            success_fg,
            warn_fg,
            info_fg,
            danger_fg,
            rgb(192, 132, 252),
            rgb(45, 212, 191),
            rgb(251, 146, 60),
        ];
        let treemap_palette = if dark {
            [
                rgb(56, 139, 200),
                rgb(99, 102, 201),
                rgb(45, 156, 134),
                rgb(180, 120, 48),
                rgb(147, 88, 198),
                rgb(196, 86, 114),
                rgb(64, 152, 82),
                rgb(198, 104, 58),
            ]
        } else {
            [
                rgb(37, 118, 178),
                rgb(86, 89, 190),
                rgb(28, 138, 118),
                rgb(186, 118, 28),
                rgb(134, 72, 188),
                rgb(190, 68, 98),
                rgb(46, 138, 68),
                rgb(194, 92, 42),
            ]
        };

        let ty_hero = TextStyle {
            size: 28.0,
            weight: 600.0,
            family: Family::Sans,
            line_height: 32.0,
            tracking: -0.5,
            variations: "",
            features: "'tnum' 1",
            ..kit.ty.ui
        };
        let ty_kpi = TextStyle {
            size: 22.0,
            weight: 600.0,
            family: Family::Sans,
            line_height: 26.0,
            tracking: -0.3,
            variations: "",
            features: "'tnum' 1",
            ..kit.ty.ui
        };
        let ty_page_title = TextStyle {
            size: 16.0,
            weight: 600.0,
            family: Family::Sans,
            line_height: 22.0,
            tracking: -0.2,
            variations: "",
            features: "",
            ..kit.ty.ui
        };
        let ty_section = TextStyle {
            size: 13.5,
            weight: 600.0,
            family: Family::Sans,
            line_height: 18.0,
            tracking: 0.0,
            variations: "",
            features: "",
            ..kit.ty.ui
        };
        let ty_mono_num = TextStyle {
            size: 12.5,
            weight: 500.0,
            family: Family::Mono,
            line_height: 18.0,
            tracking: 0.0,
            variations: "",
            features: "'tnum' 1",
            ..kit.ty.mono
        };

        Self {
            kind,
            dark,
            kit,
            ty_hero,
            ty_kpi,
            ty_page_title,
            ty_section,
            ty_mono_num,
            chart_palette,
            treemap_palette,
        }
    }

    /// Returns the window [`ColorScheme`] corresponding to [`Self::kind`].
    pub fn color_scheme(&self) -> ColorScheme {
        match self.kind {
            ThemeKind::Adaptive => ColorScheme::System,
            _ => ColorScheme::Dark,
        }
    }

    pub fn health_color(&self, grade: HealthGrade) -> Color {
        match grade {
            HealthGrade::Healthy => self.kit.c.success.fg,
            HealthGrade::Fair => self.kit.c.info.fg,
            HealthGrade::Warning => self.kit.c.warning.fg,
            HealthGrade::Critical => self.kit.c.danger.fg,
        }
    }

    pub fn risk_color(&self, risk: RiskLevel) -> Color {
        match risk {
            RiskLevel::Safe => self.kit.c.success.fg,
            RiskLevel::Moderate => self.kit.c.warning.fg,
            RiskLevel::Caution => self.kit.c.danger.fg,
        }
    }

    pub fn agent_state_color(&self, state: AgentState) -> Color {
        match state {
            AgentState::Active => self.kit.c.success.fg,
            AgentState::TrueZombie | AgentState::OrphanedHelper => self.kit.c.warning.fg,
            AgentState::Runaway => self.kit.c.danger.fg,
        }
    }

    pub fn opt_severity_color(&self, sev: OptimizationSeverity) -> Color {
        match sev {
            OptimizationSeverity::Critical => self.kit.c.danger.fg,
            OptimizationSeverity::Warning => self.kit.c.warning.fg,
            OptimizationSeverity::Info => self.kit.c.info.fg,
        }
    }

    pub fn diagnostic_color(&self, level: DiagnosticLevel) -> Color {
        match level {
            DiagnosticLevel::Error => self.kit.c.danger.fg,
            DiagnosticLevel::Warn => self.kit.c.warning.fg,
            DiagnosticLevel::Info => self.kit.c.info.fg,
        }
    }
}
