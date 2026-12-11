//! Design System 2.0 tokens and 8-palette theme mapping built on `rune_kit::Kit`.
//!
//! Precision Developer Craft (Linear / Zed / Raycast):
//! - Distinct 5-level surface elevation (`bg_deep` / `bg_base` / `layer_01` / `layer_02` / glass)
//!   across every Dark and Light preset.
//! - True macOS/Linear Light Mode elevation (`#ECEFF4` recessed sidebar -> `#F4F6F9` canvas ->
//!   `#FFFFFF` elevated cards with soft 2-layer drop shadow -> `#F1F4F8` inset controls).
//! - Standalone [`ThemeKind::StudioLight`] preset selectable regardless of OS appearance.
//! - Tabular numerals (`'tnum' 1`) enforced on every numeric typography token.
//! - First-class WCAG AAA [`ThemeKind::HighContrast`] disabling glass blur, gradients, and glows.

use broomie_core::ThemeKind;
use broomie_core::cleaners::RiskLevel;
use broomie_core::monitor::{AgentState, HealthGrade};
use broomie_core::{DiagnosticLevel, OptimizationSeverity};
use rune::{Color, ColorScheme, Family, Shadow, TextStyle};
use rune_kit::{DialogMetrics, Kit, PaletteFocus, PaletteSeed, StateColors};

use crate::state::DevEcosystem;

/// Deterministic, theme-tuned identity colors for developer ecosystems and package managers.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EcosystemPalette {
    pub rust: Color,
    pub go: Color,
    pub nodejs: Color,
    pub python: Color,
    pub ruby: Color,
    pub swift_xcode: Color,
    pub java_jvm: Color,
    pub brew_toolchains: Color,
    pub docker_vm: Color,
    pub ai_agents: Color,
    pub cpp_zig: Color,
    pub other: Color,
}

impl EcosystemPalette {
    /// Resolves a deterministic ecosystem color for a [`DevEcosystem`].
    pub fn for_ecosystem(&self, eco: DevEcosystem, fallback_accent: Color) -> Color {
        match eco {
            DevEcosystem::All => fallback_accent,
            DevEcosystem::Rust => self.rust,
            DevEcosystem::Go => self.go,
            DevEcosystem::NodeJs => self.nodejs,
            DevEcosystem::Python => self.python,
            DevEcosystem::Ruby => self.ruby,
            DevEcosystem::SwiftXcode => self.swift_xcode,
            DevEcosystem::JavaJvm => self.java_jvm,
            DevEcosystem::BrewToolchains => self.brew_toolchains,
            DevEcosystem::DockerVm => self.docker_vm,
            DevEcosystem::AiAgents => self.ai_agents,
            DevEcosystem::CppZig => self.cpp_zig,
            DevEcosystem::OtherLangs | DevEcosystem::Other => self.other,
        }
    }

    /// Resolves a deterministic color by lowercase ecosystem or package-manager identifier
    /// (e.g. `"rust"`, `"cargo"`, `"node"`, `"npm"`, `"pnpm"`, `"python"`, `"pip"`, `"uv"`,
    /// `"xcode"`, `"swift"`, `"docker"`, `"ollama"`, `"ai"`, `"brew"`, `"apt"`, `"pacman"`,
    /// `"flatpak"`, `"winget"`, `"mas"`).
    pub fn for_key(&self, key: &str) -> Color {
        let lower = key.trim().to_ascii_lowercase();
        match lower.as_str() {
            "rust" | "cargo" | "rustup" => self.rust,
            "go" | "golang" => self.go,
            "node" | "nodejs" | "npm" | "pnpm" | "yarn" | "bun" | "deno" => self.nodejs,
            "python" | "pip" | "pipx" | "uv" | "poetry" | "conda" | "venv" => self.python,
            "ruby" | "gem" | "bundler" => self.ruby,
            "swift" | "xcode" | "cocoapods" | "mas" | "appstore" | "app_store" => self.swift_xcode,
            "java" | "jvm" | "gradle" | "maven" | "kotlin" | "android" => self.java_jvm,
            "brew" | "homebrew" | "nix" | "mise" | "asdf" | "apt" | "dnf" | "pacman" | "yay"
            | "paru" | "flatpak" | "snap" | "winget" | "scoop" | "choco" => self.brew_toolchains,
            "docker" | "podman" | "orbstack" | "vm" | "utm" | "lima" | "colima" => self.docker_vm,
            "ai" | "ai_agents" | "ollama" | "huggingface" | "lmstudio" | "claude" | "codex"
            | "cursor" | "opencode" => self.ai_agents,
            "cpp" | "c++" | "zig" | "cmake" | "llvm" | "clang" => self.cpp_zig,
            _ => self.other,
        }
    }
}

/// Complete Broomie Design System 2.0 tokens wrapping [`rune_kit::Kit`] plus 5-level elevation,
/// glass/rim/shadow tokens, deterministic ecosystem palette, tabular-numeral typography scale,
/// status, chart, and squarified treemap palettes.
#[derive(Clone, Debug)]
pub struct BroomieTheme {
    pub kind: ThemeKind,
    pub dark: bool,
    pub kit: Kit,
    /// Translucent glass fill for floating overlays (`StickyActionDock`, `CommandPalette`,
    /// `ToastStack`, `HoverCard`). Fully opaque on [`ThemeKind::HighContrast`].
    pub surface_glass: Color,
    /// Top specular rim color for Dark Mode `El::border_gradient` (`white@12%`).
    pub border_rim_top: Color,
    /// Bottom subtle rim color for Dark Mode `El::border_gradient` (`white@4%`).
    pub border_rim_bottom: Color,
    /// Multi-layer card drop/contact shadows (soft 2-layer shadows on Light Mode, subtle inner
    /// top-sheen + drop on Dark Mode, empty on [`ThemeKind::HighContrast`]).
    pub card_shadow: Vec<Shadow>,
    /// Subtle accent ambient tint for Hero Bento `El::radial_gradient` (transparent on
    /// [`ThemeKind::HighContrast`]).
    pub accent_glow: Color,
    /// Deterministic developer ecosystem & package manager color tokens.
    pub eco_palette: EcosystemPalette,
    /// Display numerals (`34px / 700 / 38px`, `'tnum' 1`): Health Ring center, GB Freed hero.
    pub ty_display: TextStyle,
    /// Hero KPI (`26px / 650 / 30px`, `'tnum' 1`): Dashboard & Cleanup hero stats.
    pub ty_hero: TextStyle,
    /// Standard KPI (`20px / 600 / 24px`, `'tnum' 1`): Unified `MetricTile` values.
    pub ty_kpi: TextStyle,
    /// Hub / page title (`16px / 600 / 22px`).
    pub ty_page_title: TextStyle,
    /// Card & modal section title (`13.5px / 600 / 18px`).
    pub ty_section: TextStyle,
    /// Compact overline label (`10.5px / 600 / 14px`, tracking `+0.6`): Sidebar groups, KPI titles.
    pub ty_overline: TextStyle,
    /// Monospace tabular numeral (`12.5px / 500 / 18px`, `'tnum' 1, 'zero' 1`): sizes, versions, I/O.
    pub ty_mono_num: TextStyle,
    /// Monospace path / CLI command (`11.5px / 400 / 16px`).
    pub ty_mono_path: TextStyle,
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

fn state_role(bg: Color, fg: Color, high_contrast: bool) -> StateColors {
    if high_contrast {
        StateColors {
            bg: bg.mix(fg, 0.12),
            fg,
            border: fg,
            icon: fg,
        }
    } else {
        StateColors {
            bg: bg.mix(fg, 0.14),
            fg,
            border: bg.mix(fg, 0.40),
            icon: fg,
        }
    }
}

struct ElevationStops {
    bg_deep: Color,
    bg_base: Color,
    layer_01: Color,
    layer_02: Color,
    layer_03: Color,
    layer_04: Color,
}

fn ecosystem_palette(dark: bool, high_contrast: bool) -> EcosystemPalette {
    if high_contrast {
        EcosystemPalette {
            rust: rgb(255, 168, 76),
            go: rgb(0, 229, 255),
            nodejs: rgb(0, 255, 128),
            python: rgb(255, 230, 0),
            ruby: rgb(255, 96, 128),
            swift_xcode: rgb(96, 192, 255),
            java_jvm: rgb(255, 148, 96),
            brew_toolchains: rgb(255, 212, 82),
            docker_vm: rgb(64, 196, 255),
            ai_agents: rgb(216, 148, 255),
            cpp_zig: rgb(112, 240, 212),
            other: rgb(210, 214, 224),
        }
    } else if dark {
        EcosystemPalette {
            rust: rgb(249, 115, 22),
            go: rgb(34, 211, 238),
            nodejs: rgb(74, 222, 128),
            python: rgb(250, 204, 21),
            ruby: rgb(251, 113, 133),
            swift_xcode: rgb(56, 189, 248),
            java_jvm: rgb(248, 113, 113),
            brew_toolchains: rgb(251, 191, 36),
            docker_vm: rgb(96, 165, 250),
            ai_agents: rgb(192, 132, 252),
            cpp_zig: rgb(45, 212, 191),
            other: rgb(148, 163, 184),
        }
    } else {
        EcosystemPalette {
            rust: rgb(194, 65, 12),
            go: rgb(8, 145, 178),
            nodejs: rgb(21, 128, 61),
            python: rgb(161, 98, 7),
            ruby: rgb(190, 18, 60),
            swift_xcode: rgb(2, 132, 199),
            java_jvm: rgb(185, 28, 28),
            brew_toolchains: rgb(180, 83, 9),
            docker_vm: rgb(29, 78, 216),
            ai_agents: rgb(126, 34, 206),
            cpp_zig: rgb(15, 118, 110),
            other: rgb(71, 85, 105),
        }
    }
}

/// Returns the window [`ColorScheme`] corresponding to `kind`.
pub fn theme_color_scheme(kind: ThemeKind) -> ColorScheme {
    match kind {
        ThemeKind::Adaptive => ColorScheme::System,
        ThemeKind::StudioLight => ColorScheme::Light,
        _ => ColorScheme::Dark,
    }
}

fn scale_text_style(mut ts: TextStyle, scale: f32) -> TextStyle {
    if (scale - 1.0).abs() <= 0.001 {
        return ts;
    }
    ts.size = (ts.size * scale * 10.0).round() / 10.0;
    ts.line_height = (ts.line_height * scale * 10.0).round() / 10.0;
    ts
}

impl BroomieTheme {
    /// Resolves a [`BroomieTheme`] for `kind`, honoring `system_dark` when `kind` is
    /// [`ThemeKind::Adaptive`]. [`ThemeKind::StudioLight`] always resolves to Light Mode.
    pub fn resolve(kind: ThemeKind, system_dark: bool) -> Self {
        Self::resolve_with_font_scale(kind, system_dark, crate::state::FONT_SCALE_DEFAULT)
    }

    /// Resolves a [`BroomieTheme`] with scaled typography (`font_scale` clamped to `0.9..=1.3`).
    pub fn resolve_with_font_scale(kind: ThemeKind, system_dark: bool, font_scale: f32) -> Self {
        let font_scale = crate::state::clamp_font_scale(font_scale);
        let is_light =
            matches!(kind, ThemeKind::StudioLight) || (kind == ThemeKind::Adaptive && !system_dark);
        let high_contrast = kind == ThemeKind::HighContrast;

        let (seed, dark, stops, success_fg, warn_fg, danger_fg, info_fg, focus) = match kind {
            ThemeKind::StudioLight => (
                PaletteSeed {
                    bg: rgb(244, 246, 249),
                    fg: rgb(23, 27, 34),
                    accent: rgb(14, 116, 144),
                },
                false,
                ElevationStops {
                    bg_deep: rgb(236, 239, 244),  // #ECEFF4 recessed sidebar/inspector
                    bg_base: rgb(244, 246, 249),  // #F4F6F9 workspace canvas
                    layer_01: rgb(255, 255, 255), // #FFFFFF crisp elevated surface card
                    layer_02: rgb(241, 244, 248), // #F1F4F8 inset control / neutral button
                    layer_03: rgb(229, 234, 241), // #E5EAF1 hover / recessed track
                    layer_04: rgb(216, 222, 232), // #D8DEE8 strong inset
                },
                rgb(21, 128, 61),
                rgb(180, 105, 6),
                rgb(204, 34, 34),
                rgb(2, 118, 180),
                PaletteFocus::Accent,
            ),
            ThemeKind::Adaptive if !system_dark => (
                PaletteSeed {
                    bg: rgb(244, 246, 249),
                    fg: rgb(23, 27, 34),
                    accent: rgb(14, 116, 144),
                },
                false,
                ElevationStops {
                    bg_deep: rgb(236, 239, 244),  // #ECEFF4
                    bg_base: rgb(244, 246, 249),  // #F4F6F9
                    layer_01: rgb(255, 255, 255), // #FFFFFF
                    layer_02: rgb(241, 244, 248), // #F1F4F8
                    layer_03: rgb(229, 234, 241), // #E5EAF1
                    layer_04: rgb(216, 222, 232), // #D8DEE8
                },
                rgb(21, 128, 61),
                rgb(180, 105, 6),
                rgb(204, 34, 34),
                rgb(2, 118, 180),
                PaletteFocus::Accent,
            ),
            ThemeKind::Adaptive => (
                PaletteSeed {
                    bg: rgb(18, 22, 30),
                    fg: rgb(233, 237, 243),
                    accent: rgb(56, 189, 248),
                },
                true,
                ElevationStops {
                    bg_deep: rgb(13, 16, 22),  // #0D1016 recessed shell
                    bg_base: rgb(18, 22, 30),  // #12161E workspace canvas
                    layer_01: rgb(24, 29, 39), // #181D27 elevated surface card
                    layer_02: rgb(31, 38, 51), // #1F2633 active row / inset control
                    layer_03: rgb(40, 49, 66), // #283142
                    layer_04: rgb(51, 62, 82), // #333E52
                },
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
                ElevationStops {
                    bg_deep: rgb(24, 24, 37),  // Mocha Mantle
                    bg_base: rgb(30, 30, 46),  // Mocha Base
                    layer_01: rgb(37, 38, 57), // Elevated Card
                    layer_02: rgb(49, 50, 68), // Surface0
                    layer_03: rgb(62, 64, 86),
                    layer_04: rgb(75, 78, 102),
                },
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
                ElevationStops {
                    bg_deep: rgb(20, 21, 31),
                    bg_base: rgb(26, 27, 38),
                    layer_01: rgb(33, 35, 50),
                    layer_02: rgb(42, 46, 66),
                    layer_03: rgb(53, 58, 82),
                    layer_04: rgb(65, 72, 104),
                },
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
                ElevationStops {
                    bg_deep: rgb(29, 32, 33),
                    bg_base: rgb(40, 40, 40),
                    layer_01: rgb(50, 48, 47),
                    layer_02: rgb(60, 56, 54),
                    layer_03: rgb(73, 68, 64),
                    layer_04: rgb(88, 81, 76),
                },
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
                ElevationStops {
                    bg_deep: rgb(30, 32, 42),
                    bg_base: rgb(40, 42, 54),
                    layer_01: rgb(49, 52, 67),
                    layer_02: rgb(60, 63, 81),
                    layer_03: rgb(72, 76, 97),
                    layer_04: rgb(86, 91, 116),
                },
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
                ElevationStops {
                    bg_deep: rgb(36, 41, 51),
                    bg_base: rgb(46, 52, 64),
                    layer_01: rgb(54, 61, 76),
                    layer_02: rgb(64, 72, 89),
                    layer_03: rgb(74, 84, 104),
                    layer_04: rgb(86, 98, 120),
                },
                rgb(163, 190, 140),
                rgb(235, 203, 139),
                rgb(191, 97, 106),
                rgb(129, 161, 193),
                PaletteFocus::Accent,
            ),
            ThemeKind::HighContrast => (
                PaletteSeed {
                    bg: rgb(8, 8, 12),
                    fg: rgb(255, 255, 255),
                    accent: rgb(0, 229, 255),
                },
                true,
                ElevationStops {
                    bg_deep: rgb(0, 0, 0),
                    bg_base: rgb(8, 8, 12),
                    layer_01: rgb(18, 18, 24),
                    layer_02: rgb(30, 30, 38),
                    layer_03: rgb(42, 42, 52),
                    layer_04: rgb(56, 56, 68),
                },
                rgb(0, 255, 128),
                rgb(255, 230, 0),
                rgb(255, 84, 84),
                rgb(0, 229, 255),
                PaletteFocus::Ink,
            ),
        };

        let mut kit = Kit::from_palette_focus(seed, focus);

        // Apply distinct 5-level surface hierarchy (fixes Kit's bg_deep == bg_base and
        // Light Mode's inverted elevation where cards used to be darker than the canvas).
        kit.c.page = stops.bg_base;
        kit.c.bg_deep = stops.bg_deep;
        kit.c.bg_base = stops.bg_base;
        kit.c.layer_01 = stops.layer_01;
        kit.c.layer_02 = stops.layer_02;
        kit.c.layer_03 = stops.layer_03;
        kit.c.layer_04 = stops.layer_04;
        kit.c.bg_button_neutral = stops.layer_02;
        kit.c.surface_weak = stops.layer_01;
        kit.c.surface_raised = stops.layer_01;
        kit.c.surface_raised_base = stops.layer_01;
        kit.c.surface_base = stops.layer_02;
        kit.c.surface_disabled = stops.layer_02;
        kit.c.surface_raised_hover = stops.layer_03;

        if is_light {
            // Crisp cool-slate hairline borders for Light Mode white cards on #F4F6F9 canvas.
            kit.c.border_muted = rgb(232, 236, 243);
            kit.c.border_weak = rgb(222, 228, 237);
            kit.c.border_base = rgb(210, 218, 229);
            kit.c.border_strong = rgb(180, 191, 208);
            kit.c.border_hover = rgb(164, 177, 196);
            kit.c.border_active = rgb(148, 163, 184);
            kit.c.std_border = rgb(196, 205, 219);
        } else if high_contrast {
            // WCAG AAA crisp borders & text legibility on pure black / deep slate.
            kit.c.text_base = rgb(255, 255, 255);
            kit.c.text_strong = rgb(255, 255, 255);
            kit.c.text_muted = rgb(224, 228, 236);
            kit.c.text_weak = rgb(224, 228, 236);
            kit.c.text_faint = rgb(196, 202, 212);
            kit.c.border_muted = rgb(130, 134, 146);
            kit.c.border_weak = rgb(172, 176, 188);
            kit.c.border_base = rgb(214, 218, 226);
            kit.c.border_strong = rgb(255, 255, 255);
            kit.c.std_border = rgb(214, 218, 226);
        }

        kit.c.success = state_role(stops.bg_base, success_fg, high_contrast);
        kit.c.warning = state_role(stops.bg_base, warn_fg, high_contrast);
        kit.c.danger = state_role(stops.bg_base, danger_fg, high_contrast);
        kit.c.info = state_role(stops.bg_base, info_fg, high_contrast);

        // Modal backdrop scrim & crisp elevated modal perimeter across all themes.
        // Kit::from_palette_focus defaults scrim to black@30% and overlay to a weak drop shadow
        // with border_base ring; tune them so modals separate cleanly from the underlying page
        // with zero visual bleed-through.
        kit.c.scrim = if high_contrast {
            Color::BLACK.alpha(0.76)
        } else if is_light {
            Color::BLACK.alpha(0.45)
        } else {
            Color::BLACK.alpha(0.64)
        };

        // Bake final `border_base` into non-overlay elevation rings so `elevation.overlay` can
        // carry a distinct, crisper `border_strong` modal outline without `kit.ring` overwriting it.
        let base_ring = kit.c.border_base;
        for shadows in [
            &mut kit.elevation.raised,
            &mut kit.elevation.floating,
            &mut kit.elevation.button_neutral,
            &mut kit.elevation.button_contrast,
            &mut kit.elevation.elements,
            &mut kit.elevation.switch_off,
            &mut kit.elevation.switch_on,
            &mut kit.elevation.md,
            &mut kit.elevation.knob,
        ] {
            for shadow in shadows.iter_mut() {
                if shadow.blur == 0.0 {
                    shadow.color = base_ring;
                }
            }
        }
        kit.ring = None;
        kit.elevation.overlay = if high_contrast {
            vec![Shadow {
                x: 0.0,
                y: 0.0,
                blur: 0.0,
                spread: 1.5,
                color: kit.c.border_strong,
                inset: false,
            }]
        } else if is_light {
            vec![
                Shadow {
                    x: 0.0,
                    y: 16.0,
                    blur: 40.0,
                    spread: 0.0,
                    color: Color::BLACK.alpha(0.20),
                    inset: false,
                },
                Shadow {
                    x: 0.0,
                    y: 4.0,
                    blur: 12.0,
                    spread: 0.0,
                    color: Color::BLACK.alpha(0.10),
                    inset: false,
                },
                Shadow {
                    x: 0.0,
                    y: 0.0,
                    blur: 0.0,
                    spread: 1.0,
                    color: kit.c.border_strong,
                    inset: false,
                },
            ]
        } else {
            vec![
                Shadow {
                    x: 0.0,
                    y: 18.0,
                    blur: 44.0,
                    spread: 0.0,
                    color: Color::BLACK.alpha(0.62),
                    inset: false,
                },
                Shadow {
                    x: 0.0,
                    y: 4.0,
                    blur: 14.0,
                    spread: 0.0,
                    color: Color::BLACK.alpha(0.36),
                    inset: false,
                },
                Shadow {
                    x: 0.0,
                    y: 0.0,
                    blur: 0.0,
                    spread: 1.0,
                    color: kit.c.border_strong,
                    inset: false,
                },
            ]
        };
        kit.metrics.dialog = Some(DialogMetrics {
            radius: kit.radius.lg,
            ..DialogMetrics::kit(&kit)
        });

        let (surface_glass, border_rim_top, border_rim_bottom, card_shadow, accent_glow) =
            if high_contrast {
                (
                    stops.layer_01,
                    kit.c.border_base,
                    kit.c.border_base,
                    Vec::new(),
                    Color::TRANSPARENT,
                )
            } else if is_light {
                (
                    stops.layer_01.alpha(0.86),
                    Color::WHITE.alpha(0.88),
                    rgb(203, 213, 225).alpha(0.85),
                    vec![
                        // Soft ambient elevation shadow
                        Shadow {
                            x: 0.0,
                            y: 2.0,
                            blur: 8.0,
                            spread: 0.0,
                            color: Color::BLACK.alpha(0.05),
                            inset: false,
                        },
                        // Crisp contact shadow anchoring white card to #F4F6F9 canvas
                        Shadow {
                            x: 0.0,
                            y: 1.0,
                            blur: 2.0,
                            spread: 0.0,
                            color: Color::BLACK.alpha(0.06),
                            inset: false,
                        },
                    ],
                    seed.accent.alpha(0.09),
                )
            } else {
                (
                    stops.layer_01.alpha(0.84),
                    Color::WHITE.alpha(0.12),
                    Color::WHITE.alpha(0.04),
                    vec![
                        // Hairline inner top highlight
                        Shadow {
                            x: 0.0,
                            y: 1.0,
                            blur: 0.0,
                            spread: 0.0,
                            color: Color::WHITE.alpha(0.05),
                            inset: true,
                        },
                        // Deep grounding drop shadow
                        Shadow {
                            x: 0.0,
                            y: 4.0,
                            blur: 12.0,
                            spread: 0.0,
                            color: Color::BLACK.alpha(0.28),
                            inset: false,
                        },
                    ],
                    seed.accent.alpha(0.14),
                )
            };

        let eco_palette = ecosystem_palette(dark, high_contrast);

        let chart_palette = [
            seed.accent,
            success_fg,
            warn_fg,
            info_fg,
            danger_fg,
            if dark {
                rgb(192, 132, 252)
            } else {
                rgb(126, 34, 206)
            },
            if dark {
                rgb(45, 212, 191)
            } else {
                rgb(15, 118, 110)
            },
            if dark {
                rgb(251, 146, 60)
            } else {
                rgb(194, 65, 12)
            },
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

        // Typography Scale 2.0 — tabular numerals ('tnum' 1) enforced on all numeric metrics.
        let ty_display = TextStyle {
            size: 34.0,
            weight: 700.0,
            family: Family::Sans,
            line_height: 38.0,
            tracking: -0.8,
            variations: "",
            features: "'tnum' 1",
            ..kit.ty.ui
        };
        let ty_hero = TextStyle {
            size: 26.0,
            weight: 650.0,
            family: Family::Sans,
            line_height: 30.0,
            tracking: -0.5,
            variations: "",
            features: "'tnum' 1",
            ..kit.ty.ui
        };
        let ty_kpi = TextStyle {
            size: 20.0,
            weight: 600.0,
            family: Family::Sans,
            line_height: 24.0,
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
            tracking: -0.1,
            variations: "",
            features: "",
            ..kit.ty.ui
        };
        let ty_overline = TextStyle {
            size: 10.5,
            weight: 600.0,
            family: Family::Sans,
            line_height: 14.0,
            tracking: 0.6,
            variations: "",
            features: "",
            ..kit.ty.small_medium
        };
        let ty_mono_num = TextStyle {
            size: 12.5,
            weight: 500.0,
            family: Family::Mono,
            line_height: 18.0,
            tracking: 0.0,
            variations: "",
            features: "'tnum' 1, 'zero' 1",
            ..kit.ty.mono
        };
        let ty_mono_path = TextStyle {
            size: 11.5,
            weight: 400.0,
            family: Family::Mono,
            line_height: 16.0,
            tracking: 0.0,
            variations: "",
            features: "",
            ..kit.ty.mono
        };

        kit.ty.ui = scale_text_style(kit.ty.ui, font_scale);
        kit.ty.ui_medium = scale_text_style(kit.ty.ui_medium, font_scale);
        kit.ty.ui_compact = scale_text_style(kit.ty.ui_compact, font_scale);
        kit.ty.small = scale_text_style(kit.ty.small, font_scale);
        kit.ty.small_medium = scale_text_style(kit.ty.small_medium, font_scale);
        kit.ty.body = scale_text_style(kit.ty.body, font_scale);
        kit.ty.body_medium = scale_text_style(kit.ty.body_medium, font_scale);
        kit.ty.text_small = scale_text_style(kit.ty.text_small, font_scale);
        kit.ty.text_small_medium = scale_text_style(kit.ty.text_small_medium, font_scale);
        kit.ty.text_xsmall = scale_text_style(kit.ty.text_xsmall, font_scale);
        kit.ty.text_xsmall_medium = scale_text_style(kit.ty.text_xsmall_medium, font_scale);
        kit.ty.mono = scale_text_style(kit.ty.mono, font_scale);

        Self {
            kind,
            dark,
            kit,
            surface_glass,
            border_rim_top,
            border_rim_bottom,
            card_shadow,
            accent_glow,
            eco_palette,
            ty_display: scale_text_style(ty_display, font_scale),
            ty_hero: scale_text_style(ty_hero, font_scale),
            ty_kpi: scale_text_style(ty_kpi, font_scale),
            ty_page_title: scale_text_style(ty_page_title, font_scale),
            ty_section: scale_text_style(ty_section, font_scale),
            ty_overline: scale_text_style(ty_overline, font_scale),
            ty_mono_num: scale_text_style(ty_mono_num, font_scale),
            ty_mono_path: scale_text_style(ty_mono_path, font_scale),
            chart_palette,
            treemap_palette,
        }
    }

    /// Returns `true` when this theme is the WCAG AAA [`ThemeKind::HighContrast`] preset.
    pub fn is_high_contrast(&self) -> bool {
        self.kind == ThemeKind::HighContrast
    }

    /// Returns `true` when backdrop blur, gradient rims, and ambient glows are allowed.
    /// Always `false` for [`ThemeKind::HighContrast`] to preserve WCAG AAA contrast.
    pub fn allows_glass(&self) -> bool {
        !self.is_high_contrast()
    }

    /// Computes WCAG 2.1 contrast ratio between two colors (`1.0..=21.0`).
    pub fn contrast_ratio(a: Color, b: Color) -> f32 {
        let (la, lb) = (a.luminance(), b.luminance());
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    /// Returns the window [`ColorScheme`] corresponding to [`Self::kind`].
    pub fn color_scheme(&self) -> ColorScheme {
        theme_color_scheme(self.kind)
    }

    /// Returns the deterministic ecosystem color for `eco`.
    pub fn ecosystem_color(&self, eco: DevEcosystem) -> Color {
        self.eco_palette.for_ecosystem(eco, self.kit.c.bg_accent)
    }

    /// Returns the deterministic ecosystem or package-manager color for `key`.
    pub fn ecosystem_color_by_key(&self, key: &str) -> Color {
        self.eco_palette.for_key(key)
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

#[cfg(test)]
mod tests {
    use broomie_core::ThemeKind;
    use rune::ColorScheme;

    use super::BroomieTheme;
    use crate::state::DevEcosystem;

    #[test]
    fn light_mode_elevation_has_elevated_white_cards_over_canvas_and_recessed_shell() {
        for (kind, system_dark) in [
            (ThemeKind::Adaptive, false),
            (ThemeKind::StudioLight, false),
            (ThemeKind::StudioLight, true),
        ] {
            let theme = BroomieTheme::resolve(kind, system_dark);
            let c = &theme.kit.c;
            assert!(
                !theme.dark,
                "{kind:?} (system_dark={system_dark}) must be light"
            );
            assert!(
                c.layer_01.luminance() > c.bg_base.luminance(),
                "{kind:?}: Light Mode card (layer_01) luminance ({:.4}) must exceed canvas (bg_base {:.4})",
                c.layer_01.luminance(),
                c.bg_base.luminance()
            );
            assert!(
                c.bg_base.luminance() > c.bg_deep.luminance(),
                "{kind:?}: Light Mode canvas (bg_base) luminance ({:.4}) must exceed recessed shell (bg_deep {:.4})",
                c.bg_base.luminance(),
                c.bg_deep.luminance()
            );
            assert_ne!(c.layer_01, c.layer_02);
            assert_ne!(c.bg_button_neutral, c.layer_01);
            assert_eq!(
                theme.card_shadow.len(),
                2,
                "Light Mode cards need soft 2-layer shadow"
            );
            assert!(theme.allows_glass());
            assert!(theme.surface_glass.a < 1.0);
        }

        // StudioLight always forces Light ColorScheme regardless of OS dark mode.
        assert_eq!(
            BroomieTheme::resolve(ThemeKind::StudioLight, true).color_scheme(),
            ColorScheme::Light
        );
        assert_eq!(
            BroomieTheme::resolve(ThemeKind::Adaptive, false).color_scheme(),
            ColorScheme::System
        );
    }

    #[test]
    fn dark_themes_have_strictly_ascending_five_level_elevation() {
        let dark_presets = [
            ThemeKind::Adaptive,
            ThemeKind::Catppuccin,
            ThemeKind::TokyoNight,
            ThemeKind::Gruvbox,
            ThemeKind::Dracula,
            ThemeKind::Nord,
            ThemeKind::HighContrast,
        ];
        for kind in dark_presets {
            let theme = BroomieTheme::resolve(kind, true);
            let c = &theme.kit.c;
            assert!(theme.dark, "{kind:?} must resolve dark");
            assert!(
                c.bg_deep.luminance() < c.bg_base.luminance(),
                "{kind:?}: bg_deep ({:.5}) must be darker than bg_base ({:.5})",
                c.bg_deep.luminance(),
                c.bg_base.luminance()
            );
            assert!(
                c.bg_base.luminance() < c.layer_01.luminance(),
                "{kind:?}: bg_base ({:.5}) must be darker than layer_01 ({:.5})",
                c.bg_base.luminance(),
                c.layer_01.luminance()
            );
            assert!(
                c.layer_01.luminance() < c.layer_02.luminance(),
                "{kind:?}: layer_01 ({:.5}) must be darker than layer_02 ({:.5})",
                c.layer_01.luminance(),
                c.layer_02.luminance()
            );
            assert_ne!(c.bg_button_neutral, c.layer_01);
        }
    }

    #[test]
    fn high_contrast_disables_glass_gradients_and_maintains_wcag_aaa() {
        let hc = BroomieTheme::resolve(ThemeKind::HighContrast, true);
        let c = &hc.kit.c;
        assert!(hc.is_high_contrast());
        assert!(!hc.allows_glass());
        assert!((hc.surface_glass.a - 1.0).abs() < f32::EPSILON);
        assert_eq!(hc.border_rim_top, hc.border_rim_bottom);
        assert!(hc.card_shadow.is_empty());
        assert!(hc.accent_glow.a <= f32::EPSILON);

        for (label, surface) in [
            ("bg_deep", c.bg_deep),
            ("bg_base", c.bg_base),
            ("layer_01", c.layer_01),
            ("layer_02", c.layer_02),
        ] {
            let text_cr = BroomieTheme::contrast_ratio(c.text_base, surface);
            assert!(
                text_cr >= 7.0,
                "HighContrast text_base on {label} contrast {text_cr:.2} < 7.0 (WCAG AAA)"
            );
            let muted_cr = BroomieTheme::contrast_ratio(c.text_muted, surface);
            assert!(
                muted_cr >= 7.0,
                "HighContrast text_muted on {label} contrast {muted_cr:.2} < 7.0 (WCAG AAA)"
            );
        }
    }

    #[test]
    fn numeric_typography_tokens_enable_tabular_numerals_and_ecosystems_are_deterministic() {
        let theme = BroomieTheme::resolve(ThemeKind::Adaptive, true);
        assert!(theme.ty_display.features.contains("'tnum' 1"));
        assert!(theme.ty_hero.features.contains("'tnum' 1"));
        assert!(theme.ty_kpi.features.contains("'tnum' 1"));
        assert!(theme.ty_mono_num.features.contains("'tnum' 1"));
        assert!(theme.ty_overline.tracking > 0.0);
        assert_eq!(theme.ty_mono_path.family, rune::Family::Mono);

        assert_eq!(
            theme.ecosystem_color(DevEcosystem::Rust),
            theme.ecosystem_color_by_key("cargo")
        );
        assert_eq!(
            theme.ecosystem_color(DevEcosystem::NodeJs),
            theme.ecosystem_color_by_key("pnpm")
        );
        assert_ne!(
            theme.ecosystem_color(DevEcosystem::Rust),
            theme.ecosystem_color(DevEcosystem::NodeJs)
        );
    }

    #[test]
    fn modal_surfaces_are_opaque_with_distinct_scrim_and_perimeter_elevation_across_all_themes() {
        let cases = [
            (ThemeKind::StudioLight, false, 0.40_f32),
            (ThemeKind::StudioLight, true, 0.40),
            (ThemeKind::Adaptive, false, 0.40),
            (ThemeKind::Adaptive, true, 0.60),
            (ThemeKind::Catppuccin, true, 0.60),
            (ThemeKind::TokyoNight, true, 0.60),
            (ThemeKind::Gruvbox, true, 0.60),
            (ThemeKind::Dracula, true, 0.60),
            (ThemeKind::Nord, true, 0.60),
            (ThemeKind::HighContrast, true, 0.70),
        ];
        for (kind, system_dark, min_scrim_alpha) in cases {
            let theme = BroomieTheme::resolve(kind, system_dark);
            let c = &theme.kit.c;
            assert!(
                (c.layer_01.a - 1.0).abs() < f32::EPSILON,
                "{kind:?} (system_dark={system_dark}): dialog surface layer_01 must be fully opaque"
            );
            assert!(
                (c.layer_02.a - 1.0).abs() < f32::EPSILON,
                "{kind:?} (system_dark={system_dark}): inset surface layer_02 must be fully opaque"
            );
            assert!(
                c.scrim.a >= min_scrim_alpha,
                "{kind:?} (system_dark={system_dark}): modal scrim alpha {:.2} < {min_scrim_alpha:.2}",
                c.scrim.a
            );
            assert!(
                theme
                    .kit
                    .elevation
                    .overlay
                    .iter()
                    .any(|s| s.blur == 0.0 && s.spread >= 1.0),
                "{kind:?} (system_dark={system_dark}): overlay elevation must include crisp perimeter ring"
            );
            assert!(
                theme.kit.metrics.dialog.is_some(),
                "{kind:?}: dialog metrics must be configured"
            );
        }
    }
}
