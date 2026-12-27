//! Cross-platform menu bar system monitor configuration, formatting, calendar, and threshold
//! alert evaluation inspired by `exelban/stats`.
//!
//! All logic here is pure and unconditional across Linux, macOS, and Windows (including
//! `--no-default-features` headless builds) with zero extra crate dependencies.

use std::time::Duration;

use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, Timelike, Utc};
use serde::{Deserialize, Serialize};

/// Supported update intervals (seconds) exposed in Settings and quick menus.
pub const MENUBAR_UPDATE_INTERVAL_OPTIONS_SECS: &[u64] = &[1, 2, 3, 5, 10];
/// Minimum permitted menu bar refresh interval in seconds.
pub const MIN_MENUBAR_UPDATE_INTERVAL_SECS: u64 = 1;
/// Maximum permitted menu bar refresh interval in seconds.
pub const MAX_MENUBAR_UPDATE_INTERVAL_SECS: u64 = 60;
/// Maximum horizontal spacing between combined menu bar modules (pixels/points).
pub const MAX_MENUBAR_MODULE_SPACING: u8 = 8;
/// Maximum number of pinned world clocks.
pub const MAX_WORLD_CLOCKS: usize = 8;

/// Individual hardware/system module modeled after `exelban/stats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuBarModule {
    Cpu,
    Gpu,
    Ram,
    Disk,
    Network,
    Battery,
    Sensors,
    Bluetooth,
    Clock,
}

impl MenuBarModule {
    /// Canonical display order containing all 9 local modules.
    pub const ALL: &'static [Self] = &[
        Self::Cpu,
        Self::Gpu,
        Self::Ram,
        Self::Disk,
        Self::Network,
        Self::Battery,
        Self::Sensors,
        Self::Bluetooth,
        Self::Clock,
    ];

    /// Default modules enabled out of the box (matches `exelban/stats` defaults).
    #[must_use]
    pub fn default_enabled() -> Vec<Self> {
        vec![
            Self::Cpu,
            Self::Ram,
            Self::Disk,
            Self::Network,
            Self::Battery,
        ]
    }

    /// Stable machine identifier used in tray menu item IDs and logs.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Gpu => "gpu",
            Self::Ram => "ram",
            Self::Disk => "disk",
            Self::Network => "network",
            Self::Battery => "battery",
            Self::Sensors => "sensors",
            Self::Bluetooth => "bluetooth",
            Self::Clock => "clock",
        }
    }

    /// Short uppercase token suitable for compact menu bar badges.
    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Gpu => "GPU",
            Self::Ram => "RAM",
            Self::Disk => "SSD",
            Self::Network => "NET",
            Self::Battery => "BAT",
            Self::Sensors => "TMP",
            Self::Bluetooth => "BLE",
            Self::Clock => "CLK",
        }
    }

    /// Localization key for the module display name.
    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Cpu => "menubar.mod.cpu",
            Self::Gpu => "menubar.mod.gpu",
            Self::Ram => "menubar.mod.ram",
            Self::Disk => "menubar.mod.disk",
            Self::Network => "menubar.mod.network",
            Self::Battery => "menubar.mod.battery",
            Self::Sensors => "menubar.mod.sensors",
            Self::Bluetooth => "menubar.mod.bluetooth",
            Self::Clock => "menubar.mod.clock",
        }
    }

    /// Parses a stable machine identifier back into a [`MenuBarModule`].
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "cpu" => Some(Self::Cpu),
            "gpu" => Some(Self::Gpu),
            "ram" => Some(Self::Ram),
            "disk" => Some(Self::Disk),
            "network" | "net" => Some(Self::Network),
            "battery" | "bat" => Some(Self::Battery),
            "sensors" | "temp" => Some(Self::Sensors),
            "bluetooth" | "ble" => Some(Self::Bluetooth),
            "clock" | "clk" => Some(Self::Clock),
            _ => None,
        }
    }
}

/// Visual representation rendered inside the OS menu bar / system tray icon.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuBarWidgetStyle {
    /// Vertical utilization bars (CPU/GPU/RAM/Disk/Battery) + dual Net bar.
    #[default]
    Bars,
    /// Circular ring/donut gauges for each enabled utilization module.
    Rings,
    /// Live mini sparkline chart (CPU/RAM/Net trends).
    Sparkline,
    /// Compact tachometer/dial gauge showing primary system load.
    Dial,
    /// Minimal indicator dot/icon paired with live text readout (`set_title`).
    CompactText,
    /// Static Broomie brand icon only (lightest idle footprint).
    IconOnly,
}

impl MenuBarWidgetStyle {
    /// All styles in UI picker order.
    pub const ALL: &'static [Self] = &[
        Self::Bars,
        Self::Rings,
        Self::Sparkline,
        Self::Dial,
        Self::CompactText,
        Self::IconOnly,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Bars => "bars",
            Self::Rings => "rings",
            Self::Sparkline => "sparkline",
            Self::Dial => "dial",
            Self::CompactText => "compact_text",
            Self::IconOnly => "icon_only",
        }
    }

    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Bars => "menubar.style.bars",
            Self::Rings => "menubar.style.rings",
            Self::Sparkline => "menubar.style.sparkline",
            Self::Dial => "menubar.style.dial",
            Self::CompactText => "menubar.style.compact_text",
            Self::IconOnly => "menubar.style.icon_only",
        }
    }

    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "bars" => Some(Self::Bars),
            "rings" => Some(Self::Rings),
            "sparkline" => Some(Self::Sparkline),
            "dial" => Some(Self::Dial),
            "compact_text" => Some(Self::CompactText),
            "icon_only" => Some(Self::IconOnly),
            _ => None,
        }
    }
}

/// Temperature display unit for menu bar and popover sensors.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemperatureUnit {
    #[default]
    Celsius,
    Fahrenheit,
}

impl TemperatureUnit {
    /// Converts a Celsius reading to the selected unit.
    #[must_use]
    pub fn convert_from_celsius(self, celsius: f32) -> f32 {
        match self {
            Self::Celsius => celsius,
            Self::Fahrenheit => celsius * 9.0 / 5.0 + 32.0,
        }
    }

    /// Short unit suffix (`"°C"` or `"°F"`).
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Celsius => "°C",
            Self::Fahrenheit => "°F",
        }
    }

    /// Formats a temperature value rounded to integer degrees.
    #[must_use]
    pub fn format_celsius(self, celsius: f32) -> String {
        if !celsius.is_finite() {
            return "—".to_string();
        }
        format!("{:.0}{}", self.convert_from_celsius(celsius), self.symbol())
    }
}

/// Network throughput display unit (`B/s` vs `bit/s`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSpeedUnit {
    #[default]
    BytesPerSec,
    BitsPerSec,
}

impl NetworkSpeedUnit {
    /// Formats a byte-per-second rate in the selected unit (`KB/s`/`MB/s` or `Kbps`/`Mbps`).
    #[must_use]
    pub fn format_rate(self, bytes_per_sec: f64) -> String {
        let safe = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
            bytes_per_sec
        } else {
            0.0
        };
        match self {
            Self::BytesPerSec => {
                if safe >= 1_000_000_000.0 {
                    format!("{:.1} GB/s", safe / 1_000_000_000.0)
                } else if safe >= 1_000_000.0 {
                    format!("{:.1} MB/s", safe / 1_000_000.0)
                } else if safe >= 1_000.0 {
                    format!("{:.0} KB/s", safe / 1_000.0)
                } else {
                    format!("{safe:.0} B/s")
                }
            }
            Self::BitsPerSec => {
                let bits = safe * 8.0;
                if bits >= 1_000_000_000.0 {
                    format!("{:.1} Gbps", bits / 1_000_000_000.0)
                } else if bits >= 1_000_000.0 {
                    format!("{:.1} Mbps", bits / 1_000_000.0)
                } else if bits >= 1_000.0 {
                    format!("{:.0} Kbps", bits / 1_000.0)
                } else {
                    format!("{bits:.0} bps")
                }
            }
        }
    }

    /// Ultra-compact rate label for menu bar title strips (e.g. `1.2M`, `340K`, `8M`).
    #[must_use]
    pub fn format_compact(self, bytes_per_sec: f64) -> String {
        let safe = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
            bytes_per_sec
        } else {
            0.0
        };
        let value = match self {
            Self::BytesPerSec => safe,
            Self::BitsPerSec => safe * 8.0,
        };
        if value >= 1_000_000_000.0 {
            format!("{:.1}G", value / 1_000_000_000.0)
        } else if value >= 1_000_000.0 {
            format!("{:.1}M", value / 1_000_000.0)
        } else if value >= 1_000.0 {
            format!("{:.0}K", value / 1_000.0)
        } else {
            format!("{value:.0}")
        }
    }
}

/// Pinned world clock entry using a fixed UTC offset in minutes (`-720..=840`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorldClockEntry {
    pub label: String,
    pub utc_offset_minutes: i32,
}

impl WorldClockEntry {
    /// Starter world clock entries when Clock module is first used.
    #[must_use]
    pub fn default_clocks() -> Vec<Self> {
        vec![
            Self {
                label: "UTC".to_string(),
                utc_offset_minutes: 0,
            },
            Self {
                label: "New York".to_string(),
                utc_offset_minutes: -300,
            },
            Self {
                label: "London".to_string(),
                utc_offset_minutes: 0,
            },
            Self {
                label: "Tokyo".to_string(),
                utc_offset_minutes: 540,
            },
        ]
    }

    /// Common timezone presets shown in Settings quick-add buttons.
    #[must_use]
    pub fn presets() -> Vec<Self> {
        vec![
            Self {
                label: "UTC".to_string(),
                utc_offset_minutes: 0,
            },
            Self {
                label: "San Francisco".to_string(),
                utc_offset_minutes: -480,
            },
            Self {
                label: "New York".to_string(),
                utc_offset_minutes: -300,
            },
            Self {
                label: "London".to_string(),
                utc_offset_minutes: 0,
            },
            Self {
                label: "Berlin".to_string(),
                utc_offset_minutes: 60,
            },
            Self {
                label: "Hanoi".to_string(),
                utc_offset_minutes: 420,
            },
            Self {
                label: "Singapore".to_string(),
                utc_offset_minutes: 480,
            },
            Self {
                label: "Tokyo".to_string(),
                utc_offset_minutes: 540,
            },
            Self {
                label: "Sydney".to_string(),
                utc_offset_minutes: 600,
            },
        ]
    }

    /// Clamps the UTC offset to valid civil timezone bounds (`UTC-12:00` .. `UTC+14:00`).
    #[must_use]
    pub fn clamped_offset_minutes(&self) -> i32 {
        self.utc_offset_minutes.clamp(-12 * 60, 14 * 60)
    }

    /// Formats the UTC offset label (e.g. `UTC+07:00`, `UTC-05:00`, `UTC`).
    #[must_use]
    pub fn formatted_offset(&self) -> String {
        let mins = self.clamped_offset_minutes();
        if mins == 0 {
            return "UTC".to_string();
        }
        let sign = if mins >= 0 { '+' } else { '-' };
        let abs = mins.unsigned_abs();
        format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60)
    }

    /// Computes `(HH:MM, offset_str, day_delta_vs_local)` for this clock entry.
    #[must_use]
    pub fn format_at(
        &self,
        now_utc: DateTime<Utc>,
        local_date: NaiveDate,
    ) -> (String, String, i32) {
        let offset_secs = self.clamped_offset_minutes() * 60;
        let offset =
            FixedOffset::east_opt(offset_secs).unwrap_or_else(|| chrono::Offset::fix(&Utc));
        let zoned = now_utc.with_timezone(&offset);
        let hhmm = format!("{:02}:{:02}", zoned.hour(), zoned.minute());
        let day_delta = (zoned.date_naive() - local_date).num_days() as i32;
        (hhmm, self.formatted_offset(), day_delta)
    }
}

/// Optional threshold alert rules modeled after `exelban/stats` per-module notifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MenuBarAlertThresholds {
    /// Master switch for menu bar metric threshold alerts.
    pub enabled: bool,
    /// Notify when total CPU utilization meets or exceeds this percentage.
    pub cpu_percent: Option<u8>,
    /// Notify when memory utilization meets or exceeds this percentage.
    pub ram_percent: Option<u8>,
    /// Notify when any disk free space falls to or below this percentage.
    pub disk_free_percent: Option<u8>,
    /// Notify when CPU/GPU/NVMe temperature meets or exceeds this °C value.
    pub temp_celsius: Option<u8>,
    /// Notify when discharging battery charge falls to or below this percentage.
    pub battery_low_percent: Option<u8>,
    /// Notify when any connected Bluetooth peripheral battery falls to or below this percentage.
    pub bluetooth_low_percent: Option<u8>,
}

impl Default for MenuBarAlertThresholds {
    fn default() -> Self {
        Self {
            enabled: true,
            cpu_percent: Some(90),
            ram_percent: Some(90),
            disk_free_percent: Some(10),
            temp_celsius: Some(90),
            battery_low_percent: Some(20),
            bluetooth_low_percent: Some(15),
        }
    }
}

/// Classification of a triggered menu bar threshold alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MenuBarAlertKind {
    HighCpu,
    HighRam,
    LowDiskFree,
    HighTemperature,
    LowBattery,
    LowBluetoothBattery,
}

/// Evaluated alert ready to pass through `TrayNotificationTracker` cooldown/dedup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuBarThresholdAlert {
    pub kind: MenuBarAlertKind,
    pub dedup_key: String,
    pub label: String,
    pub current_value: String,
    pub threshold_value: String,
    pub is_critical: bool,
}

/// Snapshot of scalar telemetry inputs used by [`evaluate_menubar_alerts`].
#[derive(Debug, Clone, Default)]
pub struct MenuBarAlertSample<'a> {
    pub cpu_percent: Option<f32>,
    pub ram_percent: Option<f32>,
    pub min_disk_free_percent: Option<(String, f32)>,
    pub max_temp_celsius: Option<(String, f32)>,
    pub battery: Option<(f32, bool)>,
    pub bluetooth_batteries: &'a [(String, u8, bool)],
}

/// Evaluates configured thresholds against the latest telemetry sample.
#[must_use]
pub fn evaluate_menubar_alerts(
    thresholds: &MenuBarAlertThresholds,
    temp_unit: TemperatureUnit,
    sample: &MenuBarAlertSample<'_>,
) -> Vec<MenuBarThresholdAlert> {
    if !thresholds.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();

    if let (Some(limit), Some(cpu)) = (thresholds.cpu_percent, sample.cpu_percent)
        && cpu.is_finite()
        && cpu >= f32::from(limit)
    {
        out.push(MenuBarThresholdAlert {
            kind: MenuBarAlertKind::HighCpu,
            dedup_key: "menubar.cpu.high".to_string(),
            label: "CPU".to_string(),
            current_value: format!("{cpu:.0}%"),
            threshold_value: format!("{limit}%"),
            is_critical: cpu >= 96.0,
        });
    }

    if let (Some(limit), Some(ram)) = (thresholds.ram_percent, sample.ram_percent)
        && ram.is_finite()
        && ram >= f32::from(limit)
    {
        out.push(MenuBarThresholdAlert {
            kind: MenuBarAlertKind::HighRam,
            dedup_key: "menubar.ram.high".to_string(),
            label: "RAM".to_string(),
            current_value: format!("{ram:.0}%"),
            threshold_value: format!("{limit}%"),
            is_critical: ram >= 95.0,
        });
    }

    if let (Some(limit), Some((mount, free_pct))) = (
        thresholds.disk_free_percent,
        sample.min_disk_free_percent.as_ref(),
    ) && free_pct.is_finite()
        && *free_pct <= f32::from(limit)
    {
        out.push(MenuBarThresholdAlert {
            kind: MenuBarAlertKind::LowDiskFree,
            dedup_key: format!("menubar.disk.low:{mount}"),
            label: mount.clone(),
            current_value: format!("{free_pct:.0}%"),
            threshold_value: format!("{limit}%"),
            is_critical: *free_pct <= 5.0,
        });
    }

    if let (Some(limit_c), Some((sensor, temp_c))) =
        (thresholds.temp_celsius, sample.max_temp_celsius.as_ref())
        && temp_c.is_finite()
        && *temp_c >= f32::from(limit_c)
    {
        out.push(MenuBarThresholdAlert {
            kind: MenuBarAlertKind::HighTemperature,
            dedup_key: format!("menubar.temp.high:{sensor}"),
            label: sensor.clone(),
            current_value: temp_unit.format_celsius(*temp_c),
            threshold_value: temp_unit.format_celsius(f32::from(limit_c)),
            is_critical: *temp_c >= 98.0,
        });
    }

    if let (Some(limit), Some((pct, charging))) = (thresholds.battery_low_percent, sample.battery)
        && !charging
        && pct.is_finite()
        && pct <= f32::from(limit)
    {
        out.push(MenuBarThresholdAlert {
            kind: MenuBarAlertKind::LowBattery,
            dedup_key: "menubar.battery.low".to_string(),
            label: "Battery".to_string(),
            current_value: format!("{pct:.0}%"),
            threshold_value: format!("{limit}%"),
            is_critical: pct <= 10.0,
        });
    }

    if let Some(limit) = thresholds.bluetooth_low_percent {
        for (name, pct, charging) in sample.bluetooth_batteries {
            if !*charging && *pct <= limit {
                out.push(MenuBarThresholdAlert {
                    kind: MenuBarAlertKind::LowBluetoothBattery,
                    dedup_key: format!("menubar.ble.low:{name}"),
                    label: name.clone(),
                    current_value: format!("{pct}%"),
                    threshold_value: format!("{limit}%"),
                    is_critical: *pct <= 5,
                });
            }
        }
    }

    out
}

fn default_show_in_menu_bar() -> bool {
    cfg!(target_os = "macos")
}

fn default_show_public_ip() -> bool {
    true
}

fn default_show_latency_probe() -> bool {
    true
}

fn default_top_process_count() -> u8 {
    5
}

/// Returns `true` when the OS menu bar / system tray icon should exist.
///
/// Keeping menu bar visibility decoupled from `minimize_to_tray` lets macOS display the live
/// `exelban/stats`-style monitor strip immediately on launch while closing the window still
/// honors `minimize_to_tray`.
#[must_use]
pub const fn should_show_tray_icon(
    minimize_to_tray: bool,
    menubar_stats: &MenuBarStatsConfig,
) -> bool {
    minimize_to_tray || menubar_stats.show_in_menu_bar
}

/// Complete persisted menu bar monitor configuration stored inside `BroomieConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MenuBarStatsConfig {
    /// Display Broomie's live menu bar / system tray monitor icon even when `minimize_to_tray`
    /// is disabled (defaults to `true` on macOS, `false` elsewhere).
    #[serde(default = "default_show_in_menu_bar")]
    pub show_in_menu_bar: bool,
    /// Ordered list of active modules displayed in the menu bar / tray strip and Overview.
    pub enabled_modules: Vec<MenuBarModule>,
    /// Visual style rendered in the menu bar / system tray icon.
    pub widget_style: MenuBarWidgetStyle,
    /// Show live compact readout text beside the tray icon (`Tray::set_title` on macOS/Linux).
    pub show_title_text: bool,
    /// Draw thin vertical divider lines between combined menu bar modules.
    pub show_separators: bool,
    /// Spacing (px) inserted between combined menu bar modules (`0..=8`).
    pub module_spacing: u8,
    /// Temperature display unit (`Celsius` or `Fahrenheit`).
    pub temperature_unit: TemperatureUnit,
    /// Network throughput display unit (`BytesPerSec` or `BitsPerSec`).
    pub network_speed_unit: NetworkSpeedUnit,
    /// Background polling cadence in seconds (`1..=60`, default `2`).
    pub update_interval_secs: u64,
    /// Temporarily pauses live menu bar polling without removing the icon.
    pub paused: bool,
    /// Display ISO week numbers in the Clock popover calendar.
    pub show_week_numbers: bool,
    /// Pinned world clock timezones rendered in the Clock tab.
    pub world_clocks: Vec<WorldClockEntry>,
    /// Threshold alert settings wired to `TrayNotificationTracker`.
    pub alerts: MenuBarAlertThresholds,
    /// Fetch and display external public IP address in the Network monitor tab.
    #[serde(default = "default_show_public_ip")]
    pub show_public_ip: bool,
    /// Run lightweight TCP connect latency probes in the Network monitor tab.
    #[serde(default = "default_show_latency_probe")]
    pub show_latency_probe: bool,
    /// Number of top processes displayed in monitor tables (`5` or `10`).
    #[serde(default = "default_top_process_count")]
    pub top_process_count: u8,
    /// Automatic reset schedule for the persistent network usage ledger.
    #[serde(default)]
    pub net_reset_schedule: broomie_monitor::NetworkUsageResetSchedule,
}

impl Default for MenuBarStatsConfig {
    fn default() -> Self {
        Self {
            show_in_menu_bar: default_show_in_menu_bar(),
            enabled_modules: MenuBarModule::default_enabled(),
            widget_style: MenuBarWidgetStyle::default(),
            show_title_text: true,
            show_separators: true,
            module_spacing: 3,
            temperature_unit: TemperatureUnit::default(),
            network_speed_unit: NetworkSpeedUnit::default(),
            update_interval_secs: 2,
            paused: false,
            show_week_numbers: false,
            world_clocks: WorldClockEntry::default_clocks(),
            alerts: MenuBarAlertThresholds::default(),
            show_public_ip: default_show_public_ip(),
            show_latency_probe: default_show_latency_probe(),
            top_process_count: default_top_process_count(),
            net_reset_schedule: broomie_monitor::NetworkUsageResetSchedule::Never,
        }
    }
}

impl MenuBarStatsConfig {
    /// Returns `true` if `module` is currently enabled.
    #[must_use]
    pub fn is_module_enabled(&self, module: MenuBarModule) -> bool {
        self.enabled_modules.contains(&module)
    }

    /// Toggles `module` on or off while preserving module ordering.
    pub fn toggle_module(&mut self, module: MenuBarModule) {
        if let Some(pos) = self.enabled_modules.iter().position(|m| *m == module) {
            self.enabled_modules.remove(pos);
        } else {
            self.enabled_modules.push(module);
        }
    }

    /// Moves an enabled module up (`delta = -1`) or down (`delta = +1`) in display order.
    pub fn move_module(&mut self, module: MenuBarModule, delta: isize) -> bool {
        let Some(idx) = self.enabled_modules.iter().position(|m| *m == module) else {
            return false;
        };
        let next = idx as isize + delta;
        if next < 0 || next as usize >= self.enabled_modules.len() {
            return false;
        }
        self.enabled_modules.swap(idx, next as usize);
        true
    }

    /// Adds a world clock entry (deduplicated by label + offset, capped at [`MAX_WORLD_CLOCKS`]).
    pub fn add_world_clock(&mut self, entry: WorldClockEntry) -> bool {
        let label = entry.label.trim().to_string();
        if label.is_empty() || self.world_clocks.len() >= MAX_WORLD_CLOCKS {
            return false;
        }
        let offset = entry.clamped_offset_minutes();
        if self
            .world_clocks
            .iter()
            .any(|c| c.label.eq_ignore_ascii_case(&label) && c.utc_offset_minutes == offset)
        {
            return false;
        }
        self.world_clocks.push(WorldClockEntry {
            label,
            utc_offset_minutes: offset,
        });
        true
    }

    /// Removes a world clock entry by index.
    pub fn remove_world_clock(&mut self, index: usize) -> bool {
        if index < self.world_clocks.len() {
            self.world_clocks.remove(index);
            true
        } else {
            false
        }
    }

    /// Returns the sanitized polling interval clamped to `[1s, 60s]`.
    #[must_use]
    pub fn update_interval(&self) -> Duration {
        Duration::from_secs(self.update_interval_secs.clamp(
            MIN_MENUBAR_UPDATE_INTERVAL_SECS,
            MAX_MENUBAR_UPDATE_INTERVAL_SECS,
        ))
    }

    /// Normalizes loaded config (deduplicates modules, clamps numeric bounds).
    pub fn normalize(&mut self) {
        let mut dedup = Vec::with_capacity(self.enabled_modules.len());
        for m in self.enabled_modules.drain(..) {
            if !dedup.contains(&m) {
                dedup.push(m);
            }
        }
        self.enabled_modules = dedup;
        self.module_spacing = self.module_spacing.min(MAX_MENUBAR_MODULE_SPACING);
        self.update_interval_secs = self.update_interval_secs.clamp(
            MIN_MENUBAR_UPDATE_INTERVAL_SECS,
            MAX_MENUBAR_UPDATE_INTERVAL_SECS,
        );
        self.world_clocks.truncate(MAX_WORLD_CLOCKS);
        for c in &mut self.world_clocks {
            c.utc_offset_minutes = c.clamped_offset_minutes();
        }
        self.top_process_count = if self.top_process_count >= 8 { 10 } else { 5 };
    }
}

/// Single day cell inside a [`CalendarMonth`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalendarDay {
    pub day: u32,
    pub in_month: bool,
    pub is_today: bool,
}

/// Single Monday-through-Sunday row inside a [`CalendarMonth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarWeek {
    pub iso_week: u32,
    pub days: [CalendarDay; 7],
}

/// Compact calendar month grid modeled after `exelban/stats`'s Clock popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarMonth {
    pub year: i32,
    pub month: u32,
    pub weeks: Vec<CalendarWeek>,
}

/// Shifts `(year, month)` by `month_delta` months, clamping year to safe Gregorian bounds.
#[must_use]
pub fn shift_year_month(year: i32, month: u32, month_delta: i32) -> (i32, u32) {
    let base = i64::from(year) * 12 + i64::from(month.clamp(1, 12) - 1);
    let shifted = (base + i64::from(month_delta)).clamp(1970 * 12, 2200 * 12 + 11);
    ((shifted / 12) as i32, (shifted % 12) as u32 + 1)
}

/// Builds a Monday-first calendar grid for `(year, month)`.
#[must_use]
pub fn build_calendar_month(year: i32, month: u32, today: NaiveDate) -> CalendarMonth {
    let safe_month = month.clamp(1, 12);
    let first = NaiveDate::from_ymd_opt(year, safe_month, 1).unwrap_or(today);
    let offset_from_mon = i64::from(first.weekday().num_days_from_monday());
    let grid_start = first - chrono::Duration::days(offset_from_mon);

    let mut weeks = Vec::with_capacity(6);
    for week_idx in 0..6 {
        let week_start = grid_start + chrono::Duration::days(week_idx * 7);
        // Stop after row 4/5 once the entire row is past the target month.
        if week_idx >= 4
            && (week_start.year() > first.year()
                || (week_start.year() == first.year() && week_start.month() > first.month()))
        {
            break;
        }
        let mut days = [CalendarDay {
            day: 1,
            in_month: false,
            is_today: false,
        }; 7];
        for (dow, slot) in days.iter_mut().enumerate() {
            let d = week_start + chrono::Duration::days(dow as i64);
            *slot = CalendarDay {
                day: d.day(),
                in_month: d.month() == first.month() && d.year() == first.year(),
                is_today: d == today,
            };
        }
        let thursday = week_start + chrono::Duration::days(3);
        weeks.push(CalendarWeek {
            iso_week: thursday.iso_week().week(),
            days,
        });
    }

    CalendarMonth {
        year: first.year(),
        month: first.month(),
        weeks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn menubar_config_defaults_and_serde_roundtrip() {
        let cfg = MenuBarStatsConfig::default();
        assert!(cfg.is_module_enabled(MenuBarModule::Cpu));
        assert!(cfg.is_module_enabled(MenuBarModule::Ram));
        assert!(!cfg.is_module_enabled(MenuBarModule::Gpu));
        assert_eq!(cfg.update_interval(), Duration::from_secs(2));

        let toml_str = toml::to_string(&cfg).expect("serialize");
        let parsed: MenuBarStatsConfig = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(parsed, cfg);

        // Partial legacy TOML deserializes cleanly via #[serde(default)].
        let partial: MenuBarStatsConfig =
            toml::from_str("widget_style = \"rings\"\nupdate_interval_secs = 999\n")
                .expect("partial");
        assert_eq!(partial.widget_style, MenuBarWidgetStyle::Rings);
        assert_eq!(partial.update_interval(), Duration::from_secs(60));
    }

    #[test]
    fn module_toggle_and_reorder_preserve_order() {
        let mut cfg = MenuBarStatsConfig::default();
        cfg.toggle_module(MenuBarModule::Gpu);
        assert!(cfg.is_module_enabled(MenuBarModule::Gpu));
        assert!(cfg.move_module(MenuBarModule::Gpu, -1));
        assert_eq!(
            cfg.enabled_modules.iter().rev().nth(1).copied(),
            Some(MenuBarModule::Gpu)
        );
        assert!(!cfg.move_module(MenuBarModule::Cpu, -1));
        cfg.toggle_module(MenuBarModule::Gpu);
        assert!(!cfg.is_module_enabled(MenuBarModule::Gpu));
    }

    #[test]
    fn unit_conversions_and_world_clock_rollover() {
        assert_eq!(TemperatureUnit::Celsius.format_celsius(65.2), "65°C");
        assert_eq!(TemperatureUnit::Fahrenheit.format_celsius(0.0), "32°F");
        assert_eq!(TemperatureUnit::Fahrenheit.format_celsius(100.0), "212°F");
        assert_eq!(TemperatureUnit::Celsius.format_celsius(f32::NAN), "—");

        assert_eq!(
            NetworkSpeedUnit::BytesPerSec.format_rate(1_500_000.0),
            "1.5 MB/s"
        );
        assert_eq!(
            NetworkSpeedUnit::BitsPerSec.format_rate(1_250_000.0),
            "10.0 Mbps"
        );
        assert_eq!(
            NetworkSpeedUnit::BytesPerSec.format_compact(2_400_000.0),
            "2.4M"
        );
        assert_eq!(
            NetworkSpeedUnit::BitsPerSec.format_compact(125_000.0),
            "1.0M"
        );

        let now = Utc
            .with_ymd_and_hms(2026, 12, 24, 22, 30, 0)
            .single()
            .expect("valid timestamp");
        let local = NaiveDate::from_ymd_opt(2026, 12, 24).expect("valid date");
        let tokyo = WorldClockEntry {
            label: "Tokyo".to_string(),
            utc_offset_minutes: 540,
        };
        let (hhmm, offset, delta) = tokyo.format_at(now, local);
        assert_eq!(hhmm, "07:30");
        assert_eq!(offset, "UTC+09:00");
        assert_eq!(delta, 1);
    }

    #[test]
    fn calendar_grid_handles_leap_year_and_month_shift() {
        assert_eq!(shift_year_month(2024, 1, -1), (2023, 12));
        assert_eq!(shift_year_month(2024, 12, 1), (2025, 1));
        let today = NaiveDate::from_ymd_opt(2024, 2, 29).expect("valid leap date");
        let cal = build_calendar_month(2024, 2, today);
        assert_eq!(cal.year, 2024);
        assert_eq!(cal.month, 2);
        let has_29 = cal
            .weeks
            .iter()
            .flat_map(|w| w.days.iter())
            .any(|d| d.in_month && d.day == 29 && d.is_today);
        assert!(has_29);
    }

    #[test]
    fn threshold_alerts_evaluate_all_modules() {
        let th = MenuBarAlertThresholds::default();
        let ble = [
            ("AirPods".to_string(), 10u8, false),
            ("Mouse".to_string(), 10u8, true),
        ];
        let sample = MenuBarAlertSample {
            cpu_percent: Some(95.0),
            ram_percent: Some(91.0),
            min_disk_free_percent: Some(("/".to_string(), 8.0)),
            max_temp_celsius: Some(("CPU".to_string(), 92.0)),
            battery: Some((15.0, false)),
            bluetooth_batteries: &ble,
        };
        let alerts = evaluate_menubar_alerts(&th, TemperatureUnit::Celsius, &sample);
        assert_eq!(alerts.len(), 6);
        assert!(alerts.iter().any(|a| a.kind == MenuBarAlertKind::HighCpu));
        assert!(
            alerts
                .iter()
                .any(|a| a.kind == MenuBarAlertKind::LowBattery)
        );
        assert!(
            alerts
                .iter()
                .any(|a| a.kind == MenuBarAlertKind::LowBluetoothBattery && a.label == "AirPods")
        );
        // Charging mouse must not trigger low battery alert.
        assert!(
            !alerts
                .iter()
                .any(|a| a.kind == MenuBarAlertKind::LowBluetoothBattery && a.label == "Mouse")
        );
    }

    #[test]
    fn tray_icon_visibility_decouples_menubar_from_minimize_to_tray() {
        let mut cfg = MenuBarStatsConfig {
            show_in_menu_bar: true,
            ..MenuBarStatsConfig::default()
        };
        assert!(should_show_tray_icon(false, &cfg));
        assert!(should_show_tray_icon(true, &cfg));

        cfg.show_in_menu_bar = false;
        assert!(!should_show_tray_icon(false, &cfg));
        assert!(should_show_tray_icon(true, &cfg));

        assert_eq!(
            MenuBarStatsConfig::default().show_in_menu_bar,
            cfg!(target_os = "macos")
        );
    }

    #[test]
    fn network_monitor_defaults_and_top_process_count_normalize() {
        let cfg = MenuBarStatsConfig::default();
        assert!(cfg.show_public_ip);
        assert!(cfg.show_latency_probe);
        assert_eq!(cfg.top_process_count, 5);
        assert_eq!(
            cfg.net_reset_schedule,
            broomie_monitor::NetworkUsageResetSchedule::Never
        );

        for (raw, expected) in [(3, 5), (7, 5), (8, 10), (20, 10)] {
            let mut c = MenuBarStatsConfig {
                top_process_count: raw,
                ..MenuBarStatsConfig::default()
            };
            c.normalize();
            assert_eq!(
                c.top_process_count, expected,
                "normalize({raw}) should clamp to {expected}"
            );
        }

        // Partial legacy TOML without new fields inherits defaults cleanly.
        let legacy: MenuBarStatsConfig = toml::from_str("paused = false\n").expect("legacy");
        assert!(legacy.show_public_ip);
        assert!(legacy.show_latency_probe);
        assert_eq!(legacy.top_process_count, 5);
        assert_eq!(
            legacy.net_reset_schedule,
            broomie_monitor::NetworkUsageResetSchedule::Never
        );
    }
}
