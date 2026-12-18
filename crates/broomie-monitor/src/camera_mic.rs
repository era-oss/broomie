//! User-space Camera & Microphone active-process detection (`OverSight`-style).
//!
//! 100% unprivileged, zero kernel drivers:
//! - Linux: PipeWire (`pw-dump`) and PulseAudio (`pactl list source-outputs`)
//! - Windows: `CapabilityAccessManager\ConsentStore\{webcam,microphone}` active-session entries
//! - macOS: CoreAudio / AV capture state inspection (`ioreg` / `log`/process audio-video state)
//!
//! All OS probes sit behind the mockable [`MediaAccessProbe`] trait and every format parser
//! is an unconditional cross-platform pure function tested on every OS.

use std::collections::HashSet;
use std::path::PathBuf;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const MEDIA_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const MEDIA_PROBE_MAX_BYTES: u64 = 1024 * 1024;

/// Media capture hardware category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaDeviceKind {
    /// Webcam / video capture device.
    Camera,
    /// Microphone / audio input capture device.
    Microphone,
}

/// Active process accessing a camera or microphone detected purely from user-space state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDeviceAccess {
    /// Whether the process is accessing a camera or microphone.
    pub kind: MediaDeviceKind,
    /// Process ID when reported by the OS media subsystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Human-readable application or process name.
    pub process_name: String,
    /// Optional resolved executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<PathBuf>,
    /// Friendly device or stream label (e.g. `"Built-in Microphone"`, `"FaceTime HD Camera"`).
    pub device_label: String,
    /// User-space probe backend that reported this access (`"pipewire"`, `"pulseaudio"`,
    /// `"windows_capability_access"`, `"macos_coreaudio_av"`).
    pub backend: String,
}

/// Snapshot of currently active camera and microphone sessions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraMicSnapshot {
    /// Deduplicated active media capture sessions sorted deterministically.
    pub active_accesses: Vec<MediaDeviceAccess>,
    /// `true` if at least one process is actively capturing video/camera input.
    pub camera_active: bool,
    /// `true` if at least one process is actively capturing microphone/audio input.
    pub mic_active: bool,
    /// Active probe backend label.
    pub probe_backend: String,
    /// Diagnostic notes (e.g. when a media server is not running in headless environments).
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Mockable user-space probe trait so headless CI never touches live audio/video devices.
pub trait MediaAccessProbe: Send + Sync {
    /// Human-readable probe backend identifier.
    fn backend_name(&self) -> &'static str;
    /// Samples currently active camera/microphone accesses and optional diagnostic notes.
    fn probe_accesses(&self) -> (Vec<MediaDeviceAccess>, Vec<String>);
}

/// Default live user-space probe for the current OS.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemMediaAccessProbe;

impl MediaAccessProbe for SystemMediaAccessProbe {
    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "linux_pipewire_pulse"
        }
        #[cfg(target_os = "macos")]
        {
            "macos_coreaudio_av"
        }
        #[cfg(target_os = "windows")]
        {
            "windows_capability_access"
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            "unsupported"
        }
    }

    fn probe_accesses(&self) -> (Vec<MediaDeviceAccess>, Vec<String>) {
        #[cfg(target_os = "linux")]
        {
            probe_linux_media_accesses()
        }
        #[cfg(target_os = "macos")]
        {
            probe_macos_media_accesses()
        }
        #[cfg(target_os = "windows")]
        {
            probe_windows_media_accesses()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            (
                Vec::new(),
                vec!["camera/mic probe is unavailable on this platform".to_string()],
            )
        }
    }
}

/// Builds a normalized [`CameraMicSnapshot`] from any [`MediaAccessProbe`].
#[must_use]
pub fn sample_camera_mic_with_probe(probe: &dyn MediaAccessProbe) -> CameraMicSnapshot {
    let (raw_accesses, notes) = probe.probe_accesses();
    let mut seen: HashSet<(MediaDeviceKind, Option<u32>, String, String)> = HashSet::new();
    let mut active_accesses: Vec<MediaDeviceAccess> = Vec::new();
    for item in raw_accesses {
        let name = item.process_name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let dev = if item.device_label.trim().is_empty() {
            match item.kind {
                MediaDeviceKind::Camera => "Camera".to_string(),
                MediaDeviceKind::Microphone => "Microphone".to_string(),
            }
        } else {
            item.device_label.trim().to_string()
        };
        let key = (item.kind, item.pid, name.to_ascii_lowercase(), dev.clone());
        if seen.insert(key) {
            active_accesses.push(MediaDeviceAccess {
                kind: item.kind,
                pid: item.pid,
                process_name: name,
                binary_path: item.binary_path,
                device_label: dev,
                backend: item.backend,
            });
        }
    }
    active_accesses.sort_by(|a, b| {
        let kind_rank = |k: MediaDeviceKind| match k {
            MediaDeviceKind::Camera => 0u8,
            MediaDeviceKind::Microphone => 1u8,
        };
        kind_rank(a.kind)
            .cmp(&kind_rank(b.kind))
            .then_with(|| a.process_name.cmp(&b.process_name))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    let camera_active = active_accesses
        .iter()
        .any(|a| a.kind == MediaDeviceKind::Camera);
    let mic_active = active_accesses
        .iter()
        .any(|a| a.kind == MediaDeviceKind::Microphone);
    CameraMicSnapshot {
        active_accesses,
        camera_active,
        mic_active,
        probe_backend: probe.backend_name().to_string(),
        notes,
    }
}

/// Samples active camera and microphone users via [`SystemMediaAccessProbe`].
#[must_use]
pub fn sample_camera_mic() -> CameraMicSnapshot {
    sample_camera_mic_with_probe(&SystemMediaAccessProbe)
}

/// Parses Linux PipeWire `pw-dump` JSON output for active camera/microphone capture streams.
///
/// Recognizes `PipeWire:Interface:Node` objects whose `info.state` is `"running"` and whose
/// `info.props["media.class"]` matches `Stream/Input/Audio` (Microphone) or `Stream/Input/Video`
/// (Camera).
#[must_use]
pub fn parse_pipewire_pw_dump_json(raw: &str) -> Vec<MediaDeviceAccess> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let obj_type = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if !obj_type.contains("Node") {
            continue;
        }
        let Some(info) = item.get("info") else {
            continue;
        };
        let state = info.get("state").and_then(|v| v.as_str()).unwrap_or("");
        if !state.eq_ignore_ascii_case("running") {
            continue;
        }
        let Some(props) = info.get("props").and_then(|v| v.as_object()) else {
            continue;
        };
        let media_class = props
            .get("media.class")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let lower_class = media_class.to_ascii_lowercase();
        let kind = if lower_class.contains("input/video")
            || lower_class.contains("video/source") && props.contains_key("application.process.id")
        {
            MediaDeviceKind::Camera
        } else if lower_class.contains("input/audio") {
            MediaDeviceKind::Microphone
        } else {
            continue;
        };

        let pid = props.get("application.process.id").and_then(|v| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u32>().ok()))
        });
        let binary = props
            .get("application.process.binary")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let proc_name = props
            .get("application.name")
            .and_then(|v| v.as_str())
            .or_else(|| {
                props
                    .get("application.process.binary")
                    .and_then(|v| v.as_str())
            })
            .or_else(|| props.get("node.name").and_then(|v| v.as_str()))
            .unwrap_or("")
            .trim()
            .to_string();
        if proc_name.is_empty() {
            continue;
        }
        let device_label = props
            .get("node.description")
            .or_else(|| props.get("media.name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(match kind {
                MediaDeviceKind::Camera => "PipeWire Camera Stream",
                MediaDeviceKind::Microphone => "PipeWire Audio Input",
            })
            .to_string();
        out.push(MediaDeviceAccess {
            kind,
            pid,
            process_name: proc_name,
            binary_path: binary,
            device_label,
            backend: "pipewire".to_string(),
        });
    }
    out
}

/// Parses Linux PulseAudio `pactl list source-outputs` output for active non-corked mic clients.
#[must_use]
pub fn parse_pactl_source_outputs(raw: &str) -> Vec<MediaDeviceAccess> {
    let mut out = Vec::new();
    let mut corked = false;
    let mut pid: Option<u32> = None;
    let mut app_name: Option<String> = None;
    let mut binary: Option<PathBuf> = None;
    let mut media_name: Option<String> = None;
    let mut in_block = false;

    let flush = |out: &mut Vec<MediaDeviceAccess>,
                 in_block: bool,
                 corked: bool,
                 pid: Option<u32>,
                 app_name: Option<String>,
                 binary: Option<PathBuf>,
                 media_name: Option<String>| {
        if !in_block || corked {
            return;
        }
        if let Some(name) = app_name.filter(|s| !s.is_empty()) {
            out.push(MediaDeviceAccess {
                kind: MediaDeviceKind::Microphone,
                pid,
                process_name: name,
                binary_path: binary,
                device_label: media_name.unwrap_or_else(|| "PulseAudio Microphone".to_string()),
                backend: "pulseaudio".to_string(),
            });
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Source Output #") {
            flush(
                &mut out,
                in_block,
                corked,
                pid.take(),
                app_name.take(),
                binary.take(),
                media_name.take(),
            );
            in_block = true;
            corked = false;
            continue;
        }
        if !in_block {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Corked:") {
            corked = rest.trim().eq_ignore_ascii_case("yes");
        } else if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim();
            match key {
                "application.process.id" => pid = val.parse::<u32>().ok(),
                "application.name" if !val.is_empty() => app_name = Some(val.to_string()),
                "application.process.binary" if !val.is_empty() => {
                    binary = Some(PathBuf::from(val));
                    if app_name.is_none() {
                        app_name = Some(val.to_string());
                    }
                }
                "media.name" if !val.is_empty() => media_name = Some(val.to_string()),
                _ => {}
            }
        }
    }
    flush(
        &mut out, in_block, corked, pid, app_name, binary, media_name,
    );
    out
}

#[derive(Debug, Deserialize)]
struct WinCapabilityAccessItem {
    #[serde(default)]
    capability: String,
    #[serde(default)]
    app_key: String,
    #[serde(default)]
    last_used_time_start: u64,
    #[serde(default)]
    last_used_time_stop: u64,
    #[serde(default)]
    pid: Option<u32>,
}

/// Parses Windows `CapabilityAccessManager\ConsentStore\{webcam,microphone}` JSON entries.
///
/// Windows records an active capture session when `last_used_time_start > 0` and
/// `last_used_time_stop == 0`. Handles both single-object and JSON-array PowerShell output.
#[must_use]
pub fn parse_windows_capability_access_json(raw: &str) -> Vec<MediaDeviceAccess> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let items: Vec<WinCapabilityAccessItem> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else if trimmed.starts_with('{') {
        serde_json::from_str::<WinCapabilityAccessItem>(trimmed)
            .map(|x| vec![x])
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut out = Vec::new();
    for item in items {
        if item.last_used_time_start == 0 || item.last_used_time_stop != 0 {
            continue;
        }
        let cap_lower = item.capability.to_ascii_lowercase();
        let kind = if cap_lower.contains("webcam") || cap_lower.contains("camera") {
            MediaDeviceKind::Camera
        } else if cap_lower.contains("mic") {
            MediaDeviceKind::Microphone
        } else {
            continue;
        };
        // NonPackaged registry keys replace `\` with `#` (e.g. `C:#Program Files#Zoom#Zoom.exe`).
        let normalized_path = item.app_key.replace('#', "\\");
        let binary_path = if normalized_path.contains('\\') || normalized_path.contains('/') {
            Some(PathBuf::from(&normalized_path))
        } else {
            None
        };
        let proc_name = normalized_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(item.app_key.as_str())
            .trim()
            .to_string();
        if proc_name.is_empty() {
            continue;
        }
        out.push(MediaDeviceAccess {
            kind,
            pid: item.pid,
            process_name: proc_name,
            binary_path,
            device_label: match kind {
                MediaDeviceKind::Camera => "Windows Webcam".to_string(),
                MediaDeviceKind::Microphone => "Windows Microphone".to_string(),
            },
            backend: "windows_capability_access".to_string(),
        });
    }
    out
}

/// Parses macOS CoreAudio / AV user-space capture snapshot lines.
///
/// Accepts either JSON records (`[{"kind":"camera"|"microphone","pid":123,"process_name":"...","device_label":"..."}]`)
/// or structured key=value / `ioreg`-style lines with `IOAudioEngineState = 1` / `camera_active` /
/// `microphone_active` annotations.
#[must_use]
pub fn parse_macos_media_access_output(raw: &str) -> Vec<MediaDeviceAccess> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[')
        && let Ok(parsed) = serde_json::from_str::<Vec<MediaDeviceAccess>>(trimmed)
    {
        return parsed;
    }

    let mut out = Vec::new();
    let mut current_engine_active = false;
    let mut current_device = String::new();

    for line in trimmed.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // Structured format: `kind=camera pid=412 process=zoom.us device=FaceTime HD Camera`
        if t.starts_with("kind=") {
            let mut kind: Option<MediaDeviceKind> = None;
            let mut pid: Option<u32> = None;
            let mut proc_name = String::new();
            let mut device = String::new();
            for token in t.split('\t') {
                if let Some((k, v)) = token.split_once('=') {
                    match k.trim() {
                        "kind" => {
                            let lv = v.trim().to_ascii_lowercase();
                            if lv == "camera" || lv == "video" {
                                kind = Some(MediaDeviceKind::Camera);
                            } else if lv == "microphone" || lv == "mic" || lv == "audio" {
                                kind = Some(MediaDeviceKind::Microphone);
                            }
                        }
                        "pid" => pid = v.trim().parse::<u32>().ok(),
                        "process" | "process_name" => proc_name = v.trim().to_string(),
                        "device" | "device_label" => device = v.trim().to_string(),
                        _ => {}
                    }
                }
            }
            if let Some(k) = kind
                && !proc_name.is_empty()
            {
                out.push(MediaDeviceAccess {
                    kind: k,
                    pid,
                    process_name: proc_name,
                    binary_path: None,
                    device_label: if device.is_empty() {
                        match k {
                            MediaDeviceKind::Camera => "macOS Camera".to_string(),
                            MediaDeviceKind::Microphone => "macOS Microphone".to_string(),
                        }
                    } else {
                        device
                    },
                    backend: "macos_coreaudio_av".to_string(),
                });
            }
            continue;
        }

        // `ioreg -l` CoreAudio / AppleAudio / AppleCamera hints.
        if let Some((_, val)) = t.split_once("\"IOAudioEngineDescription\" = ") {
            current_device = val.trim().trim_matches('"').to_string();
        } else if t.contains("\"IOAudioEngineState\" = 1") {
            current_engine_active = true;
        } else if t.contains("\"IOAudioEngineState\" = 0") {
            current_engine_active = false;
        } else if current_engine_active && t.contains("\"IOUserClientCreator\" = ") {
            // Format: `"IOUserClientCreator" = "pid 412, zoom.us"`
            if let Some((_, rhs)) = t.split_once('=') {
                let clean = rhs.trim().trim_matches('"');
                let (pid, name) = parse_macos_user_client_creator(clean);
                if !name.is_empty() {
                    let is_cam = current_device.to_ascii_lowercase().contains("camera")
                        || current_device.to_ascii_lowercase().contains("facetime");
                    out.push(MediaDeviceAccess {
                        kind: if is_cam {
                            MediaDeviceKind::Camera
                        } else {
                            MediaDeviceKind::Microphone
                        },
                        pid,
                        process_name: name,
                        binary_path: None,
                        device_label: if current_device.is_empty() {
                            "CoreAudio Input".to_string()
                        } else {
                            current_device.clone()
                        },
                        backend: "macos_coreaudio_av".to_string(),
                    });
                }
            }
        }
    }
    out
}

fn parse_macos_user_client_creator(raw: &str) -> (Option<u32>, String) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("pid ")
        && let Some((pid_str, name)) = rest.split_once(',')
    {
        return (pid_str.trim().parse::<u32>().ok(), name.trim().to_string());
    }
    (None, trimmed.to_string())
}

#[cfg(target_os = "linux")]
fn probe_linux_media_accesses() -> (Vec<MediaDeviceAccess>, Vec<String>) {
    let mut notes = Vec::new();
    if let Some(out) =
        run_command_bounded("pw-dump", &[], MEDIA_PROBE_TIMEOUT, MEDIA_PROBE_MAX_BYTES)
    {
        let parsed = parse_pipewire_pw_dump_json(&out);
        return (parsed, notes);
    }
    if let Some(out) = run_command_bounded(
        "pactl",
        &["list", "source-outputs"],
        MEDIA_PROBE_TIMEOUT,
        MEDIA_PROBE_MAX_BYTES,
    ) {
        let parsed = parse_pactl_source_outputs(&out);
        return (parsed, notes);
    }
    notes.push("PipeWire/PulseAudio user-space media server unavailable".to_string());
    (Vec::new(), notes)
}

#[cfg(target_os = "macos")]
fn probe_macos_media_accesses() -> (Vec<MediaDeviceAccess>, Vec<String>) {
    let mut notes = Vec::new();
    if let Some(out) = run_command_bounded(
        "ioreg",
        &["-r", "-c", "IOAudioEngine", "-l"],
        MEDIA_PROBE_TIMEOUT,
        MEDIA_PROBE_MAX_BYTES,
    ) {
        let parsed = parse_macos_media_access_output(&out);
        return (parsed, notes);
    }
    notes.push("macOS CoreAudio/AV state probe unavailable".to_string());
    (Vec::new(), notes)
}

#[cfg(target_os = "windows")]
fn probe_windows_media_accesses() -> (Vec<MediaDeviceAccess>, Vec<String>) {
    let mut notes = Vec::new();
    let script = concat!(
        "$out = @(); ",
        "foreach ($cap in @('webcam','microphone')) { ",
        "  foreach ($sub in @('', '\\NonPackaged')) { ",
        "    $base = \"HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\$cap$sub\"; ",
        "    if (Test-Path $base) { ",
        "      Get-ChildItem $base -ErrorAction SilentlyContinue | ForEach-Object { ",
        "        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; ",
        "        if ($p -and $p.LastUsedTimeStart -gt 0 -and $p.LastUsedTimeStop -eq 0) { ",
        "          $out += [pscustomobject]@{ capability=$cap; app_key=$_.PSChildName; last_used_time_start=[uint64]$p.LastUsedTimeStart; last_used_time_stop=[uint64]$p.LastUsedTimeStop } ",
        "        } ",
        "      } ",
        "    } ",
        "  } ",
        "}; ",
        "if ($out.Count -gt 0) { $out | ConvertTo-Json -Compress } else { '[]' }"
    );
    if let Some(out) = run_command_bounded(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        MEDIA_PROBE_TIMEOUT,
        MEDIA_PROBE_MAX_BYTES,
    ) {
        let parsed = parse_windows_capability_access_json(&out);
        return (parsed, notes);
    }
    notes.push("Windows CapabilityAccessManager probe unavailable".to_string());
    (Vec::new(), notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockMediaProbe {
        accesses: Vec<MediaDeviceAccess>,
        notes: Vec<String>,
    }

    impl MediaAccessProbe for MockMediaProbe {
        fn backend_name(&self) -> &'static str {
            "mock_media"
        }

        fn probe_accesses(&self) -> (Vec<MediaDeviceAccess>, Vec<String>) {
            (self.accesses.clone(), self.notes.clone())
        }
    }

    #[test]
    fn parses_pipewire_pw_dump_active_camera_and_mic_and_ignores_idle() {
        let raw = r#"[
          {
            "id": 41,
            "type": "PipeWire:Interface:Node",
            "info": {
              "state": "running",
              "props": {
                "media.class": "Stream/Input/Audio",
                "application.name": "Zoom",
                "application.process.id": 4201,
                "application.process.binary": "/usr/bin/zoom",
                "node.description": "USB Podcast Mic"
              }
            }
          },
          {
            "id": 42,
            "type": "PipeWire:Interface:Node",
            "info": {
              "state": "running",
              "props": {
                "media.class": "Stream/Input/Video",
                "application.name": "OBS Studio",
                "application.process.id": "5100",
                "node.description": "Logitech Brio 4K"
              }
            }
          },
          {
            "id": 43,
            "type": "PipeWire:Interface:Node",
            "info": {
              "state": "suspended",
              "props": {
                "media.class": "Stream/Input/Audio",
                "application.name": "IdleApp",
                "application.process.id": 9999
              }
            }
          }
        ]"#;

        let accesses = parse_pipewire_pw_dump_json(raw);
        assert_eq!(accesses.len(), 2);
        assert_eq!(accesses[0].kind, MediaDeviceKind::Microphone);
        assert_eq!(accesses[0].pid, Some(4201));
        assert_eq!(accesses[0].process_name, "Zoom");
        assert_eq!(accesses[0].device_label, "USB Podcast Mic");
        assert_eq!(accesses[1].kind, MediaDeviceKind::Camera);
        assert_eq!(accesses[1].pid, Some(5100));
        assert_eq!(accesses[1].process_name, "OBS Studio");
    }

    #[test]
    fn parses_pactl_source_outputs_and_skips_corked() {
        let raw = r#"
Source Output #11
        Driver: protocol-native.c
        Corked: no
        Properties:
                media.name = "RecordStream"
                application.name = "Discord"
                application.process.id = "777"
                application.process.binary = "Discord"

Source Output #12
        Driver: protocol-native.c
        Corked: yes
        Properties:
                application.name = "MutedApp"
                application.process.id = "888"
"#;
        let accesses = parse_pactl_source_outputs(raw);
        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].kind, MediaDeviceKind::Microphone);
        assert_eq!(accesses[0].pid, Some(777));
        assert_eq!(accesses[0].process_name, "Discord");
        assert_eq!(accesses[0].device_label, "RecordStream");
    }

    #[test]
    fn parses_windows_capability_access_json_active_vs_stopped() {
        let raw = r#"[
          {
            "capability": "webcam",
            "app_key": "C:#Program Files#Zoom#bin#Zoom.exe",
            "last_used_time_start": 133500000000000000,
            "last_used_time_stop": 0
          },
          {
            "capability": "microphone",
            "app_key": "C:#Program Files#OBS#obs64.exe",
            "last_used_time_start": 133500000000000000,
            "last_used_time_stop": 133500000000000100
          }
        ]"#;
        let accesses = parse_windows_capability_access_json(raw);
        assert_eq!(accesses.len(), 1);
        assert_eq!(accesses[0].kind, MediaDeviceKind::Camera);
        assert_eq!(accesses[0].process_name, "Zoom.exe");
        assert_eq!(
            accesses[0].binary_path.as_deref(),
            Some(std::path::Path::new(r"C:\Program Files\Zoom\bin\Zoom.exe"))
        );
    }

    #[test]
    fn parses_macos_ioreg_and_structured_media_access() {
        let ioreg = r#"
    | |   "IOAudioEngineDescription" = "MacBook Pro Microphone"
    | |   "IOAudioEngineState" = 1
    | |   "IOUserClientCreator" = "pid 812, zoom.us"
    | |   "IOAudioEngineDescription" = "Idle Engine"
    | |   "IOAudioEngineState" = 0
    | |   "IOUserClientCreator" = "pid 999, idleapp"
"#;
        let parsed = parse_macos_media_access_output(ioreg);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].kind, MediaDeviceKind::Microphone);
        assert_eq!(parsed[0].pid, Some(812));
        assert_eq!(parsed[0].process_name, "zoom.us");
        assert_eq!(parsed[0].device_label, "MacBook Pro Microphone");
    }

    #[test]
    fn sample_camera_mic_with_mock_probe_deduplicates_and_sets_flags() {
        let probe = MockMediaProbe {
            accesses: vec![
                MediaDeviceAccess {
                    kind: MediaDeviceKind::Microphone,
                    pid: Some(120),
                    process_name: "zoom".to_string(),
                    binary_path: None,
                    device_label: "Mic".to_string(),
                    backend: "mock".to_string(),
                },
                MediaDeviceAccess {
                    kind: MediaDeviceKind::Microphone,
                    pid: Some(120),
                    process_name: "zoom".to_string(),
                    binary_path: None,
                    device_label: "Mic".to_string(),
                    backend: "mock".to_string(),
                },
                MediaDeviceAccess {
                    kind: MediaDeviceKind::Camera,
                    pid: Some(120),
                    process_name: "zoom".to_string(),
                    binary_path: None,
                    device_label: "Webcam".to_string(),
                    backend: "mock".to_string(),
                },
            ],
            notes: Vec::new(),
        };
        let snap = sample_camera_mic_with_probe(&probe);
        assert!(snap.camera_active);
        assert!(snap.mic_active);
        assert_eq!(snap.active_accesses.len(), 2);
        assert_eq!(snap.active_accesses[0].kind, MediaDeviceKind::Camera);
        assert_eq!(snap.active_accesses[1].kind, MediaDeviceKind::Microphone);
    }
}
