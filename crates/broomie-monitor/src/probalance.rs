//! Opt-in ProBalance-Lite dynamic priority restraint (`v0.13.0`).
//!
//! Identifies sustained non-critical background CPU hogs and lowers their OS scheduling
//! priority (`nice` clamped strictly to `5..=19` — NEVER boosting priority) while strictly
//! exempting PID 0/1, self/ancestors, foreground apps, compositors, audio daemons,
//! realtime processes, and user-configured exemptions.

use std::collections::{HashMap, HashSet};

use broomie_platform::{
    ProcessInfo, is_critical_sleep_target, lower_process_priority_unprivileged,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

const MIN_RESTRAINT_NICE: i8 = 5;
const MAX_RESTRAINT_NICE: i8 = 19;

/// Policy governing opt-in ProBalance-Lite background CPU restraint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProBalancePolicy {
    /// Opt-in flag (defaults to `false`).
    pub enabled: bool,
    /// Per-process CPU percentage threshold (`>=`) to consider a process a CPU hog.
    pub cpu_hog_percent_threshold: f32,
    /// Minimum continuous duration in seconds a process must exceed threshold before restraint.
    pub sustained_secs: u64,
    /// Target POSIX nice value applied when restraining (clamped strictly to `5..=19`).
    pub target_nice: i8,
    /// When `true`, only restrain background hogs while an explicit foreground PID is active.
    pub require_foreground_pressure: bool,
    /// Process names (case-insensitive) explicitly exempted from restraint.
    pub exempt_process_names: Vec<String>,
    /// Opt-in soft E-core / QoS / CPU-set pinning for sustained background compilers & indexers.
    #[serde(default)]
    pub prefer_efficiency_cores: bool,
    /// Optional additional background compiler/indexer process names eligible for soft E-core
    /// restraint when `prefer_efficiency_cores` is enabled.
    #[serde(default)]
    pub background_compiler_names: Vec<String>,
}

/// Built-in background compiler, linker, and indexer executable names eligible for opt-in
/// soft E-core / QoS restraint.
pub const DEFAULT_BACKGROUND_COMPILER_NAMES: &[&str] = &[
    "rustc",
    "cargo",
    "clang",
    "clang++",
    "gcc",
    "g++",
    "cc1",
    "cc1plus",
    "ld",
    "lld",
    "mold",
    "javac",
    "tsc",
    "esbuild",
    "webpack",
    "rust-analyzer",
    "clangd",
    "mds_stores",
    "baloo_file_extractor",
    "tracker-miner-fs",
];

/// Returns `true` when `process_name` matches a built-in or user-configured background compiler
/// or indexer executable.
#[must_use]
pub fn is_background_compiler_or_indexer(process_name: &str, extra_names: &[String]) -> bool {
    let lower = process_name.trim().to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    DEFAULT_BACKGROUND_COMPILER_NAMES.contains(&stem)
        || extra_names.iter().any(|entry| {
            let e = entry.trim().to_ascii_lowercase();
            let e_stem = e.strip_suffix(".exe").unwrap_or(&e);
            !e_stem.is_empty() && e_stem == stem
        })
}

impl Default for ProBalancePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            cpu_hog_percent_threshold: 45.0,
            sustained_secs: 15,
            target_nice: 10,
            require_foreground_pressure: true,
            exempt_process_names: Vec::new(),
            prefer_efficiency_cores: false,
            background_compiler_names: Vec::new(),
        }
    }
}

impl ProBalancePolicy {
    /// Returns `target_nice` clamped strictly within the non-boost restraint band `5..=19`.
    pub fn clamped_target_nice(&self) -> i8 {
        self.target_nice
            .clamp(MIN_RESTRAINT_NICE, MAX_RESTRAINT_NICE)
    }
}

/// Candidate background CPU hog eligible for priority restraint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProBalanceRestraintCandidate {
    /// Target process ID.
    pub pid: u32,
    /// Process executable name.
    pub process_name: String,
    /// Observed instantaneous CPU percentage.
    pub cpu_percent: f32,
    /// Continuous seconds observed above `cpu_hog_percent_threshold`.
    pub sustained_secs: u64,
    /// Clamped non-boost target nice value (`5..=19`).
    pub target_nice: i8,
    /// Human-readable reason for restraint eligibility.
    pub reason: String,
}

/// Outcome of attempting to restrain a single [`ProBalanceRestraintCandidate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProBalanceRestraintOutcome {
    /// Target process ID.
    pub pid: u32,
    /// Process executable name.
    pub process_name: String,
    /// Whether priority lowering was applied (`false` in `dry_run` or on OS refusal/error).
    pub applied: bool,
    /// Target nice value (`5..=19`) when `applied == true`.
    pub applied_nice: Option<i8>,
    /// Whether optional soft E-core / QoS restraint was requested/eligible for this process.
    #[serde(default)]
    pub soft_ecore_hint: bool,
    /// Whether this was a dry-run evaluation.
    pub dry_run: bool,
    /// Outcome explanation or error reason.
    pub note: String,
}

/// Summary of a ProBalance-Lite evaluation/restraint pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProBalancePassReport {
    /// UTC timestamp of the pass.
    pub evaluated_at: DateTime<Utc>,
    /// Whether ProBalance-Lite is enabled in policy.
    pub enabled: bool,
    /// Whether this pass ran in dry-run preview mode.
    pub dry_run: bool,
    /// Eligible sustained CPU hog candidates.
    pub candidates: Vec<ProBalanceRestraintCandidate>,
    /// Per-candidate outcomes.
    pub outcomes: Vec<ProBalanceRestraintOutcome>,
    /// Number of high-CPU processes skipped because they are protected/foreground/audio/exempt.
    pub skipped_protected_count: usize,
}

/// Stateful history tracker for sustained CPU hogs across polling ticks.
#[derive(Debug, Default)]
pub struct ProBalanceTracker {
    hog_since: HashMap<(u32, u64), (String, DateTime<Utc>)>,
    restrained_nice: HashMap<(u32, u64), i8>,
    last_skipped_protected_count: usize,
}

impl ProBalanceTracker {
    /// Creates an empty [`ProBalanceTracker`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of protected/exempt processes skipped during the last evaluation.
    pub fn last_skipped_protected_count(&self) -> usize {
        self.last_skipped_protected_count
    }

    /// Returns whether `pid` has already been restrained to at least `nice`.
    pub fn recorded_nice(&self, pid: u32) -> Option<i8> {
        self.restrained_nice
            .iter()
            .find(|(k, _)| k.0 == pid)
            .map(|(_, &nice)| nice)
    }
}

fn is_user_exempt(proc_info: &ProcessInfo, exempt_names: &[String]) -> bool {
    let lower = proc_info.name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    exempt_names.iter().any(|entry| {
        let e = entry.trim().to_ascii_lowercase();
        !e.is_empty() && (e == lower || e == stem)
    })
}

fn is_realtime_or_audio_hint(proc_info: &ProcessInfo) -> bool {
    let lower = proc_info.name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        stem,
        "pipewire"
            | "pipewire-pulse"
            | "wireplumber"
            | "pulseaudio"
            | "jackd"
            | "jackdbus"
            | "coreaudiod"
            | "audiodg"
            | "rtkit-daemon"
            | "ardour"
            | "reaper"
    )
}

fn is_live_os_realtime(proc_info: &ProcessInfo) -> bool {
    broomie_platform::is_live_process_realtime_scheduled(proc_info)
}

/// Evaluates [`ProBalanceRestraintCandidate`]s at the current UTC timestamp.
pub fn evaluate_probalance_candidates(
    procs: &[ProcessInfo],
    foreground_pid: Option<u32>,
    protected_pids: &[u32],
    policy: &ProBalancePolicy,
    history: &mut ProBalanceTracker,
) -> Vec<ProBalanceRestraintCandidate> {
    evaluate_probalance_candidates_at(
        procs,
        foreground_pid,
        protected_pids,
        policy,
        history,
        Utc::now(),
    )
}

/// Deterministic variant of [`evaluate_probalance_candidates`] accepting an explicit `now` timestamp.
pub fn evaluate_probalance_candidates_at(
    procs: &[ProcessInfo],
    foreground_pid: Option<u32>,
    protected_pids: &[u32],
    policy: &ProBalancePolicy,
    history: &mut ProBalanceTracker,
    now: DateTime<Utc>,
) -> Vec<ProBalanceRestraintCandidate> {
    if !policy.enabled {
        history.hog_since.clear();
        history.last_skipped_protected_count = 0;
        return Vec::new();
    }

    let threshold = if policy.cpu_hog_percent_threshold.is_finite() {
        policy.cpu_hog_percent_threshold.max(1.0)
    } else {
        45.0
    };
    let target_nice = policy.clamped_target_nice();

    let live_keys: HashSet<(u32, u64)> = procs.iter().map(|p| (p.pid, p.start_time_secs)).collect();
    let live_pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
    history.hog_since.retain(|k, _| live_keys.contains(k));
    history.restrained_nice.retain(|k, _| live_keys.contains(k));

    if policy.require_foreground_pressure {
        let fg_active = foreground_pid.is_some_and(|fg| live_pids.contains(&fg));
        if !fg_active {
            history.hog_since.clear();
            history.last_skipped_protected_count = 0;
            return Vec::new();
        }
    }

    let protected_set: HashSet<u32> = protected_pids.iter().copied().collect();
    let mut skipped_protected = 0usize;
    let mut candidates = Vec::new();

    for proc_info in procs {
        let key = (proc_info.pid, proc_info.start_time_secs);
        let cpu = if proc_info.cpu_percent.is_finite() {
            proc_info.cpu_percent
        } else {
            0.0
        };
        if cpu < threshold {
            history.hog_since.remove(&key);
            continue;
        }

        let is_protected = proc_info.pid <= 1
            || protected_set.contains(&proc_info.pid)
            || foreground_pid == Some(proc_info.pid)
            || is_critical_sleep_target(proc_info)
            || is_realtime_or_audio_hint(proc_info)
            || is_live_os_realtime(proc_info)
            || is_user_exempt(proc_info, &policy.exempt_process_names);

        if is_protected {
            history.hog_since.remove(&key);
            skipped_protected += 1;
            continue;
        }

        let reset_needed = history
            .hog_since
            .get(&key)
            .is_some_and(|(name, _)| name != &proc_info.name);
        if reset_needed {
            history.hog_since.remove(&key);
        }

        let since = history
            .hog_since
            .entry(key)
            .or_insert_with(|| (proc_info.name.clone(), now))
            .1;
        let sustained = now.signed_duration_since(since).num_seconds().max(0) as u64;
        if sustained < policy.sustained_secs {
            continue;
        }

        candidates.push(ProBalanceRestraintCandidate {
            pid: proc_info.pid,
            process_name: proc_info.name.clone(),
            cpu_percent: cpu,
            sustained_secs: sustained,
            target_nice,
            reason: format!(
                "CPU {cpu:.1}% >= {threshold:.1}% sustained for {sustained}s (nice -> {target_nice})"
            ),
        });
    }

    history.last_skipped_protected_count = skipped_protected;
    candidates.sort_by(|a, b| {
        b.cpu_percent
            .total_cmp(&a.cpu_percent)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    candidates
}

/// Evaluates ProBalance-Lite candidates and, when `policy.enabled && !dry_run`, applies
/// unprivileged priority lowering (`nice` clamped to `5..=19`, never boosting).
pub fn run_probalance_pass(
    procs: &[ProcessInfo],
    foreground_pid: Option<u32>,
    protected_pids: &[u32],
    policy: &ProBalancePolicy,
    history: &mut ProBalanceTracker,
    dry_run: bool,
) -> ProBalancePassReport {
    let now = Utc::now();
    let candidates = evaluate_probalance_candidates_at(
        procs,
        foreground_pid,
        protected_pids,
        policy,
        history,
        now,
    );
    let skipped_protected_count = history.last_skipped_protected_count;

    let start_by_pid: HashMap<u32, u64> =
        procs.iter().map(|p| (p.pid, p.start_time_secs)).collect();
    let mut outcomes = Vec::with_capacity(candidates.len());
    for cand in &candidates {
        let ecore_hint = policy.prefer_efficiency_cores
            && is_background_compiler_or_indexer(
                &cand.process_name,
                &policy.background_compiler_names,
            );
        if dry_run {
            outcomes.push(ProBalanceRestraintOutcome {
                pid: cand.pid,
                process_name: cand.process_name.clone(),
                applied: false,
                applied_nice: None,
                soft_ecore_hint: ecore_hint,
                dry_run: true,
                note: if ecore_hint {
                    format!(
                        "Dry-run preview: would set nice to {} + soft E-core/QoS restraint",
                        cand.target_nice
                    )
                } else {
                    format!("Dry-run preview: would set nice to {}", cand.target_nice)
                },
            });
            continue;
        }

        let cand_key = (cand.pid, start_by_pid.get(&cand.pid).copied().unwrap_or(0));
        if history
            .restrained_nice
            .get(&cand_key)
            .is_some_and(|&prev| prev >= cand.target_nice)
        {
            outcomes.push(ProBalanceRestraintOutcome {
                pid: cand.pid,
                process_name: cand.process_name.clone(),
                applied: false,
                applied_nice: Some(cand.target_nice),
                soft_ecore_hint: ecore_hint,
                dry_run: false,
                note: format!("Already restrained at nice >= {}", cand.target_nice),
            });
            continue;
        }

        match lower_process_priority_unprivileged(cand.pid, cand.target_nice) {
            Ok(new_nice) => {
                history.restrained_nice.insert(cand_key, new_nice);
                outcomes.push(ProBalanceRestraintOutcome {
                    pid: cand.pid,
                    process_name: cand.process_name.clone(),
                    applied: true,
                    applied_nice: Some(new_nice),
                    soft_ecore_hint: ecore_hint,
                    dry_run: false,
                    note: if ecore_hint {
                        format!(
                            "Lowered scheduling priority to nice {new_nice} (soft E-core/QoS eligible)"
                        )
                    } else {
                        format!("Lowered scheduling priority to nice {new_nice}")
                    },
                });
            }
            Err(err) => {
                outcomes.push(ProBalanceRestraintOutcome {
                    pid: cand.pid,
                    process_name: cand.process_name.clone(),
                    applied: false,
                    applied_nice: None,
                    soft_ecore_hint: ecore_hint,
                    dry_run: false,
                    note: format!("Skipped restraint: {err}"),
                });
            }
        }
    }

    ProBalancePassReport {
        evaluated_at: now,
        enabled: policy.enabled,
        dry_run,
        candidates,
        outcomes,
        skipped_protected_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::ProcessStatus;
    use chrono::Duration;

    fn mk_proc(pid: u32, name: &str, cpu: f32) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: Some(1),
            pgid: Some(pid),
            name: name.to_string(),
            cmd: vec![name.to_string()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Running,
            cpu_percent: cpu,
            memory_bytes: 10_000,
            written_bytes: 0,
            start_time_secs: 100,
            run_time_secs: 60,
            listening_ports: Vec::new(),
        }
    }

    #[test]
    fn clamps_nice_never_boosts_and_exempts_protected_audio_compositor_foreground() {
        let mut policy = ProBalancePolicy {
            enabled: true,
            cpu_hog_percent_threshold: 50.0,
            sustained_secs: 10,
            target_nice: -15, // hostile negative boost attempt
            require_foreground_pressure: true,
            exempt_process_names: vec!["custom-daw".to_string()],
            ..ProBalancePolicy::default()
        };
        assert_eq!(policy.clamped_target_nice(), 5);

        policy.target_nice = 25;
        assert_eq!(policy.clamped_target_nice(), 19);

        let procs = vec![
            mk_proc(1, "systemd", 80.0),
            mk_proc(400_100, "zsh", 75.0),
            mk_proc(400_200, "pipewire", 85.0),
            mk_proc(400_201, "Hyprland", 85.0),
            mk_proc(400_300, "foreground-ide", 90.0),
            mk_proc(400_301, "custom-daw", 88.0),
            mk_proc(400_400, "background-indexer", 92.0),
        ];
        let protected = vec![0, 1, 400_100];
        let mut tracker = ProBalanceTracker::new();
        let t0 = Utc::now();

        // Initial sample starts sustained window -> 0 candidates yet.
        let c0 = evaluate_probalance_candidates_at(
            &procs,
            Some(400_300),
            &protected,
            &policy,
            &mut tracker,
            t0,
        );
        assert!(c0.is_empty());
        assert_eq!(tracker.last_skipped_protected_count(), 6);

        // After sustained_secs -> only background-indexer qualifies, with nice=19.
        let c1 = evaluate_probalance_candidates_at(
            &procs,
            Some(400_300),
            &protected,
            &policy,
            &mut tracker,
            t0 + Duration::seconds(12),
        );
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].pid, 400_400);
        assert_eq!(c1[0].target_nice, 19);

        // Disabled policy yields empty.
        let disabled = ProBalancePolicy::default();
        assert!(!disabled.enabled);
        assert!(
            evaluate_probalance_candidates_at(
                &procs,
                Some(400_300),
                &protected,
                &disabled,
                &mut tracker,
                t0 + Duration::seconds(20),
            )
            .is_empty()
        );
    }

    #[test]
    fn mon15_pid_reuse_with_different_start_time_clears_hog_and_restrained_state() {
        let policy = ProBalancePolicy {
            enabled: true,
            cpu_hog_percent_threshold: 50.0,
            sustained_secs: 10,
            target_nice: 12,
            require_foreground_pressure: false,
            exempt_process_names: Vec::new(),
            ..ProBalancePolicy::default()
        };
        let mut tracker = ProBalanceTracker::new();
        let t0 = Utc::now();

        let p1 = vec![mk_proc(400_900, "worker-a", 80.0)];
        assert!(
            evaluate_probalance_candidates_at(&p1, None, &[], &policy, &mut tracker, t0).is_empty()
        );
        tracker.restrained_nice.insert((400_900, 100), 12);
        assert_eq!(tracker.recorded_nice(400_900), Some(12));

        // Simulate PID reused for a brand-new process with the same binary name but newer start_time_secs.
        let mut new_proc = mk_proc(400_900, "worker-a", 85.0);
        new_proc.start_time_secs = 250;
        let p2 = vec![new_proc];
        assert!(
            evaluate_probalance_candidates_at(
                &p2,
                None,
                &[],
                &policy,
                &mut tracker,
                t0 + Duration::seconds(15)
            )
            .is_empty(),
            "reused PID with different start_time_secs must reset sustained hog_since window"
        );
        assert_eq!(
            tracker.recorded_nice(400_900),
            None,
            "reused PID must NOT inherit prior process's restrained_nice"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn synthetic_pid_1_with_mismatched_identity_is_not_treated_as_live_os_realtime() {
        let mismatch = mk_proc(1, "synthetic-not-init-or-launchd", 90.0);
        assert!(!is_live_os_realtime(&mismatch));
    }

    #[test]
    fn probalance_high_synthetic_pid_never_collides_with_live_os_realtime() {
        let synthetic = mk_proc(400_400, "background-indexer", 90.0);
        assert!(!is_live_os_realtime(&synthetic));
    }
}
