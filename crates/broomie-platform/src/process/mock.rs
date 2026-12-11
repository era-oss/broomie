use std::collections::HashSet;
use std::sync::Mutex;

use crate::error::PlatformError;
use crate::process::{
    ProcessInfo, ProcessInspector, ProcessSignaler, ProcessStatus, SignalKind,
    collect_descendants_postorder, compute_protected_ancestors, ensure_not_critical_sleep_target,
    ensure_not_protected,
};

/// Signal action recorded by [`MockProcessBackend`] for test assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedSignal {
    /// Signal sent to a single PID.
    Pid {
        /// Target PID.
        pid: u32,
        /// Signal kind.
        signal: SignalKind,
    },
    /// Signal sent to a process group.
    Pgid {
        /// Target PGID.
        pgid: u32,
        /// Signal kind.
        signal: SignalKind,
    },
}

#[derive(Debug)]
struct MockState {
    processes: Vec<ProcessInfo>,
    current_pid: u32,
    extra_protected: Vec<u32>,
    stubborn_pids: HashSet<u32>,
    recorded_signals: Vec<RecordedSignal>,
    dead_pids: HashSet<u32>,
    list_full_calls: usize,
    list_light_calls: usize,
    inspect_light_calls: usize,
}

/// Deterministic in-memory [`ProcessInspector`] + [`ProcessSignaler`] for unit & integration tests.
#[derive(Debug)]
pub struct MockProcessBackend {
    state: Mutex<MockState>,
}

impl Default for MockProcessBackend {
    fn default() -> Self {
        Self::new(Vec::new(), 9999)
    }
}

impl MockProcessBackend {
    /// Creates a mock process backend populated with `processes` and `current_pid`.
    pub fn new(processes: Vec<ProcessInfo>, current_pid: u32) -> Self {
        Self {
            state: Mutex::new(MockState {
                processes,
                current_pid,
                extra_protected: Vec::new(),
                stubborn_pids: HashSet::new(),
                recorded_signals: Vec::new(),
                dead_pids: HashSet::new(),
                list_full_calls: 0,
                list_light_calls: 0,
                inspect_light_calls: 0,
            }),
        }
    }

    /// Adds additional protected PIDs (e.g. simulated terminal emulator or parent shell).
    pub fn with_protected_pids(self, pids: Vec<u32>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.extra_protected = pids;
        }
        self
    }

    /// Marks PIDs as stubborn: they ignore [`SignalKind::SigTerm`] (staying alive) until
    /// signaled with [`SignalKind::SigKill`].
    pub fn with_stubborn_pids(self, pids: Vec<u32>) -> Self {
        if let Ok(mut guard) = self.state.lock() {
            guard.stubborn_pids = pids.into_iter().collect();
        }
        self
    }

    /// Replaces the mock process list.
    pub fn set_processes(&self, processes: Vec<ProcessInfo>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.processes = processes;
            guard.dead_pids.clear();
        }
    }

    /// Returns all signals recorded so far.
    pub fn recorded_signals(&self) -> Vec<RecordedSignal> {
        self.state
            .lock()
            .map(|g| g.recorded_signals.clone())
            .unwrap_or_default()
    }

    /// Returns the number of full `list_processes` calls recorded so far.
    pub fn list_full_calls(&self) -> usize {
        self.state.lock().map(|g| g.list_full_calls).unwrap_or(0)
    }

    /// Returns the number of `list_processes_light` calls recorded so far.
    pub fn list_light_calls(&self) -> usize {
        self.state.lock().map(|g| g.list_light_calls).unwrap_or(0)
    }

    /// Returns the number of `inspect_process_light` calls recorded so far.
    pub fn inspect_light_calls(&self) -> usize {
        self.state
            .lock()
            .map(|g| g.inspect_light_calls)
            .unwrap_or(0)
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, MockState>, PlatformError> {
        self.state
            .lock()
            .map_err(|_| PlatformError::System("mock process mutex poisoned".to_string()))
    }

    fn protected_from_state(state: &MockState) -> Vec<u32> {
        let mut protected = compute_protected_ancestors(state.current_pid, &state.processes);
        for &pid in &state.extra_protected {
            if !protected.contains(&pid) {
                protected.push(pid);
            }
        }
        protected
    }
    fn send_signal_with_protected_locked(
        state: &mut MockState,
        pid: u32,
        signal: SignalKind,
        protected: &[u32],
    ) -> Result<(), PlatformError> {
        if signal != SignalKind::SigChld {
            ensure_not_protected(pid, protected)?;
        } else if pid <= 1 {
            return Err(PlatformError::ProtectedProcess {
                pid,
                reason: "PID 0/1 cannot be signaled".to_string(),
            });
        }

        let Some(target_proc) = state
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .filter(|_| !state.dead_pids.contains(&pid))
            .cloned()
        else {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: "process does not exist".to_string(),
            });
        };

        if signal == SignalKind::SigStop {
            ensure_not_critical_sleep_target(&target_proc)?;
        }

        state
            .recorded_signals
            .push(RecordedSignal::Pid { pid, signal });
        if signal == SignalKind::SigKill
            || (matches!(signal, SignalKind::SigTerm | SignalKind::SigInt)
                && !state.stubborn_pids.contains(&pid))
        {
            state.dead_pids.insert(pid);
        } else if signal == SignalKind::SigStop {
            if let Some(p) = state.processes.iter_mut().find(|p| p.pid == pid) {
                p.status = ProcessStatus::Stopped;
            }
        } else if signal == SignalKind::SigCont
            && let Some(p) = state.processes.iter_mut().find(|p| p.pid == pid)
        {
            p.status = ProcessStatus::Sleeping;
        }
        Ok(())
    }
}

impl ProcessInspector for MockProcessBackend {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        let mut state = self.lock_state()?;
        state.list_full_calls += 1;
        Ok(state
            .processes
            .iter()
            .filter(|p| !state.dead_pids.contains(&p.pid))
            .cloned()
            .collect())
    }

    fn list_processes_light(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        let mut state = self.lock_state()?;
        state.list_light_calls += 1;
        Ok(state
            .processes
            .iter()
            .filter(|p| !state.dead_pids.contains(&p.pid))
            .cloned()
            .map(|mut p| {
                p.listening_ports.clear();
                p
            })
            .collect())
    }

    fn inspect_process_light(&self, pid: u32) -> Result<Option<ProcessInfo>, PlatformError> {
        let mut state = self.lock_state()?;
        state.inspect_light_calls += 1;
        if state.dead_pids.contains(&pid) {
            return Ok(None);
        }
        Ok(state
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .cloned()
            .map(|mut p| {
                p.listening_ports.clear();
                p
            }))
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        let Ok(state) = self.lock_state() else {
            return false;
        };
        !state.dead_pids.contains(&pid) && state.processes.iter().any(|p| p.pid == pid)
    }

    fn current_pid(&self) -> u32 {
        self.state.lock().map(|g| g.current_pid).unwrap_or(9999)
    }

    fn protected_ancestor_pids(&self) -> Vec<u32> {
        self.state
            .lock()
            .map(|g| Self::protected_from_state(&g))
            .unwrap_or_else(|_| vec![0, 1, 9999])
    }
}

impl ProcessSignaler for MockProcessBackend {
    fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        let mut state = self.lock_state()?;
        let protected = Self::protected_from_state(&state);
        Self::send_signal_with_protected_locked(&mut state, pid, signal, &protected)
    }

    fn send_signal_pgid(&self, pgid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        let mut state = self.lock_state()?;
        if pgid <= 1 {
            return Err(PlatformError::ProtectedProcess {
                pid: pgid,
                reason: "process group 0/1 is protected".to_string(),
            });
        }
        let protected: HashSet<u32> = Self::protected_from_state(&state).into_iter().collect();
        let matching_pids: Vec<u32> = state
            .processes
            .iter()
            .filter(|p| p.pgid == Some(pgid) && !state.dead_pids.contains(&p.pid))
            .map(|p| p.pid)
            .collect();

        if signal != SignalKind::SigChld {
            for &pid in &matching_pids {
                if protected.contains(&pid) {
                    return Err(PlatformError::ProtectedProcess {
                        pid,
                        reason: format!("PGID {pgid} includes protected PID {pid}"),
                    });
                }
            }
            if signal == SignalKind::SigStop {
                for p in &state.processes {
                    if p.pgid == Some(pgid) && !state.dead_pids.contains(&p.pid) {
                        ensure_not_critical_sleep_target(p)?;
                    }
                }
            }
        }

        state
            .recorded_signals
            .push(RecordedSignal::Pgid { pgid, signal });
        if matches!(
            signal,
            SignalKind::SigTerm | SignalKind::SigInt | SignalKind::SigKill
        ) {
            for pid in matching_pids {
                if signal == SignalKind::SigKill || !state.stubborn_pids.contains(&pid) {
                    state.dead_pids.insert(pid);
                }
            }
        } else if signal == SignalKind::SigStop {
            for p in &mut state.processes {
                if matching_pids.contains(&p.pid) {
                    p.status = ProcessStatus::Stopped;
                }
            }
        } else if signal == SignalKind::SigCont {
            for p in &mut state.processes {
                if matching_pids.contains(&p.pid) {
                    p.status = ProcessStatus::Sleeping;
                }
            }
        }
        Ok(())
    }

    fn terminate_tree(&self, root_pid: u32, force: bool) -> Result<Vec<u32>, PlatformError> {
        let mut state = self.lock_state()?;
        let procs: Vec<ProcessInfo> = state
            .processes
            .iter()
            .filter(|p| !state.dead_pids.contains(&p.pid))
            .cloned()
            .collect();
        let protected = Self::protected_from_state(&state);
        let protected_set: HashSet<u32> = protected.iter().copied().collect();
        if protected_set.contains(&root_pid) {
            return Err(PlatformError::ProtectedProcess {
                pid: root_pid,
                reason: "root PID is protected".to_string(),
            });
        }
        let order = collect_descendants_postorder(root_pid, &procs);
        let signal = if force {
            SignalKind::SigKill
        } else {
            SignalKind::SigTerm
        };
        let mut reaped = Vec::new();
        for pid in order {
            if !protected_set.contains(&pid)
                && Self::send_signal_with_protected_locked(&mut state, pid, signal, &protected)
                    .is_ok()
            {
                reaped.push(pid);
            }
        }
        Ok(reaped)
    }
}
