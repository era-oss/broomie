use std::sync::Arc;

use broomie_core::{BroomieError, CoreBackend, CoreCommand, CoreEvent, ScanProfile};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::GuiError;
use crate::state::{GuiSection, GuiState};

/// Asynchronous bridge connecting [`GuiState`] to any [`CoreBackend`] implementation.
pub struct GuiAdapter {
    backend: Arc<dyn CoreBackend>,
}

impl GuiAdapter {
    /// Creates a new [`GuiAdapter`] wrapping `backend`.
    pub fn new(backend: Arc<dyn CoreBackend>) -> Self {
        Self { backend }
    }

    /// Returns a reference to the underlying [`CoreBackend`].
    pub fn backend(&self) -> &Arc<dyn CoreBackend> {
        &self.backend
    }

    /// Builds an initial [`GuiState`] seeded with the backend's platform profile and config.
    pub fn initial_state(&self) -> GuiState {
        GuiState::from_backend(self.backend.as_ref())
    }

    /// Switches `state.section` to `section` and dispatches the core commands required to
    /// populate that section's view data.
    pub async fn refresh_section(
        &self,
        state: &mut GuiState,
        section: GuiSection,
    ) -> Result<(), GuiError> {
        self.refresh_section_cancellable(state, section, CancellationToken::new())
            .await
    }

    /// Switches `state.section` to `section` and dispatches the core commands required to
    /// populate that section's view data, respecting `cancel`.
    pub async fn refresh_section_cancellable(
        &self,
        state: &mut GuiState,
        section: GuiSection,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        state.section = section;
        match section {
            GuiSection::Dashboard => {
                let cmds = [
                    CoreCommand::DetectPlatform,
                    CoreCommand::ScanCleaners {
                        profile: state.config.default_profile,
                        filter: None,
                        idle_days_override: None,
                        include_recent_projects: false,
                    },
                    CoreCommand::SampleResources,
                    CoreCommand::ScanAgents,
                ];
                let mut first_err: Option<GuiError> = None;
                for cmd in cmds {
                    match self
                        .dispatch_command_cancellable(state, cmd, cancel.clone())
                        .await
                    {
                        Ok(()) => {}
                        Err(GuiError::Cancelled) => return Err(GuiError::Cancelled),
                        Err(err) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                }
                if let Some(err) = first_err {
                    state.status_message = format!("Dashboard partially updated ({err})");
                    return Err(err);
                }
            }
            GuiSection::Cleaner => {
                self.dispatch_command_cancellable(
                    state,
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Quick,
                        filter: None,
                        idle_days_override: None,
                        include_recent_projects: false,
                    },
                    cancel,
                )
                .await?;
            }
            GuiSection::DevCaches => {
                self.dispatch_command_cancellable(
                    state,
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Dev,
                        filter: None,
                        idle_days_override: Some(state.config.idle_days),
                        include_recent_projects: true,
                    },
                    cancel,
                )
                .await?;
            }
            GuiSection::Monitor => {
                self.dispatch_command_cancellable(state, CoreCommand::SampleResources, cancel)
                    .await?;
            }
            GuiSection::Agents => {
                self.dispatch_command_cancellable(state, CoreCommand::ScanAgents, cancel)
                    .await?;
            }
            GuiSection::JunkRadar => {
                self.dispatch_command_cancellable(
                    state,
                    CoreCommand::GenerateJunkReport {
                        since_hours: 24 * 7,
                    },
                    cancel,
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Executes a single [`CoreCommand`] against the backend and drains every emitted
    /// [`CoreEvent`] into `state`.
    pub async fn dispatch_command(
        &self,
        state: &mut GuiState,
        cmd: CoreCommand,
    ) -> Result<(), GuiError> {
        self.dispatch_command_cancellable(state, cmd, CancellationToken::new())
            .await
    }

    /// Executes a single [`CoreCommand`] with an explicit [`CancellationToken`] and drains
    /// emitted [`CoreEvent`]s into `state`.
    pub async fn dispatch_command_cancellable(
        &self,
        state: &mut GuiState,
        cmd: CoreCommand,
        cancel: CancellationToken,
    ) -> Result<(), GuiError> {
        if cancel.is_cancelled() {
            state.busy = false;
            return Err(GuiError::Cancelled);
        }

        state.busy = true;
        let (tx, mut rx) = mpsc::channel::<CoreEvent>(64);
        let backend = Arc::clone(&self.backend);
        let cancel_bg = cancel.clone();

        let exec_fut = async move { backend.execute(cmd, tx, cancel_bg).await };
        let drain_fut = async {
            while let Some(event) = rx.recv().await {
                state.apply_event(event);
            }
        };

        let (exec_res, ()) = tokio::join!(exec_fut, drain_fut);
        state.busy = false;
        if let Err(err) = exec_res {
            if matches!(err, BroomieError::Cancelled) || cancel.is_cancelled() {
                return Err(GuiError::Cancelled);
            }
            state.status_message = format!("Command failed: {err}");
            return Err(GuiError::Core(err));
        }
        Ok(())
    }
}
