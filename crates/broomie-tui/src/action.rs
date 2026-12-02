use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind};

use crate::app::{AppState, TabId};

/// Semantic actions driving the Elm/TEA update loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    NextTab,
    PrevTab,
    SelectTab(TabId),
    MoveUp,
    MoveDown,
    MoveLeft,
    MoveRight,
    EnterItem,
    GoBack,
    ToggleSelect,
    SelectSafe,
    OpenSearch,
    OpenCommandPalette,
    ToggleHelp,
    TriggerScan,
    TriggerClean,
    OpenElevationModal,
    ExecuteElevation,
    CopyElevationCmd,
    ReapSelected,
    ForceTreeKill,
    ReapParent,
    ReapAllOrphans,
    TakeSnapshot,
    InstallRadarTimer,
    UninstallRadarTimer,
    SaveConfig,
    Confirm,
    Cancel,
    Quit,
    CycleTheme,
    CycleLanguage,
    MouseClick(u16, u16),
    MouseScroll(i16),
    InputEvent(KeyEvent),
    Noop,
}

/// Maps a crossterm [`KeyEvent`] into a semantic [`Action`] taking active modals/input focus into account.
pub fn map_key_event(key: KeyEvent, state: &AppState) -> Action {
    if key.kind == KeyEventKind::Release {
        return Action::Noop;
    }

    // Global quit shortcut
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return Action::Quit;
    }

    // Help overlay captures keys cleanly
    if state.show_help {
        return match key.code {
            KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q') => Action::ToggleHelp,
            KeyCode::Up | KeyCode::Char('k') => Action::MoveUp,
            KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
            _ => Action::Noop,
        };
    }

    // Command palette active
    if state.command_palette.is_some() {
        return match key.code {
            KeyCode::Esc => Action::Cancel,
            KeyCode::Enter => Action::Confirm,
            KeyCode::Up => Action::MoveUp,
            KeyCode::Down => Action::MoveDown,
            KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => Action::Cancel,
            _ => Action::InputEvent(key),
        };
    }

    // Elevation modal active
    if state.elevation_modal.is_some() {
        return match key.code {
            KeyCode::Char('e') | KeyCode::Enter => Action::ExecuteElevation,
            KeyCode::Char('y') => Action::CopyElevationCmd,
            KeyCode::Esc | KeyCode::Char('q') => Action::Cancel,
            _ => Action::Noop,
        };
    }

    // Confirm modal active
    if state.confirm_modal.is_some() {
        return match key.code {
            KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => Action::Confirm,
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                Action::Cancel
            }
            _ => Action::Noop,
        };
    }

    // Search input focused
    if state.search_active {
        return match key.code {
            KeyCode::Esc => Action::Cancel,
            KeyCode::Enter => Action::Confirm,
            _ => Action::InputEvent(key),
        };
    }

    // Normal mode global + view shortcuts
    if key.code == KeyCode::Char('p') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return Action::OpenCommandPalette;
    }

    match key.code {
        KeyCode::Char('q') => Action::Quit,
        KeyCode::Char('?') => Action::ToggleHelp,
        KeyCode::Char('/') => Action::OpenSearch,
        KeyCode::Tab => Action::NextTab,
        KeyCode::BackTab => Action::PrevTab,
        KeyCode::Char('1') => Action::SelectTab(TabId::Dashboard),
        KeyCode::Char('2') => Action::SelectTab(TabId::Cleaner),
        KeyCode::Char('3') => Action::SelectTab(TabId::DevCaches),
        KeyCode::Char('4') => Action::SelectTab(TabId::Disk),
        KeyCode::Char('5') => Action::SelectTab(TabId::Monitor),
        KeyCode::Char('6') => Action::SelectTab(TabId::Agents),
        KeyCode::Char('7') => Action::SelectTab(TabId::JunkRadar),
        KeyCode::Char('8') => Action::SelectTab(TabId::Tools),

        KeyCode::Up | KeyCode::Char('k') if state.active_tab != TabId::Agents => Action::MoveUp,
        KeyCode::Up => Action::MoveUp,
        KeyCode::Down | KeyCode::Char('j') => Action::MoveDown,
        KeyCode::Left | KeyCode::Char('h') => Action::MoveLeft,
        KeyCode::Right | KeyCode::Char('l') => Action::MoveRight,
        KeyCode::Enter => Action::EnterItem,
        KeyCode::Backspace => Action::GoBack,
        KeyCode::Esc => Action::Cancel,
        KeyCode::Char(' ') => Action::ToggleSelect,

        KeyCode::Char('a') => Action::SelectSafe,
        KeyCode::Char('s') | KeyCode::Char('r') => Action::TriggerScan,
        KeyCode::Char('c') => Action::TriggerClean,
        KeyCode::Char('e') => Action::OpenElevationModal,
        KeyCode::Char('y') => Action::CopyElevationCmd,
        KeyCode::Char('t') => {
            if state.active_tab == TabId::JunkRadar {
                Action::TakeSnapshot
            } else {
                Action::CycleTheme
            }
        }
        KeyCode::Char('L') => Action::CycleLanguage,
        KeyCode::Char('S') => Action::SaveConfig,

        // Agents-specific keys (`k` graceful reap, `K` force tree kill, `z` zombie parent, `R` reap all orphans)
        KeyCode::Char('k') if state.active_tab == TabId::Agents => Action::ReapSelected,
        KeyCode::Char('K') if state.active_tab == TabId::Agents => Action::ForceTreeKill,
        KeyCode::Char('z') if state.active_tab == TabId::Agents => Action::ReapParent,
        KeyCode::Char('R') if state.active_tab == TabId::Agents => Action::ReapAllOrphans,

        // Junk Radar timer controls (`i` install background timer, `u` uninstall)
        KeyCode::Char('i') if state.active_tab == TabId::JunkRadar => Action::InstallRadarTimer,
        KeyCode::Char('u') if state.active_tab == TabId::JunkRadar => Action::UninstallRadarTimer,

        _ => Action::Noop,
    }
}

/// Maps a crossterm [`MouseEvent`] into a semantic [`Action`].
pub fn map_mouse_event(mouse: MouseEvent) -> Action {
    match mouse.kind {
        MouseEventKind::Down(_) => Action::MouseClick(mouse.column, mouse.row),
        MouseEventKind::ScrollUp => Action::MouseScroll(-1),
        MouseEventKind::ScrollDown => Action::MouseScroll(1),
        _ => Action::Noop,
    }
}
