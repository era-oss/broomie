pub mod common;
pub mod installers;
pub mod linux;
pub mod macos;
pub mod windows;

pub use common::CommonSystemCleaner;
pub use installers::InstallerCleaner;
pub use linux::LinuxSystemCleaner;
pub use macos::MacosSystemCleaner;
pub use windows::WindowsSystemCleaner;
