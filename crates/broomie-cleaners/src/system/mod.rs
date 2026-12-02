pub mod common;
pub mod external;
pub mod installers;
pub mod linux;
pub mod macos;
pub mod windows;

pub use common::CommonSystemCleaner;
pub use external::scan_external_volume;
pub use installers::InstallerCleaner;
pub use linux::LinuxSystemCleaner;
pub use macos::MacosSystemCleaner;
pub use windows::WindowsSystemCleaner;
