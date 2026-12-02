pub mod common;
pub mod linux;
pub mod macos;
pub mod windows;

pub use common::CommonSystemCleaner;
pub use linux::LinuxSystemCleaner;
pub use macos::MacosSystemCleaner;
pub use windows::WindowsSystemCleaner;
