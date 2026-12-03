pub mod common;
pub mod external;
pub mod installers;
pub mod linux;
pub mod macos;
pub mod mail_attachments;
pub mod windows;

pub use common::CommonSystemCleaner;
pub use external::scan_external_volume;
pub use installers::InstallerCleaner;
pub use linux::LinuxSystemCleaner;
pub use macos::MacosSystemCleaner;
pub use mail_attachments::{
    DEFAULT_MIN_ATTACHMENT_AGE_DAYS, DEFAULT_MIN_ATTACHMENT_BYTES, MailAttachmentsCleaner,
    scan_heavy_attachments_in,
};
pub use windows::{
    WinSxSComponentStoreInfo, WindowsSystemCleaner, parse_dism_component_store_output,
    probe_winsxs_component_store,
};
