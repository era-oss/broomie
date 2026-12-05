pub mod common;
pub mod external;
pub mod installers;
pub mod linux;
pub mod macos;
pub mod mail_attachments;
pub mod windows;

pub use common::{
    CommonSystemCleaner, scan_linux_tmp_items_with_roots, should_skip_xdg_user_cache,
};
pub use external::scan_external_volume;
pub use installers::InstallerCleaner;
pub use linux::{
    LINUX_VAR_TMP_MIN_AGE, LinuxSystemCleaner, LinuxTempCandidate, LinuxTempRootKind,
    LinuxTempRootSpec, collect_linux_proc_open_paths, collect_linux_tmp_candidates,
    collect_linux_tmp_candidates_with_roots, default_linux_temp_roots,
    is_known_safe_linux_tmp_artifact, is_protected_linux_tmp_entry_name,
};
pub use macos::MacosSystemCleaner;
pub use mail_attachments::{
    DEFAULT_MIN_ATTACHMENT_AGE_DAYS, DEFAULT_MIN_ATTACHMENT_BYTES, MailAttachmentsCleaner,
    scan_heavy_attachments_in,
};
pub use windows::{
    WinSxSComponentStoreInfo, WindowsSystemCleaner, parse_dism_component_store_output,
    probe_winsxs_component_store,
};
