pub mod common;
pub mod creative;
pub mod external;
pub mod gaming;
pub mod homelab;
pub mod installers;
pub mod linux;
pub mod macos;
pub mod mail_attachments;
pub mod windows;

pub use common::{
    CommonSystemCleaner, scan_linux_tmp_items_with_roots, should_skip_xdg_user_cache,
};
pub use creative::{CreativeStudioCleaner, scan_ios_mobilesync_backups};
pub use external::scan_external_volume;
pub use gaming::{
    GamingSandboxesCleaner, SteamCompatdataEntry, SteamCompatdataGuardStatus, SteamGamingInventory,
    scan_disabled_snap_revisions, scan_steam_gaming_inventory_with_roots,
    scan_uninstalled_flatpak_app_orphans,
};
pub use homelab::{
    CrictlImageInfo, IncusImageInfo, K8sHomelabCleaner, is_rotated_log_filename,
    parse_crictl_images_json, parse_incus_images_json, scan_arr_logs_and_backups,
    scan_home_assistant_recorder_dbs, scan_rotated_proxy_logs_in,
};
pub use installers::InstallerCleaner;
pub use linux::{
    LINUX_VAR_TMP_MIN_AGE, LinuxSystemCleaner, LinuxTempCandidate, LinuxTempRootKind,
    LinuxTempRootSpec, collect_linux_extra_distro_candidates_with, collect_linux_proc_open_paths,
    collect_linux_tmp_candidates, collect_linux_tmp_candidates_with_roots,
    default_linux_temp_roots, is_known_safe_linux_tmp_artifact, is_protected_linux_tmp_entry_name,
};
pub use macos::{MacosSystemCleaner, collect_macports_candidates_in};
pub use mail_attachments::{
    DEFAULT_MIN_ATTACHMENT_AGE_DAYS, DEFAULT_MIN_ATTACHMENT_BYTES, MailAttachmentsCleaner,
    scan_heavy_attachments_in,
};
pub use windows::{
    WinSxSComponentStoreInfo, WindowsSystemCleaner, collect_scoop_old_version_candidates,
    collect_windows_patchcache_candidate, parse_dism_component_store_output,
    probe_winsxs_component_store,
};
