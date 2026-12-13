use std::path::Path;
use std::process::Command;

pub(super) fn isolate_scan_roots(cmd: &mut Command, home: &Path) {
    // Dev cleaners also honor tool-specific overrides when HOME matches StandardPaths::home,
    // even with BROOMIE_HOME set. Unset the runner's common SDK and build-cache overrides.
    for key in [
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "ANDROID_USER_HOME",
        "CARGO_HOME",
        "GOCACHE",
        "GOMODCACHE",
        "GOPATH",
        "GRADLE_USER_HOME",
        "NUGET_PACKAGES",
        "PIP_CACHE_DIR",
        "PNPM_HOME",
        "RUSTUP_HOME",
        "SCCACHE_DIR",
        "UV_CACHE_DIR",
        "npm_config_cache",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("APPDATA", home.join("AppData/Roaming"))
        .env("LOCALAPPDATA", home.join("AppData/Local"));
}
