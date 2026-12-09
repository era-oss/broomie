//! Cross-platform desktop notification delivery with graceful headless no-op fallback.
//!
//! - **Windows:** native WinRT Toast via `combase.dll` (`RoInitialize` +
//!   `ToastNotificationManager` + `XmlDocument`).
//! - **macOS:** `UNUserNotificationCenter` when bundled with a `CFBundleIdentifier`, falling
//!   back to bounded `/usr/bin/osascript` with `argv` parameter passing.
//! - **Linux:** `notify-send` with `gdbus` (`org.freedesktop.Notifications.Notify`) fallback.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::PlatformError;

/// Urgency level attached to a [`DesktopNotification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationUrgency {
    Low,
    #[default]
    Normal,
    Critical,
}

impl NotificationUrgency {
    #[must_use]
    pub const fn as_notify_send_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub const fn as_freedesktop_byte(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::Critical => 2,
        }
    }
}

/// Cross-platform desktop notification payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopNotification {
    pub app_name: String,
    pub title: String,
    pub body: String,
    pub urgency: NotificationUrgency,
    pub app_id: Option<String>,
    pub timeout: Option<Duration>,
}

impl DesktopNotification {
    /// Creates a normal-urgency notification for `Broomie` (`dev.broomie.app`).
    #[must_use]
    pub fn new(title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            app_name: "Broomie".to_string(),
            title: title.into(),
            body: body.into(),
            urgency: NotificationUrgency::Normal,
            app_id: Some("dev.broomie.app".to_string()),
            timeout: None,
        }
    }

    /// Sets notification urgency.
    #[must_use]
    pub fn with_urgency(mut self, urgency: NotificationUrgency) -> Self {
        self.urgency = urgency;
        self
    }

    /// Sets an explicit application identifier (e.g., Windows AUMID or macOS bundle ID).
    #[must_use]
    pub fn with_app_id(mut self, app_id: impl Into<String>) -> Self {
        self.app_id = Some(app_id.into());
        self
    }
}

/// Result of attempting to post a [`DesktopNotification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotificationOutcome {
    /// Delivered to the host notification daemon / system tray.
    Delivered { backend: String },
    /// Skipped cleanly because no interactive graphical/notification session is available.
    HeadlessNoOp { reason: String },
}

/// Escapes XML special characters for WinRT Toast payloads.
#[must_use]
pub fn escape_toast_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\r' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// Renders a standard Windows Toast `ToastGeneric` XML template.
#[must_use]
pub fn render_winrt_toast_xml(title: &str, body: &str) -> String {
    let t = escape_toast_xml(title);
    let b = escape_toast_xml(body);
    format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{t}</text><text>{b}</text></binding></visual></toast>"
    )
}

/// Builds bounded `notify-send` CLI arguments without shell interpolation.
#[must_use]
pub fn build_notify_send_args(notification: &DesktopNotification) -> Vec<String> {
    let mut args = vec![
        "-a".to_string(),
        sanitize_cli_text(&notification.app_name),
        "-u".to_string(),
        notification.urgency.as_notify_send_str().to_string(),
    ];
    if let Some(timeout) = notification.timeout {
        let ms = timeout.as_millis().clamp(500, 60_000);
        args.push("-t".to_string());
        args.push(ms.to_string());
    }
    args.push("--".to_string());
    args.push(sanitize_cli_text(&notification.title));
    args.push(sanitize_cli_text(&notification.body));
    args
}

/// Builds `/usr/bin/osascript` argument vector using `on run argv` so title/body are never
/// interpolated into AppleScript source text.
#[must_use]
pub fn build_macos_osascript_notification_args(_title: &str, _body: &str) -> [String; 6] {
    [
        "-e".to_string(),
        "on run argv".to_string(),
        "-e".to_string(),
        "display notification (item 2 of argv) with title (item 1 of argv)".to_string(),
        "-e".to_string(),
        "end run".to_string(),
    ]
    .map(std::convert::identity)
}

/// Builds the full `/usr/bin/osascript` argv slice (script + `--` + title + body).
#[must_use]
pub fn build_macos_osascript_full_args(title: &str, body: &str) -> Vec<String> {
    let mut args = build_macos_osascript_notification_args(title, body).to_vec();
    args.push("--".to_string());
    args.push(sanitize_cli_text(title));
    args.push(sanitize_cli_text(body));
    args
}

fn sanitize_cli_text(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\0' && (!c.is_control() || c == '\n' || c == '\t'))
        .collect()
}

/// Escapes a string literal for `gdbus call` GVariant string argument (`'...'`).
#[must_use]
pub fn escape_gdbus_variant_str(raw: &str) -> String {
    let clean = sanitize_cli_text(raw)
        .replace('\\', "\\\\")
        .replace('\'', "\\'");
    format!("'{clean}'")
}

/// Returns `true` when the current environment appears to have a desktop notification session.
#[must_use]
pub fn is_desktop_notification_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        has_linux_desktop_session(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("SSH_CONNECTION").is_none() || std::env::var_os("TERM_PROGRAM").is_some()
    }
    #[cfg(target_os = "windows")]
    {
        !is_windows_session_zero()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

#[cfg(any(target_os = "linux", test))]
fn has_linux_desktop_session<F>(mut has_var: F) -> bool
where
    F: FnMut(&str) -> bool,
{
    has_var("DBUS_SESSION_BUS_ADDRESS") || has_var("DISPLAY") || has_var("WAYLAND_DISPLAY")
}

/// Sends a desktop notification on Linux, macOS, or Windows, returning [`NotificationOutcome::HeadlessNoOp`]
/// gracefully in headless/SSH/Service environments without failing.
pub fn send_desktop_notification(
    notification: &DesktopNotification,
) -> Result<NotificationOutcome, PlatformError> {
    if notification.title.trim().is_empty() && notification.body.trim().is_empty() {
        return Ok(NotificationOutcome::HeadlessNoOp {
            reason: "empty notification payload".to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    {
        Ok(send_linux_notification(notification))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(send_macos_notification(notification))
    }

    #[cfg(target_os = "windows")]
    {
        Ok(send_windows_toast_notification(notification))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(NotificationOutcome::HeadlessNoOp {
            reason: "desktop notifications unsupported on this OS".to_string(),
        })
    }
}

#[cfg(target_os = "linux")]
fn send_linux_notification(notification: &DesktopNotification) -> NotificationOutcome {
    if !has_linux_desktop_session(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty())) {
        return NotificationOutcome::HeadlessNoOp {
            reason: "no D-Bus or graphical display session detected".to_string(),
        };
    }

    let timeout_limit = Duration::from_secs(2);
    let args = build_notify_send_args(notification);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Ok(out) =
        crate::cmd::run_command_bounded("notify-send", &arg_refs, &[], timeout_limit, 8192)
        && out.status.success()
    {
        return NotificationOutcome::Delivered {
            backend: "notify-send".to_string(),
        };
    }

    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        let expire_ms: i32 = notification
            .timeout
            .and_then(|d| i32::try_from(d.as_millis()).ok())
            .unwrap_or(-1);
        let app = sanitize_cli_text(&notification.app_name);
        let title = sanitize_cli_text(&notification.title);
        let body = sanitize_cli_text(&notification.body);
        let urgency_hint = format!(
            "{{'urgency': <byte {}>}}",
            notification.urgency.as_freedesktop_byte()
        );
        let expire_str = expire_ms.to_string();
        let gdbus_args = [
            "call",
            "--session",
            "--dest",
            "org.freedesktop.Notifications",
            "--object-path",
            "/org/freedesktop/Notifications",
            "--method",
            "org.freedesktop.Notifications.Notify",
            app.as_str(),
            "0",
            "",
            title.as_str(),
            body.as_str(),
            "[]",
            urgency_hint.as_str(),
            expire_str.as_str(),
        ];
        if let Ok(out) =
            crate::cmd::run_command_bounded("gdbus", &gdbus_args, &[], timeout_limit, 8192)
            && out.status.success()
        {
            return NotificationOutcome::Delivered {
                backend: "dbus-freedesktop".to_string(),
            };
        }
    }

    NotificationOutcome::HeadlessNoOp {
        reason: "notification daemon unavailable (notify-send / D-Bus not reachable)".to_string(),
    }
}

#[cfg(target_os = "macos")]
fn send_macos_notification(notification: &DesktopNotification) -> NotificationOutcome {
    if let Some(outcome) = try_macos_un_user_notification(notification) {
        return outcome;
    }

    let args = build_macos_osascript_full_args(&notification.title, &notification.body);
    let arg_refs: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
    match crate::cmd::run_command_bounded_os(
        "/usr/bin/osascript",
        &arg_refs,
        &[],
        Duration::from_secs(2),
        8192,
    ) {
        Ok(out) if out.status.success() => NotificationOutcome::Delivered {
            backend: "macos-osascript".to_string(),
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            NotificationOutcome::HeadlessNoOp {
                reason: if stderr.is_empty() {
                    format!("osascript notification skipped ({})", out.status)
                } else {
                    stderr
                },
            }
        }
        Err(err) => NotificationOutcome::HeadlessNoOp {
            reason: format!("osascript unavailable: {err}"),
        },
    }
}

#[cfg(target_os = "macos")]
fn try_macos_un_user_notification(
    notification: &DesktopNotification,
) -> Option<NotificationOutcome> {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    type ObjcGetClassFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type SelRegisterNameFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type MsgSend0Fn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgSendCStrFn =
        unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
    type MsgSendSetPtrFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
    type MsgSendAddReqFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void);
    type MsgSendReqFn = unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
    ) -> *mut c_void;

    let objc = [c"/usr/lib/libobjc.A.dylib"]
        .into_iter()
        .find_map(|p: &CStr| {
            // SAFETY: Static NUL-terminated path to system ObjC runtime.
            let h = unsafe { dlopen(p.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
            (!h.is_null()).then_some(h)
        })?;
    let foundation = [c"/System/Library/Frameworks/Foundation.framework/Foundation"]
        .into_iter()
        .find_map(|p: &CStr| {
            // SAFETY: Static NUL-terminated Foundation path.
            let h = unsafe { dlopen(p.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
            (!h.is_null()).then_some(h)
        });
    let un_fw = [c"/System/Library/Frameworks/UserNotifications.framework/UserNotifications"]
        .into_iter()
        .find_map(|p: &CStr| {
            // SAFETY: Static NUL-terminated UserNotifications framework path.
            let h = unsafe { dlopen(p.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
            (!h.is_null()).then_some(h)
        });

    let outcome = (|| -> Option<NotificationOutcome> {
        let _foundation = foundation?;
        let _un_fw = un_fw?;

        // SAFETY: Symbol lookups on valid `libobjc.A.dylib` handle.
        let get_cls_p = unsafe { dlsym(objc, c"objc_getClass".as_ptr()) };
        // SAFETY: Same valid handle.
        let sel_reg_p = unsafe { dlsym(objc, c"sel_registerName".as_ptr()) };
        // SAFETY: Same valid handle.
        let msg_send_p = unsafe { dlsym(objc, c"objc_msgSend".as_ptr()) };
        if get_cls_p.is_null() || sel_reg_p.is_null() || msg_send_p.is_null() {
            return None;
        }

        // SAFETY: Matches Objective-C runtime C ABI.
        let objc_get_class: ObjcGetClassFn = unsafe { std::mem::transmute(get_cls_p) };
        // SAFETY: Matches `sel_registerName`.
        let sel_register: SelRegisterNameFn = unsafe { std::mem::transmute(sel_reg_p) };
        // SAFETY: `objc_msgSend` cast per signature.
        let msg0: MsgSend0Fn = unsafe { std::mem::transmute(msg_send_p) };
        // SAFETY: `objc_msgSend` for `stringWithUTF8String:`.
        let msg_cstr: MsgSendCStrFn = unsafe { std::mem::transmute(msg_send_p) };
        // SAFETY: `objc_msgSend` for setter.
        let msg_set: MsgSendSetPtrFn = unsafe { std::mem::transmute(msg_send_p) };
        // SAFETY: `objc_msgSend` for `requestWithIdentifier:content:trigger:`.
        let msg_req: MsgSendReqFn = unsafe { std::mem::transmute(msg_send_p) };
        // SAFETY: `objc_msgSend` for `addNotificationRequest:withCompletionHandler:`.
        let msg_add: MsgSendAddReqFn = unsafe { std::mem::transmute(msg_send_p) };

        // `UNUserNotificationCenter.currentNotificationCenter()` throws an Objective-C exception
        // if the running process has no `CFBundleIdentifier` (unbundled CLI/tests). Bail out to osascript.
        // SAFETY: Static class/selector names.
        let ns_bundle_cls = unsafe { objc_get_class(c"NSBundle".as_ptr()) };
        if ns_bundle_cls.is_null() {
            return None;
        }
        // SAFETY: Static selector names.
        let sel_main = unsafe { sel_register(c"mainBundle".as_ptr()) };
        // SAFETY: Static selector name.
        let sel_bid = unsafe { sel_register(c"bundleIdentifier".as_ptr()) };
        // SAFETY: `NSBundle` responds to `+mainBundle`.
        let main_bundle = unsafe { msg0(ns_bundle_cls, sel_main) };
        if main_bundle.is_null() {
            return None;
        }
        // SAFETY: `main_bundle` responds to `-bundleIdentifier`.
        let bundle_id = unsafe { msg0(main_bundle, sel_bid) };
        if bundle_id.is_null() {
            return None;
        }

        // SAFETY: Static Objective-C class name in `UserNotifications`.
        let center_cls = unsafe { objc_get_class(c"UNUserNotificationCenter".as_ptr()) };
        // SAFETY: Static Objective-C class name in `UserNotifications`.
        let content_cls = unsafe { objc_get_class(c"UNMutableNotificationContent".as_ptr()) };
        // SAFETY: Static Objective-C class name in `UserNotifications`.
        let req_cls = unsafe { objc_get_class(c"UNNotificationRequest".as_ptr()) };
        // SAFETY: Static Objective-C class name in `Foundation`.
        let ns_str_cls = unsafe { objc_get_class(c"NSString".as_ptr()) };
        if center_cls.is_null()
            || content_cls.is_null()
            || req_cls.is_null()
            || ns_str_cls.is_null()
        {
            return None;
        }

        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_current = unsafe { sel_register(c"currentNotificationCenter".as_ptr()) };
        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_alloc = unsafe { sel_register(c"alloc".as_ptr()) };
        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_init = unsafe { sel_register(c"init".as_ptr()) };
        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_utf8 = unsafe { sel_register(c"stringWithUTF8String:".as_ptr()) };
        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_set_title = unsafe { sel_register(c"setTitle:".as_ptr()) };
        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_set_body = unsafe { sel_register(c"setBody:".as_ptr()) };
        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_req_with =
            unsafe { sel_register(c"requestWithIdentifier:content:trigger:".as_ptr()) };
        // SAFETY: Static NUL-terminated Objective-C selector name.
        let sel_add_req =
            unsafe { sel_register(c"addNotificationRequest:withCompletionHandler:".as_ptr()) };

        // SAFETY: Process has verified `bundleIdentifier`, so `currentNotificationCenter` is safe.
        let center = unsafe { msg0(center_cls, sel_current) };
        if center.is_null() {
            return None;
        }

        let title_c = CString::new(sanitize_cli_text(&notification.title)).ok()?;
        let body_c = CString::new(sanitize_cli_text(&notification.body)).ok()?;
        let id_c = c"dev.broomie.notification";

        // SAFETY: Creating autoreleased NSStrings from valid NUL-terminated UTF-8 strings.
        let ns_title = unsafe { msg_cstr(ns_str_cls, sel_utf8, title_c.as_ptr()) };
        // SAFETY: Same.
        let ns_body = unsafe { msg_cstr(ns_str_cls, sel_utf8, body_c.as_ptr()) };
        // SAFETY: Same.
        let ns_id = unsafe { msg_cstr(ns_str_cls, sel_utf8, id_c.as_ptr()) };
        if ns_title.is_null() || ns_body.is_null() || ns_id.is_null() {
            return None;
        }

        // SAFETY: Allocate and initialize `UNMutableNotificationContent`.
        let content_alloc = unsafe { msg0(content_cls, sel_alloc) };
        if content_alloc.is_null() {
            return None;
        }
        // SAFETY: Initialize content.
        let content = unsafe { msg0(content_alloc, sel_init) };
        if content.is_null() {
            return None;
        }
        // SAFETY: Set title and body on `UNMutableNotificationContent`.
        unsafe {
            msg_set(content, sel_set_title, ns_title);
            msg_set(content, sel_set_body, ns_body);
        }

        // SAFETY: Create immediate `UNNotificationRequest` (trigger = nil).
        let req = unsafe { msg_req(req_cls, sel_req_with, ns_id, content, std::ptr::null_mut()) };
        if req.is_null() {
            return None;
        }
        // SAFETY: Submit notification request with nil completion handler.
        unsafe {
            msg_add(center, sel_add_req, req, std::ptr::null_mut());
        }
        Some(NotificationOutcome::Delivered {
            backend: "macos-user-notifications".to_string(),
        })
    })();

    // SAFETY: Close opened `dlopen` handles.
    unsafe {
        if let Some(h) = un_fw {
            dlclose(h);
        }
        if let Some(h) = foundation {
            dlclose(h);
        }
        dlclose(objc);
    }
    outcome
}

#[cfg(target_os = "windows")]
fn is_windows_session_zero() -> bool {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    let dll_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
    // SAFETY: NUL-terminated UTF-16 DLL name loaded strictly from System32.
    let k32 = unsafe {
        LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if k32.is_null() {
        return false;
    }
    let mut is_s0 = false;
    // SAFETY: `k32` is valid and symbol name is static ASCII.
    if let Some(raw_fn) = unsafe { GetProcAddress(k32, c"ProcessIdToSessionId".as_ptr().cast()) } {
        type FnProcToSess = unsafe extern "system" fn(u32, *mut u32) -> i32;
        // SAFETY: Matches Win32 `ProcessIdToSessionId`.
        let proc_to_sess: FnProcToSess = unsafe { std::mem::transmute(raw_fn) };
        let mut sess: u32 = 1;
        // SAFETY: `GetCurrentProcessId` is always valid and `sess` is a valid out pointer.
        if unsafe { proc_to_sess(GetCurrentProcessId(), &mut sess) } != 0 && sess == 0 {
            is_s0 = true;
        }
    }
    // SAFETY: `k32` was opened via `LoadLibraryExW`.
    unsafe {
        FreeLibrary(k32);
    }
    is_s0
}

#[cfg(target_os = "windows")]
fn send_windows_toast_notification(notification: &DesktopNotification) -> NotificationOutcome {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    if is_windows_session_zero() {
        return NotificationOutcome::HeadlessNoOp {
            reason: "running in Windows Session 0 service without interactive desktop".to_string(),
        };
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const IID_IXML_DOCUMENT_IO: Guid = Guid {
        data1: 0x6CD0_E74E,
        data2: 0xEE65,
        data3: 0x4489,
        data4: [0x9E, 0xBF, 0xCA, 0x43, 0xE8, 0x7B, 0xA6, 0x37],
    };
    const IID_ITOAST_NOTIFICATION_FACTORY: Guid = Guid {
        data1: 0x0412_4B20,
        data2: 0x82C6,
        data3: 0x4229,
        data4: [0xB1, 0x09, 0xFD, 0x9E, 0xD4, 0x66, 0x2B, 0x53],
    };
    const IID_ITOAST_NOTIFICATION_MANAGER_STATICS: Guid = Guid {
        data1: 0x50AC_103F,
        data2: 0xD235,
        data3: 0x4598,
        data4: [0xBB, 0xEF, 0x98, 0xFE, 0x4D, 0x1A, 0x3A, 0xD4],
    };

    const RO_INIT_MULTITHREADED: i32 = 1;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106_u32 as i32;

    type Hstring = *mut c_void;
    type FnRoInitialize = unsafe extern "system" fn(i32) -> i32;
    type FnRoUninitialize = unsafe extern "system" fn();
    type FnWindowsCreateString = unsafe extern "system" fn(*const u16, u32, *mut Hstring) -> i32;
    type FnWindowsDeleteString = unsafe extern "system" fn(Hstring) -> i32;
    type FnRoGetActivationFactory =
        unsafe extern "system" fn(Hstring, *const Guid, *mut *mut c_void) -> i32;
    type FnRoActivateInstance = unsafe extern "system" fn(Hstring, *mut *mut c_void) -> i32;

    type FnComRelease = unsafe extern "system" fn(*mut c_void) -> u32;
    type FnComQueryInterface =
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32;
    type FnLoadXml = unsafe extern "system" fn(*mut c_void, Hstring) -> i32;
    type FnCreateToastNotification =
        unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32;
    type FnCreateToastNotifier = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
    type FnCreateToastNotifierWithId =
        unsafe extern "system" fn(*mut c_void, Hstring, *mut *mut c_void) -> i32;
    type FnShowToast = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;

    unsafe fn vtable_slot(obj: *mut c_void, index: usize) -> *const c_void {
        // SAFETY: Every WinRT/COM interface pointer begins with a pointer to its vtable.
        let vtbl = unsafe { *obj.cast::<*const *const c_void>() };
        // SAFETY: Caller specifies valid COM interface vtable slot index.
        unsafe { *vtbl.add(index) }
    }

    struct ComPtr {
        ptr: *mut c_void,
    }
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                // SAFETY: `ptr` is an `IUnknown`-derived COM pointer; slot 2 is `Release`.
                let rel: FnComRelease = unsafe { std::mem::transmute(vtable_slot(self.ptr, 2)) };
                // SAFETY: Balanced Release call on non-null COM object.
                unsafe {
                    rel(self.ptr);
                }
            }
        }
    }

    struct HStringGuard {
        raw: Hstring,
        del: FnWindowsDeleteString,
    }
    impl HStringGuard {
        fn new(
            create: FnWindowsCreateString,
            del: FnWindowsDeleteString,
            text: &str,
        ) -> Option<Self> {
            let wide: Vec<u16> = text.encode_utf16().collect();
            let len = u32::try_from(wide.len()).ok()?;
            let mut raw: Hstring = std::ptr::null_mut();
            // SAFETY: `wide` has `len` UTF-16 code units; `WindowsCreateString` allocates an HSTRING.
            let hr = unsafe { create(wide.as_ptr(), len, &mut raw) };
            if hr < 0 || raw.is_null() {
                None
            } else {
                Some(Self { raw, del })
            }
        }
    }
    impl Drop for HStringGuard {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: `raw` was allocated by `WindowsCreateString`.
                unsafe {
                    (self.del)(self.raw);
                }
            }
        }
    }

    let dll_name: Vec<u16> = "combase.dll\0".encode_utf16().collect();
    // SAFETY: NUL-terminated UTF-16 DLL name loaded strictly from System32.
    let combase = unsafe {
        LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if combase.is_null() {
        return NotificationOutcome::HeadlessNoOp {
            reason: "combase.dll unavailable".to_string(),
        };
    }

    let outcome = (|| -> Result<NotificationOutcome, String> {
        // SAFETY: `combase` is valid and symbol names are static NUL-terminated ASCII.
        let p_ro_init = unsafe { GetProcAddress(combase, c"RoInitialize".as_ptr().cast()) }
            .ok_or("RoInitialize missing")?;
        // SAFETY: Same.
        let p_ro_uninit = unsafe { GetProcAddress(combase, c"RoUninitialize".as_ptr().cast()) }
            .ok_or("RoUninitialize missing")?;
        // SAFETY: Same.
        let p_wstr_new = unsafe { GetProcAddress(combase, c"WindowsCreateString".as_ptr().cast()) }
            .ok_or("WindowsCreateString missing")?;
        // SAFETY: Same.
        let p_wstr_del = unsafe { GetProcAddress(combase, c"WindowsDeleteString".as_ptr().cast()) }
            .ok_or("WindowsDeleteString missing")?;
        // SAFETY: Same.
        let p_ro_factory =
            unsafe { GetProcAddress(combase, c"RoGetActivationFactory".as_ptr().cast()) }
                .ok_or("RoGetActivationFactory missing")?;
        // SAFETY: Same.
        let p_ro_activate =
            unsafe { GetProcAddress(combase, c"RoActivateInstance".as_ptr().cast()) }
                .ok_or("RoActivateInstance missing")?;

        // SAFETY: Function signatures match Windows SDK `roapi.h` / `winstring.h`.
        let ro_init: FnRoInitialize = unsafe { std::mem::transmute(p_ro_init) };
        // SAFETY: Same.
        let ro_uninit: FnRoUninitialize = unsafe { std::mem::transmute(p_ro_uninit) };
        // SAFETY: Same.
        let wstr_new: FnWindowsCreateString = unsafe { std::mem::transmute(p_wstr_new) };
        // SAFETY: Same.
        let wstr_del: FnWindowsDeleteString = unsafe { std::mem::transmute(p_wstr_del) };
        // SAFETY: Same.
        let ro_factory: FnRoGetActivationFactory = unsafe { std::mem::transmute(p_ro_factory) };
        // SAFETY: Same.
        let ro_activate: FnRoActivateInstance = unsafe { std::mem::transmute(p_ro_activate) };

        // SAFETY: Initialize WinRT apartment on current thread.
        let init_hr = unsafe { ro_init(RO_INIT_MULTITHREADED) };
        let should_uninit = init_hr == 0 || init_hr == 1;
        if init_hr < 0 && init_hr != RPC_E_CHANGED_MODE {
            return Err(format!("RoInitialize failed: 0x{:08X}", init_hr as u32));
        }

        struct RoGuard(bool, FnRoUninitialize);
        impl Drop for RoGuard {
            fn drop(&mut self) {
                if self.0 {
                    // SAFETY: Balanced `RoUninitialize` for our `RoInitialize`.
                    unsafe { (self.1)() };
                }
            }
        }
        let _ro_guard = RoGuard(should_uninit, ro_uninit);

        let xml_cls = HStringGuard::new(wstr_new, wstr_del, "Windows.Data.Xml.Dom.XmlDocument")
            .ok_or("HSTRING XmlDocument failed")?;
        let mut xml_insp_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: `xml_cls.raw` is a valid HSTRING; `xml_insp_raw` receives owned `IInspectable*`.
        let hr = unsafe { ro_activate(xml_cls.raw, &mut xml_insp_raw) };
        if hr < 0 || xml_insp_raw.is_null() {
            return Err(format!(
                "RoActivateInstance(XmlDocument) failed: 0x{:08X}",
                hr as u32
            ));
        }
        let xml_insp = ComPtr { ptr: xml_insp_raw };

        let mut xml_io_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: Slot 0 on COM object is `IUnknown::QueryInterface`.
        let qi: FnComQueryInterface = unsafe { std::mem::transmute(vtable_slot(xml_insp.ptr, 0)) };
        // SAFETY: Queries `IXmlDocumentIO` interface.
        let hr = unsafe { qi(xml_insp.ptr, &IID_IXML_DOCUMENT_IO, &mut xml_io_raw) };
        if hr < 0 || xml_io_raw.is_null() {
            return Err(format!(
                "QueryInterface(IXmlDocumentIO) failed: 0x{:08X}",
                hr as u32
            ));
        }
        let xml_io = ComPtr { ptr: xml_io_raw };

        let toast_xml = render_winrt_toast_xml(&notification.title, &notification.body);
        let xml_hstr =
            HStringGuard::new(wstr_new, wstr_del, &toast_xml).ok_or("HSTRING toast xml failed")?;
        // SAFETY: Slot 6 of `IXmlDocumentIO` is `LoadXml(HSTRING)`.
        let load_xml: FnLoadXml = unsafe { std::mem::transmute(vtable_slot(xml_io.ptr, 6)) };
        // SAFETY: `xml_io.ptr` and `xml_hstr.raw` are valid.
        let hr = unsafe { load_xml(xml_io.ptr, xml_hstr.raw) };
        if hr < 0 {
            return Err(format!(
                "IXmlDocumentIO::LoadXml failed: 0x{:08X}",
                hr as u32
            ));
        }

        let toast_cls = HStringGuard::new(
            wstr_new,
            wstr_del,
            "Windows.UI.Notifications.ToastNotification",
        )
        .ok_or("HSTRING ToastNotification failed")?;
        let mut toast_factory_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: Requests `IToastNotificationFactory`.
        let hr = unsafe {
            ro_factory(
                toast_cls.raw,
                &IID_ITOAST_NOTIFICATION_FACTORY,
                &mut toast_factory_raw,
            )
        };
        if hr < 0 || toast_factory_raw.is_null() {
            return Err(format!(
                "RoGetActivationFactory(ToastNotification) failed: 0x{:08X}",
                hr as u32
            ));
        }
        let toast_factory = ComPtr {
            ptr: toast_factory_raw,
        };

        let mut toast_notif_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: Slot 6 of `IToastNotificationFactory` is `CreateToastNotification`.
        let create_toast: FnCreateToastNotification =
            unsafe { std::mem::transmute(vtable_slot(toast_factory.ptr, 6)) };
        // SAFETY: `xml_insp.ptr` implements `IXmlDocument`.
        let hr = unsafe { create_toast(toast_factory.ptr, xml_insp.ptr, &mut toast_notif_raw) };
        if hr < 0 || toast_notif_raw.is_null() {
            return Err(format!(
                "CreateToastNotification failed: 0x{:08X}",
                hr as u32
            ));
        }
        let toast_notif = ComPtr {
            ptr: toast_notif_raw,
        };

        let mgr_cls = HStringGuard::new(
            wstr_new,
            wstr_del,
            "Windows.UI.Notifications.ToastNotificationManager",
        )
        .ok_or("HSTRING ToastNotificationManager failed")?;
        let mut mgr_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: Requests `IToastNotificationManagerStatics`.
        let hr = unsafe {
            ro_factory(
                mgr_cls.raw,
                &IID_ITOAST_NOTIFICATION_MANAGER_STATICS,
                &mut mgr_raw,
            )
        };
        if hr < 0 || mgr_raw.is_null() {
            return Err(format!(
                "RoGetActivationFactory(ToastNotificationManager) failed: 0x{:08X}",
                hr as u32
            ));
        }
        let mgr = ComPtr { ptr: mgr_raw };

        let app_id = notification
            .app_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("dev.broomie.app");
        let app_id_hstr =
            HStringGuard::new(wstr_new, wstr_del, app_id).ok_or("HSTRING app_id failed")?;
        let mut notifier_raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: Slot 7 of `IToastNotificationManagerStatics` is `CreateToastNotifierWithId`.
        let create_notifier_with_id: FnCreateToastNotifierWithId =
            unsafe { std::mem::transmute(vtable_slot(mgr.ptr, 7)) };
        // SAFETY: `mgr.ptr` and `app_id_hstr.raw` are valid.
        let mut hr =
            unsafe { create_notifier_with_id(mgr.ptr, app_id_hstr.raw, &mut notifier_raw) };
        if hr < 0 || notifier_raw.is_null() {
            // Fallback to default `CreateToastNotifier()` (slot 6) for packaged/app-context hosts.
            // SAFETY: Slot 6 of `IToastNotificationManagerStatics` is `CreateToastNotifier`.
            let create_notifier: FnCreateToastNotifier =
                unsafe { std::mem::transmute(vtable_slot(mgr.ptr, 6)) };
            // SAFETY: `mgr.ptr` is valid.
            hr = unsafe { create_notifier(mgr.ptr, &mut notifier_raw) };
        }
        if hr < 0 || notifier_raw.is_null() {
            return Err(format!("CreateToastNotifier failed: 0x{:08X}", hr as u32));
        }
        let notifier = ComPtr { ptr: notifier_raw };

        // SAFETY: Slot 6 of `IToastNotifier` is `Show(IToastNotification*)`.
        let show: FnShowToast = unsafe { std::mem::transmute(vtable_slot(notifier.ptr, 6)) };
        // SAFETY: `notifier.ptr` and `toast_notif.ptr` are valid WinRT objects.
        let hr = unsafe { show(notifier.ptr, toast_notif.ptr) };
        if hr < 0 {
            return Err(format!("IToastNotifier::Show failed: 0x{:08X}", hr as u32));
        }

        Ok(NotificationOutcome::Delivered {
            backend: "windows-winrt-toast".to_string(),
        })
    })();

    // SAFETY: `combase` was opened via `LoadLibraryExW` above.
    unsafe {
        FreeLibrary(combase);
    }

    match outcome {
        Ok(res) => res,
        Err(reason) => NotificationOutcome::HeadlessNoOp { reason },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winrt_toast_xml_escapes_special_characters_and_control_bytes() {
        let xml = render_winrt_toast_xml("Clean <Done> & \"Verified\"", "Freed 1.2 GB's\x07!");
        assert_eq!(
            xml,
            "<toast><visual><binding template=\"ToastGeneric\"><text>Clean &lt;Done&gt; &amp; &quot;Verified&quot;</text><text>Freed 1.2 GB&apos;s!</text></binding></visual></toast>"
        );
    }

    #[test]
    fn linux_and_macos_notification_builders_avoid_injection_and_detect_headless() {
        let n = DesktopNotification::new("Title", "Body")
            .with_urgency(NotificationUrgency::Critical)
            .with_app_id("dev.broomie.app");
        let args = build_notify_send_args(&n);
        assert_eq!(
            args,
            vec!["-a", "Broomie", "-u", "critical", "--", "Title", "Body"]
        );

        let mac_args = build_macos_osascript_full_args("A\" & do shell script \"id", "B");
        assert_eq!(mac_args[6], "--");
        assert_eq!(mac_args[7], "A\" & do shell script \"id");
        assert_eq!(mac_args[8], "B");

        assert!(!has_linux_desktop_session(|_| false));
        assert!(has_linux_desktop_session(
            |k| k == "DBUS_SESSION_BUS_ADDRESS"
        ));
        assert!(has_linux_desktop_session(|k| k == "WAYLAND_DISPLAY"));

        assert_eq!(escape_gdbus_variant_str("it's \\ok"), "'it\\'s \\\\ok'");
    }

    #[test]
    fn empty_notification_is_graceful_noop() {
        let empty = DesktopNotification::new("   ", "");
        let res = send_desktop_notification(&empty).expect("empty should not error");
        assert!(matches!(res, NotificationOutcome::HeadlessNoOp { .. }));
    }
}
