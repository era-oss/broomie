pub mod service_worker;

pub use service_worker::{PROTECTED_SW_DOMAINS, ServiceWorkerCacheCleaner, is_protected_sw_origin};
