//! Minimal pure-Rust HTTP/TLS client built on `ureq` (`rustls` + platform trust store).
//!
//! Security and resilience guarantees:
//! - Zero automatic startup network calls or ambient `HTTP_PROXY`/`HTTPS_PROXY` inheritance.
//! - Resolved-IP SSRF protection (`loopback`, RFC 1918 / RFC 4193 / CGNAT private ranges,
//!   unspecified/multicast/reserved ranges, and cloud metadata/link-local addresses such as
//!   `169.254.0.0/16`, `fe80::/10`, and `fd00:ec2::254` blocked by default), pinned directly to the
//!   validated socket addresses passed into the transport connector (eliminating DNS rebinding TOCTOU)
//!   and re-verified on redirect targets.
//! - Explicit opt-in [`SsrfPolicy::allowed_private_cidrs`] for homelab LAN endpoints while still
//!   blocking link-local metadata and unspecified/multicast ranges.
//! - Explicit global/connect timeouts, cooperative [`CancellationToken`] cancellation, and strict
//!   streaming byte caps (`max_response_bytes`) that bound RAM usage even on large downloads.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio_util::sync::CancellationToken;
use ureq::Agent;
use ureq::config::{Config, RedirectAuthHeaders};
use ureq::http::{Method, Uri};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{ConnectionDetails, Connector, DefaultConnector, NextTimeout};

/// Default User-Agent string sent when [`HttpRequestOptions::user_agent`] is unset.
pub const DEFAULT_USER_AGENT: &str = concat!("broomie/", env!("CARGO_PKG_VERSION"));

const STREAM_CHUNK_BYTES: usize = 16 * 1024;
const ERROR_PREVIEW_BYTES: u64 = 4096;
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);
const CANCEL_POLL_MAX_INTERVAL: Duration = Duration::from_millis(200);
const MAX_POOLED_AGENTS_TOTAL: usize = 16;
const MAX_POOLED_AGENTS_PER_KEY: usize = 4;

/// Supported HTTP methods for [`execute`] and [`stream_to_writer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Head,
}

impl HttpMethod {
    fn as_ureq_method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Head => Method::HEAD,
        }
    }
}

/// IPv4 or IPv6 CIDR block used for SSRF private-network allowlisting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    /// Constructs a canonical masked IPv4 CIDR block.
    pub fn new_v4(addr: Ipv4Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 32 {
            return Err(format!("invalid IPv4 CIDR prefix /{prefix}"));
        }
        let mask = v4_mask(prefix);
        let network = u32::from(addr) & mask;
        Ok(Self::V4 { network, prefix })
    }

    /// Constructs a canonical masked IPv6 CIDR block.
    pub fn new_v6(addr: Ipv6Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 128 {
            return Err(format!("invalid IPv6 CIDR prefix /{prefix}"));
        }
        let mask = v6_mask(prefix);
        let network = u128::from(addr) & mask;
        Ok(Self::V6 { network, prefix })
    }

    /// Parses an IPv4 or IPv6 CIDR string (a bare IP without `/prefix` defaults to host prefix).
    pub fn parse(raw: &str) -> Result<Self, String> {
        raw.parse()
    }

    /// Returns true if `ip` (including IPv4-mapped IPv6 addresses for V4 CIDRs) is contained in `self`.
    pub fn contains(self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        match (self, normalized) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                (u32::from(v4) & v4_mask(prefix)) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                (u128::from(v6) & v6_mask(prefix)) == network
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("empty CIDR".to_string());
        }
        match trimmed.split_once('/') {
            Some((addr_str, prefix_str)) => {
                let ip: IpAddr = addr_str
                    .parse()
                    .map_err(|_| format!("invalid IP address in CIDR `{trimmed}`"))?;
                let prefix: u8 = prefix_str
                    .parse()
                    .map_err(|_| format!("invalid CIDR prefix in `{trimmed}`"))?;
                match ip {
                    IpAddr::V4(v4) => Self::new_v4(v4, prefix),
                    IpAddr::V6(v6) => Self::new_v6(v6, prefix),
                }
            }
            None => {
                let ip: IpAddr = trimmed
                    .parse()
                    .map_err(|_| format!("invalid IP/CIDR `{trimmed}`"))?;
                match ip {
                    IpAddr::V4(v4) => Self::new_v4(v4, 32),
                    IpAddr::V6(v6) => Self::new_v6(v6, 128),
                }
            }
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { network, prefix } => {
                write!(f, "{}/{prefix}", Ipv4Addr::from(network))
            }
            Self::V6 { network, prefix } => {
                write!(f, "{}/{prefix}", Ipv6Addr::from(network))
            }
        }
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Outbound SSRF protection policy checked against all resolved destination IPs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SsrfPolicy {
    /// Block loopback addresses (`127.0.0.0/8`, `::1`). Default: `true`.
    pub block_loopback: bool,
    /// Block private / CGNAT / ULA ranges (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`).
    /// Default: `true`.
    pub block_private: bool,
    /// Block link-local and cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
    /// `100.100.100.200`). Default: `true`.
    pub block_link_local: bool,
    /// Restrict resolved destinations strictly to loopback addresses (`127.0.0.0/8`, `::1`),
    /// enforced at connect time inside [`SsrfSafeResolver`] to defeat DNS rebinding.
    /// Default: `false`.
    pub loopback_only: bool,
    /// Explicit private/loopback CIDRs opted into by callers (for example homelab LAN servers).
    /// Link-local metadata, unspecified, and multicast addresses remain blocked regardless.
    pub allowed_private_cidrs: Vec<IpCidr>,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self::public_only()
    }
}

impl SsrfPolicy {
    /// Strict default policy permitting only globally routable public IPs.
    pub fn public_only() -> Self {
        Self {
            block_loopback: true,
            block_private: true,
            block_link_local: true,
            loopback_only: false,
            allowed_private_cidrs: Vec::new(),
        }
    }

    /// Strict public-only policy plus explicit private/loopback CIDRs for opt-in endpoints.
    pub fn with_allowed_private_cidrs(cidrs: Vec<IpCidr>) -> Self {
        Self {
            allowed_private_cidrs: cidrs,
            ..Self::public_only()
        }
    }

    /// Opt-in policy allowing localhost and RFC1918/RFC4193 LAN subnets (such as local or homelab
    /// Ollama instances) while still blocking cloud metadata, unspecified, and multicast ranges.
    pub fn allow_local_and_private_lan() -> Self {
        Self {
            block_loopback: false,
            block_private: false,
            block_link_local: true,
            loopback_only: false,
            allowed_private_cidrs: Vec::new(),
        }
    }

    /// Strict loopback-only policy (`127.0.0.0/8`, `::1`) enforced at connect time to prevent
    /// DNS rebinding from reaching public, LAN, or metadata endpoints.
    pub fn loopback_only() -> Self {
        Self {
            block_loopback: false,
            block_private: true,
            block_link_local: true,
            loopback_only: true,
            allowed_private_cidrs: Vec::new(),
        }
    }

    /// Validates a single resolved destination IP address against this policy.
    pub fn check_ip(&self, ip: IpAddr) -> Result<(), &'static str> {
        let normalized = normalize_ip(ip);
        if is_always_blocked_ip(normalized) {
            return Err(
                "non-routable, unspecified, multicast, or cloud-metadata IP blocked by SSRF policy",
            );
        }
        if is_link_local_ip(normalized) && self.block_link_local {
            return Err("link-local IP blocked by SSRF policy");
        }
        if self.loopback_only && !is_loopback_ip(normalized) {
            return Err("non-loopback IP blocked by loopback-only SSRF policy");
        }

        let explicitly_allowed = self
            .allowed_private_cidrs
            .iter()
            .any(|cidr| cidr.contains(normalized));
        if explicitly_allowed {
            return Ok(());
        }

        if is_loopback_ip(normalized) && self.block_loopback {
            return Err("loopback IP blocked by SSRF policy");
        }
        if is_private_or_shared_ip(normalized) && self.block_private {
            return Err("private or non-public IP blocked by SSRF policy");
        }
        Ok(())
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let u = u32::from(v4);
            // 0.0.0.0/8 ("this network")
            octets[0] == 0
                // Broadcast / limited broadcast
                || v4.is_broadcast()
                // Multicast 224.0.0.0/4
                || v4.is_multicast()
                // Cloud metadata IPv4 endpoints (AWS/GCP/Azure link-local + Alibaba metadata)
                || (octets[0] == 169 && octets[1] == 254)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                // IETF protocol assignments (192.0.0.0/24), TEST-NET-1/2/3, benchmarking, reserved 240/4
                || (u & 0xFFFF_FF00) == 0xC000_0000
                || v4.is_documentation()
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                // AWS IPv6 metadata fd00:ec2::254
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                // IPv6 documentation 2001:db8::/32
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        }
    }
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_private_or_shared_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_private()
                // CGNAT 100.64.0.0/10
                || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            // ULA fc00::/7
            (v6.segments()[0] & 0xFE00) == 0xFC00
        }
    }
}

/// Request options for [`execute`] and [`stream_to_writer`].
#[derive(Debug, Clone)]
pub struct HttpRequestOptions {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
    pub connect_timeout: Option<Duration>,
    pub max_response_bytes: u64,
    pub max_redirects: u32,
    pub https_only: bool,
    pub ssrf_policy: SsrfPolicy,
    pub user_agent: Option<String>,
    /// Optional allowlist of hosts permitted on HTTP redirect hops (`None` permits any host that
    /// passes `https_only` and `ssrf_policy`). Entries without a leading dot match exact hosts
    /// case-insensitively; entries with a leading dot (e.g. `.example.com`) match subdomains
    /// case-insensitively.
    pub allowed_redirect_hosts: Option<Vec<String>>,
}

impl HttpRequestOptions {
    /// Creates sensible hardened defaults for a GET request (`https_only = true`, public-only SSRF).
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: Vec::new(),
            body: None,
            timeout: Duration::from_secs(30),
            connect_timeout: Some(Duration::from_secs(10)),
            max_response_bytes: 8 * 1024 * 1024,
            max_redirects: 5,
            https_only: true,
            ssrf_policy: SsrfPolicy::public_only(),
            user_agent: None,
            allowed_redirect_hosts: None,
        }
    }

    /// Creates sensible hardened defaults for a POST request (`https_only = true`, public-only SSRF).
    pub fn post(url: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: Vec::new(),
            body: Some(body),
            timeout: Duration::from_secs(30),
            connect_timeout: Some(Duration::from_secs(10)),
            max_response_bytes: 8 * 1024 * 1024,
            max_redirects: 0,
            https_only: true,
            ssrf_policy: SsrfPolicy::public_only(),
            user_agent: None,
            allowed_redirect_hosts: None,
        }
    }
}

/// Buffered HTTP response returned by [`execute`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Case-insensitive header lookup returning the first matching header value.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Lossy UTF-8 string view of the response body.
    pub fn text_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

/// Streaming HTTP response metadata returned by [`stream_to_writer`].
#[derive(Debug, Clone)]
pub struct HttpStreamSummary {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub bytes_written: u64,
}

impl HttpStreamSummary {
    /// Case-insensitive header lookup returning the first matching header value.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Errors produced by the pure-Rust HTTP/TLS client.
#[derive(Debug, Error)]
pub enum HttpClientError {
    #[error("invalid HTTP URL: {0}")]
    InvalidUrl(String),
    #[error("invalid HTTP header: {0}")]
    InvalidHeader(String),
    #[error("HTTPS is required by policy for URL `{0}`")]
    HttpsRequired(String),
    #[error("SSRF policy blocked request to `{host}` ({ip}): {reason}")]
    SsrfBlocked {
        host: String,
        ip: IpAddr,
        reason: String,
    },
    #[error("HTTP redirect target host `{host}` is not allowed by redirect host policy")]
    RedirectHostNotAllowed { host: String },
    #[error("DNS resolution failed: {0}")]
    DnsResolutionFailed(String),
    #[error("HTTP request cancelled")]
    Cancelled,
    #[error("HTTP request timed out: {0}")]
    Timeout(String),
    #[error("too many HTTP redirects")]
    TooManyRedirects,
    #[error("HTTP response exceeded maximum size of {limit} bytes")]
    ResponseTooLarge { limit: u64, observed: Option<u64> },
    #[error("HTTP status {status}: {body_preview}")]
    HttpStatus { status: u16, body_preview: String },
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP transport error: {0}")]
    Transport(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone)]
enum ResolverRejection {
    Ssrf {
        host: String,
        ip: IpAddr,
        reason: String,
    },
    RedirectHostNotAllowed {
        host: String,
    },
}

#[derive(Debug)]
struct SsrfBlockedMarker(String);

impl fmt::Display for SsrfBlockedMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SsrfBlockedMarker {}

fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_trailing_dot = unbracketed.strip_suffix('.').unwrap_or(unbracketed);
    if without_trailing_dot.is_empty()
        || without_trailing_dot.starts_with('.')
        || without_trailing_dot.ends_with('.')
        || without_trailing_dot.contains("..")
    {
        return None;
    }
    Some(without_trailing_dot.to_ascii_lowercase())
}

fn match_allowlist_pattern(host_lower: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some(domain_tail) = trimmed.strip_prefix('.') {
        let domain_tail = domain_tail.strip_suffix('.').unwrap_or(domain_tail);
        if domain_tail.is_empty()
            || domain_tail.starts_with('.')
            || domain_tail.ends_with('.')
            || domain_tail.contains("..")
        {
            return false;
        }
        let suffix = format!(".{}", domain_tail.to_ascii_lowercase());
        host_lower.len() > suffix.len() && host_lower.ends_with(&suffix)
    } else {
        let Some(pat_norm) = normalize_host(trimmed) else {
            return false;
        };
        host_lower == pat_norm
    }
}

/// Checks whether a redirect target `host` matches at least one entry in `allowed_hosts`.
///
/// Entries without a leading dot match exact hosts case-insensitively; entries with a leading
/// dot (for example `.githubusercontent.com`) match any subdomain case-insensitively without
/// matching the bare apex domain.
#[must_use]
pub fn is_redirect_host_allowed(host: &str, allowed_hosts: &[String]) -> bool {
    let Some(host_lower) = normalize_host(host) else {
        return false;
    };
    allowed_hosts
        .iter()
        .any(|pattern| match_allowlist_pattern(&host_lower, pattern))
}

struct RequestResolverCtx {
    allowed_redirect_hosts: Option<Vec<String>>,
    resolve_count: usize,
    rejection: Option<ResolverRejection>,
}

thread_local! {
    static CURRENT_REQUEST_RESOLVER_CTX: RefCell<Option<RequestResolverCtx>> =
        const { RefCell::new(None) };
}

struct RequestResolverGuard;

impl RequestResolverGuard {
    fn enter(allowed_redirect_hosts: Option<Vec<String>>) -> Self {
        CURRENT_REQUEST_RESOLVER_CTX.with(|slot| {
            *slot.borrow_mut() = Some(RequestResolverCtx {
                allowed_redirect_hosts,
                resolve_count: 0,
                rejection: None,
            });
        });
        Self
    }

    fn take_rejection(&self) -> Option<ResolverRejection> {
        CURRENT_REQUEST_RESOLVER_CTX.with(|slot| {
            slot.borrow_mut()
                .as_mut()
                .and_then(|ctx| ctx.rejection.take())
        })
    }
}

impl Drop for RequestResolverGuard {
    fn drop(&mut self) {
        CURRENT_REQUEST_RESOLVER_CTX.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

#[derive(Debug)]
struct SsrfSafeResolver {
    policy: SsrfPolicy,
    inner: DefaultResolver,
}

impl SsrfSafeResolver {
    fn new(policy: SsrfPolicy) -> Self {
        Self {
            policy,
            inner: DefaultResolver::default(),
        }
    }
}

impl Resolver for SsrfSafeResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().unwrap_or_default().to_string();
        let redirect_blocked = CURRENT_REQUEST_RESOLVER_CTX.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(ctx) = borrow.as_mut() else {
                return false;
            };
            let hop_index = ctx.resolve_count;
            ctx.resolve_count = ctx.resolve_count.saturating_add(1);
            if hop_index > 0
                && let Some(allowed_hosts) = &ctx.allowed_redirect_hosts
                && !is_redirect_host_allowed(&host, allowed_hosts)
            {
                ctx.rejection =
                    Some(ResolverRejection::RedirectHostNotAllowed { host: host.clone() });
                return true;
            }
            false
        });
        if redirect_blocked {
            let msg = format!("redirect host `{host}` is not allowed by redirect host policy");
            return Err(ureq::Error::Other(Box::new(SsrfBlockedMarker(msg))));
        }

        let resolved = self
            .inner
            .resolve(uri, config, timeout)
            .map_err(classify_resolver_error)?;
        for addr in &resolved {
            if let Err(reason) = self.policy.check_ip(addr.ip()) {
                let msg = format!("SSRF blocked `{host}` ({}): {reason}", addr.ip());
                CURRENT_REQUEST_RESOLVER_CTX.with(|slot| {
                    if let Some(ctx) = slot.borrow_mut().as_mut() {
                        ctx.rejection = Some(ResolverRejection::Ssrf {
                            host: host.clone(),
                            ip: addr.ip(),
                            reason: reason.to_string(),
                        });
                    }
                });
                return Err(ureq::Error::Other(Box::new(SsrfBlockedMarker(msg))));
            }
        }
        Ok(resolved)
    }
}

/// Validates and parses an HTTP(S) URL against basic sanity and `https_only` rules.
fn validate_request_url(url: &str, https_only: bool) -> Result<Uri, HttpClientError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(HttpClientError::InvalidUrl(
            "URL must be non-empty without control characters".to_string(),
        ));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| HttpClientError::InvalidUrl(format!("{e}")))?;
    let Some(scheme) = uri.scheme_str() else {
        return Err(HttpClientError::InvalidUrl(
            "URL is missing scheme".to_string(),
        ));
    };
    if uri.authority().is_none() || uri.host().is_none_or(str::is_empty) {
        return Err(HttpClientError::InvalidUrl(
            "URL is missing host".to_string(),
        ));
    }
    if scheme.eq_ignore_ascii_case("https") {
        return Ok(uri);
    }
    if scheme.eq_ignore_ascii_case("http") {
        if https_only {
            return Err(HttpClientError::HttpsRequired(trimmed.to_string()));
        }
        return Ok(uri);
    }
    Err(HttpClientError::InvalidUrl(format!(
        "unsupported URL scheme `{scheme}`"
    )))
}

#[derive(Debug, Clone)]
struct SharedConnector(Arc<DefaultConnector>);

impl Connector<()> for SharedConnector {
    type Out = <DefaultConnector as Connector<()>>::Out;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        self.0.connect(details, chained)
    }
}

fn shared_tls_config() -> &'static TlsConfig {
    static TLS_CONFIG: OnceLock<TlsConfig> = OnceLock::new();
    TLS_CONFIG.get_or_init(|| {
        TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .build()
    })
}

fn shared_connector() -> SharedConnector {
    static CONNECTOR: OnceLock<Arc<DefaultConnector>> = OnceLock::new();
    SharedConnector(Arc::clone(
        CONNECTOR.get_or_init(|| Arc::new(DefaultConnector::default())),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AgentPoolKey {
    https_only: bool,
    ssrf_policy: SsrfPolicy,
}

#[derive(Default)]
struct AgentPoolState {
    idle: HashMap<AgentPoolKey, Vec<Agent>>,
    total_idle: usize,
}

/// Exclusive checkout pool of `ureq::Agent` instances keyed by `(https_only, SsrfPolicy)`.
///
/// Each in-flight request exclusively owns its checked-out `Agent`, so cancelling one request
/// (which calls `Agent::shutdown()`) never interrupts concurrent requests sharing the same policy
/// tier, and no mutable per-request resolver state is ever shared across threads.
struct AgentPool {
    state: Mutex<AgentPoolState>,
}

impl AgentPool {
    fn shared() -> &'static Self {
        static POOL: OnceLock<AgentPool> = OnceLock::new();
        POOL.get_or_init(|| Self {
            state: Mutex::new(AgentPoolState::default()),
        })
    }

    fn checkout(&self, key: &AgentPoolKey) -> Agent {
        if let Ok(mut guard) = self.state.lock()
            && let Some(bucket) = guard.idle.get_mut(key)
            && let Some(agent) = bucket.pop()
        {
            guard.total_idle = guard.total_idle.saturating_sub(1);
            return agent;
        }
        let cfg = Config::builder()
            .https_only(key.https_only)
            .http_status_as_error(false)
            .redirect_auth_headers(RedirectAuthHeaders::Never)
            .proxy(None)
            .tls_config(shared_tls_config().clone())
            .build();
        let resolver = SsrfSafeResolver::new(key.ssrf_policy.clone());
        Agent::with_parts(cfg, shared_connector(), resolver)
    }

    fn checkin(&self, key: AgentPoolKey, agent: Agent) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.total_idle >= MAX_POOLED_AGENTS_TOTAL {
                return;
            }
            let bucket = guard.idle.entry(key).or_default();
            if bucket.len() < MAX_POOLED_AGENTS_PER_KEY {
                bucket.push(agent);
                guard.total_idle = guard.total_idle.saturating_add(1);
            }
        }
    }

    #[cfg(test)]
    fn idle_count(&self, key: &AgentPoolKey) -> usize {
        self.state
            .lock()
            .ok()
            .and_then(|g| g.idle.get(key).map(Vec::len))
            .unwrap_or(0)
    }
}

struct PooledAgentLease {
    key: Option<AgentPoolKey>,
    agent: Option<Agent>,
    reusable: bool,
}

impl PooledAgentLease {
    fn acquire(key: AgentPoolKey) -> Self {
        let agent = AgentPool::shared().checkout(&key);
        Self {
            key: Some(key),
            agent: Some(agent),
            reusable: true,
        }
    }

    fn agent(&self) -> &Agent {
        // Always `Some` until `Drop`.
        self.agent.as_ref().unwrap_or_else(|| unreachable!())
    }

    fn mark_poisoned(&mut self) {
        self.reusable = false;
    }
}

impl Drop for PooledAgentLease {
    fn drop(&mut self) {
        if self.reusable
            && let (Some(key), Some(agent)) = (self.key.take(), self.agent.take())
        {
            AgentPool::shared().checkin(key, agent);
        }
    }
}

struct CancelEntry {
    id: u64,
    cancel: CancellationToken,
    agent: Agent,
    was_shutdown: Arc<AtomicBool>,
}

struct CancelWatcherState {
    entries: Vec<CancelEntry>,
    next_id: u64,
    thread_started: bool,
}

struct CancelWatcher {
    state: Mutex<CancelWatcherState>,
    cvar: Condvar,
}

impl CancelWatcher {
    fn shared() -> &'static Self {
        static WATCHER: OnceLock<CancelWatcher> = OnceLock::new();
        WATCHER.get_or_init(|| Self {
            state: Mutex::new(CancelWatcherState {
                entries: Vec::new(),
                next_id: 1,
                thread_started: false,
            }),
            cvar: Condvar::new(),
        })
    }

    fn ensure_thread_started_with_locked<F>(guard: &mut CancelWatcherState, spawn_fn: F) -> bool
    where
        F: FnOnce() -> io::Result<()>,
    {
        if guard.thread_started {
            return true;
        }
        if spawn_fn().is_ok() {
            guard.thread_started = true;
            true
        } else {
            false
        }
    }

    fn run(&self) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut poll_interval = CANCEL_POLL_INTERVAL;
        loop {
            if guard.entries.is_empty() {
                poll_interval = CANCEL_POLL_INTERVAL;
                guard = match self.cvar.wait(guard) {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                continue;
            }
            let mut to_shutdown = Vec::new();
            let mut idx = 0;
            while idx < guard.entries.len() {
                if guard.entries[idx].cancel.is_cancelled() {
                    let entry = guard.entries.swap_remove(idx);
                    entry.was_shutdown.store(true, Ordering::Release);
                    to_shutdown.push(entry.agent);
                } else {
                    idx += 1;
                }
            }
            if !to_shutdown.is_empty() {
                poll_interval = CANCEL_POLL_INTERVAL;
                drop(guard);
                for agent in to_shutdown {
                    agent.shutdown();
                }
                guard = match self.state.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                continue;
            }
            let (next_guard, wait_res) = match self.cvar.wait_timeout(guard, poll_interval) {
                Ok(res) => res,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard = next_guard;
            poll_interval = if wait_res.timed_out() {
                (poll_interval.saturating_mul(2)).min(CANCEL_POLL_MAX_INTERVAL)
            } else {
                CANCEL_POLL_INTERVAL
            };
        }
    }

    fn register(
        &'static self,
        agent: &Agent,
        cancel: &CancellationToken,
        was_shutdown: &Arc<AtomicBool>,
    ) -> Option<u64> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let started = Self::ensure_thread_started_with_locked(&mut guard, || {
            std::thread::Builder::new()
                .name("broomie-http-cancel".to_string())
                .spawn(move || self.run())
                .map(|_| ())
        });
        if !started {
            return None;
        }
        let was_empty = guard.entries.is_empty();
        let id = guard.next_id;
        guard.next_id = guard.next_id.wrapping_add(1).max(1);
        guard.entries.push(CancelEntry {
            id,
            cancel: cancel.clone(),
            agent: agent.clone(),
            was_shutdown: Arc::clone(was_shutdown),
        });
        if was_empty {
            self.cvar.notify_one();
        }
        Some(id)
    }

    fn unregister(&self, id: u64) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(pos) = guard.entries.iter().position(|e| e.id == id) {
            guard.entries.swap_remove(pos);
        }
    }
}

struct CancelRegistration {
    watcher: &'static CancelWatcher,
    id: Option<u64>,
    was_shutdown: Arc<AtomicBool>,
}

impl CancelRegistration {
    fn new(agent: &Agent, cancel: &CancellationToken) -> Self {
        let watcher = CancelWatcher::shared();
        let was_shutdown = Arc::new(AtomicBool::new(false));
        let id = watcher.register(agent, cancel, &was_shutdown);
        Self {
            watcher,
            id,
            was_shutdown,
        }
    }

    fn was_shutdown(&self) -> bool {
        self.was_shutdown.load(Ordering::Acquire)
    }
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.watcher.unregister(id);
        }
    }
}

#[derive(Clone)]
struct RedirectHopParams {
    method: HttpMethod,
    uri: Uri,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    https_only: bool,
    max_redirects: u32,
    timeout: Duration,
    connect_timeout: Duration,
    user_agent: String,
    allowed_redirect_hosts: Option<Vec<String>>,
}

type BuiltHttpCall = (
    PooledAgentLease,
    RedirectHopParams,
    ureq::http::Request<Vec<u8>>,
);

fn validate_headers(headers: &[(String, String)]) -> Result<(), HttpClientError> {
    for (key, value) in headers {
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(HttpClientError::InvalidHeader(format!(
                "control character in header `{key}`"
            )));
        }
    }
    Ok(())
}

fn configure_ureq_request(
    agent: &Agent,
    params: &RedirectHopParams,
    body: Vec<u8>,
    max_redirects: u32,
    timeout: Duration,
    connect_timeout: Duration,
) -> Result<ureq::http::Request<Vec<u8>>, HttpClientError> {
    validate_headers(&params.headers)?;
    let mut req_builder = ureq::http::Request::builder()
        .method(params.method.as_ureq_method())
        .uri(params.uri.clone());
    for (key, value) in &params.headers {
        req_builder = req_builder.header(key.as_str(), value.as_str());
    }
    let raw_request = req_builder
        .body(body)
        .map_err(|e| HttpClientError::InvalidHeader(format!("{e}")))?;

    Ok(agent
        .configure_request(raw_request)
        .https_only(params.https_only)
        .http_status_as_error(false)
        .max_redirects(max_redirects)
        .max_redirects_will_error(max_redirects > 0)
        .redirect_auth_headers(RedirectAuthHeaders::Never)
        .timeout_global(Some(timeout))
        .timeout_resolve(Some(connect_timeout))
        .timeout_connect(Some(connect_timeout))
        .user_agent(params.user_agent.as_str())
        .build())
}

fn has_uri_scheme(raw: &str) -> bool {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    for ch in chars {
        if ch == ':' {
            return true;
        }
        if matches!(ch, '/' | '?' | '#') {
            return false;
        }
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.')) {
            return false;
        }
    }
    false
}

fn resolve_redirect_location(
    base: &Uri,
    location: &str,
    https_only: bool,
) -> Result<Uri, HttpClientError> {
    let trimmed = location.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(HttpClientError::InvalidUrl(
            "redirect Location header is empty or contains control characters".to_string(),
        ));
    }
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let candidate = if has_uri_scheme(without_fragment) {
        without_fragment.to_string()
    } else {
        let scheme = base.scheme_str().unwrap_or("https");
        if without_fragment.starts_with("//") {
            format!("{scheme}:{without_fragment}")
        } else {
            let Some(authority) = base.authority() else {
                return Err(HttpClientError::InvalidUrl(
                    "base URI missing authority for relative redirect".to_string(),
                ));
            };
            if without_fragment.starts_with('/') {
                format!("{scheme}://{authority}{without_fragment}")
            } else if without_fragment.starts_with('?') {
                format!("{scheme}://{authority}{}{without_fragment}", base.path())
            } else {
                let base_path = base.path();
                let dir = match base_path.rfind('/') {
                    Some(idx) => &base_path[..=idx],
                    None => "/",
                };
                format!("{scheme}://{authority}{dir}{without_fragment}")
            }
        }
    };
    validate_request_url(&candidate, https_only)
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn run_request_with_redirect_policy(
    active_agent: &Agent,
    initial_request: ureq::http::Request<Vec<u8>>,
    mut params: RedirectHopParams,
    cancel: &CancellationToken,
) -> Result<ureq::http::Response<ureq::Body>, HttpClientError> {
    let Some(allowed_hosts) = params.allowed_redirect_hosts.take() else {
        let resolver_guard = RequestResolverGuard::enter(None);
        let response = active_agent
            .run(initial_request)
            .map_err(|e| map_ureq_error(e, resolver_guard.take_rejection(), cancel))?;
        drop(resolver_guard);
        return Ok(response);
    };

    if params.max_redirects == 0 {
        let resolver_guard = RequestResolverGuard::enter(None);
        let response = active_agent
            .run(initial_request)
            .map_err(|e| map_ureq_error(e, resolver_guard.take_rejection(), cancel))?;
        drop(resolver_guard);
        return Ok(response);
    }

    let deadline = Instant::now() + params.timeout;
    let mut current = params;
    let mut redirects_followed = 0u32;
    let mut next_request = Some(initial_request);

    loop {
        if cancel.is_cancelled() {
            return Err(HttpClientError::Cancelled);
        }
        let req = match next_request.take() {
            Some(r) => r,
            None => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(HttpClientError::Timeout(
                        "redirect chain exceeded global timeout".to_string(),
                    ));
                }
                let connect_timeout = current
                    .connect_timeout
                    .min(remaining)
                    .max(Duration::from_millis(1));
                configure_ureq_request(
                    active_agent,
                    &current,
                    current.body.clone(),
                    0,
                    remaining,
                    connect_timeout,
                )?
            }
        };

        // Keep `RequestResolverGuard` active with `None` so `SsrfSafeResolver` still records
        // `ResolverRejection::Ssrf` for every dialed hop; `allowed_redirect_hosts` is checked
        // explicitly below before dialing so keep-alive connection reuse can never bypass it.
        let resolver_guard = RequestResolverGuard::enter(None);
        let response = active_agent
            .run(req)
            .map_err(|e| map_ureq_error(e, resolver_guard.take_rejection(), cancel))?;
        drop(resolver_guard);

        let status = response.status().as_u16();
        if !is_redirect_status(status) {
            return Ok(response);
        }
        let Some(location_hdr) = response
            .headers()
            .get(ureq::http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
        else {
            return Ok(response);
        };
        drop(response);

        if redirects_followed >= current.max_redirects {
            return Err(HttpClientError::TooManyRedirects);
        }

        let next_uri = resolve_redirect_location(&current.uri, &location_hdr, current.https_only)?;
        let next_host = next_uri.host().unwrap_or_default().to_string();
        if !is_redirect_host_allowed(&next_host, &allowed_hosts) {
            return Err(HttpClientError::RedirectHostNotAllowed { host: next_host });
        }

        let same_host = current
            .uri
            .host()
            .is_some_and(|h| h.eq_ignore_ascii_case(&next_host));
        let drop_body =
            status == 303 || (matches!(status, 301 | 302) && current.method == HttpMethod::Post);
        if drop_body {
            current.method = HttpMethod::Get;
            current.body.clear();
        }
        current.headers.retain(|(name, _)| {
            if name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("proxy-authorization")
            {
                return false;
            }
            if !same_host && name.eq_ignore_ascii_case("cookie") {
                return false;
            }
            if drop_body
                && (name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("content-type")
                    || name.eq_ignore_ascii_case("transfer-encoding"))
            {
                return false;
            }
            true
        });

        current.uri = next_uri;
        redirects_followed = redirects_followed.saturating_add(1);
    }
}

fn build_agent_and_request_with_body(
    opts: &HttpRequestOptions,
    body: Vec<u8>,
    allowed_redirect_hosts: Option<Vec<String>>,
) -> Result<BuiltHttpCall, HttpClientError> {
    let uri = validate_request_url(&opts.url, opts.https_only)?;
    let timeout = if opts.timeout.is_zero() {
        Duration::from_millis(1)
    } else {
        opts.timeout
    };
    let connect_timeout = opts
        .connect_timeout
        .unwrap_or(timeout)
        .min(timeout)
        .max(Duration::from_millis(1));

    let pool_key = AgentPoolKey {
        https_only: opts.https_only,
        ssrf_policy: opts.ssrf_policy.clone(),
    };
    let lease = PooledAgentLease::acquire(pool_key);

    let ua = opts
        .user_agent
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_USER_AGENT)
        .to_string();

    // When `allowed_redirect_hosts` is set and redirects are enabled, disable ureq's automatic
    // redirect follower (`max_redirects = 0`) so keep-alive connection reuse can never bypass the
    // per-hop host allowlist check.
    let ureq_max_redirects = if allowed_redirect_hosts.is_some() {
        0
    } else {
        opts.max_redirects
    };

    let saved_body = if allowed_redirect_hosts.is_some() && opts.max_redirects > 0 {
        body.clone()
    } else {
        Vec::new()
    };
    let params = RedirectHopParams {
        method: opts.method,
        uri,
        headers: opts.headers.clone(),
        body: saved_body,
        https_only: opts.https_only,
        max_redirects: opts.max_redirects,
        timeout,
        connect_timeout,
        user_agent: ua,
        allowed_redirect_hosts,
    };

    let request = configure_ureq_request(
        lease.agent(),
        &params,
        body,
        ureq_max_redirects,
        timeout,
        connect_timeout,
    )?;

    Ok((lease, params, request))
}

fn with_cancellation_watcher<F, T>(
    lease: &mut PooledAgentLease,
    cancel: &CancellationToken,
    op: F,
) -> Result<T, HttpClientError>
where
    F: FnOnce(&Agent) -> Result<T, HttpClientError>,
{
    if cancel.is_cancelled() {
        return Err(HttpClientError::Cancelled);
    }

    let registration = CancelRegistration::new(lease.agent(), cancel);
    let result = op(lease.agent());
    let was_shutdown = registration.was_shutdown();
    drop(registration);

    if was_shutdown || cancel.is_cancelled() {
        lease.mark_poisoned();
        Err(HttpClientError::Cancelled)
    } else {
        result
    }
}

fn collect_headers(response: &ureq::http::Response<ureq::Body>) -> Vec<(String, String)> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in response.headers() {
        if let Ok(text) = value.to_str() {
            grouped
                .entry(name.as_str().to_ascii_lowercase())
                .or_default()
                .push(text.to_string());
        }
    }
    grouped
        .into_iter()
        .map(|(k, vals)| (k, vals.join(", ")))
        .collect()
}

// `DefaultResolver` forwards getaddrinfo failures via `ToSocketAddrs` as I/O errors,
// including macOS's “nodename nor servname provided, or not known”. These are only
// DNS errors at the resolver boundary, not arbitrary I/O failures on the connection.
fn classify_resolver_error(err: ureq::Error) -> ureq::Error {
    match err {
        ureq::Error::Io(err) if err.raw_os_error().is_none() => ureq::Error::Other(Box::new(
            HttpClientError::DnsResolutionFailed(err.to_string()),
        )),
        other => other,
    }
}

fn map_ureq_error(
    err: ureq::Error,
    rejection: Option<ResolverRejection>,
    cancel: &CancellationToken,
) -> HttpClientError {
    if cancel.is_cancelled() {
        return HttpClientError::Cancelled;
    }
    if let Some(rej) = rejection {
        return match rej {
            ResolverRejection::Ssrf { host, ip, reason } => {
                HttpClientError::SsrfBlocked { host, ip, reason }
            }
            ResolverRejection::RedirectHostNotAllowed { host } => {
                HttpClientError::RedirectHostNotAllowed { host }
            }
        };
    }
    match err {
        ureq::Error::RequireHttpsOnly(u) => HttpClientError::HttpsRequired(u),
        ureq::Error::BadUri(msg) => HttpClientError::InvalidUrl(msg),
        ureq::Error::HostNotFound => {
            HttpClientError::DnsResolutionFailed("host could not be resolved".to_string())
        }
        ureq::Error::Timeout(kind) => HttpClientError::Timeout(format!("{kind:?}")),
        ureq::Error::TooManyRedirects => HttpClientError::TooManyRedirects,
        ureq::Error::BodyExceedsLimit(limit) => HttpClientError::ResponseTooLarge {
            limit,
            observed: None,
        },
        ureq::Error::StatusCode(code) => HttpClientError::HttpStatus {
            status: code,
            body_preview: String::new(),
        },
        ureq::Error::Tls(msg) => HttpClientError::Tls(msg.to_string()),
        ureq::Error::Pem(e) => HttpClientError::Tls(format!("{e:?}")),
        ureq::Error::Rustls(e) => HttpClientError::Tls(format!("{e}")),
        ureq::Error::Io(io_err) => map_io_error(io_err, cancel),
        ureq::Error::Other(source) => match source.downcast::<HttpClientError>() {
            Ok(err) => *err,
            Err(source) => HttpClientError::Transport(ureq::Error::Other(source).to_string()),
        },
        other => HttpClientError::Transport(other.to_string()),
    }
}

fn map_io_error(io_err: io::Error, cancel: &CancellationToken) -> HttpClientError {
    if cancel.is_cancelled() {
        return HttpClientError::Cancelled;
    }
    if let Some(ureq_err) = io_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ureq::Error>())
    {
        match ureq_err {
            ureq::Error::BodyExceedsLimit(limit) => {
                return HttpClientError::ResponseTooLarge {
                    limit: *limit,
                    observed: None,
                };
            }
            ureq::Error::Timeout(kind) => {
                return HttpClientError::Timeout(format!("{kind:?}"));
            }
            _ => {}
        }
    }
    if io_err.kind() == io::ErrorKind::TimedOut {
        return HttpClientError::Timeout(io_err.to_string());
    }
    HttpClientError::Io(io_err)
}

fn read_response_bounded(
    response: &mut ureq::http::Response<ureq::Body>,
    max_bytes: u64,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, HttpClientError> {
    if let Some(declared_len) = response.body().content_length()
        && declared_len > max_bytes
    {
        return Err(HttpClientError::ResponseTooLarge {
            limit: max_bytes,
            observed: Some(declared_len),
        });
    }

    let initial_cap = response
        .body()
        .content_length()
        .map(|len| len.min(max_bytes).min(1024 * 1024) as usize)
        .unwrap_or(0);
    let mut out = Vec::with_capacity(initial_cap);
    let mut reader = response.body_mut().with_config().limit(max_bytes).reader();
    let mut buf = [0u8; STREAM_CHUNK_BYTES];

    loop {
        if cancel.is_cancelled() {
            return Err(HttpClientError::Cancelled);
        }
        match reader.read(&mut buf) {
            Ok(0) => {
                if cancel.is_cancelled() {
                    return Err(HttpClientError::Cancelled);
                }
                return Ok(out);
            }
            Ok(n) => {
                if cancel.is_cancelled() {
                    return Err(HttpClientError::Cancelled);
                }
                let next_total = (out.len() as u64).saturating_add(n as u64);
                if next_total > max_bytes {
                    return Err(HttpClientError::ResponseTooLarge {
                        limit: max_bytes,
                        observed: Some(next_total),
                    });
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_io_error(e, cancel)),
        }
    }
}

/// Executes an HTTP request and buffers its response up to [`HttpRequestOptions::max_response_bytes`].
pub fn execute(
    opts: &HttpRequestOptions,
    cancel: &CancellationToken,
) -> Result<HttpResponse, HttpClientError> {
    let body = opts.body.clone().unwrap_or_default();
    let allowed_redirect_hosts = opts.allowed_redirect_hosts.clone();
    let (mut lease, params, request) =
        build_agent_and_request_with_body(opts, body, allowed_redirect_hosts)?;
    execute_prepared(
        &mut lease,
        request,
        params,
        opts.method,
        opts.max_response_bytes,
        cancel,
    )
}

/// Ownership-taking variant of [`execute`] that moves the request body and redirect allowlist
/// without cloning large payloads (e.g. LLM JSON requests).
pub fn execute_owned(
    mut opts: HttpRequestOptions,
    cancel: &CancellationToken,
) -> Result<HttpResponse, HttpClientError> {
    let body = opts.body.take().unwrap_or_default();
    let allowed_redirect_hosts = opts.allowed_redirect_hosts.take();
    let (mut lease, params, request) =
        build_agent_and_request_with_body(&opts, body, allowed_redirect_hosts)?;
    execute_prepared(
        &mut lease,
        request,
        params,
        opts.method,
        opts.max_response_bytes,
        cancel,
    )
}

fn execute_prepared(
    lease: &mut PooledAgentLease,
    request: ureq::http::Request<Vec<u8>>,
    params: RedirectHopParams,
    method: HttpMethod,
    max_response_bytes: u64,
    cancel: &CancellationToken,
) -> Result<HttpResponse, HttpClientError> {
    with_cancellation_watcher(lease, cancel, move |active_agent| {
        let mut response = run_request_with_redirect_policy(active_agent, request, params, cancel)?;
        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let body = if method == HttpMethod::Head {
            Vec::new()
        } else {
            read_response_bounded(&mut response, max_response_bytes, cancel)?
        };
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    })
}

/// Executes an HTTP request and streams a 2xx response body directly to `writer` without buffering
/// the entire payload in memory, enforcing [`HttpRequestOptions::max_response_bytes`].
///
/// Non-2xx status codes fail with [`HttpClientError::HttpStatus`] without writing to `writer`.
pub fn stream_to_writer<W: Write>(
    opts: &HttpRequestOptions,
    writer: &mut W,
    cancel: &CancellationToken,
) -> Result<HttpStreamSummary, HttpClientError> {
    let body = opts.body.clone().unwrap_or_default();
    let allowed_redirect_hosts = opts.allowed_redirect_hosts.clone();
    let (mut lease, params, request) =
        build_agent_and_request_with_body(opts, body, allowed_redirect_hosts)?;
    with_cancellation_watcher(&mut lease, cancel, move |active_agent| {
        let mut response = run_request_with_redirect_policy(active_agent, request, params, cancel)?;
        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        if !(200..300).contains(&status) {
            let preview_bytes = read_response_bounded(&mut response, ERROR_PREVIEW_BYTES, cancel)
                .unwrap_or_default();
            let body_preview = String::from_utf8_lossy(&preview_bytes).trim().to_string();
            return Err(HttpClientError::HttpStatus {
                status,
                body_preview,
            });
        }
        if let Some(declared_len) = response.body().content_length()
            && declared_len > opts.max_response_bytes
        {
            return Err(HttpClientError::ResponseTooLarge {
                limit: opts.max_response_bytes,
                observed: Some(declared_len),
            });
        }

        let mut reader = response
            .body_mut()
            .with_config()
            .limit(opts.max_response_bytes)
            .reader();
        let mut buf = [0u8; STREAM_CHUNK_BYTES];
        let mut bytes_written = 0u64;

        loop {
            if cancel.is_cancelled() {
                return Err(HttpClientError::Cancelled);
            }
            match reader.read(&mut buf) {
                Ok(0) => {
                    if cancel.is_cancelled() {
                        return Err(HttpClientError::Cancelled);
                    }
                    writer.flush()?;
                    return Ok(HttpStreamSummary {
                        status,
                        headers,
                        bytes_written,
                    });
                }
                Ok(n) => {
                    if cancel.is_cancelled() {
                        return Err(HttpClientError::Cancelled);
                    }
                    let next_total = bytes_written.saturating_add(n as u64);
                    if next_total > opts.max_response_bytes {
                        return Err(HttpClientError::ResponseTooLarge {
                            limit: opts.max_response_bytes,
                            observed: Some(next_total),
                        });
                    }
                    writer.write_all(&buf[..n])?;
                    bytes_written = next_total;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_io_error(e, cancel)),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    fn loopback_cidr_policy(port_ok_addr: SocketAddr) -> SsrfPolicy {
        let cidr = match port_ok_addr.ip() {
            IpAddr::V4(v4) => IpCidr::new_v4(v4, 32).ok(),
            IpAddr::V6(v6) => IpCidr::new_v6(v6, 128).ok(),
        };
        SsrfPolicy::with_allowed_private_cidrs(cidr.into_iter().collect())
    }

    #[test]
    fn system_lookup_failure_is_dns_only_when_it_comes_from_resolver() {
        let lookup_error = || {
            ureq::Error::Io(io::Error::other(
                "failed to lookup address information: nodename nor servname provided, or not known",
            ))
        };
        let cancel = CancellationToken::new();
        let dns = map_ureq_error(classify_resolver_error(lookup_error()), None, &cancel);
        assert!(
            matches!(dns, HttpClientError::DnsResolutionFailed(detail) if detail.contains("nodename"))
        );
        assert!(matches!(
            map_ureq_error(lookup_error(), None, &cancel),
            HttpClientError::Io(_)
        ));
    }

    #[test]
    fn ssrf_policy_blocks_private_loopback_metadata_by_default() {
        let strict = SsrfPolicy::public_only();
        let blocked = [
            "127.0.0.1",
            "10.20.30.40",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ];
        for raw in blocked {
            let Ok(ip) = raw.parse::<IpAddr>() else {
                panic!("valid IP literal: {raw}");
            };
            assert!(
                strict.check_ip(ip).is_err(),
                "public_only SSRF policy must block `{raw}`"
            );
        }

        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ];
        for raw in public {
            let Ok(ip) = raw.parse::<IpAddr>() else {
                panic!("valid IP literal: {raw}");
            };
            assert!(
                strict.check_ip(ip).is_ok(),
                "public_only SSRF policy must allow public IP `{raw}`"
            );
        }
    }

    #[test]
    fn ssrf_policy_allows_explicit_private_cidr_while_keeping_metadata_blocked() {
        let Ok(lan) = "192.168.50.0/24".parse::<IpCidr>() else {
            panic!("valid CIDR");
        };
        let policy = SsrfPolicy::with_allowed_private_cidrs(vec![lan]);
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 42)))
                .is_ok()
        );
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 51, 42)))
                .is_err()
        );
        assert!(
            policy
                .check_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
                .is_err()
        );

        let homelab = SsrfPolicy::allow_local_and_private_lan();
        assert!(
            homelab
                .check_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
                .is_ok()
        );
        assert!(
            homelab
                .check_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 4, 5)))
                .is_ok()
        );
        assert!(
            homelab
                .check_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
                .is_err()
        );
        assert!(
            homelab
                .check_ip(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)))
                .is_err()
        );
    }

    #[test]
    fn execute_blocks_loopback_before_connect_by_default() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind loopback");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };

        let mut opts = HttpRequestOptions::get(format!("http://{addr}/test"));
        opts.https_only = false;
        let err = execute(&opts, &CancellationToken::new()).expect_err("loopback blocked");
        assert!(
            matches!(err, HttpClientError::SsrfBlocked { .. }),
            "expected SsrfBlocked, got {err:?}"
        );
    }

    #[test]
    fn stream_to_writer_enforces_limit_and_streams_with_opt_in_cidr() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind loopback");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };

        let handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => break,
                    });
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    let payload = vec![b'A'; 4096];
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    drop(stream.write_all(header.as_bytes()));
                    drop(stream.write_all(&payload));
                }
            }
        });

        let policy = loopback_cidr_policy(addr);
        let mut ok_opts = HttpRequestOptions::get(format!("http://{addr}/ok"));
        ok_opts.https_only = false;
        ok_opts.ssrf_policy = policy.clone();
        ok_opts.max_response_bytes = 8192;

        let mut sink = Vec::new();
        let Ok(summary) = stream_to_writer(&ok_opts, &mut sink, &CancellationToken::new()) else {
            panic!("stream should succeed");
        };
        assert_eq!(summary.status, 200);
        assert_eq!(summary.bytes_written, 4096);
        assert_eq!(sink.len(), 4096);

        let mut tiny_opts = HttpRequestOptions::get(format!("http://{addr}/too-big"));
        tiny_opts.https_only = false;
        tiny_opts.ssrf_policy = policy;
        tiny_opts.max_response_bytes = 512;

        let mut tiny_sink = Vec::new();
        let err = stream_to_writer(&tiny_opts, &mut tiny_sink, &CancellationToken::new())
            .expect_err("over-limit body must fail");
        assert!(
            matches!(err, HttpClientError::ResponseTooLarge { .. }),
            "expected ResponseTooLarge, got {err:?}"
        );

        drop(handle.join());
    }

    #[test]
    fn cancellation_token_interrupts_inflight_response() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind loopback");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let (first_write_tx, first_write_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => return,
                });
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                drop(stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\npartial",
                ));
                drop(stream.flush());
                if first_write_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
                    cancel_trigger.cancel();
                }
                let _done_timed_out = done_rx.recv_timeout(Duration::from_secs(5)).is_err();
            }
        });

        struct FirstWriteSignalingWriter<'a> {
            inner: &'a mut Vec<u8>,
            first_write: Option<std::sync::mpsc::Sender<()>>,
        }
        impl io::Write for FirstWriteSignalingWriter<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if !buf.is_empty()
                    && let Some(tx) = self.first_write.take()
                {
                    let _send_failed = tx.send(()).is_err();
                }
                self.inner.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.inner.flush()
            }
        }

        let mut opts = HttpRequestOptions::get(format!("http://{addr}/slow"));
        opts.https_only = false;
        opts.ssrf_policy = loopback_cidr_policy(addr);
        opts.timeout = Duration::from_secs(5);

        let mut sink = Vec::new();
        let mut writer = FirstWriteSignalingWriter {
            inner: &mut sink,
            first_write: Some(first_write_tx),
        };
        let err =
            stream_to_writer(&opts, &mut writer, &cancel).expect_err("cancelled request fails");
        drop(done_tx);
        assert!(
            matches!(err, HttpClientError::Cancelled),
            "expected Cancelled, got {err:?}"
        );
        drop(handle.join());
    }

    #[test]
    fn redirect_host_allowlist_matching_rules() {
        let exact_and_sub = vec![
            "Objects.GitHubUserContent.COM".to_string(),
            ".github.com".to_string(),
            "::1".to_string(),
        ];

        assert!(is_redirect_host_allowed(
            "objects.githubusercontent.com",
            &exact_and_sub
        ));
        assert!(is_redirect_host_allowed(
            "OBJECTS.GITHUBUSERCONTENT.COM.",
            &exact_and_sub
        ));
        assert!(!is_redirect_host_allowed(
            "sub.objects.githubusercontent.com",
            &exact_and_sub
        ));

        assert!(is_redirect_host_allowed(
            "release.github.com",
            &exact_and_sub
        ));
        assert!(is_redirect_host_allowed(
            "api.v2.GITHUB.com",
            &exact_and_sub
        ));
        // Leading-dot entry must NOT match the bare apex domain or a suffix-spoofed domain.
        assert!(!is_redirect_host_allowed("github.com", &exact_and_sub));
        assert!(!is_redirect_host_allowed("evilgithub.com", &exact_and_sub));

        assert!(is_redirect_host_allowed("[::1]", &exact_and_sub));
        assert!(is_redirect_host_allowed("::1", &exact_and_sub));

        // Malformed / empty / wildcard-dot entries never match.
        let invalid = vec![
            String::new(),
            ".".to_string(),
            "..".to_string(),
            "   ".to_string(),
            "bad host.com".to_string(),
        ];
        assert!(!is_redirect_host_allowed("github.com", &invalid));
        assert!(!is_redirect_host_allowed("", &exact_and_sub));
        assert!(!is_redirect_host_allowed(".github.com", &exact_and_sub));
    }

    #[test]
    fn redirect_host_allowlist_enforced_across_hops_with_ssrf_preserved() {
        let Ok(target_listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind target loopback");
        };
        let Ok(target_addr) = target_listener.local_addr() else {
            panic!("target local_addr");
        };

        let Ok(hop1_listener) = TcpListener::bind("localhost:0") else {
            panic!("bind hop1 localhost");
        };
        let Ok(hop1_addr) = hop1_listener.local_addr() else {
            panic!("hop1 local_addr");
        };

        let Ok(start_listener) = TcpListener::bind("localhost:0") else {
            panic!("bind start localhost");
        };
        let Ok(start_addr) = start_listener.local_addr() else {
            panic!("start local_addr");
        };

        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&target_hits);

        // Start server: serves 302 -> `http://127.0.0.1:<target_port>/final` (4 requests).
        let start_handle = thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((mut stream, _)) = start_listener.accept() {
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => break,
                    });
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    drop(stream.write_all(resp.as_bytes()));
                }
            }
        });

        // Target server: returns 200 OK `"redirected-ok"` (2 requests expected: allowed + None).
        let target_handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = target_listener.accept() {
                    target_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => break,
                    });
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        line.clear();
                    }
                    let body = b"redirected-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    drop(stream.write_all(resp.as_bytes()));
                    drop(stream.write_all(body));
                }
            }
        });

        // 1. Backward compatibility: `allowed_redirect_hosts: None` follows redirect cleanly.
        let mut default_opts =
            HttpRequestOptions::get(format!("http://localhost:{}/start", start_addr.port()));
        default_opts.https_only = false;
        default_opts.ssrf_policy = SsrfPolicy::allow_local_and_private_lan();
        let ok_default = execute(&default_opts, &CancellationToken::new())
            .expect("default None allowlist should follow redirect");
        assert_eq!(ok_default.status, 200);
        assert_eq!(ok_default.body, b"redirected-ok");
        assert_eq!(target_hits.load(Ordering::SeqCst), 1);

        // 2. Approved redirect host (`127.0.0.1`) succeeds even though initial host (`localhost`)
        //    is not listed in `allowed_redirect_hosts`.
        let mut allowed_opts =
            HttpRequestOptions::get(format!("http://localhost:{}/start", start_addr.port()));
        allowed_opts.https_only = false;
        allowed_opts.ssrf_policy = SsrfPolicy::allow_local_and_private_lan();
        allowed_opts.allowed_redirect_hosts = Some(vec!["127.0.0.1".to_string()]);
        let ok_allowed = execute(&allowed_opts, &CancellationToken::new())
            .expect("allowlisted redirect target should succeed");
        assert_eq!(ok_allowed.status, 200);
        assert_eq!(ok_allowed.body, b"redirected-ok");
        assert_eq!(target_hits.load(Ordering::SeqCst), 2);

        // 3. Unapproved redirect host fails closed before connecting (`execute`).
        let mut blocked_opts =
            HttpRequestOptions::get(format!("http://localhost:{}/start", start_addr.port()));
        blocked_opts.https_only = false;
        blocked_opts.ssrf_policy = SsrfPolicy::allow_local_and_private_lan();
        blocked_opts.allowed_redirect_hosts = Some(vec!["cdn.example.com".to_string()]);
        let err = execute(&blocked_opts, &CancellationToken::new())
            .expect_err("unapproved redirect target must fail");
        assert!(
            matches!(err, HttpClientError::RedirectHostNotAllowed { ref host } if host == "127.0.0.1"),
            "expected RedirectHostNotAllowed(127.0.0.1), got {err:?}"
        );
        assert_eq!(target_hits.load(Ordering::SeqCst), 2);

        // 4. Empty allowlist blocks all redirect hops in `stream_to_writer` as well.
        let mut stream_blocked_opts =
            HttpRequestOptions::get(format!("http://localhost:{}/start", start_addr.port()));
        stream_blocked_opts.https_only = false;
        stream_blocked_opts.ssrf_policy = SsrfPolicy::allow_local_and_private_lan();
        stream_blocked_opts.allowed_redirect_hosts = Some(Vec::new());
        let mut sink = Vec::new();
        let err = stream_to_writer(&stream_blocked_opts, &mut sink, &CancellationToken::new())
            .expect_err("empty redirect allowlist must reject redirect");
        assert!(
            matches!(err, HttpClientError::RedirectHostNotAllowed { ref host } if host == "127.0.0.1"),
            "expected RedirectHostNotAllowed(127.0.0.1), got {err:?}"
        );
        assert!(sink.is_empty());
        assert_eq!(target_hits.load(Ordering::SeqCst), 2);

        // 5. Multi-hop chain: hop 0 (`127.0.0.1`) -> hop 1 (`localhost`, allowed) -> hop 2 (`127.0.0.1`, blocked).
        let Ok(hop0_listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind hop0 loopback");
        };
        let Ok(hop0_addr) = hop0_listener.local_addr() else {
            panic!("hop0 local_addr");
        };
        let hop0_handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = hop0_listener.accept() {
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => return,
                });
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://localhost:{}/hop1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    hop1_addr.port()
                );
                drop(stream.write_all(resp.as_bytes()));
            }
        });
        let hop1_handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = hop1_listener.accept() {
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => return,
                });
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                drop(stream.write_all(resp.as_bytes()));
            }
        });
        let mut chain_opts = HttpRequestOptions::get(format!("http://{hop0_addr}/hop0"));
        chain_opts.https_only = false;
        chain_opts.ssrf_policy = SsrfPolicy::allow_local_and_private_lan();
        chain_opts.allowed_redirect_hosts = Some(vec!["LOCALHOST".to_string()]);
        let err = execute(&chain_opts, &CancellationToken::new())
            .expect_err("second redirect hop to non-allowlisted host must fail");
        assert!(
            matches!(err, HttpClientError::RedirectHostNotAllowed { ref host } if host == "127.0.0.1"),
            "expected RedirectHostNotAllowed on hop 2, got {err:?}"
        );
        assert_eq!(target_hits.load(Ordering::SeqCst), 2);

        // 6. SsrfPolicy remains enforced even when redirect host IS in `allowed_redirect_hosts`.
        let Ok(ssrf_hop_listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind ssrf_hop_listener");
        };
        let Ok(ssrf_hop_addr) = ssrf_hop_listener.local_addr() else {
            panic!("ssrf_hop_addr");
        };
        let ssrf_handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = ssrf_hop_listener.accept() {
                let mut reader = BufReader::new(match stream.try_clone() {
                    Ok(s) => s,
                    Err(_) => return,
                });
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                drop(stream.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://[::1]:1/blocked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ));
            }
        });
        let mut ssrf_redirect_opts = HttpRequestOptions::get(format!("http://{ssrf_hop_addr}/go"));
        ssrf_redirect_opts.https_only = false;
        ssrf_redirect_opts.ssrf_policy = loopback_cidr_policy(ssrf_hop_addr);
        ssrf_redirect_opts.allowed_redirect_hosts = Some(vec!["::1".to_string()]);
        let err = execute(&ssrf_redirect_opts, &CancellationToken::new())
            .expect_err("SSRF must still block IPv6 loopback on allowlisted redirect host");
        assert!(
            matches!(err, HttpClientError::SsrfBlocked { .. }),
            "expected SsrfBlocked, got {err:?}"
        );

        drop(start_handle.join());
        drop(target_handle.join());
        drop(hop0_handle.join());
        drop(hop1_handle.join());
        drop(ssrf_handle.join());
    }

    #[test]
    fn shared_tls_config_and_connector_are_reused_and_pre_cancelled_short_circuits() {
        let cfg_a = shared_tls_config();
        let cfg_b = shared_tls_config();
        assert!(std::ptr::eq(cfg_a, cfg_b));
        assert_eq!(cfg_a.provider(), TlsProvider::Rustls);
        assert!(matches!(cfg_a.root_certs(), RootCerts::PlatformVerifier));

        let conn_a = shared_connector();
        let conn_b = shared_connector();
        assert!(Arc::ptr_eq(&conn_a.0, &conn_b.0));

        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        let mut opts = HttpRequestOptions::get("http://127.0.0.1:9/never-connected");
        opts.https_only = false;
        opts.ssrf_policy = SsrfPolicy::allow_local_and_private_lan();
        let err = execute(&opts, &pre_cancelled).expect_err("pre-cancelled must fail");
        assert!(matches!(err, HttpClientError::Cancelled));
    }

    #[test]
    fn cancel_watcher_retries_thread_spawn_after_transient_failure() {
        let mut state = CancelWatcherState {
            entries: Vec::new(),
            next_id: 1,
            thread_started: false,
        };
        let mut attempts = 0usize;

        // First attempt fails (e.g. transient EAGAIN / RLIMIT_NPROC) -> stays false.
        assert!(!CancelWatcher::ensure_thread_started_with_locked(
            &mut state,
            || {
                attempts += 1;
                Err(io::Error::new(io::ErrorKind::WouldBlock, "EAGAIN"))
            }
        ));
        assert_eq!(attempts, 1);
        assert!(!state.thread_started);

        // Subsequent attempt retries and succeeds -> latches true.
        assert!(CancelWatcher::ensure_thread_started_with_locked(
            &mut state,
            || {
                attempts += 1;
                Ok(())
            }
        ));
        assert_eq!(attempts, 2);
        assert!(state.thread_started);

        // Once started, further calls do not spawn another watcher thread.
        assert!(CancelWatcher::ensure_thread_started_with_locked(
            &mut state,
            || {
                attempts += 1;
                Ok(())
            }
        ));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn pooled_agents_isolate_concurrent_ssrf_and_redirect_rejections() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let ok_addr = listener.local_addr().expect("local addr");
        let server_handle = thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let Ok(mut stream) = stream else { break };
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                drop(stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                ));
            }
        });

        let policy = loopback_cidr_policy(ok_addr);
        let pool_key = AgentPoolKey {
            https_only: false,
            ssrf_policy: policy.clone(),
        };
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let ok_url = format!("http://{ok_addr}/ok");
        let ok_policy = policy.clone();
        let b1 = Arc::clone(&barrier);
        let ok_thread = thread::spawn(move || {
            let mut opts = HttpRequestOptions::get(ok_url);
            opts.https_only = false;
            opts.ssrf_policy = ok_policy;
            opts.allowed_redirect_hosts = Some(vec![]);
            b1.wait();
            execute(&opts, &CancellationToken::new())
        });

        let blocked_policy = policy;
        let b2 = Arc::clone(&barrier);
        let blocked_thread = thread::spawn(move || {
            let mut opts = HttpRequestOptions::get("http://[::1]:1/blocked");
            opts.https_only = false;
            opts.ssrf_policy = blocked_policy;
            b2.wait();
            execute(&opts, &CancellationToken::new())
        });

        let ok_res = ok_thread.join().expect("ok thread");
        let blocked_res = blocked_thread.join().expect("blocked thread");
        assert!(matches!(ok_res, Ok(ref r) if r.status == 200 && r.body == b"ok"));
        assert!(matches!(
            blocked_res,
            Err(HttpClientError::SsrfBlocked { .. })
        ));

        // Non-cancelled requests must return their Agent to the idle pool.
        assert!(AgentPool::shared().idle_count(&pool_key) >= 1);

        // Second sequential request reuses the pooled Agent cleanly.
        let mut second_opts = HttpRequestOptions::get(format!("http://{ok_addr}/ok2"));
        second_opts.https_only = false;
        second_opts.ssrf_policy = pool_key.ssrf_policy.clone();
        let second_res = execute(&second_opts, &CancellationToken::new());
        assert!(matches!(second_res, Ok(ref r) if r.status == 200 && r.body == b"ok"));

        drop(server_handle.join());
    }

    #[test]
    fn ssrf_policy_loopback_only_blocks_rebinding_targets() {
        let policy = SsrfPolicy::loopback_only();
        for allowed in ["127.0.0.1", "127.42.0.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = allowed.parse().expect("valid ip");
            assert!(policy.check_ip(ip).is_ok(), "expected {allowed} allowed");
        }
        for blocked in [
            "93.184.216.34",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.10",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "fd00:ec2::254",
            "fe80::1",
        ] {
            let ip: IpAddr = blocked.parse().expect("valid ip");
            assert!(policy.check_ip(ip).is_err(), "expected {blocked} blocked");
        }
        // Public-only policy still has loopback_only = false.
        assert!(!SsrfPolicy::public_only().loopback_only);
        assert!(!SsrfPolicy::allow_local_and_private_lan().loopback_only);
    }

    #[test]
    fn keep_alive_reuse_cannot_bypass_allowed_redirect_hosts() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let secret_hits = Arc::new(AtomicUsize::new(0));
        let secret_hits_srv = Arc::clone(&secret_hits);
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = Arc::clone(&done);

        let server = thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if done_srv.load(Ordering::Acquire) {
                    break;
                }
                drop(stream.set_read_timeout(Some(Duration::from_millis(500))));
                let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));

                // Handle multiple requests over the same keep-alive connection.
                while !done_srv.load(Ordering::Acquire) {
                    let mut req_line = String::new();
                    match reader.read_line(&mut req_line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let mut header = String::new();
                    while reader.read_line(&mut header).unwrap_or(0) > 0 {
                        if header == "\r\n" || header == "\n" {
                            break;
                        }
                        header.clear();
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    if path == "/warm" {
                        let body = b"warm";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        drop(stream.write_all(resp.as_bytes()));
                        drop(stream.write_all(body));
                    } else if path == "/redirect" {
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://{addr}/secret\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        );
                        drop(stream.write_all(resp.as_bytes()));
                    } else if path == "/secret" {
                        secret_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret";
                        drop(stream.write_all(resp.as_bytes()));
                        break;
                    }
                    drop(stream.flush());
                }
            }
        });

        let policy = loopback_cidr_policy(addr);

        // 1. Warm a keep-alive connection to `127.0.0.1:<port>`.
        let mut warm_opts = HttpRequestOptions::get(format!("http://{addr}/warm"));
        warm_opts.https_only = false;
        warm_opts.ssrf_policy = policy.clone();
        warm_opts.allowed_redirect_hosts = Some(vec!["allowed.example.com".to_string()]);
        let warm = execute(&warm_opts, &CancellationToken::new()).expect("warm request succeeds");
        assert_eq!(warm.status, 200);
        assert_eq!(warm.body, b"warm");

        // 2. Request `/redirect` which responds 302 -> `http://127.0.0.1:<port>/secret` on the
        //    already-warmed keep-alive socket. Manual redirect checking must reject it BEFORE
        //    sending `/secret` even though no DNS lookup occurs.
        let mut redir_opts = HttpRequestOptions::get(format!("http://{addr}/redirect"));
        redir_opts.https_only = false;
        redir_opts.ssrf_policy = policy;
        redir_opts.allowed_redirect_hosts = Some(vec!["allowed.example.com".to_string()]);
        let err = execute(&redir_opts, &CancellationToken::new())
            .expect_err("keep-alive redirect to disallowed host must fail");
        done.store(true, Ordering::Release);
        drop(std::net::TcpStream::connect(addr));
        assert!(
            matches!(err, HttpClientError::RedirectHostNotAllowed { ref host } if host == "127.0.0.1"),
            "expected RedirectHostNotAllowed(127.0.0.1), got {err:?}"
        );
        assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

        drop(server.join());
    }
}
