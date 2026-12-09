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

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use thiserror::Error;
use tokio_util::sync::CancellationToken;
use ureq::Agent;
use ureq::config::{Config, RedirectAuthHeaders};
use ureq::http::{Method, Uri};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// Default User-Agent string sent when [`HttpRequestOptions::user_agent`] is unset.
pub const DEFAULT_USER_AGENT: &str = concat!("broomie/", env!("CARGO_PKG_VERSION"));

const STREAM_CHUNK_BYTES: usize = 16 * 1024;
const ERROR_PREVIEW_BYTES: u64 = 4096;
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(25);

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrfPolicy {
    /// Block loopback addresses (`127.0.0.0/8`, `::1`). Default: `true`.
    pub block_loopback: bool,
    /// Block private / CGNAT / ULA ranges (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`).
    /// Default: `true`.
    pub block_private: bool,
    /// Block link-local and cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
    /// `100.100.100.200`). Default: `true`.
    pub block_link_local: bool,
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
struct SsrfRejection {
    host: String,
    ip: IpAddr,
    reason: String,
}

#[derive(Debug)]
struct SsrfBlockedMarker(String);

impl fmt::Display for SsrfBlockedMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SsrfBlockedMarker {}

#[derive(Debug)]
struct SsrfSafeResolver {
    policy: SsrfPolicy,
    inner: DefaultResolver,
    rejection: Arc<Mutex<Option<SsrfRejection>>>,
}

impl SsrfSafeResolver {
    fn new(policy: SsrfPolicy, rejection: Arc<Mutex<Option<SsrfRejection>>>) -> Self {
        Self {
            policy,
            inner: DefaultResolver::default(),
            rejection,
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
        let resolved = self.inner.resolve(uri, config, timeout)?;
        let host = uri.host().unwrap_or_default().to_string();
        for addr in &resolved {
            if let Err(reason) = self.policy.check_ip(addr.ip()) {
                let msg = format!("SSRF blocked `{host}` ({}): {reason}", addr.ip());
                if let Ok(mut guard) = self.rejection.lock() {
                    *guard = Some(SsrfRejection {
                        host,
                        ip: addr.ip(),
                        reason: reason.to_string(),
                    });
                }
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

type BuiltHttpCall = (
    Agent,
    ureq::http::Request<Vec<u8>>,
    Arc<Mutex<Option<SsrfRejection>>>,
);

fn build_agent_and_request(opts: &HttpRequestOptions) -> Result<BuiltHttpCall, HttpClientError> {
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

    let tls_config = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();

    let mut cfg_builder = Config::builder()
        .https_only(opts.https_only)
        .http_status_as_error(false)
        .max_redirects(opts.max_redirects)
        .max_redirects_will_error(opts.max_redirects > 0)
        .redirect_auth_headers(RedirectAuthHeaders::Never)
        .proxy(None)
        .timeout_global(Some(timeout))
        .timeout_resolve(Some(connect_timeout))
        .timeout_connect(Some(connect_timeout))
        .tls_config(tls_config);

    let ua = opts
        .user_agent
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_USER_AGENT);
    cfg_builder = cfg_builder.user_agent(ua);

    let rejection = Arc::new(Mutex::new(None));
    let resolver = SsrfSafeResolver::new(opts.ssrf_policy.clone(), Arc::clone(&rejection));
    let agent = Agent::with_parts(cfg_builder.build(), DefaultConnector::default(), resolver);

    let mut req_builder = ureq::http::Request::builder()
        .method(opts.method.as_ureq_method())
        .uri(uri);
    for (key, value) in &opts.headers {
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(HttpClientError::InvalidHeader(format!(
                "control character in header `{key}`"
            )));
        }
        req_builder = req_builder.header(key.as_str(), value.as_str());
    }
    let body = opts.body.clone().unwrap_or_default();
    let request = req_builder
        .body(body)
        .map_err(|e| HttpClientError::InvalidHeader(format!("{e}")))?;
    Ok((agent, request, rejection))
}

fn with_cancellation_watcher<F, T>(
    agent: &Agent,
    cancel: &CancellationToken,
    op: F,
) -> Result<T, HttpClientError>
where
    F: FnOnce(&Agent) -> Result<T, HttpClientError>,
{
    if cancel.is_cancelled() {
        return Err(HttpClientError::Cancelled);
    }

    let finished = Mutex::new(false);
    let cvar = Condvar::new();
    let agent_cancel = agent.clone();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut guard = match finished.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            while !*guard {
                if cancel.is_cancelled() {
                    agent_cancel.shutdown();
                    break;
                }
                let (next_guard, _) = match cvar.wait_timeout(guard, CANCEL_POLL_INTERVAL) {
                    Ok(res) => res,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard = next_guard;
            }
        });

        let result = op(agent);
        let mut guard = match finished.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = true;
        cvar.notify_all();

        if cancel.is_cancelled() {
            Err(HttpClientError::Cancelled)
        } else {
            result
        }
    })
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

fn map_ureq_error(
    err: ureq::Error,
    rejection: &Arc<Mutex<Option<SsrfRejection>>>,
    cancel: &CancellationToken,
) -> HttpClientError {
    if cancel.is_cancelled() {
        return HttpClientError::Cancelled;
    }
    if let Ok(mut guard) = rejection.lock()
        && let Some(rej) = guard.take()
    {
        return HttpClientError::SsrfBlocked {
            host: rej.host,
            ip: rej.ip,
            reason: rej.reason,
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
    let (agent, request, rejection) = build_agent_and_request(opts)?;
    with_cancellation_watcher(&agent, cancel, move |active_agent| {
        let mut response = active_agent
            .run(request)
            .map_err(|e| map_ureq_error(e, &rejection, cancel))?;
        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let body = if opts.method == HttpMethod::Head {
            Vec::new()
        } else {
            read_response_bounded(&mut response, opts.max_response_bytes, cancel)?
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
    let (agent, request, rejection) = build_agent_and_request(opts)?;
    with_cancellation_watcher(&agent, cancel, move |active_agent| {
        let mut response = active_agent
            .run(request)
            .map_err(|e| map_ureq_error(e, &rejection, cancel))?;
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
    use std::thread;

    fn loopback_cidr_policy(port_ok_addr: SocketAddr) -> SsrfPolicy {
        let cidr = match port_ok_addr.ip() {
            IpAddr::V4(v4) => IpCidr::new_v4(v4, 32).ok(),
            IpAddr::V6(v6) => IpCidr::new_v6(v6, 128).ok(),
        };
        SsrfPolicy::with_allowed_private_cidrs(cidr.into_iter().collect())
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
                thread::sleep(Duration::from_millis(80));
                cancel_trigger.cancel();
                thread::sleep(Duration::from_millis(250));
            }
        });

        let mut opts = HttpRequestOptions::get(format!("http://{addr}/slow"));
        opts.https_only = false;
        opts.ssrf_policy = loopback_cidr_policy(addr);
        opts.timeout = Duration::from_secs(5);

        let mut sink = Vec::new();
        let err = stream_to_writer(&opts, &mut sink, &cancel).expect_err("cancelled request fails");
        assert!(
            matches!(err, HttpClientError::Cancelled),
            "expected Cancelled, got {err:?}"
        );
        drop(handle.join());
    }
}
