//! HTTP transport strictly gated behind `feature = "http-client"`, enforcing Broomie's
//! 4-tier `LlmNetworkPolicy`, `max_redirects = 0`, header redaction, and cooperative cancellation.

use std::net::IpAddr;
use std::time::Duration;

use broomie_platform::http::{
    HttpClientError, HttpRequestOptions, HttpResponse, IpCidr, SsrfPolicy, execute_owned,
};
use tokio_util::sync::CancellationToken;

use super::error::LlmError;
use super::types::{LlmNetworkPolicy, LlmProfile};
use super::wire::{WireHttpMethod, WireHttpRequest};

/// Maximum response payload bytes permitted from an external/local LLM endpoint (`2 MiB`).
pub const MAX_LLM_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum per-request HTTP timeout cap (`120s`).
const MAX_LLM_TIMEOUT_SECS: u64 = 120;

/// Executes a pre-built [`WireHttpRequest`] via `broomie_platform::http` honoring 4-tier SSRF,
/// `max_redirects = 0`, and `cancel`.
pub fn execute_wire_http(
    profile: &LlmProfile,
    req: &WireHttpRequest,
    cancel: &CancellationToken,
) -> Result<HttpResponse, LlmError> {
    if cancel.is_cancelled() {
        return Err(LlmError::Cancelled);
    }

    let (https_only, ssrf_policy) = resolve_transport_policy(profile, &req.url)?;

    let mut opts = match req.method {
        WireHttpMethod::Get => HttpRequestOptions::get(&req.url),
        WireHttpMethod::Post => {
            HttpRequestOptions::post(&req.url, req.body.clone().unwrap_or_default())
        }
    };
    opts.headers = req.headers.clone();
    let timeout_secs = profile.timeout_secs.clamp(1, MAX_LLM_TIMEOUT_SECS);
    opts.timeout = Duration::from_secs(timeout_secs);
    opts.connect_timeout = Some(Duration::from_secs(timeout_secs.min(10)));
    opts.max_response_bytes = MAX_LLM_RESPONSE_BYTES;
    // Zero redirects allowed on authenticated BYOK LLM calls so headers/tokens are never forwarded.
    opts.max_redirects = 0;
    opts.https_only = https_only;
    opts.ssrf_policy = ssrf_policy;
    opts.allowed_redirect_hosts = Some(Vec::new());

    let resp = execute_owned(opts, cancel).map_err(map_http_error)?;
    if !(200..300).contains(&resp.status) {
        const MAX_ERR_SNIPPET_BYTES: usize = 1600;
        let retry_after = resp
            .header("retry-after")
            .and_then(|s| s.trim().parse::<u64>().ok());
        let bounded = &resp.body[..resp.body.len().min(MAX_ERR_SNIPPET_BYTES)];
        let lossy = String::from_utf8_lossy(bounded);
        let snippet = crate::diagnostics::redact_diagnostic_text(
            &lossy.chars().take(400).collect::<String>(),
            true,
        );
        return Err(LlmError::from_http_status(
            resp.status,
            retry_after,
            snippet.trim().to_string(),
        ));
    }
    Ok(resp)
}

/// Computes `(https_only, SsrfPolicy)` for one of the 4 [`LlmNetworkPolicy`] tiers and validates
/// static URL constraints before dialing.
pub fn resolve_transport_policy(
    profile: &LlmProfile,
    url: &str,
) -> Result<(bool, SsrfPolicy), LlmError> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let is_https = lower.starts_with("https://");
    let is_http = lower.starts_with("http://");
    if !is_https && !is_http {
        return Err(LlmError::SecurityPolicyViolation(format!(
            "unsupported URL scheme `{trimmed}`; only http:// (LocalOnly/CustomCidrs) or https:// allowed"
        )));
    }

    let host = extract_url_host(trimmed)?;
    match profile.network_policy {
        LlmNetworkPolicy::LocalOnly => {
            if let Ok(ip) = host.parse::<IpAddr>()
                && !ip.to_canonical().is_loopback()
            {
                return Err(LlmError::SecurityPolicyViolation(format!(
                    "LlmNetworkPolicy::LocalOnly rejects non-loopback host `{host}`"
                )));
            }
            // Enforce loopback-only at connect time inside `SsrfSafeResolver` (preventing DNS
            // rebinding TOCTOU without a wasted pre-flight DNS lookup).
            Ok((false, SsrfPolicy::loopback_only()))
        }
        LlmNetworkPolicy::TrustedCloudHttps => {
            if !is_https {
                return Err(LlmError::SecurityPolicyViolation(
                    "LlmNetworkPolicy::TrustedCloudHttps requires an `https://` endpoint"
                        .to_string(),
                ));
            }
            Ok((true, SsrfPolicy::public_only()))
        }
        LlmNetworkPolicy::PrivateNetworkHttps => {
            if !is_https {
                return Err(LlmError::SecurityPolicyViolation(
                    "LlmNetworkPolicy::PrivateNetworkHttps requires an `https://` endpoint"
                        .to_string(),
                ));
            }
            Ok((true, SsrfPolicy::allow_local_and_private_lan()))
        }
        LlmNetworkPolicy::CustomCidrs => {
            if profile.allowed_cidrs.is_empty() {
                return Err(LlmError::InvalidProfile(
                    "LlmNetworkPolicy::CustomCidrs requires non-empty `allowed_cidrs`".to_string(),
                ));
            }
            let mut cidrs = Vec::with_capacity(profile.allowed_cidrs.len());
            for raw in &profile.allowed_cidrs {
                let parsed = IpCidr::parse(raw)
                    .map_err(|e| LlmError::InvalidProfile(format!("invalid CIDR `{raw}`: {e}")))?;
                cidrs.push(parsed);
            }
            // Enforce HTTPS unless target host explicitly parses inside an allowed CIDR (e.g.
            // self-hosted LAN HTTP endpoint explicitly allowlisted via CIDR).
            let https_only = !host_matches_any_cidr(&host, &cidrs);
            Ok((https_only, SsrfPolicy::with_allowed_private_cidrs(cidrs)))
        }
    }
}

fn extract_url_host(url: &str) -> Result<String, LlmError> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(LlmError::SecurityPolicyViolation(
            "URL must not contain embedded userinfo (`user:pass@host`)".to_string(),
        ));
    }
    let host_part = if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(|| {
            LlmError::InvalidProfile(format!("malformed IPv6 host `{authority}`"))
        })?;
        &authority[1..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host_part.is_empty() {
        return Err(LlmError::InvalidProfile(format!(
            "missing hostname in URL `{url}`"
        )));
    }
    Ok(host_part.to_string())
}

fn host_matches_any_cidr(host: &str, cidrs: &[IpCidr]) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return cidrs.iter().any(|c| c.contains(ip));
    }
    false
}

fn map_http_error(err: HttpClientError) -> LlmError {
    match err {
        HttpClientError::Cancelled => LlmError::Cancelled,
        HttpClientError::SsrfBlocked { reason, .. } => LlmError::SecurityPolicyViolation(reason),
        HttpClientError::HttpsRequired(url) => {
            LlmError::SecurityPolicyViolation(format!("HTTPS is required for `{url}`"))
        }
        HttpClientError::RedirectHostNotAllowed { host } => LlmError::SecurityPolicyViolation(
            format!("HTTP redirect to `{host}` blocked by LLM redirect-zero policy"),
        ),
        HttpClientError::TooManyRedirects => LlmError::SecurityPolicyViolation(
            "HTTP redirects are forbidden on authenticated BYOK LLM calls".to_string(),
        ),
        HttpClientError::Timeout(msg) => LlmError::Timeout(msg),
        HttpClientError::HttpStatus { status, .. } => {
            LlmError::from_http_status(status, None, format!("HTTP status {status}"))
        }
        other => LlmError::Network(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_tier_network_policy_enforces_ssrf_and_schemes() {
        let mut p = LlmProfile {
            network_policy: LlmNetworkPolicy::TrustedCloudHttps,
            ..Default::default()
        };
        assert!(resolve_transport_policy(&p, "http://api.openai.com/v1").is_err());
        let (https_only, ssrf) =
            resolve_transport_policy(&p, "https://api.openai.com/v1").expect("trusted cloud");
        assert!(https_only);
        assert_eq!(ssrf, SsrfPolicy::public_only());

        p.network_policy = LlmNetworkPolicy::LocalOnly;
        assert!(resolve_transport_policy(&p, "http://192.168.1.50:11434/api/chat").is_err());
        assert!(
            resolve_transport_policy(&p, "http://[::ffff:192.168.1.50]:11434/api/chat").is_err()
        );
        let (local_https, local_ssrf) =
            resolve_transport_policy(&p, "http://127.0.0.1:11434/api/chat").expect("local");
        assert!(!local_https);
        assert!(!local_ssrf.block_loopback);
        assert!(local_ssrf.block_private);
        assert!(local_ssrf.loopback_only);
        let (mapped_https, mapped_ssrf) =
            resolve_transport_policy(&p, "http://[::ffff:127.0.0.1]:11434/api/chat")
                .expect("ipv4-mapped loopback");
        assert!(!mapped_https);
        assert!(mapped_ssrf.loopback_only);
        assert!(
            mapped_ssrf
                .check_ip("::ffff:127.0.0.1".parse().expect("ip"))
                .is_ok()
        );
        assert!(
            local_ssrf
                .check_ip("127.0.0.1".parse().expect("ip"))
                .is_ok()
        );
        assert!(
            local_ssrf
                .check_ip("93.184.216.34".parse().expect("ip"))
                .is_err()
        );
        // Hostname under LocalOnly defers to connect-time SsrfSafeResolver with loopback_only = true.
        let (host_https, host_ssrf) =
            resolve_transport_policy(&p, "http://rebind.example.test:11434/api/chat")
                .expect("hostname deferred to connect-time resolver");
        assert!(!host_https);
        assert!(host_ssrf.loopback_only);

        p.network_policy = LlmNetworkPolicy::PrivateNetworkHttps;
        assert!(resolve_transport_policy(&p, "http://192.168.1.50:11434").is_err());
        let (priv_https, priv_ssrf) =
            resolve_transport_policy(&p, "https://llm.home.lan/v1").expect("private https");
        assert!(priv_https);
        assert_eq!(priv_ssrf, SsrfPolicy::allow_local_and_private_lan());

        p.network_policy = LlmNetworkPolicy::CustomCidrs;
        p.allowed_cidrs = vec!["100.64.0.0/10".to_string()];
        let (ts_https, ts_ssrf) =
            resolve_transport_policy(&p, "http://100.64.0.5:8080/v1").expect("tailscale cidr");
        assert!(!ts_https);
        assert_eq!(ts_ssrf.allowed_private_cidrs.len(), 1);
    }
}
