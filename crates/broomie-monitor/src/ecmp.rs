//! ECMP (Equal-Cost Multi-Path) multi-flow traceroute & pure cross-OS parsers (`v0.14.0`).
//!
//! Strictly validates probe targets against option/flag injection (`-`), whitespace,
//! control characters, and shell metacharacters. Supports pure parsing of
//! `paris-traceroute`, `traceroute`, `tracert`, and `mtr` outputs plus an injectable
//! [`EcmpProbeRunner`] trait and an honest single-hop TCP RTT fallback
//! (`SingleHopTcpFallback`) when external traceroute tools are absent.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cmd::run_command_bounded;
use crate::error::MonitorError;

/// Canonical `tool_used` identifier reported when external traceroute tools
/// (`paris-traceroute`/`traceroute`/`mtr`/`tracert`) are absent and Broomie runs
/// direct single-hop TCP RTT reachability probes instead of multi-hop tracing.
pub const ECMP_SINGLE_HOP_TCP_FALLBACK_TOOL: &str = "SingleHopTcpFallback";

const ECMP_CMD_MAX_BYTES: u64 = 1024 * 1024;
const SHELL_METACHARS: &[char] = &[
    ';', '&', '|', '$', '`', '(', ')', '{', '}', '<', '>', '*', '?', '!', '\\', '\'', '"', '~',
    '#', '/', '\0',
];

/// Validated configuration for an ECMP multi-flow traceroute probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcmpProbeConfig {
    /// Target hostname or IPv4/IPv6 address (never starts with `-`).
    pub target: String,
    /// Maximum hop TTL (`1..=64`).
    pub max_hops: u8,
    /// Number of distinct 5-tuple flows to probe (`1..=16`).
    pub flows: u8,
    /// Per-probe / per-command timeout in milliseconds (`50..=30_000`).
    pub timeout_ms: u64,
}

impl Default for EcmpProbeConfig {
    fn default() -> Self {
        Self {
            target: String::new(),
            max_hops: 30,
            flows: 4,
            timeout_ms: 1500,
        }
    }
}

impl EcmpProbeConfig {
    /// Validates `target`, `max_hops`, `flows`, and `timeout_ms` against option/shell injection
    /// and out-of-range bounds.
    pub fn validate(&self) -> Result<(), MonitorError> {
        let t = self.target.as_str();
        if t.is_empty() {
            return Err(MonitorError::InvalidAction(
                "ECMP traceroute target must not be empty".to_string(),
            ));
        }
        if t.starts_with('-') {
            return Err(MonitorError::InvalidAction(
                "ECMP target must not start with '-' (option injection rejected)".to_string(),
            ));
        }
        if t.chars()
            .any(|c| c.is_control() || c.is_whitespace() || SHELL_METACHARS.contains(&c))
        {
            return Err(MonitorError::InvalidAction(format!(
                "ECMP target '{t}' contains forbidden whitespace, control, or shell metacharacters"
            )));
        }

        if t.parse::<IpAddr>().is_err()
            && (t.len() > 253
                || t.starts_with('.')
                || t.contains("..")
                || !t
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        {
            return Err(MonitorError::InvalidAction(format!(
                "ECMP target '{t}' is not a valid IP address or hostname"
            )));
        }

        if !(1..=64).contains(&self.max_hops) {
            return Err(MonitorError::InvalidAction(format!(
                "ECMP max_hops {} out of allowed range 1..=64",
                self.max_hops
            )));
        }
        if !(1..=16).contains(&self.flows) {
            return Err(MonitorError::InvalidAction(format!(
                "ECMP flows {} out of allowed range 1..=16",
                self.flows
            )));
        }
        if !(50..=30_000).contains(&self.timeout_ms) {
            return Err(MonitorError::InvalidAction(format!(
                "ECMP timeout_ms {} out of allowed range 50..=30000",
                self.timeout_ms
            )));
        }

        Ok(())
    }
}

/// Single parsed hop sample for a specific probe flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EcmpHopFlowSample {
    /// Zero-based flow index (`0..flows`).
    pub flow_id: u8,
    /// 1-based IP TTL / hop number.
    pub hop_ttl: u8,
    /// Responding router or endpoint IP address, if any.
    pub responder_ip: Option<String>,
    /// Optional reverse-DNS hostname reported by the traceroute tool.
    #[serde(default)]
    pub responder_host: Option<String>,
    /// Optional ASN tag if reported (e.g. `AS15169`).
    #[serde(default)]
    pub asn: Option<String>,
    /// Measured round-trip time in milliseconds, if the probe responded.
    pub rtt_ms: Option<f64>,
}

/// Aggregated per-hop statistics across all probed ECMP flows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EcmpHopSummary {
    /// 1-based IP TTL / hop number.
    pub hop_ttl: u8,
    /// Deduplicated responder IPs (or hostnames when IP absent) observed at this hop.
    pub responders: Vec<String>,
    /// Deduplicated ASN labels observed at this hop.
    #[serde(default)]
    pub asns: Vec<String>,
    /// Count of distinct non-timeout responders seen at this hop (`> 1` indicates ECMP).
    pub distinct_responder_count: usize,
    /// `true` when `distinct_responder_count > 1`.
    pub is_divergent: bool,
    /// Minimum observed RTT in milliseconds across responding flows.
    pub min_rtt_ms: Option<f64>,
    /// Mean observed RTT in milliseconds across responding flows.
    pub avg_rtt_ms: Option<f64>,
    /// Maximum observed RTT in milliseconds across responding flows.
    pub max_rtt_ms: Option<f64>,
    /// Mean absolute successive RTT jitter in milliseconds across responding flows.
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    /// Ordered per-flow RTT sample values in milliseconds for sparkline rendering.
    #[serde(default)]
    pub rtt_samples_ms: Vec<f64>,
    /// Number of flow probes at this hop that timed out (`*`).
    pub lost_flows: usize,
}

/// Computes mean absolute successive difference (RFC 3550-style inter-sample jitter) in ms.
#[must_use]
pub fn compute_rtt_jitter_ms(samples: &[f64]) -> Option<f64> {
    if samples.len() < 2 {
        return None;
    }
    let mut sum_diff = 0.0f64;
    let mut pairs = 0usize;
    for w in samples.windows(2) {
        if w[0].is_finite() && w[1].is_finite() {
            sum_diff += (w[1] - w[0]).abs();
            pairs += 1;
        }
    }
    (pairs > 0).then_some(sum_diff / pairs as f64)
}

/// Renders a compact Unicode block sparkline (`▁▂▃▄▅▆▇█`) from per-hop RTT samples.
#[must_use]
pub fn render_rtt_sparkline_ascii(samples: &[f64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let finite: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if finite.is_empty() {
        return String::new();
    }
    let min = finite.iter().copied().fold(f64::INFINITY, f64::min);
    let max = finite.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = max - min;
    let mut out = String::with_capacity(finite.len() * 3);
    for v in finite {
        let idx = if span <= 1e-9 {
            3usize
        } else {
            (((v - min) / span) * 7.0).round().clamp(0.0, 7.0) as usize
        };
        out.push(BARS[idx]);
    }
    out
}

/// Reconstructed hop sequence for a single flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcmpFlowPath {
    /// Zero-based flow index.
    pub flow_id: u8,
    /// Ordered responder per hop TTL (`1..=max_hop`), `None` for timeouts (`*`).
    pub hops: Vec<Option<String>>,
    /// Canonical joined path string (e.g. `"10.0.0.1->192.0.2.1->8.8.8.8"`).
    pub path_signature: String,
}

/// Complete ECMP multi-path traceroute analysis report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EcmpTracerouteReport {
    /// Validated probe target.
    pub target: String,
    /// Tool or probe backend that produced the samples.
    pub tool_used: String,
    /// Total distinct flows evaluated.
    pub flows_probed: usize,
    /// Number of distinct hop-by-hop network paths observed across flows.
    pub distinct_path_count: usize,
    /// `true` when multiple distinct paths or divergent per-hop responders were observed.
    pub ecmp_detected: bool,
    /// 1-based TTLs where multiple distinct responders were observed.
    pub divergent_hops: Vec<u8>,
    /// Per-hop aggregated ECMP & RTT statistics.
    pub hops: Vec<EcmpHopSummary>,
    /// Per-flow reconstructed path signatures.
    pub flow_paths: Vec<EcmpFlowPath>,
    /// Diagnostic notes about tool availability or fallback probes.
    #[serde(default)]
    pub notes: Vec<String>,
}

impl EcmpTracerouteReport {
    /// Returns `true` when this report came from the honest single-hop TCP RTT fallback
    /// (`SingleHopTcpFallback`) rather than a multi-hop traceroute tool.
    #[must_use]
    pub fn is_single_hop_fallback(&self) -> bool {
        self.tool_used == ECMP_SINGLE_HOP_TCP_FALLBACK_TOOL
    }
}

fn parse_ip_token(tok: &str) -> Option<String> {
    let trimmed = tok
        .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ','))
        .trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn parse_asn_token(tok: &str) -> Option<String> {
    let inner = tok.trim_matches(|c: char| matches!(c, '[' | ']' | ','));
    if inner.len() >= 3
        && inner[..2].eq_ignore_ascii_case("AS")
        && inner[2..].chars().all(|c| c.is_ascii_digit())
    {
        Some(inner.to_ascii_uppercase())
    } else {
        None
    }
}

fn parse_rtt_value(tok: &str) -> Option<f64> {
    let clean = tok.trim_end_matches("ms").trim();
    if let Some(after_lt) = clean.strip_prefix('<') {
        let val: f64 = after_lt.trim().parse().ok()?;
        return val.is_finite().then_some((val * 0.5).max(0.1));
    }
    let val: f64 = clean.parse().ok()?;
    (val.is_finite() && val >= 0.0).then_some(val)
}

fn parse_traceroute_hop_tokens(
    hop_ttl: u8,
    flow_base: u8,
    tokens: &[&str],
    out: &mut Vec<EcmpHopFlowSample>,
) -> u8 {
    let mut current_ip: Option<String> = None;
    let mut current_host: Option<String> = None;
    let mut current_asn: Option<String> = None;
    let mut probe_idx: u8 = 0;

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "*" {
            out.push(EcmpHopFlowSample {
                flow_id: flow_base.saturating_add(probe_idx),
                hop_ttl,
                responder_ip: None,
                responder_host: None,
                asn: None,
                rtt_ms: None,
            });
            probe_idx = probe_idx.saturating_add(1);
            i += 1;
            continue;
        }

        if let Some(asn) = parse_asn_token(tok) {
            current_asn = Some(asn);
            i += 1;
            continue;
        }

        // Ignore ICMP unreachable annotations like `!N`, `!H`, `!X`, `!P`.
        if tok.starts_with('!') && tok.len() <= 4 {
            i += 1;
            continue;
        }

        // Handle `<num>ms` single token.
        if tok.ends_with("ms")
            && tok.len() > 2
            && let Some(rtt) = parse_rtt_value(tok)
        {
            out.push(EcmpHopFlowSample {
                flow_id: flow_base.saturating_add(probe_idx),
                hop_ttl,
                responder_ip: current_ip.clone(),
                responder_host: current_host.clone(),
                asn: current_asn.clone(),
                rtt_ms: Some(rtt),
            });
            probe_idx = probe_idx.saturating_add(1);
            i += 1;
            continue;
        }

        // Handle `<num> ms` two-token pair.
        if i + 1 < tokens.len()
            && tokens[i + 1].eq_ignore_ascii_case("ms")
            && let Some(rtt) = parse_rtt_value(tok)
        {
            out.push(EcmpHopFlowSample {
                flow_id: flow_base.saturating_add(probe_idx),
                hop_ttl,
                responder_ip: current_ip.clone(),
                responder_host: current_host.clone(),
                asn: current_asn.clone(),
                rtt_ms: Some(rtt),
            });
            probe_idx = probe_idx.saturating_add(1);
            i += 2;
            continue;
        }

        if tok.starts_with('(') && tok.ends_with(')') {
            if let Some(ip) = parse_ip_token(tok) {
                current_ip = Some(ip);
            }
            i += 1;
            continue;
        }

        if let Some(ip) = parse_ip_token(tok) {
            current_ip = Some(ip);
            current_host = None;
            i += 1;
            continue;
        }

        if !tok.eq_ignore_ascii_case("ms") {
            current_host = Some(tok.to_string());
            current_ip = None;
        }
        i += 1;
    }

    probe_idx
}

/// Parses `paris-traceroute` (or multi-flow concatenated `paris-traceroute`) stdout into
/// [`EcmpHopFlowSample`] records.
#[must_use]
pub fn parse_paris_traceroute_output(raw: &str) -> Vec<EcmpHopFlowSample> {
    parse_traceroute_output(raw)
}

/// Parses Unix `traceroute` / `traceroute6` / `paris-traceroute` stdout into
/// [`EcmpHopFlowSample`] records.
///
/// Supports both inline multi-responder probes (e.g. `2  192.0.2.1  1.1 ms  192.0.2.2  1.3 ms`)
/// and multiple concatenated flow traces (incrementing `flow_id` whenever TTL wraps back).
#[must_use]
pub fn parse_traceroute_output(raw: &str) -> Vec<EcmpHopFlowSample> {
    let mut out = Vec::new();
    let mut flow_base: u8 = 0;
    let mut max_probes_in_run: u8 = 1;
    let mut probes_in_current_hop: u8 = 0;
    let mut last_hop_ttl: u8 = 0;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("traceroute ")
            || trimmed.starts_with("paris-traceroute ")
        {
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        if let Ok(hop_ttl) = tokens[0].parse::<u8>()
            && hop_ttl >= 1
        {
            if hop_ttl <= last_hop_ttl {
                flow_base = flow_base.saturating_add(max_probes_in_run.max(1));
                max_probes_in_run = 1;
            }
            last_hop_ttl = hop_ttl;
            probes_in_current_hop =
                parse_traceroute_hop_tokens(hop_ttl, flow_base, &tokens[1..], &mut out);
            max_probes_in_run = max_probes_in_run.max(probes_in_current_hop);
        } else if last_hop_ttl > 0 {
            let cont_flow_base = flow_base.saturating_add(probes_in_current_hop);
            let count =
                parse_traceroute_hop_tokens(last_hop_ttl, cont_flow_base, &tokens, &mut out);
            probes_in_current_hop = probes_in_current_hop.saturating_add(count);
            max_probes_in_run = max_probes_in_run.max(probes_in_current_hop);
        }
    }

    out
}

/// Parses Windows `tracert` / `tracert -d` stdout into [`EcmpHopFlowSample`] records.
#[must_use]
pub fn parse_tracert_output(raw: &str) -> Vec<EcmpHopFlowSample> {
    let mut out = Vec::new();
    let mut flow_base: u8 = 0;
    let mut last_hop_ttl: u8 = 0;
    let mut max_probes_in_run: u8 = 1;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Tracing route")
            || trimmed.starts_with("over a maximum")
            || trimmed.starts_with("Trace complete")
        {
            continue;
        }

        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(hop_ttl) = tokens.first().and_then(|t| t.parse::<u8>().ok()) else {
            continue;
        };
        if hop_ttl == 0 {
            continue;
        }
        if hop_ttl <= last_hop_ttl {
            flow_base = flow_base.saturating_add(max_probes_in_run.max(1));
            max_probes_in_run = 1;
        }
        last_hop_ttl = hop_ttl;

        let mut rtts: Vec<Option<f64>> = Vec::new();
        let mut endpoint_tokens: Vec<&str> = Vec::new();
        let mut i = 1;
        while i < tokens.len() {
            let tok = tokens[i];
            if tok == "*" && rtts.len() < 3 {
                rtts.push(None);
                i += 1;
                continue;
            }
            if tok == "<1"
                && i + 1 < tokens.len()
                && tokens[i + 1].eq_ignore_ascii_case("ms")
                && rtts.len() < 3
            {
                rtts.push(Some(0.5));
                i += 2;
                continue;
            }
            if i + 1 < tokens.len()
                && tokens[i + 1].eq_ignore_ascii_case("ms")
                && let Some(rtt) = parse_rtt_value(tok)
            {
                rtts.push(Some(rtt));
                i += 2;
                continue;
            }
            if tok.ends_with("ms")
                && tok.len() > 2
                && let Some(rtt) = parse_rtt_value(tok)
            {
                rtts.push(Some(rtt));
                i += 1;
                continue;
            }
            endpoint_tokens.extend_from_slice(&tokens[i..]);
            break;
        }

        let endpoint_joined = endpoint_tokens.join(" ");
        let timed_out = endpoint_joined.to_ascii_lowercase().contains("timed out");
        let mut ip: Option<String> = None;
        let mut host: Option<String> = None;
        if !timed_out {
            for etok in &endpoint_tokens {
                if let Some(parsed_ip) = parse_ip_token(etok) {
                    ip = Some(parsed_ip);
                } else if host.is_none() {
                    host = Some((*etok).to_string());
                }
            }
        }

        let probe_count = rtts.len().max(1);
        max_probes_in_run = max_probes_in_run.max(probe_count as u8);
        if rtts.is_empty() {
            out.push(EcmpHopFlowSample {
                flow_id: flow_base,
                hop_ttl,
                responder_ip: ip,
                responder_host: host,
                asn: None,
                rtt_ms: None,
            });
        } else {
            for (idx, rtt) in rtts.into_iter().enumerate() {
                let has_resp = rtt.is_some();
                out.push(EcmpHopFlowSample {
                    flow_id: flow_base.saturating_add(idx as u8),
                    hop_ttl,
                    responder_ip: if has_resp { ip.clone() } else { None },
                    responder_host: if has_resp { host.clone() } else { None },
                    asn: None,
                    rtt_ms: rtt,
                });
            }
        }
    }

    out
}

/// Parses `mtr --report` / `mtr -r -w` stdout into [`EcmpHopFlowSample`] records.
///
/// Recognizes ECMP continuation rows emitted by `mtr` (`   |-- <alternate_ip>`).
#[must_use]
pub fn parse_mtr_output(raw: &str) -> Vec<EcmpHopFlowSample> {
    let mut out = Vec::new();
    let mut current_hop: u8 = 0;
    let mut alt_flow_idx: u8 = 0;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.contains("|--") {
            continue;
        }

        let Some((left, right)) = trimmed.split_once("|--") else {
            continue;
        };
        let left_clean = left.trim().trim_end_matches('.');
        if !left_clean.is_empty() {
            if let Ok(hop_num) = left_clean.parse::<u8>()
                && hop_num >= 1
            {
                current_hop = hop_num;
                alt_flow_idx = 0;
            } else {
                continue;
            }
        } else if current_hop > 0 {
            // ECMP continuation line under the same hop TTL.
            alt_flow_idx = alt_flow_idx.saturating_add(1);
        } else {
            continue;
        }

        let cols: Vec<&str> = right.split_whitespace().collect();
        let Some(first) = cols.first().copied() else {
            continue;
        };

        let (responder_ip, responder_host) = if first == "???" || first == "*" {
            (None, None)
        } else if let Some(ip) = parse_ip_token(first) {
            (Some(ip), None)
        } else {
            // Check if a parenthesized IP follows hostname.
            let paren_ip = cols.get(1).and_then(|t| parse_ip_token(t));
            (paren_ip, Some(first.to_string()))
        };

        // `mtr -r` columns after host: Loss%  Snt  Last  Avg  Best  Wrst  StDev
        let rtt_ms = if responder_ip.is_none() && responder_host.is_none() {
            None
        } else {
            let offset = usize::from(
                cols.get(1)
                    .is_some_and(|t| t.starts_with('(') && t.ends_with(')')),
            );
            cols.get(4 + offset)
                .or_else(|| cols.get(3 + offset))
                .and_then(|t| parse_rtt_value(t))
        };

        out.push(EcmpHopFlowSample {
            flow_id: alt_flow_idx,
            hop_ttl: current_hop,
            responder_ip,
            responder_host,
            asn: None,
            rtt_ms,
        });
    }

    out
}

/// Aggregates parsed [`EcmpHopFlowSample`] records into a complete [`EcmpTracerouteReport`],
/// computing per-hop divergence, RTT min/avg/max, and distinct per-flow path counts.
#[must_use]
pub fn aggregate_ecmp_report(
    target: &str,
    tool_used: &str,
    samples: &[EcmpHopFlowSample],
    notes: Vec<String>,
) -> EcmpTracerouteReport {
    let mut hop_map: BTreeMap<u8, Vec<&EcmpHopFlowSample>> = BTreeMap::new();
    let mut flow_ids: BTreeSet<u8> = BTreeSet::new();
    let mut max_hop_ttl: u8 = 0;

    for sample in samples {
        hop_map.entry(sample.hop_ttl).or_default().push(sample);
        flow_ids.insert(sample.flow_id);
        max_hop_ttl = max_hop_ttl.max(sample.hop_ttl);
    }

    let mut hops = Vec::with_capacity(hop_map.len());
    let mut divergent_hops = Vec::new();

    for (hop_ttl, hop_samples) in &hop_map {
        let mut responders_set: BTreeSet<String> = BTreeSet::new();
        let mut asns_set: BTreeSet<String> = BTreeSet::new();
        let mut rtts: Vec<f64> = Vec::new();
        let mut lost_flows = 0usize;

        for s in hop_samples {
            if let Some(label) = s.responder_ip.as_ref().or(s.responder_host.as_ref()) {
                responders_set.insert(label.clone());
            } else {
                lost_flows += 1;
            }
            if let Some(asn) = &s.asn {
                asns_set.insert(asn.clone());
            }
            if let Some(rtt) = s.rtt_ms
                && rtt.is_finite()
            {
                rtts.push(rtt);
            }
        }

        let responders: Vec<String> = responders_set.into_iter().collect();
        let asns: Vec<String> = asns_set.into_iter().collect();
        let distinct_responder_count = responders.len();
        let is_divergent = distinct_responder_count > 1;
        if is_divergent {
            divergent_hops.push(*hop_ttl);
        }

        let (min_rtt_ms, avg_rtt_ms, max_rtt_ms) = if rtts.is_empty() {
            (None, None, None)
        } else {
            let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
            let max = rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
            (Some(min), Some(avg), Some(max))
        };

        let jitter_ms = compute_rtt_jitter_ms(&rtts);

        hops.push(EcmpHopSummary {
            hop_ttl: *hop_ttl,
            responders,
            asns,
            distinct_responder_count,
            is_divergent,
            min_rtt_ms,
            avg_rtt_ms,
            max_rtt_ms,
            jitter_ms,
            rtt_samples_ms: rtts,
            lost_flows,
        });
    }

    let mut flow_paths = Vec::with_capacity(flow_ids.len());
    let mut unique_signatures: BTreeSet<String> = BTreeSet::new();
    let mut non_empty_signatures: BTreeSet<String> = BTreeSet::new();

    for flow_id in &flow_ids {
        let mut per_hop: Vec<Option<String>> = Vec::with_capacity(usize::from(max_hop_ttl));
        let mut has_any_responder = false;
        for ttl in 1..=max_hop_ttl {
            let resp = samples
                .iter()
                .find(|s| s.flow_id == *flow_id && s.hop_ttl == ttl)
                .and_then(|s| s.responder_ip.clone().or_else(|| s.responder_host.clone()));
            if resp.is_some() {
                has_any_responder = true;
            }
            per_hop.push(resp);
        }
        let path_signature = per_hop
            .iter()
            .map(|opt| opt.as_deref().unwrap_or("*"))
            .collect::<Vec<_>>()
            .join("->");
        unique_signatures.insert(path_signature.clone());
        if has_any_responder {
            non_empty_signatures.insert(path_signature.clone());
        }
        flow_paths.push(EcmpFlowPath {
            flow_id: *flow_id,
            hops: per_hop,
            path_signature,
        });
    }

    let distinct_path_count = if !non_empty_signatures.is_empty() {
        non_empty_signatures.len()
    } else {
        unique_signatures.len()
    };
    let ecmp_detected = distinct_path_count > 1 || !divergent_hops.is_empty();

    EcmpTracerouteReport {
        target: target.to_string(),
        tool_used: tool_used.to_string(),
        flows_probed: flow_ids.len(),
        distinct_path_count,
        ecmp_detected,
        divergent_hops,
        hops,
        flow_paths,
        notes,
    }
}

/// Injectable runner trait for executing ECMP multi-flow traceroute probes.
pub trait EcmpProbeRunner: Send + Sync {
    /// Runs an ECMP multi-flow probe for `config`.
    fn run_probe(&self, config: &EcmpProbeConfig) -> Result<EcmpTracerouteReport, MonitorError>;
}

/// Production [`EcmpProbeRunner`] attempting `paris-traceroute`, multi-port `traceroute`,
/// `mtr`, Windows `tracert`, and falling back honestly to single-hop TCP RTT
/// (`SingleHopTcpFallback`) when no external traceroute binary is installed.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEcmpProbeRunner;

impl SystemEcmpProbeRunner {
    fn try_paris_traceroute(config: &EcmpProbeConfig) -> Option<EcmpTracerouteReport> {
        let max_hops_s = config.max_hops.to_string();
        let wait_s = config.timeout_ms.div_ceil(1000).max(1).to_string();
        let per_run_budget = Duration::from_millis(
            config.timeout_ms.saturating_mul(u64::from(config.max_hops)) + 2000,
        )
        .min(Duration::from_secs(20));

        let mut all_samples = Vec::new();
        for flow_idx in 0..config.flows {
            let port_s = (33434u16.saturating_add(u16::from(flow_idx) * 17)).to_string();
            let args = [
                "-n",
                "-m",
                &max_hops_s,
                "-w",
                &wait_s,
                "-p",
                &port_s,
                &config.target,
            ];
            let out = run_command_bounded(
                "paris-traceroute",
                &args,
                per_run_budget,
                ECMP_CMD_MAX_BYTES,
            )?;
            let mut parsed = parse_paris_traceroute_output(&out);
            for sample in &mut parsed {
                sample.flow_id = flow_idx;
            }
            all_samples.extend(parsed);
        }

        if all_samples.is_empty() {
            return None;
        }
        Some(aggregate_ecmp_report(
            &config.target,
            "paris-traceroute",
            &all_samples,
            Vec::new(),
        ))
    }

    fn try_traceroute(config: &EcmpProbeConfig) -> Option<EcmpTracerouteReport> {
        let max_hops_s = config.max_hops.to_string();
        let wait_s = config.timeout_ms.div_ceil(1000).max(1).to_string();
        let per_run_budget = Duration::from_millis(
            config.timeout_ms.saturating_mul(u64::from(config.max_hops)) + 2000,
        )
        .min(Duration::from_secs(20));

        let mut all_samples = Vec::new();
        for flow_idx in 0..config.flows {
            let port_s = (33434u16.saturating_add(u16::from(flow_idx) * 17)).to_string();
            let args = [
                "-n",
                "-q",
                "1",
                "-m",
                &max_hops_s,
                "-w",
                &wait_s,
                "-p",
                &port_s,
                &config.target,
            ];
            let out = run_command_bounded("traceroute", &args, per_run_budget, ECMP_CMD_MAX_BYTES)?;
            let mut parsed = parse_traceroute_output(&out);
            for sample in &mut parsed {
                sample.flow_id = flow_idx;
            }
            all_samples.extend(parsed);
        }

        if all_samples.is_empty() {
            return None;
        }
        Some(aggregate_ecmp_report(
            &config.target,
            "traceroute",
            &all_samples,
            Vec::new(),
        ))
    }

    fn try_mtr(config: &EcmpProbeConfig) -> Option<EcmpTracerouteReport> {
        let max_hops_s = config.max_hops.to_string();
        let cycles_s = config.flows.max(2).to_string();
        let budget = Duration::from_secs(15);
        let args = [
            "-n",
            "-r",
            "-w",
            "-c",
            &cycles_s,
            "-m",
            &max_hops_s,
            &config.target,
        ];
        let out = run_command_bounded("mtr", &args, budget, ECMP_CMD_MAX_BYTES)?;
        let parsed = parse_mtr_output(&out);
        if parsed.is_empty() {
            return None;
        }
        Some(aggregate_ecmp_report(
            &config.target,
            "mtr",
            &parsed,
            Vec::new(),
        ))
    }

    #[cfg(target_os = "windows")]
    fn try_tracert(config: &EcmpProbeConfig) -> Option<EcmpTracerouteReport> {
        let max_hops_s = config.max_hops.to_string();
        let wait_ms_s = config.timeout_ms.to_string();
        let budget = Duration::from_secs(20);
        let args = ["-d", "-h", &max_hops_s, "-w", &wait_ms_s, &config.target];
        let out = run_command_bounded("tracert", &args, budget, ECMP_CMD_MAX_BYTES)?;
        let parsed = parse_tracert_output(&out);
        if parsed.is_empty() {
            return None;
        }
        Some(aggregate_ecmp_report(
            &config.target,
            "tracert",
            &parsed,
            Vec::new(),
        ))
    }

    /// Honest single-hop TCP RTT reachability fallback when external traceroute tools are absent.
    ///
    /// Does not send unread UDP TTL probes or fabricate intermediate router hops; measures direct
    /// TCP endpoint reachability and RTT across flow ports and labels `tool_used` as
    /// [`ECMP_SINGLE_HOP_TCP_FALLBACK_TOOL`] (`"SingleHopTcpFallback"`).
    pub fn probe_single_hop_tcp_fallback(
        config: &EcmpProbeConfig,
    ) -> Result<EcmpTracerouteReport, MonitorError> {
        config.validate()?;
        let timeout = Duration::from_millis(config.timeout_ms.min(2000));
        let resolved: Vec<SocketAddr> = (config.target.as_str(), 80u16)
            .to_socket_addrs()
            .map_err(|err| {
                MonitorError::InvalidAction(format!(
                    "failed to resolve ECMP target '{}': {err}",
                    config.target
                ))
            })?
            .collect();

        let Some(base_addr) = resolved.first().copied() else {
            return Err(MonitorError::InvalidAction(format!(
                "ECMP target '{}' resolved to no socket addresses",
                config.target
            )));
        };

        let mut samples = Vec::with_capacity(usize::from(config.flows));
        let ports = [443u16, 80, 8080, 8443, 53, 22, 33434, 33451];
        for flow_idx in 0..config.flows {
            let port = ports[usize::from(flow_idx) % ports.len()];
            let dest = SocketAddr::new(base_addr.ip(), port);

            // Measure direct single-hop TCP endpoint reachability & RTT only.
            let started = Instant::now();
            let tcp_res = TcpStream::connect_timeout(&dest, timeout);
            let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
            let reached = tcp_res.is_ok()
                || tcp_res
                    .as_ref()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused);

            samples.push(EcmpHopFlowSample {
                flow_id: flow_idx,
                hop_ttl: 1,
                responder_ip: reached.then(|| dest.ip().to_string()),
                responder_host: None,
                asn: None,
                rtt_ms: reached.then_some(rtt_ms),
            });
        }

        Ok(aggregate_ecmp_report(
            &config.target,
            ECMP_SINGLE_HOP_TCP_FALLBACK_TOOL,
            &samples,
            vec![
                "External paris-traceroute/traceroute/mtr unavailable; ran SingleHopTcpFallback (direct endpoint TCP RTT only — intermediate router hops and ECMP path divergence were not traced).".to_string(),
            ],
        ))
    }
}

impl EcmpProbeRunner for SystemEcmpProbeRunner {
    fn run_probe(&self, config: &EcmpProbeConfig) -> Result<EcmpTracerouteReport, MonitorError> {
        config.validate()?;

        if let Some(report) = Self::try_paris_traceroute(config) {
            return Ok(report);
        }
        if let Some(report) = Self::try_traceroute(config) {
            return Ok(report);
        }
        if let Some(report) = Self::try_mtr(config) {
            return Ok(report);
        }
        #[cfg(target_os = "windows")]
        if let Some(report) = Self::try_tracert(config) {
            return Ok(report);
        }

        Self::probe_single_hop_tcp_fallback(config)
    }
}

/// Executes an ECMP multi-path traceroute using an injectable [`EcmpProbeRunner`].
pub fn run_ecmp_traceroute_with_runner(
    config: &EcmpProbeConfig,
    runner: &dyn EcmpProbeRunner,
) -> Result<EcmpTracerouteReport, MonitorError> {
    config.validate()?;
    runner.run_probe(config)
}

/// Executes an ECMP multi-path traceroute using [`SystemEcmpProbeRunner`].
pub fn run_ecmp_traceroute(config: &EcmpProbeConfig) -> Result<EcmpTracerouteReport, MonitorError> {
    let runner = SystemEcmpProbeRunner;
    run_ecmp_traceroute_with_runner(config, &runner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mon18_continuation_responders_get_distinct_flow_ids_and_persist_in_flow_paths() {
        let trace = "\
traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  192.168.1.1 (192.168.1.1)  0.8 ms  0.9 ms
 2  10.0.0.1 (10.0.0.1)  1.5 ms
    10.0.0.2 (10.0.0.2)  1.7 ms
 3  8.8.8.8 (8.8.8.8)  5.1 ms
";
        let samples = parse_traceroute_output(trace);
        let hop2: Vec<&EcmpHopFlowSample> = samples.iter().filter(|s| s.hop_ttl == 2).collect();
        assert_eq!(hop2.len(), 2);
        assert_ne!(
            hop2[0].flow_id, hop2[1].flow_id,
            "continuation responder must receive distinct flow_id"
        );

        let report = aggregate_ecmp_report("8.8.8.8", "traceroute", &samples, Vec::new());
        assert_eq!(report.flow_paths.len(), 2);
        let ttl2_ips: Vec<String> = report
            .flow_paths
            .iter()
            .filter_map(|fp| fp.hops.get(1).and_then(|h| h.clone()))
            .collect();
        assert!(ttl2_ips.contains(&"10.0.0.1".to_string()));
        assert!(ttl2_ips.contains(&"10.0.0.2".to_string()));
    }

    #[test]
    fn single_hop_tcp_fallback_reports_honest_tool_and_note_without_fake_intermediate_hops() {
        let cfg = EcmpProbeConfig {
            target: "127.0.0.1".to_string(),
            max_hops: 8,
            flows: 2,
            timeout_ms: 250,
        };
        let report =
            SystemEcmpProbeRunner::probe_single_hop_tcp_fallback(&cfg).expect("loopback fallback");
        assert_eq!(report.tool_used, ECMP_SINGLE_HOP_TCP_FALLBACK_TOOL);
        assert!(report.is_single_hop_fallback());
        assert!(!report.ecmp_detected);
        assert_eq!(report.flows_probed, 2);
        assert_eq!(report.hops.len(), 1);
        assert_eq!(report.hops[0].hop_ttl, 1);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("SingleHopTcpFallback") && n.contains("not traced")),
            "fallback note must clearly state intermediate hops were not traced: {:?}",
            report.notes
        );
    }
}
