//! Service/port catalog (`6,000+` curated entries) and Network Time Machine rollup aggregator (`v0.13.0`).
//!
//! Embeds `rules/data/services_ports.tsv` (`< 2 MB`) with optional user override support, and
//! aggregates `SCHEMA_V11` `network_flow_rollups` into scrubbable 24h / 7d / 30d buckets,
//! top applications, top ASNs, and top countries.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use broomie_storage::{NetworkFlowRollupRecord, StorageDb};
use chrono::{DateTime, Duration, Utc};
use include_dir::{Dir, include_dir};
use serde::{Deserialize, Serialize};

use crate::error::MonitorError;
use crate::mmdb::{MmdbReader, parse_and_lookup_ip};
use crate::network::ProcessBandwidthSnapshot;

static DATA_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../rules/data");

const MAX_TOP_SUMMARIES: usize = 20;
const MAX_ROLLUP_QUERY_ROWS: usize = 100_000;

/// Curated service/port entry loaded from `services_ports.tsv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServicePortEntry {
    /// TCP/UDP port number (`1..=65535`).
    pub port: u16,
    /// Lowercase transport protocol (`"tcp"` or `"udp"`).
    pub protocol: String,
    /// Short service name (e.g. `"https"`, `"ollama"`, `"postgresql"`).
    pub service: String,
    /// Functional category (`"web"`, `"database"`, `"ai"`, `"vpn"`, etc.).
    pub category: String,
    /// Human-readable description.
    pub description: String,
}

/// Embedded + user-override service/port lookup catalog (`>= 6,000` entries, `< 2 MB`).
#[derive(Debug, Clone, Default)]
pub struct ServicePortCatalog {
    entries: HashMap<(u16, String), ServicePortEntry>,
    embedded_bytes: usize,
}

impl ServicePortCatalog {
    /// Loads only the embedded `rules/data/services_ports.tsv` catalog.
    pub fn embedded() -> Result<Self, MonitorError> {
        Self::embedded_plus_override(None)
    }

    /// Loads the embedded `rules/data/services_ports.tsv` catalog and merges an optional
    /// user TSV override file (e.g. `~/.config/broomie/data/services_ports.tsv`).
    pub fn embedded_plus_override(override_path: Option<&Path>) -> Result<Self, MonitorError> {
        let file = DATA_DIR.get_file("services_ports.tsv").ok_or_else(|| {
            MonitorError::InvalidAction("embedded rules/data/services_ports.tsv is missing".into())
        })?;
        let raw = file.contents_utf8().ok_or_else(|| {
            MonitorError::InvalidAction("embedded services_ports.tsv is not valid UTF-8".into())
        })?;

        let mut catalog = Self {
            entries: HashMap::with_capacity(12_000),
            embedded_bytes: file.contents().len(),
        };
        catalog.ingest_tsv(raw);

        if let Some(path) = override_path
            && path.is_file()
        {
            let override_raw = std::fs::read_to_string(path)?;
            catalog.ingest_tsv(&override_raw);
        }

        Ok(catalog)
    }

    /// Parses a standalone TSV string into a [`ServicePortCatalog`].
    pub fn from_tsv_str(raw: &str) -> Self {
        let mut catalog = Self {
            entries: HashMap::new(),
            embedded_bytes: raw.len(),
        };
        catalog.ingest_tsv(raw);
        catalog
    }

    fn ingest_tsv(&mut self, raw: &str) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut cols = trimmed.splitn(4, '\t');
            let Some(port_proto) = cols.next().map(str::trim) else {
                continue;
            };
            if port_proto.eq_ignore_ascii_case("port/proto") {
                continue;
            }
            let Some((port_str, proto_str)) = port_proto.split_once('/') else {
                continue;
            };
            let Ok(port) = port_str.trim().parse::<u16>() else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let protocol = proto_str.trim().to_ascii_lowercase();
            if protocol.is_empty() {
                continue;
            }
            let service = cols.next().map(str::trim).unwrap_or("").to_string();
            if service.is_empty() {
                continue;
            }
            let category = cols.next().map(str::trim).unwrap_or("general").to_string();
            let description = cols.next().map(str::trim).unwrap_or("").to_string();

            self.entries.insert(
                (port, protocol.clone()),
                ServicePortEntry {
                    port,
                    protocol,
                    service,
                    category,
                    description,
                },
            );
        }
    }

    /// Number of `(port, protocol)` entries in the catalog.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the catalog has zero entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Byte size of the embedded `services_ports.tsv` asset.
    pub fn embedded_bytes(&self) -> usize {
        self.embedded_bytes
    }

    /// Looks up an entry for `(port, protocol)` (case-insensitive protocol).
    pub fn lookup(&self, port: u16, protocol: &str) -> Option<&ServicePortEntry> {
        let proto = protocol.trim().to_ascii_lowercase();
        self.entries.get(&(port, proto))
    }

    /// Looks up an entry by port, preferring TCP then UDP.
    pub fn lookup_any_proto(&self, port: u16) -> Option<&ServicePortEntry> {
        self.lookup(port, "tcp")
            .or_else(|| self.lookup(port, "udp"))
    }
}

/// Scrubbable time bucket in a [`NetworkTimelineReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTimelineBucket {
    /// Bucket start UTC timestamp.
    pub bucket_start: DateTime<Utc>,
    /// Bucket width in seconds.
    pub bucket_secs: u32,
    /// Received bytes in this bucket.
    pub rx_bytes: u64,
    /// Transmitted bytes in this bucket.
    pub tx_bytes: u64,
    /// Combined `rx_bytes + tx_bytes`.
    pub total_bytes: u64,
    /// Number of flow rollup rows aggregated into this bucket.
    pub flow_count: usize,
}

/// Per-application rollup summary across the queried Network Time Machine window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAppRollupSummary {
    /// Normalized application group identifier (or process name fallback).
    pub app_group: String,
    /// Representative process executable name.
    pub process_name: String,
    /// Total received bytes.
    pub rx_bytes: u64,
    /// Total transmitted bytes.
    pub tx_bytes: u64,
    /// Combined `rx_bytes + tx_bytes`.
    pub total_bytes: u64,
    /// Number of rollup observations.
    pub flow_count: usize,
}

/// Per-ASN rollup summary across the queried Network Time Machine window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAsnRollupSummary {
    /// Autonomous System Number, if known.
    pub asn: Option<u32>,
    /// Autonomous System organization name.
    pub asn_org: String,
    /// Total received bytes.
    pub rx_bytes: u64,
    /// Total transmitted bytes.
    pub tx_bytes: u64,
    /// Combined `rx_bytes + tx_bytes`.
    pub total_bytes: u64,
}

/// Per-country rollup summary across the queried Network Time Machine window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCountryRollupSummary {
    /// ISO-3166-1 alpha-2 country code (or `"LOCAL"` / `"UNKNOWN"`).
    pub country_code: String,
    /// Total received bytes.
    pub rx_bytes: u64,
    /// Total transmitted bytes.
    pub tx_bytes: u64,
    /// Combined `rx_bytes + tx_bytes`.
    pub total_bytes: u64,
}

/// Aggregated Network Time Machine report (`24h` / `7d` / `30d` scrubbable timeline + breakdowns).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTimelineReport {
    /// UTC timestamp when the report was generated.
    pub generated_at: DateTime<Utc>,
    /// Lookback window in hours (clamped `1..=720`).
    pub since_hours: i64,
    /// Aggregated bucket width in seconds.
    pub bucket_secs: u32,
    /// Total received bytes across the window.
    pub total_rx_bytes: u64,
    /// Total transmitted bytes across the window.
    pub total_tx_bytes: u64,
    /// Chronologically ordered scrubbable time buckets.
    pub buckets: Vec<NetworkTimelineBucket>,
    /// Top applications/processes ranked by total bytes descending.
    pub top_apps: Vec<NetworkAppRollupSummary>,
    /// Top ASNs ranked by total bytes descending.
    pub top_asns: Vec<NetworkAsnRollupSummary>,
    /// Top countries ranked by total bytes descending.
    pub top_countries: Vec<NetworkCountryRollupSummary>,
    /// Total raw rollup records aggregated.
    pub record_count: usize,
}

/// Queries `storage.query_network_flow_rollups` over the trailing `since_hours` (up to 30 days)
/// and aggregates them into a scrubbable [`NetworkTimelineReport`].
///
/// Preserves V5–V10 read-only compatibility (missing `network_flow_rollups` table returns an
/// empty [`NetworkTimelineReport`] cleanly).
pub fn build_network_timeline_summary(
    storage: &StorageDb,
    since_hours: i64,
    bucket_secs: u32,
    process_filter: Option<&str>,
    country_filter: Option<&str>,
) -> Result<NetworkTimelineReport, MonitorError> {
    let now = Utc::now();
    let clamped_hours = since_hours.clamp(1, 24 * 30);
    let since_ms = (now - Duration::hours(clamped_hours)).timestamp_millis();
    let until_ms = now.timestamp_millis();
    let records = storage.query_network_flow_rollups(
        since_ms,
        until_ms,
        process_filter,
        country_filter,
        MAX_ROLLUP_QUERY_ROWS,
    )?;
    Ok(aggregate_network_timeline_records(
        &records,
        clamped_hours,
        bucket_secs,
        now,
    ))
}

/// Pure, deterministic aggregator converting [`NetworkFlowRollupRecord`] rows into a
/// [`NetworkTimelineReport`].
pub fn aggregate_network_timeline_records(
    records: &[NetworkFlowRollupRecord],
    since_hours: i64,
    bucket_secs: u32,
    now: DateTime<Utc>,
) -> NetworkTimelineReport {
    let clamped_hours = since_hours.clamp(1, 24 * 30);
    let effective_bucket_secs = bucket_secs.max(60);
    let bucket_ms = i64::from(effective_bucket_secs) * 1000;

    let mut total_rx_bytes = 0u64;
    let mut total_tx_bytes = 0u64;
    let mut bucket_map: BTreeMap<i64, (u64, u64, usize)> = BTreeMap::new();
    let mut app_map: HashMap<String, (String, u64, u64, usize)> = HashMap::new();
    let mut asn_map: HashMap<(Option<u32>, String), (u64, u64)> = HashMap::new();
    let mut country_map: HashMap<String, (u64, u64)> = HashMap::new();

    for rec in records {
        total_rx_bytes = total_rx_bytes.saturating_add(rec.rx_bytes);
        total_tx_bytes = total_tx_bytes.saturating_add(rec.tx_bytes);

        let aligned_ms = rec.bucket_start_ms.div_euclid(bucket_ms) * bucket_ms;
        let b_entry = bucket_map.entry(aligned_ms).or_insert((0, 0, 0));
        b_entry.0 = b_entry.0.saturating_add(rec.rx_bytes);
        b_entry.1 = b_entry.1.saturating_add(rec.tx_bytes);
        b_entry.2 += 1;

        let app_key = if rec.app_group.trim().is_empty() {
            rec.process_name.clone()
        } else {
            rec.app_group.clone()
        };
        let a_entry = app_map
            .entry(app_key)
            .or_insert_with(|| (rec.process_name.clone(), 0, 0, 0));
        a_entry.1 = a_entry.1.saturating_add(rec.rx_bytes);
        a_entry.2 = a_entry.2.saturating_add(rec.tx_bytes);
        a_entry.3 += 1;

        let asn_org = rec
            .asn_org
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Unknown ASN")
            .to_string();
        let asn_entry = asn_map.entry((rec.asn, asn_org)).or_insert((0, 0));
        asn_entry.0 = asn_entry.0.saturating_add(rec.rx_bytes);
        asn_entry.1 = asn_entry.1.saturating_add(rec.tx_bytes);

        let cc = rec
            .country_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("UNKNOWN")
            .to_ascii_uppercase();
        let c_entry = country_map.entry(cc).or_insert((0, 0));
        c_entry.0 = c_entry.0.saturating_add(rec.rx_bytes);
        c_entry.1 = c_entry.1.saturating_add(rec.tx_bytes);
    }

    let buckets = bucket_map
        .into_iter()
        .map(|(ms, (rx, tx, count))| NetworkTimelineBucket {
            bucket_start: DateTime::from_timestamp_millis(ms).unwrap_or(now),
            bucket_secs: effective_bucket_secs,
            rx_bytes: rx,
            tx_bytes: tx,
            total_bytes: rx.saturating_add(tx),
            flow_count: count,
        })
        .collect();

    let mut top_apps: Vec<NetworkAppRollupSummary> = app_map
        .into_iter()
        .map(
            |(app_group, (process_name, rx, tx, flow_count))| NetworkAppRollupSummary {
                app_group,
                process_name,
                rx_bytes: rx,
                tx_bytes: tx,
                total_bytes: rx.saturating_add(tx),
                flow_count,
            },
        )
        .collect();
    top_apps.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.app_group.cmp(&b.app_group))
    });
    top_apps.truncate(MAX_TOP_SUMMARIES);

    let mut top_asns: Vec<NetworkAsnRollupSummary> = asn_map
        .into_iter()
        .map(|((asn, asn_org), (rx, tx))| NetworkAsnRollupSummary {
            asn,
            asn_org,
            rx_bytes: rx,
            tx_bytes: tx,
            total_bytes: rx.saturating_add(tx),
        })
        .collect();
    top_asns.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.asn_org.cmp(&b.asn_org))
    });
    top_asns.truncate(MAX_TOP_SUMMARIES);

    let mut top_countries: Vec<NetworkCountryRollupSummary> = country_map
        .into_iter()
        .map(|(country_code, (rx, tx))| NetworkCountryRollupSummary {
            country_code,
            rx_bytes: rx,
            tx_bytes: tx,
            total_bytes: rx.saturating_add(tx),
        })
        .collect();
    top_countries.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.country_code.cmp(&b.country_code))
    });
    top_countries.truncate(MAX_TOP_SUMMARIES);

    NetworkTimelineReport {
        generated_at: now,
        since_hours: clamped_hours,
        bucket_secs: effective_bucket_secs,
        total_rx_bytes,
        total_tx_bytes,
        buckets,
        top_apps,
        top_asns,
        top_countries,
        record_count: records.len(),
    }
}

/// Converts a live [`ProcessBandwidthSnapshot`] (using per-interval throughput or byte totals)
/// into enriched [`NetworkFlowRollupRecord`] rows ready for `StorageDb::insert_network_flow_rollups_batch`.
pub fn build_flow_rollup_records_from_snapshot(
    snapshot: &ProcessBandwidthSnapshot,
    bucket_secs: u32,
    app_groups_by_pid: &HashMap<u32, String>,
    catalog: Option<&ServicePortCatalog>,
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
) -> Vec<NetworkFlowRollupRecord> {
    let eff_secs = bucket_secs.max(1);
    let bucket_ms = i64::from(eff_secs) * 1000;
    let aligned_ms = snapshot
        .captured_at
        .timestamp_millis()
        .div_euclid(bucket_ms)
        * bucket_ms;

    let mut out = Vec::new();
    for proc_entry in &snapshot.processes {
        let app_group = app_groups_by_pid
            .get(&proc_entry.pid)
            .cloned()
            .unwrap_or_else(|| proc_entry.process_name.clone());

        if proc_entry.top_hosts.is_empty() {
            let rx = proc_entry
                .rx_bytes_per_sec
                .saturating_mul(u64::from(eff_secs));
            let tx = proc_entry
                .tx_bytes_per_sec
                .saturating_mul(u64::from(eff_secs));
            if rx == 0 && tx == 0 {
                continue;
            }
            out.push(NetworkFlowRollupRecord {
                id: 0,
                bucket_start_ms: aligned_ms,
                bucket_secs: eff_secs,
                pid: proc_entry.pid,
                process_name: proc_entry.process_name.clone(),
                app_group,
                remote_ip: String::new(),
                remote_port: 0,
                protocol: "tcp".to_string(),
                asn: None,
                asn_org: None,
                country_code: None,
                service_name: None,
                rx_bytes: rx,
                tx_bytes: tx,
            });
            continue;
        }

        for host in &proc_entry.top_hosts {
            let rx = host.rx_bytes_per_sec.saturating_mul(u64::from(eff_secs));
            let tx = host.tx_bytes_per_sec.saturating_mul(u64::from(eff_secs));
            let port = host.remote_port.unwrap_or(0);
            let service_name = catalog
                .filter(|_| port > 0)
                .and_then(|c| c.lookup_any_proto(port))
                .map(|e| e.service.clone());
            let geo = parse_and_lookup_ip(country_db, asn_db, &host.remote_host);

            out.push(NetworkFlowRollupRecord {
                id: 0,
                bucket_start_ms: aligned_ms,
                bucket_secs: eff_secs,
                pid: proc_entry.pid,
                process_name: proc_entry.process_name.clone(),
                app_group: app_group.clone(),
                remote_ip: host.remote_host.clone(),
                remote_port: port,
                protocol: "tcp".to_string(),
                asn: geo.as_ref().and_then(|g| g.asn),
                asn_org: geo.as_ref().and_then(|g| g.asn_org.clone()),
                country_code: geo.and_then(|g| g.country_code),
                service_name,
                rx_bytes: rx,
                tx_bytes: tx,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_service_port_catalog_exceeds_6000_entries_under_2mb() {
        let catalog = ServicePortCatalog::embedded().expect("load embedded services_ports.tsv");
        assert!(
            catalog.len() >= 6_000,
            "expected >= 6,000 service entries, got {}",
            catalog.len()
        );
        assert!(
            catalog.embedded_bytes() < 2 * 1024 * 1024,
            "embedded services_ports.tsv must be < 2 MB"
        );
        assert_eq!(
            catalog.lookup(443, "tcp").map(|e| e.service.as_str()),
            Some("https")
        );
        assert_eq!(
            catalog.lookup(11434, "tcp").map(|e| e.service.as_str()),
            Some("ollama")
        );
        assert_eq!(
            catalog.lookup(5432, "tcp").map(|e| e.service.as_str()),
            Some("postgresql")
        );
    }
}
