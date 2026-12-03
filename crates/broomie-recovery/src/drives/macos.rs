//! macOS native drive discovery and Different-Volume Destination Guard.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::model::{DestinationCheck, DriveEntry, RecoveryError};

#[cfg(target_os = "macos")]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    use crate::model::{EncryptionStatus, PartitionScheme};
    use std::path::PathBuf;

    let output = std::process::Command::new("diskutil")
        .args(["list"])
        .output()?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("/dev/disk") {
            let dev_str = trimmed.split_whitespace().next().unwrap_or("");
            if dev_str.is_empty() {
                continue;
            }
            let id = dev_str.trim_start_matches("/dev/").to_string();
            entries.push(DriveEntry {
                id: id.clone(),
                name: id,
                device_path: PathBuf::from(dev_str),
                mount_points: Vec::new(),
                total_bytes: 0,
                sector_size: 512,
                filesystem: None,
                removable: trimmed.contains("external"),
                is_ssd: None,
                is_system_volume: false,
                encryption: EncryptionStatus::Unknown,
                scheme: PartitionScheme::Unknown,
            });
        }
    }
    Ok(entries)
}

#[cfg(not(target_os = "macos"))]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    Ok(Vec::new())
}

#[cfg(target_os = "macos")]
pub(crate) fn resolve_whole_physical_disks(source: &Path) -> Vec<String> {
    let start_id = resolve_device_bsd_disk(source)
        .or_else(|_| resolve_mount_bsd_disk(source))
        .ok();
    let Some(start) = start_id else {
        return Vec::new();
    };
    let apfs_map = query_diskutil_apfs_list().unwrap_or_default();
    let mut cache: BTreeMap<String, DiskUtilInfo> = BTreeMap::new();
    let mut fetch_info = |disk_id: &str| -> Result<DiskUtilInfo, String> {
        if let Some(cached) = cache.get(disk_id) {
            return Ok(cached.clone());
        }
        let info = query_diskutil_info(disk_id)?;
        cache.insert(disk_id.to_string(), info.clone());
        Ok(info)
    };
    if let Ok(disks) = resolve_physical_disks_with(&start, &apfs_map, &mut fetch_info) {
        return disks.into_iter().map(|d| format!("/dev/{d}")).collect();
    }
    bsd_whole_disk(&start)
        .map(|d| vec![format!("/dev/{d}")])
        .unwrap_or_default()
}

#[cfg(target_os = "macos")]
pub fn check_destination(source: &Path, dest_dir: &Path) -> DestinationCheck {
    use std::os::unix::fs::MetadataExt;

    let Some(dest_probe) = deepest_existing_path(dest_dir) else {
        return DestinationCheck::Unknown {
            reason: "destination has no existing ancestor".to_string(),
        };
    };

    if std::fs::symlink_metadata(source).is_err() {
        return DestinationCheck::Unknown {
            reason: format!("source path {} does not exist", source.display()),
        };
    }

    let is_regular_file = std::fs::metadata(source).is_ok_and(|m| m.is_file());

    // For regular `.img` files, a matching `st_dev` immediately proves same filesystem.
    // Never infer `Separate` from `st_dev` mismatch (especially not on `/dev` `devfs` nodes!).
    if is_regular_file
        && let (Ok(sm), Ok(dm)) = (std::fs::metadata(source), std::fs::metadata(&dest_probe))
        && sm.dev() != 0
        && sm.dev() == dm.dev()
    {
        return DestinationCheck::SameDrive {
            reason: "source image and destination share filesystem device (st_dev)".to_string(),
        };
    }

    let src_bsd = if is_regular_file {
        resolve_mount_bsd_disk(source)
    } else {
        resolve_device_bsd_disk(source).or_else(|_| resolve_mount_bsd_disk(source))
    };
    let src_disk_id = match src_bsd {
        Ok(id) => id,
        Err(reason) => return DestinationCheck::Unknown { reason },
    };

    let dst_disk_id = match resolve_mount_bsd_disk(&dest_probe) {
        Ok(id) => id,
        Err(reason) => return DestinationCheck::Unknown { reason },
    };

    let apfs_map = query_diskutil_apfs_list().unwrap_or_default();
    let mut cache: BTreeMap<String, DiskUtilInfo> = BTreeMap::new();
    let mut fetch_info = |disk_id: &str| -> Result<DiskUtilInfo, String> {
        if let Some(cached) = cache.get(disk_id) {
            return Ok(cached.clone());
        }
        let info = query_diskutil_info(disk_id)?;
        cache.insert(disk_id.to_string(), info.clone());
        Ok(info)
    };

    let src_disks = resolve_physical_disks_with(&src_disk_id, &apfs_map, &mut fetch_info);
    let dst_disks = resolve_physical_disks_with(&dst_disk_id, &apfs_map, &mut fetch_info);
    evaluate_disk_sets(src_disks, dst_disks)
}

#[cfg(not(target_os = "macos"))]
pub fn check_destination(_source: &Path, _dest_dir: &Path) -> DestinationCheck {
    DestinationCheck::Unknown {
        reason: "macOS destination check called on non-macOS host".to_string(),
    }
}

#[cfg(target_os = "macos")]
fn deepest_existing_path(path: &Path) -> Option<std::path::PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

#[cfg(target_os = "macos")]
fn resolve_device_bsd_disk(path: &Path) -> Result<String, String> {
    if let Some(id) = path.to_str().and_then(parse_bsd_disk_name) {
        return Ok(id);
    }
    if let Ok(canon) = std::fs::canonicalize(path)
        && let Some(id) = canon.to_str().and_then(parse_bsd_disk_name)
    {
        return Ok(id);
    }
    Err(format!(
        "path {} is not a recognized macOS BSD disk device",
        path.display()
    ))
}

#[cfg(target_os = "macos")]
fn resolve_mount_bsd_disk(path: &Path) -> Result<String, String> {
    let out = std::process::Command::new("df")
        .arg("-P")
        .arg(path)
        .output()
        .map_err(|e| format!("failed to run `df -P` for {}: {e}", path.display()))?;
    if !out.status.success() {
        return Err(format!(
            "`df -P` failed for {} with status {}",
            path.display(),
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_df_p_device(&stdout).ok_or_else(|| {
        format!(
            "cannot resolve backing /dev/disk* mount device for {}",
            path.display()
        )
    })
}

#[cfg(target_os = "macos")]
fn query_diskutil_info(disk_id: &str) -> Result<DiskUtilInfo, String> {
    let out = std::process::Command::new("diskutil")
        .args(["info", "-plist", disk_id])
        .output()
        .map_err(|e| format!("failed to run `diskutil info -plist {disk_id}`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`diskutil info -plist {disk_id}` failed with status {}",
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_diskutil_info_plist(&stdout)
        .ok_or_else(|| format!("failed to parse `diskutil info -plist` output for {disk_id}"))
}

#[cfg(target_os = "macos")]
fn query_diskutil_apfs_list() -> Option<ApfsContainerMap> {
    let out = std::process::Command::new("diskutil")
        .args(["apfs", "list", "-plist"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_diskutil_apfs_list_plist(&stdout)
}

/// Parsed fields from `diskutil info -plist <disk>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DiskUtilInfo {
    pub(crate) device_id: Option<String>,
    pub(crate) parent_whole_disk: Option<String>,
    pub(crate) whole_disk: Option<bool>,
    pub(crate) virtual_or_physical: Option<String>,
    pub(crate) apfs_physical_stores: Vec<String>,
}

/// Maps APFS container/volume BSD disk identifiers (e.g. `disk3`, `disk3s5`) to their backing
/// physical store identifiers (e.g. `["disk0s2"]`).
pub(crate) type ApfsContainerMap = BTreeMap<String, Vec<String>>;

/// Normalizes a macOS BSD disk identifier such as `/dev/rdisk4s1`, `/dev/disk0`, or `disk3s1s1`.
///
/// Strips `/dev/` and an optional leading `r` (`rdisk*` -> `disk*`) and validates `disk<N>`
/// followed by zero or more `s<M>` slice/snapshot suffixes.
pub(crate) fn parse_bsd_disk_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let dev = trimmed.strip_prefix("/dev/").unwrap_or(trimmed);
    let norm = dev.strip_prefix('r').unwrap_or(dev);
    let rest = norm.strip_prefix("disk")?;
    if rest.is_empty() {
        return None;
    }
    let mut parts = rest.split('s');
    let disk_num = parts.next()?;
    if disk_num.is_empty() || !disk_num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    for slice in parts {
        if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    Some(norm.to_string())
}

/// Extracts the parent whole-disk BSD name (`disk<N>`) from a normalized or raw disk identifier.
pub(crate) fn bsd_whole_disk(raw: &str) -> Option<String> {
    let norm = parse_bsd_disk_name(raw)?;
    let rest = norm.strip_prefix("disk")?;
    let whole_num = rest.split('s').next()?;
    Some(format!("disk{whole_num}"))
}

/// Extracts a `/dev/disk*` (or `/dev/rdisk*`) BSD identifier from `df -P <path>` output.
///
/// Returns `None` for non-disk filesystems (e.g. `devfs`, `map auto_home`, SMB/NFS mounts).
pub(crate) fn parse_df_p_device(stdout: &str) -> Option<String> {
    let data_line = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .nth(1)?;
    let first_col = data_line.split_whitespace().next()?;
    if !first_col.starts_with("/dev/") {
        return None;
    }
    parse_bsd_disk_name(first_col)
}

/// Parses `diskutil info -plist` XML output into [`DiskUtilInfo`].
pub(crate) fn parse_diskutil_info_plist(xml: &str) -> Option<DiskUtilInfo> {
    let PlistValue::Dict(dict) = parse_plist_xml(xml)? else {
        return None;
    };

    let device_id = dict
        .get("DeviceIdentifier")
        .and_then(PlistValue::as_str)
        .and_then(parse_bsd_disk_name);
    let parent_whole_disk = dict
        .get("ParentWholeDisk")
        .and_then(PlistValue::as_str)
        .and_then(parse_bsd_disk_name);
    let whole_disk = dict.get("WholeDisk").and_then(PlistValue::as_bool);
    let virtual_or_physical = dict
        .get("VirtualOrPhysical")
        .and_then(PlistValue::as_str)
        .map(str::to_string);

    let mut apfs_physical_stores = Vec::new();
    if let Some(PlistValue::Array(stores)) = dict.get("APFSPhysicalStores") {
        for item in stores {
            if let PlistValue::Dict(store_dict) = item
                && let Some(store_name) = store_dict
                    .get("APFSPhysicalStore")
                    .or_else(|| store_dict.get("DeviceIdentifier"))
                    .and_then(PlistValue::as_str)
                    .and_then(parse_bsd_disk_name)
            {
                apfs_physical_stores.push(store_name);
            }
        }
    }

    Some(DiskUtilInfo {
        device_id,
        parent_whole_disk,
        whole_disk,
        virtual_or_physical,
        apfs_physical_stores,
    })
}

/// Parses `diskutil apfs list -plist` XML output into an [`ApfsContainerMap`] mapping APFS
/// container references and volume identifiers to their physical store disk slices.
pub(crate) fn parse_diskutil_apfs_list_plist(xml: &str) -> Option<ApfsContainerMap> {
    let PlistValue::Dict(dict) = parse_plist_xml(xml)? else {
        return None;
    };
    let PlistValue::Array(containers) = dict.get("Containers")? else {
        return None;
    };

    let mut map = ApfsContainerMap::new();
    for entry in containers {
        let PlistValue::Dict(cdict) = entry else {
            continue;
        };
        let mut stores = Vec::new();
        if let Some(PlistValue::Array(phys_list)) = cdict.get("PhysicalStores") {
            for p in phys_list {
                if let PlistValue::Dict(pdict) = p
                    && let Some(id) = pdict
                        .get("DeviceIdentifier")
                        .or_else(|| pdict.get("APFSPhysicalStore"))
                        .and_then(PlistValue::as_str)
                        .and_then(parse_bsd_disk_name)
                    && !stores.contains(&id)
                {
                    stores.push(id);
                }
            }
        }
        if stores.is_empty()
            && let Some(id) = cdict
                .get("DesignatedPhysicalStore")
                .and_then(PlistValue::as_str)
                .and_then(parse_bsd_disk_name)
        {
            stores.push(id);
        }
        if stores.is_empty() {
            continue;
        }

        if let Some(cref) = cdict
            .get("ContainerReference")
            .and_then(PlistValue::as_str)
            .and_then(parse_bsd_disk_name)
        {
            map.insert(cref, stores.clone());
        }
        if let Some(PlistValue::Array(vols)) = cdict.get("Volumes") {
            for v in vols {
                if let PlistValue::Dict(vdict) = v
                    && let Some(vid) = vdict
                        .get("DeviceIdentifier")
                        .and_then(PlistValue::as_str)
                        .and_then(parse_bsd_disk_name)
                {
                    map.insert(vid, stores.clone());
                }
            }
        }
    }
    Some(map)
}

/// Resolves a macOS BSD disk identifier to its backing physical whole-disk identifiers (e.g.
/// `disk0`), traversing APFS physical stores and failing closed on unresolved virtual disks.
pub(crate) fn resolve_physical_disks_with<F>(
    start_disk: &str,
    apfs_map: &ApfsContainerMap,
    fetch_info: &mut F,
) -> Result<BTreeSet<String>, String>
where
    F: FnMut(&str) -> Result<DiskUtilInfo, String>,
{
    let mut visited = BTreeSet::new();
    let mut out = BTreeSet::new();
    resolve_disk_rec(start_disk, apfs_map, fetch_info, &mut visited, &mut out)?;
    if out.is_empty() {
        return Err(format!(
            "no physical backing disk resolved for {start_disk}"
        ));
    }
    Ok(out)
}

fn resolve_disk_rec<F>(
    disk_id: &str,
    apfs_map: &ApfsContainerMap,
    fetch_info: &mut F,
    visited: &mut BTreeSet<String>,
    out: &mut BTreeSet<String>,
) -> Result<(), String>
where
    F: FnMut(&str) -> Result<DiskUtilInfo, String>,
{
    let norm = parse_bsd_disk_name(disk_id)
        .ok_or_else(|| format!("invalid macOS BSD disk identifier: {disk_id}"))?;
    if !visited.insert(norm.clone()) {
        return Err(format!("cycle detected while resolving macOS disk {norm}"));
    }

    // Check APFS container/volume -> PhysicalStores mapping first (covers APFS containers,
    // volumes, and mounted APFS snapshots like `disk3s1s1` whose whole disk is `disk3`).
    let apfs_stores = apfs_map
        .get(&norm)
        .or_else(|| bsd_whole_disk(&norm).and_then(|whole| apfs_map.get(&whole)));
    if let Some(stores) = apfs_stores
        && !stores.is_empty()
    {
        for store in stores {
            resolve_disk_rec(store, apfs_map, fetch_info, visited, out)?;
        }
        return Ok(());
    }

    let info = fetch_info(&norm)?;
    if !info.apfs_physical_stores.is_empty() {
        for store in &info.apfs_physical_stores {
            resolve_disk_rec(store, apfs_map, fetch_info, visited, out)?;
        }
        return Ok(());
    }

    let parent_whole = info
        .parent_whole_disk
        .as_deref()
        .and_then(parse_bsd_disk_name);

    match info.virtual_or_physical.as_deref() {
        Some("Virtual") => {
            if let Some(parent) = parent_whole
                && parent != norm
            {
                resolve_disk_rec(&parent, apfs_map, fetch_info, visited, out)
            } else {
                Err(format!(
                    "virtual macOS disk {norm} has no resolved physical backing store"
                ))
            }
        }
        Some("Physical") => {
            let whole = parent_whole
                .or_else(|| bsd_whole_disk(&norm))
                .ok_or_else(|| format!("unable to determine whole disk for {norm}"))?;
            if whole != norm {
                resolve_disk_rec(&whole, apfs_map, fetch_info, visited, out)
            } else {
                out.insert(whole);
                Ok(())
            }
        }
        _ => {
            if let Some(parent) = parent_whole
                && parent != norm
            {
                resolve_disk_rec(&parent, apfs_map, fetch_info, visited, out)
            } else {
                Err(format!(
                    "cannot verify whether macOS disk {norm} is physical or virtual"
                ))
            }
        }
    }
}

/// Evaluates two resolved backing physical disk sets under fail-closed semantics.
pub(crate) fn evaluate_disk_sets(
    src_disks: Result<BTreeSet<String>, String>,
    dst_disks: Result<BTreeSet<String>, String>,
) -> DestinationCheck {
    let src = match src_disks {
        Ok(set) if !set.is_empty() => set,
        Ok(_) => {
            return DestinationCheck::Unknown {
                reason: "source backing physical disk set is empty".to_string(),
            };
        }
        Err(reason) => return DestinationCheck::Unknown { reason },
    };

    let dst = match dst_disks {
        Ok(set) if !set.is_empty() => set,
        Ok(_) => {
            return DestinationCheck::Unknown {
                reason: "destination backing physical disk set is empty".to_string(),
            };
        }
        Err(reason) => return DestinationCheck::Unknown { reason },
    };

    let overlap: Vec<String> = src.intersection(&dst).cloned().collect();
    if !overlap.is_empty() {
        DestinationCheck::SameDrive {
            reason: format!("shared physical backing disk(s): {}", overlap.join(", ")),
        }
    } else {
        DestinationCheck::Separate
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PlistValue {
    Dict(BTreeMap<String, PlistValue>),
    Array(Vec<PlistValue>),
    String(String),
    Bool(bool),
    Other,
}

impl PlistValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

fn parse_plist_xml(xml: &str) -> Option<PlistValue> {
    let mut cursor = XmlCursor { s: xml, pos: 0 };
    cursor.skip_ws_and_misc();
    if cursor.starts_with("<plist") {
        let tag_end = cursor.find_char('>')?;
        cursor.pos = tag_end + 1;
        cursor.skip_ws_and_misc();
    }
    cursor.parse_value(0)
}

struct XmlCursor<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> XmlCursor<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    fn find_char(&self, ch: char) -> Option<usize> {
        self.rest().find(ch).map(|i| self.pos + i)
    }

    fn find_str(&self, pat: &str) -> Option<usize> {
        self.rest().find(pat).map(|i| self.pos + i)
    }

    fn skip_ws_and_misc(&mut self) {
        loop {
            let trimmed = self.rest().trim_start();
            self.pos = self.s.len() - trimmed.len();
            if self.starts_with("<!--") {
                if let Some(end) = self.find_str("-->") {
                    self.pos = end + 3;
                    continue;
                }
                self.pos = self.s.len();
                return;
            }
            if self.starts_with("<?") {
                if let Some(end) = self.find_str("?>") {
                    self.pos = end + 2;
                    continue;
                }
                self.pos = self.s.len();
                return;
            }
            if self.starts_with("<!") {
                if let Some(end) = self.find_char('>') {
                    self.pos = end + 1;
                    continue;
                }
                self.pos = self.s.len();
                return;
            }
            break;
        }
    }

    fn read_tag_name(&mut self) -> Option<(&'a str, bool)> {
        self.skip_ws_and_misc();
        if !self.starts_with("<") || self.starts_with("</") {
            return None;
        }
        let close = self.find_char('>')?;
        let inner = &self.s[self.pos + 1..close];
        self.pos = close + 1;
        let self_closing = inner.ends_with('/');
        let clean = inner.trim_end_matches('/').trim();
        let name = clean.split_whitespace().next()?;
        Some((name, self_closing))
    }

    fn read_text_until(&mut self, end_tag: &str) -> Option<String> {
        let end = self.find_str(end_tag)?;
        let raw = &self.s[self.pos..end];
        self.pos = end + end_tag.len();
        Some(unescape_xml(raw))
    }

    fn parse_value(&mut self, depth: usize) -> Option<PlistValue> {
        if depth > 32 {
            return None;
        }
        let (tag, self_closing) = self.read_tag_name()?;
        match tag {
            "true" => Some(PlistValue::Bool(true)),
            "false" => Some(PlistValue::Bool(false)),
            "string" => {
                if self_closing {
                    Some(PlistValue::String(String::new()))
                } else {
                    Some(PlistValue::String(self.read_text_until("</string>")?))
                }
            }
            "dict" => {
                if self_closing {
                    return Some(PlistValue::Dict(BTreeMap::new()));
                }
                let mut map = BTreeMap::new();
                loop {
                    self.skip_ws_and_misc();
                    if self.starts_with("</dict>") {
                        self.pos += "</dict>".len();
                        break;
                    }
                    let (ktag, kself) = self.read_tag_name()?;
                    if ktag != "key" {
                        return None;
                    }
                    let key = if kself {
                        String::new()
                    } else {
                        self.read_text_until("</key>")?
                    };
                    let val = self.parse_value(depth + 1)?;
                    map.insert(key, val);
                }
                Some(PlistValue::Dict(map))
            }
            "array" => {
                if self_closing {
                    return Some(PlistValue::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    self.skip_ws_and_misc();
                    if self.starts_with("</array>") {
                        self.pos += "</array>".len();
                        break;
                    }
                    items.push(self.parse_value(depth + 1)?);
                }
                Some(PlistValue::Array(items))
            }
            other => {
                if !self_closing {
                    let close_tag = format!("</{other}>");
                    let _ = self.read_text_until(&close_tag)?;
                }
                Some(PlistValue::Other)
            }
        }
    }
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bsd_disk_names_and_df_p_output() {
        assert_eq!(parse_bsd_disk_name("/dev/disk0"), Some("disk0".to_string()));
        assert_eq!(
            parse_bsd_disk_name("/dev/rdisk4s1"),
            Some("disk4s1".to_string())
        );
        assert_eq!(
            parse_bsd_disk_name("disk3s1s1"),
            Some("disk3s1s1".to_string())
        );
        assert_eq!(bsd_whole_disk("/dev/rdisk4s1"), Some("disk4".to_string()));
        assert_eq!(bsd_whole_disk("disk3s1s1"), Some("disk3".to_string()));

        assert_eq!(parse_bsd_disk_name("/dev/null"), None);
        assert_eq!(parse_bsd_disk_name("disk"), None);
        assert_eq!(parse_bsd_disk_name("disk4sab"), None);

        let df_apfs = "\
Filesystem   512-blocks      Used Available Capacity  Mounted on
/dev/disk3s5  965661440  22510464 567241088     4%    /System/Volumes/Data
";
        assert_eq!(parse_df_p_device(df_apfs), Some("disk3s5".to_string()));

        let df_smb = "\
Filesystem     512-blocks Used Available Capacity Mounted on
//alice@nas/media  1000   500   500       50%    /Volumes/media
";
        assert_eq!(parse_df_p_device(df_smb), None);

        let df_devfs = "\
Filesystem 512-blocks Used Available Capacity Mounted on
devfs             400  400         0   100%    /dev
";
        assert_eq!(parse_df_p_device(df_devfs), None);
    }

    #[test]
    fn parses_diskutil_info_and_apfs_list_plists() {
        let info_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>DeviceIdentifier</key>
    <string>disk3</string>
    <key>ParentWholeDisk</key>
    <string>disk3</string>
    <key>VirtualOrPhysical</key>
    <string>Virtual</string>
    <key>WholeDisk</key>
    <true/>
    <key>APFSPhysicalStores</key>
    <array>
        <dict>
            <key>APFSPhysicalStore</key>
            <string>disk0s2</string>
        </dict>
    </array>
</dict>
</plist>"#;
        let info = parse_diskutil_info_plist(info_xml);
        assert_eq!(
            info,
            Some(DiskUtilInfo {
                device_id: Some("disk3".to_string()),
                parent_whole_disk: Some("disk3".to_string()),
                whole_disk: Some(true),
                virtual_or_physical: Some("Virtual".to_string()),
                apfs_physical_stores: vec!["disk0s2".to_string()],
            })
        );

        let apfs_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Containers</key>
    <array>
        <dict>
            <key>ContainerReference</key>
            <string>disk3</string>
            <key>PhysicalStores</key>
            <array>
                <dict>
                    <key>DeviceIdentifier</key>
                    <string>disk0s2</string>
                </dict>
            </array>
            <key>Volumes</key>
            <array>
                <dict>
                    <key>DeviceIdentifier</key>
                    <string>disk3s1</string>
                </dict>
                <dict>
                    <key>DeviceIdentifier</key>
                    <string>disk3s5</string>
                </dict>
            </array>
        </dict>
    </array>
</dict>
</plist>"#;
        let map = parse_diskutil_apfs_list_plist(apfs_xml);
        assert_eq!(
            map.as_ref().and_then(|m| m.get("disk3")),
            Some(&vec!["disk0s2".to_string()])
        );
        assert_eq!(
            map.as_ref().and_then(|m| m.get("disk3s5")),
            Some(&vec!["disk0s2".to_string()])
        );
    }

    #[test]
    fn resolves_same_apfs_container_disjoint_external_and_fail_closed_unknown() {
        let apfs_xml = r#"<plist version="1.0"><dict><key>Containers</key><array><dict>
            <key>ContainerReference</key><string>disk3</string>
            <key>DesignatedPhysicalStore</key><string>disk0s2</string>
            <key>Volumes</key><array>
                <dict><key>DeviceIdentifier</key><string>disk3s1</string></dict>
                <dict><key>DeviceIdentifier</key><string>disk3s5</string></dict>
            </array>
        </dict></array></dict></plist>"#;
        let apfs_map = parse_diskutil_apfs_list_plist(apfs_xml).unwrap_or_default();

        let mut db = BTreeMap::new();
        db.insert(
            "disk0".to_string(),
            DiskUtilInfo {
                device_id: Some("disk0".to_string()),
                parent_whole_disk: Some("disk0".to_string()),
                whole_disk: Some(true),
                virtual_or_physical: Some("Physical".to_string()),
                apfs_physical_stores: Vec::new(),
            },
        );
        db.insert(
            "disk0s2".to_string(),
            DiskUtilInfo {
                device_id: Some("disk0s2".to_string()),
                parent_whole_disk: Some("disk0".to_string()),
                whole_disk: Some(false),
                virtual_or_physical: Some("Physical".to_string()),
                apfs_physical_stores: Vec::new(),
            },
        );
        db.insert(
            "disk4".to_string(),
            DiskUtilInfo {
                device_id: Some("disk4".to_string()),
                parent_whole_disk: Some("disk4".to_string()),
                whole_disk: Some(true),
                virtual_or_physical: Some("Physical".to_string()),
                apfs_physical_stores: Vec::new(),
            },
        );
        db.insert(
            "disk4s1".to_string(),
            DiskUtilInfo {
                device_id: Some("disk4s1".to_string()),
                parent_whole_disk: Some("disk4".to_string()),
                whole_disk: Some(false),
                virtual_or_physical: None,
                apfs_physical_stores: Vec::new(),
            },
        );
        // Unbacked virtual disk (e.g. mounted .dmg without physical store mapping)
        db.insert(
            "disk5".to_string(),
            DiskUtilInfo {
                device_id: Some("disk5".to_string()),
                parent_whole_disk: Some("disk5".to_string()),
                whole_disk: Some(true),
                virtual_or_physical: Some("Virtual".to_string()),
                apfs_physical_stores: Vec::new(),
            },
        );

        let mut fetch = |id: &str| -> Result<DiskUtilInfo, String> {
            db.get(id)
                .cloned()
                .ok_or_else(|| format!("unknown disk {id}"))
        };

        // Case 1: Source `/dev/rdisk0` vs Dest on APFS volume `disk3s5` (same physical disk0) => SameDrive
        let src_disk0 = resolve_physical_disks_with("/dev/rdisk0", &apfs_map, &mut fetch);
        let dst_apfs = resolve_physical_disks_with("disk3s5", &apfs_map, &mut fetch);
        assert!(matches!(
            evaluate_disk_sets(src_disk0, dst_apfs),
            DestinationCheck::SameDrive { .. }
        ));

        // Case 2: Source APFS snapshot `disk3s1s1` vs Dest `disk3s5` (same container) => SameDrive
        let src_snap = resolve_physical_disks_with("disk3s1s1", &apfs_map, &mut fetch);
        let dst_apfs2 = resolve_physical_disks_with("disk3s5", &apfs_map, &mut fetch);
        assert!(matches!(
            evaluate_disk_sets(src_snap, dst_apfs2),
            DestinationCheck::SameDrive { .. }
        ));

        // Case 3: External USB `disk4s1` vs APFS `disk3s5` => Separate
        let src_usb = resolve_physical_disks_with("/dev/rdisk4s1", &apfs_map, &mut fetch);
        let dst_apfs3 = resolve_physical_disks_with("disk3s5", &apfs_map, &mut fetch);
        assert_eq!(
            evaluate_disk_sets(src_usb, dst_apfs3),
            DestinationCheck::Separate
        );

        // Case 4: Unresolved virtual disk `disk5` vs `disk3s5` => Unknown (fail-closed)
        let src_virt = resolve_physical_disks_with("disk5", &apfs_map, &mut fetch);
        let dst_apfs4 = resolve_physical_disks_with("disk3s5", &apfs_map, &mut fetch);
        assert!(matches!(
            evaluate_disk_sets(src_virt, dst_apfs4),
            DestinationCheck::Unknown { .. }
        ));
    }
}
