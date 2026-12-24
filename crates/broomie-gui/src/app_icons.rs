//! Cross-platform real application icon extraction, pure-Rust `.icns` PNG-chunk parsing,
//! and a bounded non-blocking async icon cache for the GUI Uninstaller.
//!
//! All disk reads, `.icns` parsing, SVG rasterization (`resvg` via `rune::ImageCache`), and
//! raster downscaling execute off the UI thread with strict memory/dimension budgets. While an
//! icon is loading or if decoding fails, callers receive `None` from [`AppIconCache::get_ready`]
//! and immediately render Broomie's App Monogram fallback.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use broomie_core::analyzer::{AppSource, InstalledApp};
use rune::{Image, ImageCache, ImageLimits};
use tokio::sync::{Semaphore, mpsc};

/// Maximum number of decoded or negatively-cached app icons retained in memory.
pub const MAX_CACHED_APP_ICONS: usize = 256;
/// Target logical point size used when rasterizing SVGs and downscaling rasters.
pub const APP_ICON_TARGET_PT: f32 = 48.0;
/// Target HiDPI scale multiplier (`48pt @ 2x = 96x96 px`, crisp for 30pt rows and 44pt inspector).
pub const APP_ICON_TARGET_SCALE: f32 = 2.0;
/// Target pixel side used to choose the optimal `.icns` PNG chunk (`48 * 2 = 96 px`).
pub const APP_ICON_TARGET_PX: u32 = 96;
/// Hard file-size cap for individual icon files read from disk (4 MiB).
pub const MAX_APP_ICON_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum decoded source side accepted before downscaling (prevents decompression bombs).
const MAX_SOURCE_ICON_SIDE: u32 = 2048;
/// Maximum concurrent background file-read workers.
const ICON_IO_CONCURRENCY: usize = 4;

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Canonical source key identifying an application's icon request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AppIconSource {
    /// Direct icon file on disk (`.icns`, `.png`, `.svg`, `.svgz`, `.ico`, `.webp`, `.bmp`, `.jpg`).
    File {
        path: PathBuf,
        /// Optional macOS `.app` bundle fallback if a `.icns` only contains legacy non-PNG chunks.
        macos_bundle_fallback: Option<PathBuf>,
    },
    /// Native OS platform icon fallback (macOS `.app` `NSWorkspace`, Windows `.exe`/`.dll` resource).
    PlatformNative(PathBuf),
}

/// Derives the best [`AppIconSource`] for an [`InstalledApp`], or `None` if this app should
/// immediately use Broomie's App Monogram without spawning any background I/O.
pub fn app_icon_source(app: &InstalledApp) -> Option<AppIconSource> {
    if let Some(ref icon_path) = app.icon_path {
        let ext_lower = icon_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if matches!(ext_lower.as_deref(), Some("exe" | "dll")) {
            #[cfg(target_os = "windows")]
            {
                return Some(AppIconSource::PlatformNative(icon_path.clone()));
            }
            #[cfg(not(target_os = "windows"))]
            {
                return None;
            }
        }
        let macos_bundle_fallback = if app.source == AppSource::MacAppBundle {
            app.install_path.clone()
        } else {
            None
        };
        return Some(AppIconSource::File {
            path: icon_path.clone(),
            macos_bundle_fallback,
        });
    }

    #[cfg(target_os = "macos")]
    if app.source == AppSource::MacAppBundle
        && let Some(ref bundle_path) = app.install_path
    {
        return Some(AppIconSource::PlatformNative(bundle_path.clone()));
    }

    None
}

/// Returns strict per-load [`ImageLimits`] for app icon thumbnails.
pub const fn app_icon_limits() -> ImageLimits {
    ImageLimits::new()
        .with_max_side(MAX_SOURCE_ICON_SIDE)
        .with_max_pixels((MAX_SOURCE_ICON_SIDE as u64) * (MAX_SOURCE_ICON_SIDE as u64))
        .with_max_alloc(16 * 1024 * 1024)
}

/// Pure-Rust Apple `.icns` PNG-chunk extractor.
///
/// Walks the big-endian `icns` container safely without panicking on truncated or malformed
/// chunks, inspects PNG-bearing icon types (`ic07`, `ic08`, `ic09`, `ic10`, `ic11`, `ic12`,
/// `ic13`, `ic14`, `icp4`, `icp5`, `icp6`, `ic04`, `ic05`), verifies each payload starts with
/// a valid PNG signature + `IHDR` dimensions (skipping JPEG2000 `jP  ` and legacy RLE chunks),
/// and selects the **smallest PNG with `max(width, height) >= target_px`** (falling back to the
/// largest PNG if all embedded icons are smaller than `target_px`).
pub fn extract_icns_png_payload(bytes: &[u8], target_px: u32) -> Option<&[u8]> {
    if bytes.len() < 8 || &bytes[0..4] != b"icns" {
        return None;
    }
    let container_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if container_len < 8 || container_len > bytes.len() {
        return None;
    }

    let mut pos = 8usize;
    let mut best_ge_target: Option<(u32, &[u8])> = None;
    let mut best_lt_target: Option<(u32, &[u8])> = None;

    while pos.saturating_add(8) <= container_len {
        let ostype = &bytes[pos..pos + 4];
        let chunk_len = u32::from_be_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        if chunk_len < 8 {
            break;
        }
        let Some(end) = pos.checked_add(chunk_len).filter(|&e| e <= container_len) else {
            break;
        };

        if is_png_capable_icns_ostype(ostype) {
            let payload = &bytes[pos + 8..end];
            if let Some(side) = parse_png_ihdr_max_side(payload) {
                if side >= target_px {
                    if best_ge_target.is_none_or(|(best_side, _)| side < best_side) {
                        best_ge_target = Some((side, payload));
                    }
                } else if best_lt_target.is_none_or(|(best_side, _)| side > best_side) {
                    best_lt_target = Some((side, payload));
                }
            }
        }

        pos = end;
    }

    best_ge_target.or(best_lt_target).map(|(_, data)| data)
}

fn is_png_capable_icns_ostype(ostype: &[u8]) -> bool {
    matches!(
        ostype,
        b"ic07"
            | b"ic08"
            | b"ic09"
            | b"ic10"
            | b"ic11"
            | b"ic12"
            | b"ic13"
            | b"ic14"
            | b"icp4"
            | b"icp5"
            | b"icp6"
            | b"ic04"
            | b"ic05"
    )
}

fn parse_png_ihdr_max_side(payload: &[u8]) -> Option<u32> {
    if payload.len() < 24 || &payload[0..8] != PNG_SIGNATURE || &payload[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]);
    let height = u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]]);
    if width == 0 || height == 0 || width > MAX_SOURCE_ICON_SIDE || height > MAX_SOURCE_ICON_SIDE {
        return None;
    }
    Some(width.max(height))
}

/// Safely reads a regular icon file up to [`MAX_APP_ICON_FILE_BYTES`], refusing directories,
/// FIFOs, sockets, and oversized files before and after opening.
fn read_icon_file_bounded(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_APP_ICON_FILE_BYTES {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let handle_meta = file.metadata().ok()?;
    if !handle_meta.is_file()
        || handle_meta.len() == 0
        || handle_meta.len() > MAX_APP_ICON_FILE_BYTES
    {
        return None;
    }
    let cap = (handle_meta.len() as usize).min(64 * 1024);
    let mut out = Vec::with_capacity(cap);
    file.take(MAX_APP_ICON_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut out)
        .ok()?;
    if out.is_empty() || (out.len() as u64) > MAX_APP_ICON_FILE_BYTES {
        return None;
    }
    Some(out)
}

/// Prepares an icon [`Image`] handle from `source` using `image_cache` on a background worker.
fn decode_icon_source(image_cache: &ImageCache, source: &AppIconSource) -> Option<Image> {
    match source {
        AppIconSource::File {
            path,
            macos_bundle_fallback,
        } => {
            let bytes = read_icon_file_bounded(path)?;
            let is_icns = bytes.starts_with(b"icns")
                || path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("icns"));

            if is_icns {
                if let Some(png_bytes) = extract_icns_png_payload(&bytes, APP_ICON_TARGET_PX) {
                    return Some(image_cache.load_scaled_with_limits(
                        png_bytes.to_vec(),
                        APP_ICON_TARGET_PT,
                        APP_ICON_TARGET_SCALE,
                        app_icon_limits(),
                    ));
                }
                #[cfg(target_os = "macos")]
                if let Some(bundle_path) = macos_bundle_fallback
                    && bundle_path.exists()
                {
                    return Some(image_cache.app_icon_scaled(
                        bundle_path,
                        APP_ICON_TARGET_PT,
                        APP_ICON_TARGET_SCALE,
                    ));
                }
                #[cfg(not(target_os = "macos"))]
                let _ = macos_bundle_fallback;
                return None;
            }

            Some(image_cache.load_scaled_with_limits(
                bytes,
                APP_ICON_TARGET_PT,
                APP_ICON_TARGET_SCALE,
                app_icon_limits(),
            ))
        }
        AppIconSource::PlatformNative(path) => {
            if !path.exists() {
                return None;
            }
            Some(image_cache.app_icon_scaled(path, APP_ICON_TARGET_PT, APP_ICON_TARGET_SCALE))
        }
    }
}

#[derive(Clone)]
enum AppIconSlot {
    Pending,
    Ready(Image),
    Failed,
}

/// Bounded in-memory LRU cache of decoded/pending/failed app icons hosted inside [`crate::widgets::GuiWidgets`].
#[derive(Clone)]
pub struct AppIconCache {
    entries: HashMap<AppIconSource, AppIconSlot>,
    order: VecDeque<AppIconSource>,
    capacity: usize,
}

impl Default for AppIconCache {
    fn default() -> Self {
        Self::with_capacity(MAX_CACHED_APP_ICONS)
    }
}

impl std::fmt::Debug for AppIconCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppIconCache")
            .field("len", &self.entries.len())
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl AppIconCache {
    /// Creates an empty cache with a maximum of `capacity` retained entries (minimum 1).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    /// Number of entries currently tracked (`Pending` + `Ready` + `Failed`).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no icon entries are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Maximum number of entries retained before LRU eviction.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns `true` if `source` is already tracked (pending, ready, or negatively cached).
    pub fn contains(&self, source: &AppIconSource) -> bool {
        self.entries.contains_key(source)
    }

    /// Returns a ready, error-free [`rune::Image`] handle for `app` if decoded, or `None`
    /// while loading, missing, or failed (signaling instant App Monogram fallback).
    pub fn get_ready(&self, app: &InstalledApp) -> Option<&Image> {
        let source = app_icon_source(app)?;
        match self.entries.get(&source)? {
            AppIconSlot::Ready(img) if img.is_ready() && img.error().is_none() => Some(img),
            _ => None,
        }
    }

    /// Marks `source` as recently used so it stays protected from LRU eviction.
    pub fn touch(&mut self, source: &AppIconSource) {
        if !self.entries.contains_key(source) {
            return;
        }
        if let Some(pos) = self.order.iter().position(|k| k == source) {
            self.order.remove(pos);
        }
        self.order.push_back(source.clone());
    }

    /// Marks `source` as `Pending` (in-flight background decode), evicting the oldest entry if full.
    pub fn mark_pending(&mut self, source: AppIconSource) {
        self.insert_slot(source, AppIconSlot::Pending);
    }

    /// Stores a decoding or ready [`rune::Image`] handle for `source`.
    pub fn insert_ready(&mut self, source: AppIconSource, image: Image) {
        self.insert_slot(source, AppIconSlot::Ready(image));
    }

    /// Caches a negative result so unreadable/corrupt icons are never repeatedly re-read.
    pub fn insert_failed(&mut self, source: AppIconSource) {
        self.insert_slot(source, AppIconSlot::Failed);
    }

    /// Converts any settled error [`Image`] handles into lightweight `Failed` entries so their
    /// decode state is released promptly. Returns the number of transitioned entries.
    pub fn prune_failed_images(&mut self) -> usize {
        let mut transitioned = 0usize;
        for slot in self.entries.values_mut() {
            if let AppIconSlot::Ready(img) = slot
                && img.error().is_some()
            {
                *slot = AppIconSlot::Failed;
                transitioned = transitioned.saturating_add(1);
            }
        }
        transitioned
    }

    /// Clears all cached icon entries.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn insert_slot(&mut self, source: AppIconSource, slot: AppIconSlot) {
        if self.entries.contains_key(&source) {
            if let Some(pos) = self.order.iter().position(|k| k == &source) {
                self.order.remove(pos);
            }
            self.order.push_back(source.clone());
            self.entries.insert(source, slot);
            return;
        }

        while self.entries.len() >= self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(source.clone());
        self.entries.insert(source, slot);
    }

    /// Synchronously decodes and awaits icons for `apps` (headless previews and deterministic tests
    /// ONLY — never called on the live interactive UI thread).
    pub fn preload_sync(&mut self, apps: &[InstalledApp]) {
        let cache = ImageCache::new(Arc::new(|| {}));
        let mut seen = 0usize;
        for app in apps {
            if seen >= self.capacity {
                break;
            }
            let Some(source) = app_icon_source(app) else {
                continue;
            };
            seen = seen.saturating_add(1);
            if self.contains(&source) {
                self.touch(&source);
                continue;
            }
            match decode_icon_source(&cache, &source) {
                Some(img) if img.wait().is_ok() => {
                    self.insert_ready(source, img);
                }
                _ => {
                    self.insert_failed(source);
                }
            }
        }
    }
}

/// Asynchronous background icon loader integrated with Rune's wake loop.
///
/// Decodes icons off the UI thread using a bounded blocking I/O semaphore + [`rune::ImageCache`]
/// worker pool, coalescing completions into minimal UI repaints via an atomic generation counter.
pub(crate) struct AppIconLoader {
    rt: tokio::runtime::Handle,
    image_cache: Arc<ImageCache>,
    io_semaphore: Arc<Semaphore>,
    result_tx: mpsc::Sender<(AppIconSource, Option<Image>)>,
    result_rx: mpsc::Receiver<(AppIconSource, Option<Image>)>,
    wake_gen: Arc<AtomicU64>,
    last_seen_wake_gen: u64,
    wake_fn: Arc<dyn Fn() + Send + Sync>,
}

impl AppIconLoader {
    pub(crate) fn new(rt: tokio::runtime::Handle, wake_fn: Arc<dyn Fn() + Send + Sync>) -> Self {
        let wake_gen = Arc::new(AtomicU64::new(0));
        let waker_gen = Arc::clone(&wake_gen);
        let waker_cb = Arc::clone(&wake_fn);
        let image_cache = Arc::new(ImageCache::new(Arc::new(move || {
            waker_gen.fetch_add(1, Ordering::Release);
            waker_cb();
        })));
        let (result_tx, result_rx) = mpsc::channel(MAX_CACHED_APP_ICONS.max(64));
        Self {
            rt,
            image_cache,
            io_semaphore: Arc::new(Semaphore::new(ICON_IO_CONCURRENCY)),
            result_tx,
            result_rx,
            wake_gen,
            last_seen_wake_gen: 0,
            wake_fn,
        }
    }

    /// Queues background decoding for a single uncached [`AppIconSource`] without blocking the UI thread.
    pub(crate) fn enqueue_source(&self, cache: &mut AppIconCache, source: AppIconSource) {
        if cache.contains(&source) {
            cache.touch(&source);
            return;
        }
        cache.mark_pending(source.clone());

        let sem = Arc::clone(&self.io_semaphore);
        let image_cache = Arc::clone(&self.image_cache);
        let tx = self.result_tx.clone();
        let wake_gen = Arc::clone(&self.wake_gen);
        let wake_fn = Arc::clone(&self.wake_fn);

        self.rt.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            let source_for_io = source.clone();
            let img = tokio::task::spawn_blocking(move || {
                decode_icon_source(&image_cache, &source_for_io)
            })
            .await
            .ok()
            .flatten();

            if tx.send((source, img)).await.is_ok() {
                wake_gen.fetch_add(1, Ordering::Release);
                wake_fn();
            }
        });
    }

    /// Queues background decoding for the prioritized slice of `apps` (selected app first, then
    /// up to `cache.capacity()` unique icon sources) without blocking the UI thread.
    #[cfg(test)]
    pub(crate) fn enqueue_apps(
        &self,
        cache: &mut AppIconCache,
        selected_app: Option<&InstalledApp>,
        visible_apps: &[&InstalledApp],
    ) {
        let budget = cache.capacity();
        let mut considered = 0usize;

        if let Some(sel) = selected_app
            && let Some(source) = app_icon_source(sel)
        {
            considered = considered.saturating_add(1);
            self.enqueue_source(cache, source);
        }
        for &app in visible_apps {
            if considered >= budget {
                break;
            }
            if let Some(source) = app_icon_source(app) {
                considered = considered.saturating_add(1);
                self.enqueue_source(cache, source);
            }
        }
    }

    /// Drains finished background icon handles into `cache` and returns `true` when at least one
    /// icon state changed (triggering a single coalesced UI repaint).
    pub(crate) fn drain_results(&mut self, cache: &mut AppIconCache) -> bool {
        let mut changed = false;
        while let Ok((source, maybe_img)) = self.result_rx.try_recv() {
            match maybe_img {
                Some(img) => {
                    if img.is_ready() {
                        changed = true;
                    }
                    if img.error().is_some() {
                        cache.insert_failed(source);
                    } else {
                        cache.insert_ready(source, img);
                    }
                }
                None => {
                    cache.insert_failed(source);
                }
            }
        }

        let current_gen = self.wake_gen.load(Ordering::Acquire);
        if current_gen != self.last_seen_wake_gen {
            self.last_seen_wake_gen = current_gen;
            cache.prune_failed_images();
            changed = true;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_png_bytes(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut buf = Vec::new();
        let img = image::RgbaImage::from_pixel(width, height, image::Rgba(rgba));
        let mut cursor = std::io::Cursor::new(&mut buf);
        img.write_to(&mut cursor, image::ImageFormat::Png)
            .expect("encode png");
        buf
    }

    fn make_icns_container(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let total_len: usize = 8 + chunks.iter().map(|(_, data)| 8 + data.len()).sum::<usize>();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(b"icns");
        out.extend_from_slice(&(total_len as u32).to_be_bytes());
        for (ostype, data) in chunks {
            out.extend_from_slice(*ostype);
            out.extend_from_slice(&((8 + data.len()) as u32).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn make_ico_bytes(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
        // Standard ICO wrapping a PNG image entry (valid modern Windows ICO format).
        let png = make_png_bytes(width, height, rgba);
        let mut out = Vec::with_capacity(6 + 16 + png.len());
        // ICONDIR: reserved(0), type(1=ICO), count(1)
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        // ICONDIRENTRY (16 bytes)
        out.push(if width >= 256 { 0 } else { width as u8 });
        out.push(if height >= 256 { 0 } else { height as u8 });
        out.push(0); // color count
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bit count
        out.extend_from_slice(&(png.len() as u32).to_le_bytes()); // bytes in res
        out.extend_from_slice(&22u32.to_le_bytes()); // image offset (6 + 16)
        out.extend_from_slice(&png);
        out
    }

    fn make_app_with_icon(name: &str, id: &str, icon_path: Option<PathBuf>) -> InstalledApp {
        InstalledApp {
            name: name.to_string(),
            identifier: id.to_string(),
            version: Some("1.0.0".to_string()),
            install_path: None,
            estimated_size_bytes: Some(1024),
            installed_at: None,
            source: AppSource::Other,
            icon_path,
        }
    }

    #[test]
    fn extract_icns_png_payload_picks_smallest_at_or_above_target_and_skips_non_png() {
        let png_32 = make_png_bytes(32, 32, [255, 0, 0, 255]);
        let png_128 = make_png_bytes(128, 128, [0, 255, 0, 255]);
        let png_512 = make_png_bytes(512, 512, [0, 0, 255, 255]);
        let jp2_stub = b"\x00\x00\x00\x0cjP  \r\n\x87\nfakejp2data";
        let rle_stub = b"\x01\x02\x03\x04legacy-rle-bytes";

        let icns = make_icns_container(&[
            (b"TOC ", b"toc-entry"),
            (b"il32", rle_stub),
            (b"ic08", jp2_stub),
            (b"icp5", &png_32),
            (b"ic09", &png_512),
            (b"ic07", &png_128),
        ]);

        // Target 96px -> selects 128px (`ic07`) instead of decoding 512px (`ic09`) or 32px (`icp5`).
        assert_eq!(
            extract_icns_png_payload(&icns, 96),
            Some(png_128.as_slice())
        );
        // Target 256px -> selects 512px (`ic09`).
        assert_eq!(
            extract_icns_png_payload(&icns, 256),
            Some(png_512.as_slice())
        );
        // Target 1024px (all smaller) -> falls back to largest available PNG (512px).
        assert_eq!(
            extract_icns_png_payload(&icns, 1024),
            Some(png_512.as_slice())
        );
    }

    #[test]
    fn extract_icns_png_payload_handles_malformed_and_truncated_containers_safely() {
        assert_eq!(extract_icns_png_payload(b"", 96), None);
        assert_eq!(extract_icns_png_payload(b"not-icns-bytes", 96), None);
        // Header claims length larger than slice
        assert_eq!(
            extract_icns_png_payload(b"icns\x00\x00\x10\x00ic07", 96),
            None
        );
        // Chunk length < 8 (must not infinite-loop)
        let bad_chunk_len = b"icns\x00\x00\x00\x10ic07\x00\x00\x00\x04";
        assert_eq!(extract_icns_png_payload(bad_chunk_len, 96), None);
        // Only JPEG2000 payload -> None
        let jp2_only = make_icns_container(&[(b"ic08", b"\x00\x00\x00\x0cjP  \r\n\x87\njp2")]);
        assert_eq!(extract_icns_png_payload(&jp2_only, 96), None);
    }

    #[test]
    fn app_icon_cache_decodes_png_svg_icns_ico_and_enforces_lru_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let png_path = tmp.path().join("app.png");
        let svg_path = tmp.path().join("app.svg");
        let icns_path = tmp.path().join("app.icns");
        let ico_path = tmp.path().join("app.ico");
        let corrupt_path = tmp.path().join("broken.png");

        std::fs::write(&png_path, make_png_bytes(128, 128, [30, 144, 255, 255])).unwrap();
        std::fs::write(
            &svg_path,
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect x="4" y="4" width="56" height="56" rx="14" fill="#10b981"/><circle cx="32" cy="32" r="14" fill="#fff"/></svg>"##,
        )
        .unwrap();
        let icns_png = make_png_bytes(128, 128, [245, 158, 11, 255]);
        std::fs::write(&icns_path, make_icns_container(&[(b"ic07", &icns_png)])).unwrap();
        std::fs::write(&ico_path, make_ico_bytes(64, 64, [168, 85, 247, 255])).unwrap();
        std::fs::write(&corrupt_path, b"definitely-not-a-valid-image").unwrap();

        let apps = vec![
            make_app_with_icon("PngApp", "png.app", Some(png_path)),
            make_app_with_icon("SvgApp", "svg.app", Some(svg_path)),
            make_app_with_icon("IcnsApp", "icns.app", Some(icns_path)),
            make_app_with_icon("IcoApp", "ico.app", Some(ico_path)),
            make_app_with_icon("BrokenApp", "broken.app", Some(corrupt_path)),
            make_app_with_icon(
                "MissingApp",
                "missing.app",
                Some(tmp.path().join("nope.png")),
            ),
            make_app_with_icon("NoIconApp", "noicon.app", None),
        ];

        let mut cache = AppIconCache::with_capacity(16);
        cache.preload_sync(&apps);

        for app in &apps[0..4] {
            let img = cache
                .get_ready(app)
                .unwrap_or_else(|| panic!("expected decoded icon for {}", app.name));
            let [w, h] = img.size().expect("decoded dimensions");
            assert!(w > 0 && w <= APP_ICON_TARGET_PX, "{}: w={w}", app.name);
            assert!(h > 0 && h <= APP_ICON_TARGET_PX, "{}: h={h}", app.name);
        }
        // Broken / missing / no-icon apps cleanly fall back to None (monogram).
        assert!(cache.get_ready(&apps[4]).is_none());
        assert!(cache.get_ready(&apps[5]).is_none());
        assert!(cache.get_ready(&apps[6]).is_none());
        // Broken & missing are negatively cached so they won't trigger repeated I/O.
        assert!(cache.contains(&app_icon_source(&apps[4]).unwrap()));
        assert!(cache.contains(&app_icon_source(&apps[5]).unwrap()));

        // Verify strict LRU eviction cap.
        let mut tiny_cache = AppIconCache::with_capacity(2);
        let s0 = app_icon_source(&apps[0]).unwrap();
        let s1 = app_icon_source(&apps[1]).unwrap();
        let s2 = app_icon_source(&apps[2]).unwrap();
        tiny_cache.mark_pending(s0.clone());
        tiny_cache.mark_pending(s1.clone());
        tiny_cache.touch(&s0); // s1 is now LRU
        tiny_cache.mark_pending(s2.clone());
        assert_eq!(tiny_cache.len(), 2);
        assert!(
            tiny_cache.contains(&s0),
            "recently touched entry must remain"
        );
        assert!(!tiny_cache.contains(&s1), "LRU entry must be evicted");
        assert!(tiny_cache.contains(&s2));
    }

    #[tokio::test]
    async fn app_icon_loader_decodes_asynchronously_and_wakes_ui() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let png_path = tmp.path().join("async.png");
        std::fs::write(&png_path, make_png_bytes(64, 64, [14, 165, 233, 255])).unwrap();
        let app = make_app_with_icon("AsyncApp", "async.app", Some(png_path));

        let wakes = Arc::new(AtomicU64::new(0));
        let wakes_cb = Arc::clone(&wakes);
        let mut loader = AppIconLoader::new(
            tokio::runtime::Handle::current(),
            Arc::new(move || {
                wakes_cb.fetch_add(1, Ordering::Release);
            }),
        );
        let mut cache = AppIconCache::default();
        loader.enqueue_apps(&mut cache, Some(&app), &[&app]);
        assert!(
            cache.get_ready(&app).is_none(),
            "enqueue must be non-blocking and start Pending"
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            loader.drain_results(&mut cache);
            if cache.get_ready(&app).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }

        assert!(
            cache.get_ready(&app).is_some(),
            "async loader should decode icon off-thread"
        );
        assert!(
            wakes.load(Ordering::Acquire) >= 1,
            "waker must notify UI when icon finishes"
        );
    }

    #[test]
    fn platform_native_missing_path_returns_none_for_monogram_fallback() {
        let missing_bundle = PathBuf::from("/Applications/__broomie_nonexistent_test_app__.app");
        assert!(!missing_bundle.exists());
        let image_cache = ImageCache::new(Arc::new(|| {}));
        let decoded =
            decode_icon_source(&image_cache, &AppIconSource::PlatformNative(missing_bundle));
        assert!(
            decoded.is_none(),
            "missing PlatformNative bundle path must return None so App Monogram renders"
        );
    }
}
