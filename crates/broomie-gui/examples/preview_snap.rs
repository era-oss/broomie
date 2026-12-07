//! Pure-CPU headless PNG preview & layout audit runner for `broomie-gui`.
//!
//! Renders curated scenes populated from `MockCoreBackend` directly to PNG via Rune's
//! `CpuPainter` — requiring zero GPU, zero Vulkan driver, and zero display server.
//!
//! Usage:
//!   cargo run --locked -p broomie-gui --example preview_snap -- --all --out ./previews
//!   cargo run --locked -p broomie-gui --example preview_snap -- --scene dashboard-dark --out ./previews

#[cfg(feature = "rune-ui")]
#[tokio::main]
async fn main() {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Instant;

    use broomie_core::{CoreBackend, MockCoreBackend};
    use broomie_gui::preview::{
        PREVIEW_SCENES, apply_scene_preset, audit_runtime_layout, find_preview_scene,
        render_runtime_png_cpu,
    };
    use broomie_gui::{GuiAdapter, GuiSection, view_gui};
    use rune::{Env, Runtime};

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out_dir = PathBuf::from("target/broomie-previews");
    let mut only_scene: Option<String> = None;
    let mut scale: f32 = 1.0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--scene" if i + 1 < args.len() => {
                only_scene = Some(args[i + 1].clone());
                i += 2;
            }
            "--scale" if i + 1 < args.len() => {
                scale = args[i + 1].parse().unwrap_or(1.0);
                i += 2;
            }
            "--all" => {
                only_scene = None;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    // Build one richly populated base GuiState from MockCoreBackend across all sections.
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut base_state = adapter.initial_state();
    for &section in &GuiSection::ALL {
        drop(adapter.refresh_section(&mut base_state, section).await);
    }
    base_state.settings_tab = broomie_gui::SettingsTab::UpdatesAbout;
    drop(
        adapter
            .refresh_section(&mut base_state, GuiSection::Settings)
            .await,
    );
    base_state.settings_tab = broomie_gui::SettingsTab::Appearance;
    // Sample resources a few extra times so live CPU/Net sparklines draw rich curves.
    for _ in 0..8 {
        drop(
            adapter
                .refresh_section(&mut base_state, GuiSection::Monitor)
                .await,
        );
    }

    let scenes: Vec<_> = match only_scene.as_deref() {
        Some(id) => match find_preview_scene(id) {
            Some(meta) => vec![*meta],
            None => {
                eprintln!("Unknown scene '{id}'. Available scenes:");
                for s in PREVIEW_SCENES {
                    eprintln!("  - {} ({})", s.id, s.title);
                }
                std::process::exit(2);
            }
        },
        None => PREVIEW_SCENES.to_vec(),
    };

    for scene in scenes {
        let t0 = Instant::now();
        let mut state = base_state.clone();
        apply_scene_preset(&mut state, scene.id);
        let mut rt = Runtime::new(state, view_gui, scene.viewport, Env::new(scene.dark, scale));
        let png_path = out_dir.join(format!("{}.png", scene.id));
        match render_runtime_png_cpu(&mut rt, &png_path) {
            Ok((w, h)) => {
                let audit = audit_runtime_layout(&rt, scene.viewport);
                println!(
                    "[OK] {:<16} {}x{} ({:.0}ms) | els={} toolbars={} empty_tb={} overflow={} debug_leaks={} -> {}",
                    scene.id,
                    w,
                    h,
                    t0.elapsed().as_secs_f64() * 1000.0,
                    audit.total_elements,
                    audit.toolbar_count,
                    audit.empty_toolbars,
                    audit.overflow_elements.len(),
                    audit.debug_leak_texts.len(),
                    png_path.display()
                );
                if !audit.overflow_elements.is_empty() {
                    println!("     overflows: {:?}", audit.overflow_elements);
                }
                if !audit.debug_leak_texts.is_empty() {
                    println!("     debug_leaks: {:?}", audit.debug_leak_texts);
                }
            }
            Err(err) => {
                eprintln!("[ERR] {}: {err}", scene.id);
                std::process::exit(1);
            }
        }
    }
}

#[cfg(not(feature = "rune-ui"))]
fn main() {
    eprintln!("preview_snap requires default feature `rune-ui`.");
    std::process::exit(1);
}
