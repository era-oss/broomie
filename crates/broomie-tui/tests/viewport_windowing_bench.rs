#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use broomie_core::analyzer::DiskTreeNode;
use broomie_core::cleaners::CleanerCategory;
use broomie_core::{CoreBackend, CoreCommand, MockCoreBackend};
use broomie_tui::components::widgets::compute_viewport_window;
use broomie_tui::{AppState, CleanerSubView, DiskSubView, TabId, render_app};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[test]
fn viewport_window_bounds_materialize_at_most_viewport_height_rows() {
    let (start_top, end_top) = compute_viewport_window(Some(0), 0, 24, 5_000);
    assert_eq!((start_top, end_top), (0, 24));

    let (start_mid, end_mid) = compute_viewport_window(Some(2_500), 0, 24, 5_000);
    assert_eq!(end_mid - start_mid, 24);
    assert!((start_mid..end_mid).contains(&2_500));

    let (start_bot, end_bot) = compute_viewport_window(Some(4_999), 2_477, 24, 5_000);
    assert_eq!(end_bot, 5_000);
    assert_eq!(end_bot - start_bot, 24);
    assert!((start_bot..end_bot).contains(&4_999));

    let (start_small, end_small) = compute_viewport_window(Some(3), 0, 24, 5);
    assert_eq!((start_small, end_small), (0, 5));
}

#[tokio::test]
async fn bench_5000_entry_disk_and_cleaner_viewport_renders_under_2ms() {
    let backend = MockCoreBackend::new();
    let (tx, mut rx) = mpsc::channel(16);
    backend
        .execute(
            CoreCommand::ScanCleaners {
                profile: backend.config().default_profile,
                filter: None,
                idle_days_override: None,
                include_recent_projects: false,
                sweep_days: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Cleaner),
    );
    while let Ok(evt) = rx.try_recv() {
        state.apply_event(evt);
    }

    let measure_median_draw =
        |term: &mut Terminal<TestBackend>, state: &mut AppState, draws: usize| -> Duration {
            let mut samples = Vec::with_capacity(draws);
            for _ in 0..draws {
                state.throbber_state.calc_next();
                let t0 = Instant::now();
                term.draw(|f| render_app(f, state))
                    .expect("bench viewport draw");
                samples.push(t0.elapsed());
            }
            samples.sort_unstable();
            samples[samples.len() / 2]
        };

    // Baseline draw cost on populated MockBackend (pure ratatui/kasuari frame overhead under debug opt-level=0)
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    state.disk_selected = 0;
    let baseline_draws = 25usize;
    let mut base_disk_term = Terminal::new(TestBackend::new(120, 32)).expect("base disk terminal");
    for _ in 0..2 {
        base_disk_term
            .draw(|f| render_app(f, &mut state))
            .expect("warmup base disk");
    }
    let base_disk_median = measure_median_draw(&mut base_disk_term, &mut state, baseline_draws);

    state.active_tab = TabId::Cleaner;
    state.cleaner_subview = CleanerSubView::Items;
    state.cleaner_selected = 0;
    let mut base_cleaner_term =
        Terminal::new(TestBackend::new(120, 32)).expect("base cleaner terminal");
    for _ in 0..2 {
        base_cleaner_term
            .draw(|f| render_app(f, &mut state))
            .expect("warmup base cleaner");
    }
    let base_cleaner_median =
        measure_median_draw(&mut base_cleaner_term, &mut state, baseline_draws);

    // Seed 5,000 Cleaner items spanning multiple categories
    let template = state.cleaner_items()[0].clone();
    let cats = [
        CleanerCategory::System,
        CleanerCategory::Browser,
        CleanerCategory::App,
        CleanerCategory::Privacy,
        CleanerCategory::Remnant,
    ];
    let mut many_items = Vec::with_capacity(5_000);
    let mut total_bytes = 0u64;
    for i in 0..5_000usize {
        let mut item = template.clone();
        item.id = format!("bench.cleaner.item.{i:04}");
        item.label = format!("BenchCleanerEntry_{i:04}");
        item.path = PathBuf::from(format!("/tmp/broomie-bench/cleaner/{i:04}"));
        item.size_bytes = 1_048_576 + ((i as u64) * 1024);
        item.category = cats[i % cats.len()];
        item.selected_by_default = false;
        total_bytes = total_bytes.saturating_add(item.size_bytes);
        many_items.push(item);
    }
    if let Some(summary) = state.scan_summary.as_mut() {
        summary.items = many_items;
        summary.total_bytes = total_bytes;
    }

    // Seed 5,000 Disk tree children
    let mut children = Vec::with_capacity(5_000);
    for i in 0..5_000usize {
        children.push(DiskTreeNode {
            name: format!("bench_dir_{i:04}"),
            path: PathBuf::from(format!("/tmp/broomie-bench/disk/bench_dir_{i:04}")),
            size_bytes: 50_000_000u64.saturating_sub(i as u64 * 1_000),
            apparent_bytes: 50_000_000u64.saturating_sub(i as u64 * 1_000),
            file_count: 10,
            dir_count: 1,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        });
    }
    state.disk_tree = Some(DiskTreeNode {
        name: "bench-root".to_string(),
        path: PathBuf::from("/tmp/broomie-bench/disk"),
        size_bytes: 250_000_000_000,
        apparent_bytes: 250_000_000_000,
        file_count: 50_000,
        dir_count: 5_000,
        is_dir: true,
        modified_at: None,
        children,
    });

    // Benchmark 5,000-entry Disk viewport with mid-list selection and active throbber ticks
    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Tree;
    state.disk_selected = 2_500;
    state.is_busy = true;
    state.busy_label = Some("Scanning...".to_string());

    let mut disk_term = Terminal::new(TestBackend::new(120, 32)).expect("disk terminal");
    for _ in 0..2 {
        disk_term
            .draw(|f| render_app(f, &mut state))
            .expect("warmup disk draw");
    }
    let draws = 25usize;
    let disk_median = measure_median_draw(&mut disk_term, &mut state, draws);
    let disk_buf_text = {
        let buf = disk_term.backend().buffer();
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    };
    assert!(
        disk_buf_text.contains("bench_dir_2500"),
        "windowed Disk viewport must include selected entry 2500"
    );
    assert!(
        !disk_buf_text.contains("bench_dir_0000"),
        "windowed Disk viewport must NOT render off-screen row 0"
    );
    eprintln!(
        "Disk bench (median): base={base_disk_median:?}, 5k={disk_median:?}, delta={:?}",
        disk_median.saturating_sub(base_disk_median)
    );

    // Benchmark 5,000-entry Cleaner viewport with mid-list selection and active throbber ticks
    state.active_tab = TabId::Cleaner;
    state.cleaner_subview = CleanerSubView::Items;
    state.cleaner_selected = 2_500;

    let mut cleaner_term = Terminal::new(TestBackend::new(120, 32)).expect("cleaner terminal");
    for _ in 0..2 {
        cleaner_term
            .draw(|f| render_app(f, &mut state))
            .expect("warmup cleaner draw");
    }
    let cleaner_median = measure_median_draw(&mut cleaner_term, &mut state, draws);
    eprintln!(
        "Cleaner bench (median): base={base_cleaner_median:?}, 5k={cleaner_median:?}, delta={:?}",
        cleaner_median.saturating_sub(base_cleaner_median)
    );
    #[cfg(not(debug_assertions))]
    {
        // ci-hygiene:allow-timing-budget (isolated 5k viewport render microbenchmark)
        assert!(
            disk_median < Duration::from_millis(2),
            "5,000-entry Disk viewport render median {disk_median:?} per draw (limit < 2ms)"
        );
        // ci-hygiene:allow-timing-budget (isolated 5k viewport render microbenchmark)
        assert!(
            cleaner_median < Duration::from_millis(2),
            "5,000-entry Cleaner viewport render median {cleaner_median:?} per draw (limit < 2ms)"
        );
    }
    #[cfg(debug_assertions)]
    {
        let disk_delta = disk_median.saturating_sub(base_disk_median);
        let cleaner_delta = cleaner_median.saturating_sub(base_cleaner_median);
        // ci-hygiene:allow-timing-budget (isolated 5k viewport render microbenchmark)
        assert!(
            disk_median < Duration::from_millis(15) && disk_delta < Duration::from_millis(10),
            "5,000-entry Disk debug viewport render median {disk_median:?} (delta {disk_delta:?}; limit < 15ms total / < 10ms delta)"
        );
        // ci-hygiene:allow-timing-budget (isolated 5k viewport render microbenchmark)
        assert!(
            cleaner_median < Duration::from_millis(15) && cleaner_delta < Duration::from_millis(10),
            "5,000-entry Cleaner debug viewport render median {cleaner_median:?} (delta {cleaner_delta:?}; limit < 15ms total / < 10ms delta)"
        );
    }
}
