#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

OUT_DIR="$ROOT_DIR/target/bench-results"
mkdir -p "$OUT_DIR"

MD_REPORT="$OUT_DIR/v1.0.0-benchmark-report.md"
JSON_REPORT="$OUT_DIR/v1.0.0-benchmark-report.json"

echo "[bench] Prebuilding all 9 --release benchmark test targets..."
cargo test --release --offline --locked --no-run -p broomie-core --test safety_guard
cargo test --release --offline --locked --no-run -p broomie-recovery --test v10_recovery_tests --test v14_recovery_corpus
cargo test --release --offline --locked --no-run -p broomie-gui --features rune-ui --test perf_60fps_tests --test v11_space_lens_perf_tests --test v13_tray_popover_tests
cargo test --release --offline --locked --no-run -p broomie-tui --test viewport_windowing_bench
cargo test --release --offline --locked --no-run -p broomie-monitor --test v12_usage_perf
cargo test --release --offline --locked --no-run -p broomie-analyzer --test v100_dedupe_and_scan_bench

BENCH_SPECS=(
  "safety_guard_50k|SafetyGuard 50k Deletion Speedup (>= 5.0x)|cargo test --release --offline --locked -p broomie-core --test safety_guard safety_guard_50k_file_deletion_achieves_at_least_5x_speedup_vs_canonicalize_double_walk -- --nocapture"
  "carver_throughput|Carver Multi-Format Throughput (>= 4.0x)|cargo test --release --offline --locked -p broomie-recovery --test v10_recovery_tests carver_simd_double_buffered_throughput_exceeds_4x_scalar_baseline -- --nocapture"
  "gui_5k_table|GUI 5k-Row Table >= 60fps & < 16ms Tab Switch|cargo test --release --offline --locked -p broomie-gui --features rune-ui --test perf_60fps_tests -- --nocapture"
  "space_lens_100k|Space Lens 3.0 100k-Node >= 60fps (4 Views)|cargo test --release --offline --locked -p broomie-gui --features rune-ui --test v11_space_lens_perf_tests -- --nocapture"
  "tray_popover|Ambient Tray Popover < 80ms & < 1% Idle CPU|cargo test --release --offline --locked -p broomie-gui --features rune-ui --test v13_tray_popover_tests -- --nocapture"
  "tui_viewport|TUI 5k-Row Viewport Windowing (< 2ms budget)|cargo test --release --offline --locked -p broomie-tui --test viewport_windowing_bench -- --nocapture"
  "agent_ccusage|Agent ccusage 500+ MiB JSONL (< 50ms / < 5ms)|cargo test --release --offline --locked -p broomie-monitor --test v12_usage_perf -- --nocapture"
  "analyzer_dedupe_scan|Disk Scan & Exact BLAKE3 Dedupe Throughput|cargo test --release --offline --locked -p broomie-analyzer --test v100_dedupe_and_scan_bench -- --nocapture"
  "recovery_corpus|Recovery Corpus (v14_recovery_corpus)|cargo test --release --offline --locked -p broomie-recovery --test v14_recovery_corpus -- --nocapture"
)

python3 - "$MD_REPORT" "$JSON_REPORT" "${BENCH_SPECS[@]}" <<'PY'
import json
import os
import subprocess
import sys
import time

md_path = sys.argv[1]
json_path = sys.argv[2]
specs = sys.argv[3:]

results = []
all_passed = True

for spec in specs:
    bench_id, label, cmd = spec.split("|", 2)
    print(f"==> Running [{bench_id}] {label}", flush=True)
    log_path = os.path.join(os.path.dirname(json_path), f"{bench_id}.log")
    t0 = time.monotonic()
    with open(log_path, "w", encoding="utf-8") as log_fh:
        proc = subprocess.Popen(
            ["bash", "-lc", cmd],
            stdout=log_fh,
            stderr=subprocess.STDOUT,
        )
        _, wait_status, child_rusage = os.wait4(proc.pid, 0)
    elapsed_sec = time.monotonic() - t0
    returncode = os.waitstatus_to_exitcode(wait_status)
    proc.returncode = returncode

    elapsed_s = round(elapsed_sec, 3)
    elapsed_ms = round(elapsed_sec * 1000.0, 2)
    # `os.wait4` returns `rusage` for this specific child process only:
    # `ru_maxrss` is reported in bytes on macOS (`darwin`) and KiB on Linux/BSD.
    raw_rss = int(child_rusage.ru_maxrss)
    max_rss_kb = raw_rss // 1024 if sys.platform == "darwin" else raw_rss

    with open(log_path, "r", encoding="utf-8") as fh:
        output_text = fh.read()

    metric_lines = [
        line.strip()
        for line in output_text.splitlines()
        if any(
            tok in line
            for tok in (
                "[v100_bench]",
                "speedup",
                "throughput",
                "elapsed",
                "fps",
                "ms",
                "MiB/s",
                "MB/s",
                "test result:",
            )
        )
    ][:20]

    passed = returncode == 0
    if not passed:
        all_passed = False

    results.append(
        {
            "id": bench_id,
            "name": label,
            "command": cmd,
            "passed": passed,
            "exit_code": returncode,
            "elapsed_s": elapsed_s,
            "wall_ms": elapsed_ms,
            "max_rss_kb": max_rss_kb,
            "log_file": log_path,
            "highlights": metric_lines,
        }
    )
    status_str = "PASS" if passed else f"FAIL (exit {returncode})"
    print(
        f"<== [{bench_id}] {status_str} in {elapsed_s:.3f} s ({elapsed_ms:.2f} ms, max RSS {max_rss_kb} KiB)",
        flush=True,
    )
    if not passed:
        print(output_text[-4000:], file=sys.stderr, flush=True)

report = {
    "version": "1.0.0",
    "profile": "release-offline-locked",
    "all_passed": all_passed,
    "benchmarks": results,
}
with open(json_path, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
    fh.write("\n")

lines = [
    "# Broomie v1.0.0 Release Benchmark Report",
    "",
    "- Profile: `--release --offline --locked`",
    f"- Overall status: **{'PASS' if all_passed else 'FAIL'}**",
    "",
    "| # | Benchmark | Status | Elapsed (s) | Wall Time (ms) | Max RSS (KiB) |",
    "|---|-----------|--------|------------:|---------------:|--------------:|",
]
for idx, row in enumerate(results, start=1):
    st = "PASS" if row["passed"] else f"FAIL ({row['exit_code']})"
    lines.append(
        f"| {idx} | {row['name']} | {st} | {row['elapsed_s']:.3f} | {row['wall_ms']:.2f} | {row['max_rss_kb']} |"
    )

lines.append("")
lines.append("## Highlights")
lines.append("")
for row in results:
    lines.append(f"### {row['name']} (`{row['id']}`)")
    lines.append(f"- Command: `{row['command']}`")
    lines.append(f"- Log: `{row['log_file']}`")
    if row["highlights"]:
        lines.append("```text")
        lines.extend(row["highlights"])
        lines.append("```")
    lines.append("")

with open(md_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(lines))

if not all_passed:
    raise SystemExit(1)
PY

echo "[bench] Wrote $MD_REPORT and $JSON_REPORT"
