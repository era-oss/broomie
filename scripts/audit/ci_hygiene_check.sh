#!/usr/bin/env bash
# Fast static CI anti-recurrence hygiene checks (< 1s, zero external dependencies beyond python3).
# Modes:
#   scripts/audit/ci_hygiene_check.sh [--root <path>]   Audit repository (exits 0 on clean, 1 on violation)
#   scripts/audit/ci_hygiene_check.sh --self-test       Verify every rule catches synthetic bugs and passes valid fixtures
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="audit"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --self-test)
      MODE="self-test"
      shift
      ;;
    --root)
      if [ "$#" -lt 2 ]; then
        echo "error: --root requires a directory argument" >&2
        exit 2
      fi
      ROOT="$2"
      shift 2
      ;;
    -h | --help)
      echo "usage: $0 [--self-test] [--root <dir>]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

exec python3 - "$MODE" "$ROOT" <<'PY'
import pathlib
import re
import sys
import tempfile
import tomllib

MODE = sys.argv[1]
ROOT = pathlib.Path(sys.argv[2]).resolve()


_RUST_LEX_RE = re.compile(
    r'(?P<line_comment>//[^\n]*)'
    r'|(?P<block_comment>/\*.*?\*/)'
    r'|(?P<raw_str>b?r(?P<hashes>#*)".*?"(?P=hashes))'
    r"|(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])')"
    r'|(?P<str>"(?:\\.|[^"\\])*")',
    re.DOTALL,
)


def strip_rust_comments(src: str) -> str:
    """Replace comments with spaces while preserving line count and string literals."""
    if "//" not in src and "/*" not in src:
        return src

    def _repl(m: re.Match[str]) -> str:
        if m.group("line_comment") is not None:
            return " " * len(m.group(0))
        if m.group("block_comment") is not None:
            return "".join("\n" if c == "\n" else " " for c in m.group(0))
        return m.group(0)

    return _RUST_LEX_RE.sub(_repl, src)


def find_matching_brace(lines: list[str], start_line: int) -> int:
    """Find the closing brace line index for a function/block starting at start_line."""
    depth = 0
    seen_open = False
    for idx in range(start_line, len(lines)):
        for ch in lines[idx]:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return idx
    return len(lines) - 1


def _strip_hash_comments(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def check_nextest(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    nextest_path = root / ".config/nextest.toml"
    if not nextest_path.exists():
        errors.append(".config/nextest.toml:1: [HYGIENE-NEXTEST] missing .config/nextest.toml")
    else:
        raw = nextest_path.read_text(encoding="utf-8")
        data = tomllib.loads(raw)
        ci_profile = data.get("profile", {}).get("ci", {})
        if ci_profile.get("failure-output") != "immediate-final":
            line_no = 1
            for idx, line in enumerate(raw.splitlines(), 1):
                if line.strip().startswith("[profile.ci]"):
                    line_no = idx
                    break
            errors.append(
                f".config/nextest.toml:{line_no}: [HYGIENE-NEXTEST] [profile.ci] must set "
                'failure-output = "immediate-final"'
            )

    verify_path = root / "scripts/audit/verify.sh"
    if not verify_path.exists():
        errors.append("scripts/audit/verify.sh:1: [HYGIENE-NEXTEST] missing scripts/audit/verify.sh")
    else:
        vraw = _strip_hash_comments(verify_path.read_text(encoding="utf-8"))
        if not re.search(
            r'NEXTEST_SHOW_PROGRESS=["\']?(?:\$\{NEXTEST_SHOW_PROGRESS:-)?(counter|none)\b',
            vraw,
        ):
            errors.append(
                "scripts/audit/verify.sh:1: [HYGIENE-NEXTEST] must export "
                'NEXTEST_SHOW_PROGRESS ("counter" or "none") so TERM=dumb PTYs show failures'
            )

    ci_path = root / ".github/workflows/ci.yml"
    if not ci_path.exists():
        errors.append(".github/workflows/ci.yml:1: [HYGIENE-NEXTEST] missing .github/workflows/ci.yml")
    else:
        craw = _strip_hash_comments(ci_path.read_text(encoding="utf-8"))
        if not re.search(r'NEXTEST_SHOW_PROGRESS:\s*["\']?(counter|none)\b', craw):
            errors.append(
                ".github/workflows/ci.yml:1: [HYGIENE-NEXTEST] must configure "
                "NEXTEST_SHOW_PROGRESS (counter or none)"
            )
    return errors


_NUM_LIT = r"([\d_]+)(?:_?u(?:8|16|32|64|128|size))?"
_DURATION_RE = rf"(?:std::time::)?Duration::(?:from_millis\(\s*{_NUM_LIT}\s*\)|from_secs\(\s*{_NUM_LIT}\s*\))"


def is_tight_duration(expr: str) -> bool:
    m_ms = re.search(rf"(?:std::time::)?Duration::from_millis\(\s*{_NUM_LIT}\s*\)", expr)
    if m_ms:
        digits = m_ms.group(1).replace("_", "")
        return bool(digits) and int(digits) <= 1000
    m_s = re.search(rf"(?:std::time::)?Duration::from_secs\(\s*{_NUM_LIT}\s*\)", expr)
    if m_s:
        digits = m_s.group(1).replace("_", "")
        return bool(digits) and int(digits) <= 1
    return False


def has_timing_allowlist(raw_lines: list[str], idx: int) -> bool:
    for lookback in (idx, idx - 1):
        if 0 <= lookback < len(raw_lines) and "ci-hygiene:allow-timing-budget" in raw_lines[lookback]:
            return True
    return False


def test_line_mask(rel: str, code_lines: list[str]) -> list[bool]:
    """Return True for each line index that belongs to Rust test code."""
    p = pathlib.PurePosixPath(rel)
    if "tests" in p.parts or p.name == "tests.rs":
        return [True] * len(code_lines)

    mask = [False] * len(code_lines)
    pending_test = False
    i = 0
    while i < len(code_lines):
        stripped = code_lines[i].strip()
        if re.search(
            r"#\[\s*(?:cfg\([^]]*\btest\b[^]]*\)|(?:[a-zA-Z0-9_]+::)*test(?:\([^]]*\))?)\s*\]",
            stripped,
        ):
            pending_test = True
            i += 1
            continue
        if pending_test and ("{" in stripped or re.match(r"^(?:pub\s+)?(?:async\s+)?(?:fn|mod)\b", stripped)):
            if "{" in code_lines[i] or any("{" in code_lines[j] for j in range(i, min(i + 5, len(code_lines)))):
                end = find_matching_brace(code_lines, i)
                for j in range(i, end + 1):
                    mask[j] = True
                pending_test = False
                i = end + 1
                continue
            pending_test = False
        elif pending_test and stripped and not stripped.startswith("#["):
            pending_test = False
        i += 1
    return mask


def check_timing(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    crates_dir = root / "crates"
    if not crates_dir.exists():
        return errors

    direct_re = re.compile(rf"\.elapsed\(\)\s*<=?\s*({_DURATION_RE})")
    let_elapsed_re = re.compile(r"\blet\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*([^;]+)\.elapsed\(\)\s*;")

    for rs_path in sorted(crates_dir.rglob("*.rs")):
        raw_text = rs_path.read_text(encoding="utf-8")
        if ".elapsed()" not in raw_text or (
            "Duration::from_millis" not in raw_text and "Duration::from_secs" not in raw_text
        ):
            continue
        rel = rs_path.relative_to(root).as_posix()
        raw_lines = raw_text.splitlines()
        code_lines = strip_rust_comments(raw_text).splitlines()
        in_test = test_line_mask(rel, code_lines)

        elapsed_vars: dict[str, int] = {}
        for idx, line in enumerate(code_lines):
            if not in_test[idx]:
                elapsed_vars.clear()
                continue

            stripped = line.strip()
            # Ignore polling loops (`while start.elapsed() < ...`)
            if re.match(r"^(?:while\b|\}\s*while\b)", stripped):
                continue

            m_let = let_elapsed_re.search(line)
            if m_let and "/" not in line:
                elapsed_vars[m_let.group(1)] = idx

            # Expire stale tracked vars after 15 lines
            for var_name in list(elapsed_vars):
                if idx - elapsed_vars[var_name] > 15:
                    del elapsed_vars[var_name]

            # Handle both single-line and rustfmt-wrapped two-line comparisons
            probe = line
            if idx + 1 < len(code_lines) and (
                stripped.endswith(".elapsed()")
                or stripped.endswith("<")
                or stripped.endswith("<=")
                or any(stripped.endswith(v) for v in elapsed_vars)
            ):
                probe = f"{line} {code_lines[idx + 1].strip()}"

            flagged = False
            m_direct = direct_re.search(probe)
            if m_direct and is_tight_duration(m_direct.group(1)):
                flagged = True
            elif elapsed_vars:
                for var_name in elapsed_vars:
                    m_var = re.search(
                        rf"\b{re.escape(var_name)}\s*<=?\s*({_DURATION_RE})",
                        probe,
                    )
                    if m_var and is_tight_duration(m_var.group(1)):
                        flagged = True
                        break

            if flagged and not has_timing_allowlist(raw_lines, idx):
                errors.append(
                    f"{rel}:{idx + 1}: [HYGIENE-TIMING] tight <= 1s wall-clock .elapsed() assertion "
                    "in test code (use Notify/channel synchronization, a generous >= 2s/5s bound, "
                    "or // ci-hygiene:allow-timing-budget for isolated perf benchmarks)"
                )
    return errors


def _has_body_before_semicolon(lines: list[str], start_line: int) -> bool:
    for idx in range(start_line, min(start_line + 12, len(lines))):
        for ch in lines[idx]:
            if ch == "{":
                return True
            if ch == ";":
                return False
    return False


def check_for_mode(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    crates_dir = root / "crates"
    if not crates_dir.exists():
        return errors

    fn_re = re.compile(r"\bfn\s+([a-zA-Z0-9_]*_for_mode)\b")
    non_path_receivers = {
        "bytes",
        "raw",
        "s",
        "name",
        "lower",
        "line",
        "trimmed",
        "str_val",
        "slice",
        "parts",
        "path_parts",
        "prefix_parts",
    }

    for rs_path in sorted(crates_dir.rglob("*.rs")):
        raw_text = rs_path.read_text(encoding="utf-8")
        if "_for_mode" not in raw_text:
            continue
        rel = rs_path.relative_to(root).as_posix()
        code_lines = strip_rust_comments(raw_text).splitlines()

        i = 0
        while i < len(code_lines):
            m_fn = fn_re.search(code_lines[i])
            if not m_fn:
                i += 1
                continue

            if not _has_body_before_semicolon(code_lines, i):
                i += 1
                continue

            fn_name = m_fn.group(1)
            end = find_matching_brace(code_lines, i)
            sig_text = "\n".join(code_lines[i : min(i + 8, end + 1)])
            path_vars: set[str] = set()
            for m_param in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*(?:&\s*)?(?:std::path::)?Path(?:Buf)?\b", sig_text):
                path_vars.add(m_param.group(1))

            for j in range(i, end + 1):
                line = code_lines[j]
                m_local_str = re.search(
                    r"\blet\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?::\s*[^=]+)?=\s*[^;]*(?:\.to_string_lossy\(\)|\.to_str\(\)|\.to_lowercase\(\)|\.to_ascii_lowercase\(\)|\.as_encoded_bytes\(\)|\.trim\()",
                    line,
                )
                if m_local_str:
                    path_vars.discard(m_local_str.group(1))
                m_local_path = re.search(
                    r"\blet\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^;]*(?:Path::new|PathBuf::from|\.as_path\(\)|\.to_path_buf\(\)|\.parent\(\))",
                    line,
                )
                if m_local_path:
                    path_vars.add(m_local_path.group(1))

                for forbidden in (".is_absolute()", ".is_relative()", ".has_root()"):
                    if forbidden in line:
                        errors.append(
                            f"{rel}:{j + 1}: [HYGIENE-FOR-MODE] {fn_name} must not call host-dependent {forbidden}"
                        )

                if re.search(r"\bPath::starts_with\s*\(", line) or re.search(r"\.as_path\(\)\s*\.starts_with\s*\(", line):
                    errors.append(
                        f"{rel}:{j + 1}: [HYGIENE-FOR-MODE] {fn_name} must not call host-dependent Path::starts_with"
                    )
                    continue

                for m_sw in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\.starts_with\s*\(([^)]*)\)", line):
                    recv, arg = m_sw.group(1), m_sw.group(2).strip()
                    if recv in non_path_receivers or recv.endswith(("_parts", "_bytes", "_str")):
                        continue
                    if arg.startswith(("'", 'b"', 'br"', "b'")):
                        continue
                    if recv in path_vars or re.search(r"\bPath::new\b", arg):
                        errors.append(
                            f"{rel}:{j + 1}: [HYGIENE-FOR-MODE] {fn_name} must not call raw {recv}.starts_with(...) on a Path"
                        )
            i = end + 1
    return errors


def check_path_prefix(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    targets = [
        "crates/broomie-recovery/src/vault.rs",
        "crates/broomie-recovery/src/safety.rs",
        "crates/broomie-core/src/safety/executor.rs",
    ]
    non_path_receivers = {
        "bytes",
        "raw",
        "s",
        "name",
        "name_str",
        "fname_str",
        "lower",
        "line",
        "trimmed",
        "program",
        "after_drive",
        "rest",
        "path_parts",
        "prefix_parts",
    }

    for rel in targets:
        rs_path = root / rel
        if not rs_path.exists():
            continue
        raw_text = rs_path.read_text(encoding="utf-8")
        code_lines = strip_rust_comments(raw_text).splitlines()

        fn_starts = [idx for idx, line in enumerate(code_lines) if re.match(r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+", line.strip())]
        fn_starts.append(len(code_lines))

        for k in range(len(fn_starts) - 1):
            start, stop = fn_starts[k], fn_starts[k + 1]
            sig_text = "\n".join(code_lines[start : min(start + 10, stop)])
            path_vars: set[str] = set()
            non_path_vars: set[str] = set(non_path_receivers)
            for m_param in re.finditer(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*([^,\)]+)", sig_text):
                pname, ptype = m_param.group(1), m_param.group(2)
                if re.search(r"\b(?:std::path::)?Path(?:Buf)?\b", ptype):
                    path_vars.add(pname)
                elif re.search(r"\b(?:str|String|u8|Vec<)\b|&\[", ptype):
                    non_path_vars.add(pname)

            for idx in range(start, stop):
                line = code_lines[idx]
                m_lpath = re.search(
                    r"\blet\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?::\s*[^=]+)?=\s*[^;]*(?:Path::new|PathBuf::from|canonicalize\(|temp_dir\(|\.path\(\)|\.as_path\(\)|\.to_path_buf\(\)|\.parent\(\)|\.join\()",
                    line,
                )
                if m_lpath:
                    path_vars.add(m_lpath.group(1))
                    non_path_vars.discard(m_lpath.group(1))
                m_lstr = re.search(
                    r"\blet\s+(?:mut\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?::\s*[^=]+)?=\s*[^;]*(?:\.to_string_lossy\(\)|\.to_str\(\)|\.to_lowercase\(\)|\.to_ascii_lowercase\(\)|\.as_encoded_bytes\(\)|\.trim\(|&\[)",
                    line,
                )
                if m_lstr:
                    non_path_vars.add(m_lstr.group(1))
                    path_vars.discard(m_lstr.group(1))

                if re.search(r"\bPath::starts_with\s*\(", line) or re.search(r"\.(?:as_path|to_path_buf|path)\(\)\s*\.starts_with\s*\(", line):
                    errors.append(
                        f"{rel}:{idx + 1}: [HYGIENE-PATH-PREFIX] raw Path::starts_with forbidden here; use path_starts_with / path_starts_with_for_mode"
                    )
                    continue

                for m_sw in re.finditer(r"\b((?:self\.)?[a-zA-Z_][a-zA-Z0-9_]*)\.starts_with\s*\(([^)]*)\)", line):
                    recv, arg = m_sw.group(1), m_sw.group(2).strip()
                    base = recv.split(".")[-1]
                    if base in non_path_vars or base.endswith(("_str", "_bytes", "_parts", "_lossy")):
                        continue
                    if arg.startswith(("'", 'b"', 'br"', "b'")):
                        continue
                    is_self_path = recv.startswith("self.") and base.endswith(("_dir", "_root", "_path"))
                    if recv in path_vars or is_self_path or re.search(r"\bPath::new\b", arg):
                        errors.append(
                            f"{rel}:{idx + 1}: [HYGIENE-PATH-PREFIX] raw {recv}.starts_with(...) on Path forbidden here; use path_starts_with / path_starts_with_for_mode"
                        )
    return errors


def check_live_vss(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    crates_dir = root / "crates"
    if not crates_dir.exists():
        return errors

    backend_ctor_re = re.compile(
        r"RealCoreBackend::(?:new|new_with_paths)\s*\(|"
        r"RealCoreBackend::with_context\s*\([^)]*BroomieConfig::default\s*\(\s*\)|"
        r"PreMutationGuard::new\s*\("
    )
    pin_re = re.compile(
        r"\b(?:CowVault|PreMutationCommandRunner|with_pre_mutation_runner|cow_vault_test_config)\b"
    )

    test_files: list[pathlib.Path] = []
    for tests_dir in sorted(crates_dir.glob("*/tests")):
        if tests_dir.is_dir():
            test_files.extend(sorted(tests_dir.rglob("*.rs")))

    for rs_path in test_files:
        raw_text = rs_path.read_text(encoding="utf-8")
        if "RealCoreBackend::" not in raw_text and "PreMutationGuard::new(" not in raw_text:
            continue
        rel = rs_path.relative_to(root).as_posix()
        code_lines = strip_rust_comments(raw_text).splitlines()

        fn_starts = [
            idx
            for idx, line in enumerate(code_lines)
            if re.match(r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[a-zA-Z0-9_]+", line.strip())
        ]
        fn_starts.append(len(code_lines))

        for k in range(len(fn_starts) - 1):
            start, stop = fn_starts[k], fn_starts[k + 1]
            block_lines = code_lines[start:stop]
            block = "\n".join(block_lines)

            m_ctor = backend_ctor_re.search(block)
            if not m_ctor and "RealCoreBackend::with_context(" in block and "BroomieConfig::default()" in block:
                m_ctor = re.search(r"RealCoreBackend::with_context\s*\(", block)
            if not m_ctor:
                continue
            if pin_re.search(block):
                continue

            # Check for live snapshot-triggering mutations routed through RealCoreBackend or PreMutationGuard
            has_guard = "PreMutationGuard::new(" in block
            has_real_backend = bool(
                re.search(
                    r"RealCoreBackend::(?:new|new_with_paths)\s*\(|RealCoreBackend::with_context\s*\(",
                    block,
                )
            )
            triggers: list[str] = []

            if re.search(r"\bForceSnapshot\b", block):
                triggers.append("ForceSnapshot")
            if re.search(r"CoreCommand::UninstallApp\b", block) and has_real_backend:
                triggers.append("UninstallApp")
            if re.search(r"CoreCommand::RunHygieneProfile\b", block) and has_real_backend:
                triggers.append("RunHygieneProfile")
            if re.search(r"CoreCommand::ApplySignedCleanupProposal\b", block) and has_real_backend:
                # Only triggers snapshot if dry_run: false and not failing signature verification before pre-mutation
                for m_apply in re.finditer(r"CoreCommand::ApplySignedCleanupProposal\s*\{([^}]*)\}", block):
                    body = m_apply.group(1)
                    if re.search(r"dry_run\s*:\s*false", body) and (
                        "DeletionMode::Permanent" in block or "DeletionMode::Shred" in block
                    ):
                        triggers.append("ApplySignedCleanupProposal")
                        break
            m_destructive = re.search(r"\bDeletionMode::(?:Permanent|Shred)\b", block)
            if m_destructive:
                mode_label = m_destructive.group(0)
                # Ignore tests where Permanent/Shred is only passed to SafetyGuard / plan builders
                # while RealCoreBackend only executes ApplySmartCareSafe / ProposeSignedCleanupPlan(DryRun).
                if has_guard:
                    triggers.append(f"{mode_label} with PreMutationGuard")
                elif has_real_backend and (
                    re.search(
                        r"CoreCommand::CleanItems\b|\.clean_items\s*\(|CoreCommand::ApplyOptimization\b|CoreCommand::CleanCollectorBasket\b",
                        block,
                    )
                    or not re.search(r"SafetyGuard::new\(|build_cleanup_plan\(", block)
                ):
                    triggers.append(f"{mode_label} with RealCoreBackend")

            if triggers:
                ctor_line = start + block[: m_ctor.start()].count("\n") + 1
                errors.append(
                    f"{rel}:{ctor_line}: [HYGIENE-LIVE-VSS] un-pinned RealCoreBackend/PreMutationGuard "
                    f"with {', '.join(triggers)}; pin PreMutationSnapshotProvider::CowVault or inject PreMutationCommandRunner"
                )
    return errors


_TAMPER_VAR_REPLACE_RE = re.compile(
    r"\blet\s+(?:mut\s+)?(?P<var>(?:bad|tamper\w*|corrupt\w*|invalid)\w*)\s*=\s*[^\n;]*\.replace\("
)
_TAMPER_CHAR_A_RE = re.compile(r"""\.replace\(\s*(?:'A'|"A")\s*,""")


def check_tamper_replace(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rs_path in sorted((root / "crates").rglob("*.rs")):
        rel = rs_path.relative_to(root).as_posix()
        is_test_file = "/tests/" in rel or rel.endswith("_tests.rs")
        raw = rs_path.read_text(encoding="utf-8")
        cleaned = strip_rust_comments(raw)
        lines = cleaned.splitlines()
        raw_lines = raw.splitlines()
        if not is_test_file and "#[cfg(test)]" not in cleaned and "#[test]" not in cleaned:
            continue

        def _check_block(start_idx: int, end_idx: int) -> None:
            for idx in range(start_idx, end_idx + 1):
                line = lines[idx]
                m_var = _TAMPER_VAR_REPLACE_RE.search(line)
                m_a = _TAMPER_CHAR_A_RE.search(line)
                if not m_var and not m_a:
                    continue
                if "ci-hygiene:allow-tamper-replace" in raw_lines[idx]:
                    continue
                window = "\n".join(lines[idx : min(idx + 7, end_idx + 1)])
                if "assert_ne!" in window:
                    continue
                errors.append(
                    f"{rel}:{idx + 1}: [HYGIENE-TAMPER-REPLACE] mutating test input via `.replace(...)` "
                    "without verifying `assert_ne!` (random payloads may be unchanged and flake); "
                    "flip a fixed byte/char deterministically and assert `assert_ne!`"
                )

        if is_test_file:
            _check_block(0, len(lines) - 1)
        else:
            for m in re.finditer(r"#\[cfg\(test\)\]", cleaned):
                start = cleaned[: m.start()].count("\n")
                brace_end = find_matching_brace(lines, start)
                _check_block(start, brace_end)
    return errors


def run_audit(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    errors.extend(check_nextest(root))
    errors.extend(check_timing(root))
    errors.extend(check_for_mode(root))
    errors.extend(check_path_prefix(root))
    errors.extend(check_live_vss(root))
    errors.extend(check_tamper_replace(root))
    return errors


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="broomie-ci-hygiene-selftest-") as td:
        base = pathlib.Path(td)

        # 1. Valid baseline fixture -> must pass with 0 violations
        good = base / "good"
        (good / ".config").mkdir(parents=True)
        (good / "scripts/audit").mkdir(parents=True)
        (good / ".github/workflows").mkdir(parents=True)
        (good / "crates/demo/src/safety").mkdir(parents=True)
        (good / "crates/demo/tests").mkdir(parents=True)
        (good / "crates/broomie-recovery/src").mkdir(parents=True)
        (good / "crates/broomie-core/src/safety").mkdir(parents=True)

        (good / ".config/nextest.toml").write_text(
            '[profile.ci]\nfailure-output = "immediate-final"\n', encoding="utf-8"
        )
        (good / "scripts/audit/verify.sh").write_text(
            'export NEXTEST_SHOW_PROGRESS="${NEXTEST_SHOW_PROGRESS:-counter}"\n', encoding="utf-8"
        )
        (good / ".github/workflows/ci.yml").write_text(
            "env:\n  NEXTEST_SHOW_PROGRESS: counter\n", encoding="utf-8"
        )
        (good / "crates/demo/src/lib.rs").write_text(
            """
#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};
    fn helper_polling() {
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(50) {}
        assert!(start.elapsed() < Duration::from_secs(5));
        // ci-hygiene:allow-timing-budget
        assert!(start.elapsed() < Duration::from_millis(10));
    }
}
fn is_abs_for_mode(path: &Path, win: bool) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let parts = vec!["a"];
    let prefix_parts = vec!["a"];
    bytes.starts_with(b"/") && parts.starts_with(&prefix_parts)
}
""",
            encoding="utf-8",
        )
        (good / "crates/broomie-recovery/src/vault.rs").write_text(
            """
fn check(name_str: &str, bytes: &[u8], parts: &[&str]) -> bool {
    name_str.starts_with(".staging-") && bytes.starts_with(b"/") && parts.starts_with(&["a"])
}
""",
            encoding="utf-8",
        )
        (good / "crates/broomie-core/src/safety/executor.rs").write_text(
            "fn ok(s: &str) -> bool { s.starts_with('/') }\n", encoding="utf-8"
        )
        (good / "crates/broomie-recovery/src/safety.rs").write_text(
            """
fn ok(s: &str, ch: char) -> bool {
    let is_quote = ch == '"' || ch == b'"' as char;
    // ensure comments after '"' char literals are still stripped properly
    is_quote && s.starts_with('/')
}
""",
            encoding="utf-8",
        )
        (good / "crates/demo/tests/good_vss.rs").write_text(
            """
#[tokio::test]
async fn pinned_test() {
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    let backend = RealCoreBackend::new_with_paths(paths);
    let _ = DeletionMode::Permanent;
}
""",
            encoding="utf-8",
        )

        good_errs = run_audit(good)
        if good_errs:
            print("SELF-TEST FAILED: valid fixture produced unexpected violations:", file=sys.stderr)
            for err in good_errs:
                print(f"  {err}", file=sys.stderr)
            return 1

        # 2. Synthetic violation fixtures for every rule
        cases = [
            (
                "HYGIENE-NEXTEST",
                lambda r: (r / ".config/nextest.toml").write_text("[profile.ci]\nfail-fast = false\n", encoding="utf-8"),
            ),
            (
                "HYGIENE-NEXTEST",
                lambda r: (r / "scripts/audit/verify.sh").write_text(
                    '# export NEXTEST_SHOW_PROGRESS="counter"\n', encoding="utf-8"
                ),
            ),
            (
                "HYGIENE-NEXTEST",
                lambda r: (r / ".github/workflows/ci.yml").write_text(
                    "env:\n  # NEXTEST_SHOW_PROGRESS: counter\n", encoding="utf-8"
                ),
            ),
            (
                "HYGIENE-TIMING",
                lambda r: (r / "crates/demo/tests/bad_time.rs").write_text(
                    "fn bad_time() { let t = Instant::now(); assert!(t.elapsed() < Duration::from_millis(500_u64)); }\n",
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-TIMING",
                lambda r: (r / "crates/demo/src/bad_async_time.rs").write_text(
                    '#[tokio::test(flavor = "multi_thread")]\nasync fn bad() {\n    let t = Instant::now();\n    assert!(\n        t.elapsed()\n            < Duration::from_secs(0)\n    );\n}\n',
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-FOR-MODE",
                lambda r: (r / "crates/demo/src/bad_mode.rs").write_text(
                    "fn bad_for_mode(path: &Path) -> bool { path.is_absolute() }\n",
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-FOR-MODE",
                lambda r: (r / "crates/demo/src/bad_mode_rel.rs").write_text(
                    "fn bad_rel_for_mode(path: &Path) -> bool { path.is_relative() }\n",
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-PATH-PREFIX",
                lambda r: (r / "crates/broomie-recovery/src/vault.rs").write_text(
                    'fn bad(path: &Path, prefix: &Path) -> bool { let _q = \'"\'; path.starts_with(prefix) }\n',
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-PATH-PREFIX",
                lambda r: (r / "crates/broomie-recovery/src/safety.rs").write_text(
                    "fn bad(s: &S, p: &Path) -> bool { let c = std::fs::canonicalize(p).unwrap(); c.starts_with(p) }\n",
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-LIVE-VSS",
                lambda r: (r / "crates/demo/tests/bad_vss.rs").write_text(
                    "mod inner {\n    async fn ok() { let _ = PreMutationSnapshotProvider::CowVault; }\n    async fn bad_vss() { let cfg = BroomieConfig::default(); let b = RealCoreBackend::with_context(p, cfg); let m = DeletionMode::Shred; }\n}\n",
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-TAMPER-REPLACE",
                lambda r: (r / "crates/demo/tests/bad_tamper.rs").write_text(
                    "fn bad() { let sig = \"xyz\"; let bad_sig = sig.replace('A', \"B\"); assert!(bad_sig.len() > 0); }\n",
                    encoding="utf-8",
                ),
            ),
            (
                "HYGIENE-TAMPER-REPLACE",
                lambda r: (r / "crates/demo/src/bad_tamper_mod.rs").write_text(
                    "#[cfg(test)]\nmod tests {\n    #[test]\n    fn bad() { let s = \"xyz\"; let tampered = s.replace('Z', \"Y\"); assert!(verify(tampered).is_err()); }\n}\n",
                    encoding="utf-8",
                ),
            ),
        ]

        for idx_case, (rule_id, mutate) in enumerate(cases):
            case_dir = base / f"case-{idx_case}-{rule_id}"
            import shutil

            shutil.copytree(good, case_dir)
            mutate(case_dir)
            errs = run_audit(case_dir)
            if not any(f"[{rule_id}]" in e for e in errs):
                print(
                    f"SELF-TEST FAILED: synthetic violation #{idx_case} for [{rule_id}] was NOT caught! Got: {errs}",
                    file=sys.stderr,
                )
                return 1

    print("ci_hygiene_check.sh --self-test passed: all 6 rules catch synthetic violations and pass clean fixtures.")
    return 0


if MODE == "self-test":
    sys.exit(run_self_test())

violations = run_audit(ROOT)
if violations:
    for v in violations:
        print(v, file=sys.stderr)
    sys.exit(1)

print("ci_hygiene_check.sh passed: all 6 CI anti-recurrence hygiene rules clean.")
PY
