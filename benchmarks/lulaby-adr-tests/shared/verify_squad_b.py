#!/usr/bin/env python3
"""Cross-suite empirical validator for Squad B (suites s04, s05, s06).

Adapted from shared/verify_squad_a.py using strictly relative path resolution
via Path(__file__).resolve() in compliance with Law 07 (100% Self-Contained
Worktree Rule).

Checks:
  (a) Presence of test_suite.py, report .md, and metrics .json for suites 04, 05, 06;
  (b) Zero external absolute paths outside the worktree (and zero hardcoded
      worktree absolute paths inside code files);
  (c) Zero .txt files or unignored binary/build artifacts outside .gitignore;
  (d) Deterministic re-execution via pytest (two independent runs -> identical
      exit codes, test counts, and per-test outcomes).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve()
BENCH_ROOT = SCRIPT_PATH.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

SQUAD_B_SUITES: tuple[tuple[str, str], ...] = (
    ("s04", "s04_gha_security_zizmor_jactionlint"),
    ("s05", "s05_pwsh7_ast_gate"),
    ("s06", "s06_arch_boundaries_py_ts_rust"),
)

FORBIDDEN_BINARY_EXTS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyd",
        ".whl",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
        ".msi",
        ".pdb",
        ".rlib",
    }
)

FORBIDDEN_DIR_NAMES: frozenset[str] = frozenset(
    {
        "node_modules",
        ".bench-tools",
        ".venv",
        "target",
        "__pycache__",
        ".pytest_cache",
        ".tmp_runs",
    }
)

CODE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".ps1",
        ".psm1",
        ".psd1",
        ".sh",
        ".toml",
        ".yaml",
        ".yml",
        ".ts",
        ".tsx",
        ".js",
        ".mjs",
        ".cjs",
        ".rs",
    }
)

MAX_UNIGNORED_FILE_BYTES = 1_048_576  # 1 MiB ceiling for git-visible files

# Matches single-letter Windows drive prefixes without matching URL schemes like https://
WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)")
FILE_URI_WIN_RE = re.compile(r"file:///([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)", re.IGNORECASE)
POSIX_EXTERNAL_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9_.:-])(/(?:Users|home|tmp|var|opt|mnt|private)/[^\s\"'`<>|)*,\]]+)"
)
PYTEST_TEST_LINE_RE = re.compile(r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE)


def resolve_python_executable() -> Path:
    candidates = (
        BENCH_ROOT / ".venv" / "Scripts" / "python.exe",
        BENCH_ROOT / ".venv" / "bin" / "python",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return Path(sys.executable).resolve()


def rel_to_worktree(path: Path) -> str:
    try:
        return path.resolve().relative_to(WORKTREE_ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def find_matching_artifact(directory: Path, prefix: str, slug: str, suffix: str) -> list[Path]:
    if not directory.is_dir():
        return []
    num_prefix = prefix.lstrip("s")
    exact = directory / f"{slug}{suffix}"
    matches: list[Path] = []
    if exact.is_file():
        matches.append(exact)
    for pat in (f"{prefix}*{suffix}", f"{num_prefix}-*{suffix}", f"{num_prefix}_*{suffix}"):
        for item in sorted(directory.glob(pat)):
            if item.is_file() and item not in matches and not item.name.startswith("leader-"):
                matches.append(item)
    return matches


def list_unignored_bench_files() -> list[Path]:
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(WORKTREE_ROOT),
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            rel_to_worktree(BENCH_ROOT),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {proc.stderr.strip()}")
    files: list[Path] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        candidate = (WORKTREE_ROOT / line).resolve()
        if candidate.exists() and candidate.is_file():
            files.append(candidate)
    return files


def belongs_to_squad_b(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {"shared/verify_squad_b.py", "reports/leader-B-audit.md"}:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"suites", "reports", "metrics"}:
        name = parts[1]
        for prefix, _ in SQUAD_B_SUITES:
            num_prefix = prefix.lstrip("s")
            if name.startswith((prefix, f"{num_prefix}-", f"{num_prefix}_")):
                return True
    return False


def is_inside_worktree_str(raw_path_text: str) -> bool:
    normalized = raw_path_text.rstrip(".,;:)]}'\"").replace("/", "\\").lower()
    wt_norm = str(WORKTREE_ROOT).replace("/", "\\").lower()
    return normalized == wt_norm or normalized.startswith(wt_norm + "\\")


def scan_file_for_external_paths(path: Path) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [{"file": rel_to_worktree(path), "line": 0, "issue": "non_utf8_or_binary_file"}]

    is_code = path.suffix.lower() in CODE_EXTENSIONS
    for lineno, line in enumerate(content.splitlines(), start=1):
        for match in WIN_ABS_PATH_RE.finditer(line):
            found = match.group(1)
            inside = is_inside_worktree_str(found)
            if not inside:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": "external_windows_absolute_path",
                    }
                )
            elif is_code:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": "hardcoded_worktree_absolute_path_in_code",
                    }
                )
        for match in FILE_URI_WIN_RE.finditer(line):
            found = match.group(1)
            if not is_inside_worktree_str(found):
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": "external_file_uri_path",
                    }
                )
        for match in POSIX_EXTERNAL_ABS_RE.finditer(line):
            violations.append(
                {
                    "file": rel_to_worktree(path),
                    "line": lineno,
                    "match": match.group(1),
                    "issue": "external_posix_absolute_path",
                }
            )
    return violations


def audit_git_hygiene(unignored_files: list[Path]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    for file_path in unignored_files:
        rel_bench = file_path.resolve().relative_to(BENCH_ROOT)
        rel_parts = set(rel_bench.parts)
        leaked_dirs = sorted(rel_parts & FORBIDDEN_DIR_NAMES)
        if leaked_dirs:
            issues.append(
                {
                    "file": rel_to_worktree(file_path),
                    "issue": f"forbidden_dir_outside_gitignore:{','.join(leaked_dirs)}",
                }
            )
        suffix = file_path.suffix.lower()
        if suffix == ".txt":
            issues.append(
                {
                    "file": rel_to_worktree(file_path),
                    "issue": "forbidden_txt_extension",
                }
            )
        if suffix in FORBIDDEN_BINARY_EXTS:
            issues.append(
                {
                    "file": rel_to_worktree(file_path),
                    "issue": f"binary_artifact_outside_gitignore:{suffix}",
                }
            )
        size_bytes = file_path.stat().st_size
        if size_bytes > MAX_UNIGNORED_FILE_BYTES:
            issues.append(
                {
                    "file": rel_to_worktree(file_path),
                    "issue": f"oversized_unignored_file:{size_bytes}_bytes",
                }
            )
    return issues


def parse_pytest_counts(stdout: str) -> dict[str, int]:
    counts = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0}
    for pattern_name, regex in (
        ("passed", r"(\d+)\s+passed"),
        ("failed", r"(\d+)\s+failed"),
        ("skipped", r"(\d+)\s+skipped"),
        ("errors", r"(\d+)\s+errors?"),
    ):
        found = re.findall(regex, stdout)
        if found:
            counts[pattern_name] = int(found[-1])
    return counts


def parse_pytest_outcomes(stdout: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in PYTEST_TEST_LINE_RE.finditer(stdout)]


def run_pytest_twice(python_exe: Path, test_suite: Path) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    outcomes_per_run: list[list[tuple[str, str]]] = []
    for attempt in (1, 2):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(python_exe), "-m", "pytest", str(test_suite), "-v", "--tb=short"],
            cwd=str(BENCH_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        combined = f"{proc.stdout}\n{proc.stderr}"
        counts = parse_pytest_counts(combined)
        outcomes = parse_pytest_outcomes(combined)
        outcomes_per_run.append(outcomes)
        runs.append(
            {
                "attempt": attempt,
                "returncode": proc.returncode,
                "elapsed_ms": elapsed_ms,
                "counts": counts,
                "test_outcomes_count": len(outcomes),
                "tail": "\n".join(combined.strip().splitlines()[-15:]),
            }
        )

    r1, r2 = runs[0], runs[1]
    deterministic = (
        r1["returncode"] == 0
        and r2["returncode"] == 0
        and r1["counts"] == r2["counts"]
        and outcomes_per_run[0] == outcomes_per_run[1]
        and r1["counts"]["passed"] >= 2
        and r1["counts"]["failed"] == 0
        and r1["counts"]["errors"] == 0
    )
    return {
        "deterministic_pass": deterministic,
        "runs": runs,
    }


def audit_report_and_metrics(report_path: Path, metrics_path: Path) -> dict[str, Any]:
    problems: list[str] = []
    report_text = report_path.read_text(encoding="utf-8")
    lower_report = report_text.lower()

    if len(report_text.strip()) < 200:
        problems.append("report_too_short")
    if "ms" not in lower_report and "milissegundo" not in lower_report and "millisecond" not in lower_report:
        problems.append("report_missing_latency_ms")
    if not re.search(r"\bv?\d+\.\d+(?:\.\d+)?\b", report_text):
        problems.append("report_missing_exact_version")
    if not any(tok in lower_report for tok in ("positiv", "pass", "válid", "valid", "clean")):
        problems.append("report_missing_positive_cases")
    if not any(tok in lower_report for tok in ("negativ", "block", "bloque", "fail", "falh", "violation", "drift")):
        problems.append("report_missing_negative_cases")

    metrics_data: Any = None
    try:
        metrics_data = json.loads(metrics_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        problems.append(f"invalid_metrics_json:{exc}")

    if not isinstance(metrics_data, dict) or not metrics_data:
        problems.append("metrics_json_not_nonempty_object")

    return {
        "ok": len(problems) == 0,
        "problems": problems,
    }


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    unignored_all = list_unignored_bench_files()
    unignored_squad_b = [p for p in unignored_all if belongs_to_squad_b(p)]

    hygiene_issues_squad_b = audit_git_hygiene(unignored_squad_b)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    for file_path in unignored_squad_b:
        path_violations.extend(scan_file_for_external_paths(file_path))

    suites_report: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for prefix, slug in SQUAD_B_SUITES:
        suite_dir = BENCH_ROOT / "suites" / slug
        if not suite_dir.is_dir():
            alt_dirs = sorted((BENCH_ROOT / "suites").glob(f"{prefix}*")) if (BENCH_ROOT / "suites").is_dir() else []
            if alt_dirs:
                suite_dir = alt_dirs[0]

        test_suite = suite_dir / "test_suite.py"
        reports = find_matching_artifact(BENCH_ROOT / "reports", prefix, slug, ".md")
        metrics = find_matching_artifact(BENCH_ROOT / "metrics", prefix, slug, ".json")

        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_suite_py": rel_to_worktree(test_suite) if test_suite.is_file() else None,
            "report_md": [rel_to_worktree(p) for p in reports],
            "metrics_json": [rel_to_worktree(p) for p in metrics],
        }
        is_complete = bool(test_suite.is_file() and reports and metrics)
        if not is_complete:
            all_suites_ready = False
            all_suites_passed = False
            suites_report[slug] = {
                "ready": False,
                "artifacts": present,
                "content_audit": None,
                "pytest": None,
            }
            continue

        content_check = audit_report_and_metrics(reports[0], metrics[0])
        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_suite)

        suite_ok = content_check["ok"] and (
            True if skip_pytest else bool(pytest_check and pytest_check["deterministic_pass"])
        )
        if not suite_ok:
            all_suites_passed = False

        suites_report[slug] = {
            "ready": True,
            "suite_ok": suite_ok,
            "artifacts": present,
            "content_audit": content_check,
            "pytest": pytest_check,
        }

    overall_ok = (
        all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_b) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "python_executable": rel_to_worktree(python_exe),
        "squad_b_unignored_file_count": len(unignored_squad_b),
        "hygiene_issues_squad_b": hygiene_issues_squad_b,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_b": path_violations,
        "suites": suites_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Squad B empirical ADR suites (s04, s05, s06).")
    parser.add_argument(
        "--status-only",
        action="store_true",
        help="Check artifact presence, git hygiene, and path self-containment without failing exit code on pending workers.",
    )
    parser.add_argument(
        "--skip-pytest",
        action="store_true",
        help="Skip double pytest execution (useful during initial readiness probe).",
    )
    args = parser.parse_args()

    summary = run_audit(skip_pytest=args.skip_pytest)
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.status_only:
        has_hard_hygiene_violation = bool(summary["hygiene_issues_squad_b"] or summary["path_violations_squad_b"])
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
