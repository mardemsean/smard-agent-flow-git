#!/usr/bin/env python3
"""Cross-suite empirical replacement validator for Squad J (Rep04, Rep05, Rep06).

Adapted from shared/verify_squad_d.py and shared/verify_squad_h.py using strictly
relative path resolution via Path(__file__).resolve() in compliance with Law 07
(100% Self-Contained Worktree Rule).

Audits:
  - r04_traceability_strictdoc_oft_mantra (reports/rep-04-traceability-shootout.md, metrics/rep-04-traceability-shootout.json)
  - r05_ast_anchor_astgrep_libcst_vs_docguard (reports/rep-05-ast-anchor-shootout.md, metrics/rep-05-ast-anchor-shootout.json)
  - r06_git_attestation_ssh_cosign_vs_gittuf (reports/rep-06-git-attestation-shootout.md, metrics/rep-06-git-attestation-shootout.json)

Checks:
  (a) Presence of executable pytest suite, report .md, and metrics .json for Rep04..Rep06;
  (b) Real empirical execution without unittest.mock / MagicMock / subprocess mocking;
  (c) Deterministic double re-execution via pytest (100% parity across two independent runs);
  (d) Post-pytest Git hygiene: zero .txt files, zero binaries (.exe, .dll, .jar, .whl, etc.)
      or build/tool directories outside .gitignore;
  (e) Zero external absolute paths or hardcoded worktree paths across git ls-files;
  (f) Report & metrics completeness: exact versions, numeric latencies in ms, positive vs
      negative cases, epistemic marking block, and winner synthesis.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve()
BENCH_ROOT = SCRIPT_PATH.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
REPLACEMENTS_ROOT = BENCH_ROOT / "replacements"

SQUAD_J_SUITES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "r04",
        "r04_traceability_strictdoc_oft_mantra",
        "rep-04-traceability-shootout",
        ("r04", "rep04", "rep-04", "rep_04"),
    ),
    (
        "r05",
        "r05_ast_anchor_astgrep_libcst_vs_docguard",
        "rep-05-ast-anchor-shootout",
        ("r05", "rep05", "rep-05", "rep_05"),
    ),
    (
        "r06",
        "r06_git_attestation_ssh_cosign_vs_gittuf",
        "rep-06-git-attestation-shootout",
        ("r06", "rep06", "rep-06", "rep_06"),
    ),
)

FORBIDDEN_BINARY_EXTS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyd",
        ".whl",
        ".jar",
        ".class",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".7z",
        ".msi",
        ".pdb",
        ".rlib",
        ".wasm",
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
        ".rego",
        ".ts",
        ".tsx",
        ".js",
        ".mjs",
        ".cjs",
        ".rs",
        ".go",
        ".sdoc",
    }
)

FORBIDDEN_REAL_MACHINE_PATH_RE = re.compile(
    # The lookbehind excludes URL authorities ("https://smardlabs.local/...") and
    # host-relative URIs ("github.com/smardlabs/repo"), which are not filesystem paths.
    r"(?<![A-Za-z0-9_.:/\\-])(?:[A-Za-z]:[\\/]|[\\/])[^\s\"'`<>|)*,\]]*(?:codemaster|smardlabs|persistent-memory|"
    r"all-git-worktrees|git-clones-source_code|sean's-forbidden-vault|agent-deliverables|"
    r"appdata[\\/]local[\\/]temp)[^\s\"'`<>|)*,\]]*",
    re.IGNORECASE,
)

MAX_UNIGNORED_FILE_BYTES = 1_048_576  # 1 MiB ceiling for git-visible files

# Matches Windows drive paths while avoiding URL schemes and Python string escapes like `T:\n`
WIN_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:(?:\\(?![nrt0\"'\\])|/)[A-Za-z0-9_.\-\\/]+)"
)
FILE_URI_WIN_RE = re.compile(r"file:///([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)", re.IGNORECASE)
POSIX_EXTERNAL_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9_.:/-])(/(?:Users|home|tmp|var|opt|mnt|private)/[A-Za-z0-9_.\-/]+)"
)
PYTEST_TEST_LINE_RE = re.compile(
    r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE
)
MOCK_USAGE_RE = re.compile(
    r"\b(?:unittest\.mock|from\s+unittest\s+import\s+mock|MagicMock|AsyncMock|pytest_mock)\b"
)
NUMERIC_LATENCY_MS_RE = re.compile(r"\b\d+(?:[.,]\d+)?\s*ms\b", re.IGNORECASE)
EXACT_VERSION_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?\b")
EPISTEMIC_BLOCK_RE = re.compile(
    r"\b(?:marcação\s+epistêmica|marcacao\s+epistemica|trilha\s+epistêmica|epistemic\s+marking|"
    r"estatuto(?:\s+das\s+declarações|\s+do\s+enunciado)?|medição\s+direta|medicao\s+direta|"
    r"direct\s+measurement|corroborado|corroborated)\b",
    re.IGNORECASE,
)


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


def matches_any_prefix(name: str, aliases: tuple[str, ...], slug: str, report_stem: str) -> bool:
    lower_name = name.lower()
    stem = Path(lower_name).stem
    if stem in {slug.lower(), report_stem.lower()} or slug.lower() in lower_name or report_stem.lower() in lower_name:
        return True
    for pfx in aliases:
        p = pfx.lower()
        if stem == p or lower_name.startswith((f"{p}_", f"{p}-", f"{p}.")):
            return True
    return False


def discover_suite_dir(slug: str, report_stem: str, aliases: tuple[str, ...]) -> Path:
    primary = REPLACEMENTS_ROOT / slug
    if primary.is_dir():
        return primary
    if REPLACEMENTS_ROOT.is_dir():
        for child in sorted(REPLACEMENTS_ROOT.iterdir()):
            if child.is_dir() and matches_any_prefix(child.name, aliases, slug, report_stem):
                return child
    return primary


def discover_test_files(suite_dir: Path) -> list[Path]:
    if not suite_dir.is_dir():
        return []
    preferred = suite_dir / "test_suite.py"
    if preferred.is_file():
        others = [
            p for p in sorted(suite_dir.glob("test_*.py")) if p.is_file() and p != preferred
        ]
        return [preferred, *others]
    return [p for p in sorted(suite_dir.glob("test_*.py")) if p.is_file()]


def discover_artifact_files(
    directory: Path, expected_stem: str, slug: str, aliases: tuple[str, ...], suffix: str
) -> list[Path]:
    matches: list[Path] = []
    if not directory.is_dir():
        return matches
    exact = directory / f"{expected_stem}{suffix}"
    if exact.is_file():
        matches.append(exact)
    for item in sorted(directory.glob(f"*{suffix}")):
        if (
            item.is_file()
            and not item.name.lower().startswith("leader-")
            and matches_any_prefix(item.name, aliases, slug, expected_stem)
            and item not in matches
        ):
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


def belongs_to_squad_j(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_j.py",
        "reports/leader-J-replacements-audit.md",
        "reports/leader-J-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"replacements", "reports", "metrics"}:
        target_name = parts[1]
        return any(
            matches_any_prefix(target_name, aliases, slug, report_stem)
            for _, slug, report_stem, aliases in SQUAD_J_SUITES
        )
    return False


def is_inside_worktree_str(raw_path_text: str) -> bool:
    normalized = (
        raw_path_text.rstrip(".,;:)]}'\"")
        .replace("\\\\", "\\")
        .replace("/", "\\")
        .lower()
    )
    wt_norm = str(WORKTREE_ROOT).replace("/", "\\").lower()
    return normalized == wt_norm or normalized.startswith(wt_norm + "\\")


def scan_file_for_external_paths(path: Path) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [{"file": rel_to_worktree(path), "line": 0, "issue": "non_utf8_or_binary_file"}]

    is_validator_self = path.resolve() == SCRIPT_PATH
    for lineno, line in enumerate(content.splitlines(), start=1):
        if not is_validator_self:
            for match in FORBIDDEN_REAL_MACHINE_PATH_RE.finditer(line):
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": match.group(0),
                        "issue": "real_machine_path_leak",
                    }
                )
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
            else:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": "hardcoded_worktree_absolute_path",
                    }
                )
        for match in FILE_URI_WIN_RE.finditer(line):
            found = match.group(1)
            violations.append(
                {
                    "file": rel_to_worktree(path),
                    "line": lineno,
                    "match": found,
                    "issue": "file_uri_absolute_path",
                }
            )
        if not is_validator_self:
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


def scan_suite_for_mocks(suite_dir: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not suite_dir.is_dir():
        return findings
    for py_file in sorted(suite_dir.rglob("*.py")):
        if any(part in FORBIDDEN_DIR_NAMES for part in py_file.parts):
            continue
        try:
            text = py_file.read_text(encoding="utf-8")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            m = MOCK_USAGE_RE.search(line)
            if m:
                findings.append(
                    {
                        "file": rel_to_worktree(py_file),
                        "line": lineno,
                        "match": m.group(0),
                    }
                )
    return findings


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
        try:
            with file_path.open("rb") as fh:
                sample = fh.read(8192)
            if b"\x00" in sample:
                issues.append(
                    {
                        "file": rel_to_worktree(file_path),
                        "issue": "null_byte_binary_outside_gitignore",
                    }
                )
        except OSError as exc:
            issues.append(
                {
                    "file": rel_to_worktree(file_path),
                    "issue": f"unreadable_file:{exc}",
                }
            )
    return issues


def parse_pytest_counts(stdout: str) -> dict[str, int]:
    counts = {
        "passed": 0,
        "failed": 0,
        "skipped": 0,
        "errors": 0,
        "xfailed": 0,
        "xpassed": 0,
    }
    for pattern_name, regex in (
        ("passed", r"(\d+)\s+passed"),
        ("failed", r"(\d+)\s+failed"),
        ("skipped", r"(\d+)\s+skipped"),
        ("errors", r"(\d+)\s+errors?"),
        ("xfailed", r"(\d+)\s+xfailed"),
        ("xpassed", r"(\d+)\s+xpassed"),
    ):
        found = re.findall(regex, stdout)
        if found:
            counts[pattern_name] = int(found[-1])
    return counts


def parse_pytest_outcomes(stdout: str) -> list[tuple[str, str]]:
    return [(m.group(1), m.group(2)) for m in PYTEST_TEST_LINE_RE.finditer(stdout)]


def run_pytest_twice(python_exe: Path, test_files: list[Path]) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    outcomes_per_run: list[list[tuple[str, str]]] = []
    targets = [str(p) for p in test_files]

    for attempt in (1, 2):
        t0 = time.perf_counter()
        with tempfile.TemporaryFile(mode="w+b") as out_fh, tempfile.TemporaryFile(
            mode="w+b"
        ) as err_fh:
            proc = subprocess.run(
                [str(python_exe), "-m", "pytest", *targets, "-v", "--tb=short"],
                cwd=str(BENCH_ROOT),
                stdout=out_fh,
                stderr=err_fh,
                check=False,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            out_fh.seek(0)
            err_fh.seek(0)
            stdout_text = out_fh.read().decode("utf-8", errors="replace")
            stderr_text = err_fh.read().decode("utf-8", errors="replace")

        combined = f"{stdout_text}\n{stderr_text}"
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
                "tail": "\n".join(combined.strip().splitlines()[-18:]),
            }
        )

    r1, r2 = runs[0], runs[1]
    deterministic = (
        r1["returncode"] == 0
        and r2["returncode"] == 0
        and r1["counts"] == r2["counts"]
        and outcomes_per_run[0] == outcomes_per_run[1]
        and (r1["counts"]["passed"] + r1["counts"]["xfailed"]) >= 3
        and r1["counts"]["failed"] == 0
        and r1["counts"]["errors"] == 0
        and r1["counts"]["xpassed"] == 0
    )
    return {
        "deterministic_pass": deterministic,
        "parity_100_percent": outcomes_per_run[0] == outcomes_per_run[1] and r1["counts"] == r2["counts"],
        "runs": runs,
    }


def extract_winner_summary(metrics_data: Any) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    if not isinstance(metrics_data, dict):
        return summary
    for key in (
        "winner",
        "recommended_replacement",
        "recommended_winner",
        "recommended_stack",
        "selected_replacement",
        "verdict",
        "decision_verdict",
        "architectural_decision_verdicts",
        "recommendation",
        "shootout_winner",
        "decision",
        "summary",
    ):
        if key in metrics_data:
            summary[key] = metrics_data[key]
    return summary


def audit_report_and_metrics(
    report_path: Path, metrics_path: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    problems: list[str] = []
    report_text = report_path.read_text(encoding="utf-8")
    lower_report = report_text.lower()

    if len(report_text.strip()) < 400:
        problems.append("report_too_short")
    if not NUMERIC_LATENCY_MS_RE.search(report_text):
        problems.append("report_missing_numeric_latency_ms")
    if not EXACT_VERSION_RE.search(report_text):
        problems.append("report_missing_exact_version")
    if not any(
        tok in lower_report
        for tok in ("positiv", "pass", "válid", "valid", "clean", "allow", "baseline")
    ):
        problems.append("report_missing_positive_cases")
    if not any(
        tok in lower_report
        for tok in (
            "negativ",
            "block",
            "bloque",
            "fail",
            "falh",
            "violation",
            "drift",
            "deny",
            "reject",
            "tamper",
            "adversarial",
        )
    ):
        problems.append("report_missing_negative_cases")
    if not EPISTEMIC_BLOCK_RE.search(report_text):
        problems.append("report_missing_epistemic_marking_block")

    metrics_data: Any = None
    try:
        metrics_data = json.loads(metrics_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        problems.append(f"invalid_metrics_json:{exc}")

    if not isinstance(metrics_data, dict) or not metrics_data:
        problems.append("metrics_json_not_nonempty_object")

    epistemic_markers = sorted(
        {m.group(0).lower() for m in EPISTEMIC_BLOCK_RE.finditer(report_text)}
    )
    winner_info = extract_winner_summary(metrics_data)

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
            "epistemic_markers_found": epistemic_markers,
        },
        winner_info,
    )


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    suites_report: dict[str, Any] = {}
    winners_synthesis: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for prefix, slug, report_stem, aliases in SQUAD_J_SUITES:
        suite_dir = discover_suite_dir(slug, report_stem, aliases)
        test_files = discover_test_files(suite_dir)
        reports = discover_artifact_files(
            BENCH_ROOT / "reports", report_stem, slug, aliases, ".md"
        )
        metrics = discover_artifact_files(
            BENCH_ROOT / "metrics", report_stem, slug, aliases, ".json"
        )
        mock_findings = scan_suite_for_mocks(suite_dir)

        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_files": [rel_to_worktree(p) for p in test_files],
            "report_md": [rel_to_worktree(p) for p in reports],
            "metrics_json": [rel_to_worktree(p) for p in metrics],
        }
        is_complete = bool(suite_dir.is_dir() and test_files and reports and metrics)
        if not is_complete:
            all_suites_ready = False
            all_suites_passed = False
            suites_report[slug] = {
                "ready": False,
                "artifacts": present,
                "mock_findings": mock_findings,
                "content_audit": None,
                "pytest": None,
            }
            continue

        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_files)
        # Re-read report and metrics AFTER pytest in case fixtures regenerate metrics JSON
        content_check, winner_info = audit_report_and_metrics(reports[0], metrics[0])
        if mock_findings:
            content_check["ok"] = False
            content_check["problems"].append("mock_usage_detected_in_suite")

        winners_synthesis[slug] = winner_info
        suite_ok = (
            content_check["ok"]
            and len(mock_findings) == 0
            and (True if skip_pytest else bool(pytest_check and pytest_check["deterministic_pass"]))
        )
        if not suite_ok:
            all_suites_passed = False

        suites_report[slug] = {
            "ready": True,
            "suite_ok": suite_ok,
            "artifacts": present,
            "mock_findings": mock_findings,
            "content_audit": content_check,
            "pytest": pytest_check,
        }

    # Scan Git hygiene and path self-containment AFTER pytest execution
    unignored_all = list_unignored_bench_files()
    unignored_squad_j = [p for p in unignored_all if belongs_to_squad_j(p)]

    hygiene_issues_squad_j = audit_git_hygiene(unignored_squad_j)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    for file_path in unignored_squad_j:
        path_violations.extend(scan_file_for_external_paths(file_path))

    overall_ok = (
        all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_j) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "python_executable": rel_to_worktree(python_exe),
        "squad_j_unignored_file_count": len(unignored_squad_j),
        "squad_j_unignored_files": [rel_to_worktree(p) for p in unignored_squad_j],
        "hygiene_issues_squad_j": hygiene_issues_squad_j,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_j": path_violations,
        "suites": suites_report,
        "winners_synthesis": winners_synthesis,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad J empirical replacement shootouts "
            "(Rep04 traceability, Rep05 AST anchor, Rep06 Git attestation)."
        )
    )
    parser.add_argument(
        "--status-only",
        action="store_true",
        help=(
            "Check artifact presence, git hygiene, and path self-containment "
            "without failing exit code on pending workers."
        ),
    )
    parser.add_argument(
        "--skip-pytest",
        action="store_true",
        help="Skip double pytest execution (useful during initial readiness probe).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to save the consolidated JSON audit output.",
    )
    args = parser.parse_args()

    summary = run_audit(skip_pytest=args.skip_pytest)
    rendered = json.dumps(summary, indent=2, ensure_ascii=False)
    print(rendered)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered + "\n", encoding="utf-8")

    if args.status_only:
        has_hard_hygiene_violation = bool(
            summary["hygiene_issues_squad_j"] or summary["path_violations_squad_j"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
