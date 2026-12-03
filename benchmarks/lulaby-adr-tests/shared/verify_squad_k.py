#!/usr/bin/env python3
"""Cross-suite empirical replacement validator for Squad K (Rep07, Rep08, Rep09).

Adapted from shared/verify_squad_a.py (lines 20-210) and shared/verify_squad_h.py
(lines 35-670, 865-1107) using strictly relative path resolution via
Path(__file__).resolve() in compliance with Law 07 (100% Self-Contained Worktree Rule).

Audits:
  - r07_gha_ghalint_poutine_vs_zizmor
    (reports/rep-07-gha-shootout.md, metrics/rep-07-gha-shootout.json)
  - r08_boundaries_oxlint_boundaries_grimp
    (reports/rep-08-boundaries-shootout.md, metrics/rep-08-boundaries-shootout.json)
  - r09_codegraph_scip_knot_vs_wingbox
    (reports/rep-09-codegraph-shootout.md, metrics/rep-09-codegraph-shootout.json)

Checks:
  (a) Presence of pytest suite, canonical report .md, and canonical metrics .json;
  (b) Real empirical execution without mocks (scans Python code for unittest.mock,
      MagicMock, AsyncMock, or mocked subprocesses);
  (c) Deterministic double independent pytest re-execution with 100% parity
      (identical exit code 0, identical counts, identical per-test outcomes);
  (d) Zero .txt files and zero binary/cache artifacts outside .gitignore;
  (e) Zero external or hardcoded worktree absolute paths in git ls-files;
  (f) Explicit latencies in ms, SPDX licenses, exact tool versions, positive/negative
      cases, and house epistemic marking block in every report and metrics payload.
"""

from __future__ import annotations

import argparse
import ast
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
REPLACEMENTS_ROOT = BENCH_ROOT / "replacements"

SQUAD_K_SUITES: tuple[dict[str, Any], ...] = (
    {
        "id": "r07",
        "slug": "r07_gha_ghalint_poutine_vs_zizmor",
        "expected_report": "rep-07-gha-shootout.md",
        "expected_metrics": "rep-07-gha-shootout.json",
        "aliases": ("r07", "rep07", "rep-07", "rep_07"),
    },
    {
        "id": "r08",
        "slug": "r08_boundaries_oxlint_boundaries_grimp",
        "expected_report": "rep-08-boundaries-shootout.md",
        "expected_metrics": "rep-08-boundaries-shootout.json",
        "aliases": ("r08", "rep08", "rep-08", "rep_08"),
    },
    {
        "id": "r09",
        "slug": "r09_codegraph_scip_knot_vs_wingbox",
        "expected_report": "rep-09-codegraph-shootout.md",
        "expected_metrics": "rep-09-codegraph-shootout.json",
        "aliases": ("r09", "rep09", "rep-09", "rep_09"),
    },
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
        ".tgz",
        ".7z",
        ".msi",
        ".pdb",
        ".rlib",
        ".wasm",
        ".scip",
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

FORBIDDEN_REAL_MACHINE_TOKENS: tuple[str, ...] = (
    "codemaster",
    "smardlabs",
    "persistent-memory",
    "all-git-worktrees",
    "git-clones-source_code",
    "sean's-forbidden-vault",
    "agent-deliverables",
)

MAX_UNIGNORED_FILE_BYTES = 1_048_576  # 1 MiB ceiling for git-visible files

WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)")
FILE_URI_WIN_RE = re.compile(
    r"file:///([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)", re.IGNORECASE
)
POSIX_EXTERNAL_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9_.:-])(/(?:Users|home|tmp|var|opt|mnt|private)/[^\s\"'`<>|)*,\]]+)"
)
PYTEST_TEST_LINE_RE = re.compile(
    r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE
)

SPDX_TOKEN_RE = re.compile(
    r"\b(?:MIT|Apache-2\.0|MPL-2\.0|BSD-[23]-Clause|ISC|Unlicense|GPL-[23]\.0(?:-only|-or-later)?|"
    r"LGPL-[23]\.[01](?:-only|-or-later)?|AGPL-3\.0(?:-only|-or-later)?|BSL-1\.1|ELv2|0BSD|CC0-1\.0|"
    r"Proprietary|Source-Available)\b"
)
MS_LATENCY_TEXT_RE = re.compile(
    r"(?:\b\d+(?:[.,]\d+)?\s*ms\b|\bmilissegundos\b|\blatency_ms\b|\belapsed_ms\b)",
    re.IGNORECASE,
)
EPISTEMIC_MARKER_RE = re.compile(
    r"\b(?:medição|medicao|measurement|observação|observacao|observation|"
    r"dedução|deducao|deduction|indução|inducao|induction|abdução|abducao|"
    r"corroborado|corroborated|refutado|refuted|proposta|proposal)\b",
    re.IGNORECASE,
)
CONFUSION_MATRIX_RE = re.compile(r"\bTP\b.*\bTN\b.*\bFP\b.*\bFN\b", re.DOTALL)
VERSION_TOKEN_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?\b")
PROTOCOL_SIGNER = WORKTREE_ROOT / "protocol" / "Sign-SmardDeterministicProtocol.ps1"
MOCK_CALL_TOKENS: tuple[str, ...] = (
    "MagicMock",
    "AsyncMock",
    "NonCallableMock",
    "unittest.mock",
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


def matches_any_prefix(name: str, aliases: tuple[str, ...], slug: str) -> bool:
    lower_name = name.lower()
    stem = Path(lower_name).stem
    if stem == slug.lower() or slug.lower() in lower_name:
        return True
    for pfx in aliases:
        p = pfx.lower()
        if stem == p or lower_name.startswith((f"{p}_", f"{p}-", f"{p}.")):
            return True
    return False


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


def belongs_to_squad_k(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_k.py",
        "reports/leader-K-replacements-audit.md",
        "reports/leader-K-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"replacements", "reports", "metrics"}:
        target_name = parts[1]
        for spec in SQUAD_K_SUITES:
            if (
                target_name == spec["expected_report"]
                or target_name == spec["expected_metrics"]
                or matches_any_prefix(target_name, spec["aliases"], spec["slug"])
            ):
                return True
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


def scan_file_for_forbidden_paths(path: Path) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [
            {
                "file": rel_to_worktree(path),
                "line": 0,
                "issue": "non_utf8_or_binary_file",
            }
        ]

    is_self = path.resolve() == SCRIPT_PATH
    for lineno, line in enumerate(content.splitlines(), start=1):
        for match in FILE_URI_WIN_RE.finditer(line):
            found = match.group(1)
            violations.append(
                {
                    "file": rel_to_worktree(path),
                    "line": lineno,
                    "match": found,
                    "issue": (
                        "hardcoded_worktree_file_uri"
                        if is_inside_worktree_str(found)
                        else "external_file_uri_path"
                    ),
                }
            )
        cleaned_line = FILE_URI_WIN_RE.sub("", line)
        for match in WIN_ABS_PATH_RE.finditer(cleaned_line):
            found = match.group(1)
            violations.append(
                {
                    "file": rel_to_worktree(path),
                    "line": lineno,
                    "match": found,
                    "issue": (
                        "hardcoded_worktree_absolute_path"
                        if is_inside_worktree_str(found)
                        else "external_windows_absolute_path"
                    ),
                }
            )
        for match in POSIX_EXTERNAL_ABS_RE.finditer(cleaned_line):
            violations.append(
                {
                    "file": rel_to_worktree(path),
                    "line": lineno,
                    "match": match.group(1),
                    "issue": "external_posix_absolute_path",
                }
            )
        if not is_self:
            lower_line = line.lower()
            for tok in FORBIDDEN_REAL_MACHINE_TOKENS:
                if tok in lower_line:
                    violations.append(
                        {
                            "file": rel_to_worktree(path),
                            "line": lineno,
                            "match": tok,
                            "issue": f"forbidden_machine_token:{tok}",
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


def scan_suite_for_mocks(suite_dir: Path) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    if not suite_dir.is_dir():
        return issues
    for py_file in sorted(suite_dir.rglob("*.py")):
        if any(part in FORBIDDEN_DIR_NAMES for part in py_file.parts):
            continue
        try:
            source = py_file.read_text(encoding="utf-8")
        except OSError:
            continue
        try:
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "mock" or alias.name.startswith("unittest.mock"):
                            issues.append(
                                {
                                    "file": rel_to_worktree(py_file),
                                    "line": node.lineno,
                                    "issue": f"forbidden_mock_import:{alias.name}",
                                }
                            )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod == "mock" or mod.startswith("unittest.mock"):
                        issues.append(
                            {
                                "file": rel_to_worktree(py_file),
                                "line": node.lineno,
                                "issue": f"forbidden_mock_import_from:{mod}",
                            }
                        )
        except SyntaxError as exc:
            issues.append(
                {
                    "file": rel_to_worktree(py_file),
                    "line": exc.lineno or 0,
                    "issue": f"python_syntax_error:{exc.msg}",
                }
            )
        for lineno, line in enumerate(source.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for tok in MOCK_CALL_TOKENS:
                if tok in stripped:
                    issues.append(
                        {
                            "file": rel_to_worktree(py_file),
                            "line": lineno,
                            "issue": f"mock_token_detected:{tok}",
                        }
                    )
            if "monkeypatch.setattr" in stripped and "subprocess" in stripped:
                issues.append(
                    {
                        "file": rel_to_worktree(py_file),
                        "line": lineno,
                        "issue": "monkeypatched_subprocess_detected",
                    }
                )
    return issues


def discover_test_files(suite_dir: Path) -> list[Path]:
    if not suite_dir.is_dir():
        return []
    direct = sorted(suite_dir.glob("test_*.py")) + sorted(suite_dir.glob("*_test.py"))
    seen: list[Path] = []
    for item in direct:
        if item.is_file() and item not in seen:
            seen.append(item)
    if seen:
        return seen
    for item in sorted(suite_dir.rglob("test_*.py")):
        if not any(part in FORBIDDEN_DIR_NAMES for part in item.parts):
            seen.append(item)
    return seen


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


def run_pytest_twice(python_exe: Path, test_targets: list[Path]) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    outcomes_per_run: list[list[tuple[str, str]]] = []
    target_args = [str(p) for p in test_targets]
    for attempt in (1, 2):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(python_exe), "-m", "pytest", *target_args, "-v", "--tb=short"],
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
    parity_100 = (
        r1["returncode"] == r2["returncode"]
        and r1["counts"] == r2["counts"]
        and outcomes_per_run[0] == outcomes_per_run[1]
    )
    deterministic = (
        parity_100
        and r1["returncode"] == 0
        and (r1["counts"]["passed"] + r1["counts"]["xfailed"]) >= 2
        and r1["counts"]["failed"] == 0
        and r1["counts"]["errors"] == 0
        and r1["counts"]["xpassed"] == 0
    )
    return {
        "parity_100_percent": parity_100,
        "deterministic_pass": deterministic,
        "runs": runs,
    }


def extract_metrics_metadata(data: Any) -> dict[str, Any]:
    ms_fields: dict[str, float | int] = {}
    spdx_values: set[str] = set()
    winner_fields: dict[str, Any] = {}

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                child_path = f"{path_str}.{k}" if path_str else k
                lk = k.lower()
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    if "ms" in lk or "latency" in lk or "elapsed" in lk or "duration" in lk:
                        ms_fields[child_path] = v
                elif isinstance(v, str):
                    for m in SPDX_TOKEN_RE.finditer(v):
                        spdx_values.add(m.group(0))
                    if any(
                        w in lk
                        for w in (
                            "winner",
                            "recommended",
                            "verdict",
                            "vencedor",
                            "recomend",
                            "decision",
                        )
                    ):
                        winner_fields[child_path] = v[:240]
                elif isinstance(v, (dict, list)):
                    if any(w in lk for w in ("winner", "recommendation", "verdict", "ranking")):
                        winner_fields[child_path] = v
                    _walk(v, child_path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path_str}[{idx}]")

    _walk(data, "")
    return {
        "ms_numeric_field_count": len(ms_fields),
        "ms_sample_fields": dict(list(ms_fields.items())[:15]),
        "spdx_tokens_in_json": sorted(spdx_values),
        "winner_summary_fields": winner_fields,
    }


def audit_report_and_metrics(
    report_path: Path, metrics_path: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    problems: list[str] = []
    report_text = report_path.read_text(encoding="utf-8")
    lower_report = report_text.lower()

    if len(report_text.strip()) < 400:
        problems.append("report_too_short")

    if not MS_LATENCY_TEXT_RE.search(report_text):
        problems.append("report_missing_ms_latency")

    report_spdx = sorted({m.group(0) for m in SPDX_TOKEN_RE.finditer(report_text)})
    if not report_spdx or not ("spdx" in lower_report or "licen" in lower_report):
        problems.append("report_missing_spdx_license_declaration")

    epistemic_markers = sorted(
        {m.group(0).lower() for m in EPISTEMIC_MARKER_RE.finditer(report_text)}
    )
    has_epistemic_section = (
        ("epistêmic" in lower_report or "epistemic" in lower_report)
        and len(epistemic_markers) >= 2
    )
    if not has_epistemic_section:
        problems.append("report_missing_epistemic_marking_block")

    if not CONFUSION_MATRIX_RE.search(report_text):
        problems.append("report_missing_tp_tn_fp_fn_matrix")
    if not VERSION_TOKEN_RE.search(report_text):
        problems.append("report_missing_exact_versions")

    if not any(
        tok in lower_report
        for tok in ("positiv", "clean", "benign", "válid", "valid", "legítim", "pass")
    ):
        problems.append("report_missing_positive_cases")
    if not any(
        tok in lower_report
        for tok in (
            "negativ",
            "vulne",
            "violat",
            "violaç",
            "block",
            "bloque",
            "malicious",
            "fail",
        )
    ):
        problems.append("report_missing_negative_cases")

    metrics_summary: dict[str, Any] = {}
    try:
        data = json.loads(metrics_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data:
            problems.append("metrics_json_not_nonempty_object")
        else:
            metrics_summary = extract_metrics_metadata(data)
            if metrics_summary["ms_numeric_field_count"] == 0:
                problems.append("metrics_json_missing_ms_latency_fields")
            if not metrics_summary["spdx_tokens_in_json"]:
                problems.append("metrics_json_missing_spdx_licenses")
    except json.JSONDecodeError as exc:
        problems.append(f"invalid_metrics_json:{exc}")

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
            "report_spdx_tokens": report_spdx,
            "epistemic_markers_found": epistemic_markers,
        },
        metrics_summary,
    )


def verify_protocol_intact() -> dict[str, Any]:
    """Run the deterministic protocol signer in -VerifyOnly mode (exit 0 = intact)."""
    if not PROTOCOL_SIGNER.is_file():
        return {"ok": False, "returncode": None, "detail": "signer_script_missing"}
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-File", str(PROTOCOL_SIGNER), "-VerifyOnly"],
        cwd=str(WORKTREE_ROOT),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "tail": "\n".join(f"{proc.stdout}\n{proc.stderr}".strip().splitlines()[-5:]),
    }


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    protocol_check = verify_protocol_intact()
    unignored_all = list_unignored_bench_files()
    unignored_squad_k = [p for p in unignored_all if belongs_to_squad_k(p)]

    hygiene_issues_squad_k = audit_git_hygiene(unignored_squad_k)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    for file_path in unignored_squad_k:
        path_violations.extend(scan_file_for_forbidden_paths(file_path))

    suites_report: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for spec in SQUAD_K_SUITES:
        slug = spec["slug"]
        suite_dir = REPLACEMENTS_ROOT / slug
        test_files = discover_test_files(suite_dir)
        report_path = BENCH_ROOT / "reports" / spec["expected_report"]
        metrics_path = BENCH_ROOT / "metrics" / spec["expected_metrics"]
        mock_issues = scan_suite_for_mocks(suite_dir)

        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_files": [rel_to_worktree(p) for p in test_files],
            "report_md": rel_to_worktree(report_path) if report_path.is_file() else None,
            "metrics_json": (
                rel_to_worktree(metrics_path) if metrics_path.is_file() else None
            ),
        }

        is_complete = bool(
            suite_dir.is_dir()
            and test_files
            and report_path.is_file()
            and metrics_path.is_file()
        )
        if not is_complete:
            all_suites_ready = False
            all_suites_passed = False
            suites_report[slug] = {
                "ready": False,
                "artifacts": present,
                "mock_issues": mock_issues,
                "content_audit": None,
                "metrics_summary": None,
                "pytest": None,
            }
            continue

        content_check, metrics_summary = audit_report_and_metrics(
            report_path, metrics_path
        )
        if mock_issues:
            content_check["ok"] = False
            content_check["problems"].append("mock_usage_detected")

        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_files)
        suite_ok = (
            content_check["ok"]
            and len(mock_issues) == 0
            and (
                True
                if skip_pytest
                else bool(pytest_check and pytest_check["deterministic_pass"])
            )
        )
        if not suite_ok:
            all_suites_passed = False

        suites_report[slug] = {
            "ready": True,
            "suite_ok": suite_ok,
            "artifacts": present,
            "mock_issues": mock_issues,
            "content_audit": content_check,
            "metrics_summary": metrics_summary,
            "pytest": pytest_check,
        }

    overall_ok = (
        all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_k) == 0
        and len(path_violations) == 0
        and protocol_check["ok"]
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "protocol_verify_only": protocol_check,
        "python_executable": rel_to_worktree(python_exe),
        "squad_k_unignored_file_count": len(unignored_squad_k),
        "hygiene_issues_squad_k": hygiene_issues_squad_k,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_k": path_violations,
        "suites": suites_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad K replacement shootout suites "
            "(r07_gha_ghalint_poutine_vs_zizmor, "
            "r08_boundaries_oxlint_boundaries_grimp, "
            "r09_codegraph_scip_knot_vs_wingbox)."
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
            summary["hygiene_issues_squad_k"] or summary["path_violations_squad_k"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
