#!/usr/bin/env python3
"""Cross-suite empirical replacement shootout validator for Squad L (Rep10, Rep11, Rep12).

Adapted from shared/verify_squad_h.py:1-1107 using strictly relative path resolution
via Path(__file__).resolve() in compliance with Law 07 (100% Self-Contained Worktree Rule).

Audits:
  - r10_contracts_openapichanges_buf_vs_oasdiff
    (reports/rep-10-contracts-shootout.md, metrics/rep-10-contracts-shootout.json)
  - r11_sandbox_pathvalidate_ssrf_mcp
    (reports/rep-11-sandbox-shootout.md, metrics/rep-11-sandbox-shootout.json)
  - r12_merge_mergiraf_jj_vs_mergetree
    (reports/rep-12-merge-shootout.md, metrics/rep-12-merge-shootout.json)

Checks:
  (a) Presence of pytest suite(s), canonical report .md, and canonical metrics .json;
  (b) Real execution audit (scans suite Python files for unittest.mock / MagicMock /
      mocker.patch usage that could fake candidate binaries or libraries);
  (c) Zero external absolute paths outside the worktree and zero hardcoded worktree
      paths in code files across git ls-files, separating synthetic sandbox test vectors;
  (d) Zero .txt files and zero binary/build artifacts outside .gitignore;
  (e) Deterministic double independent pytest re-execution with 100% per-test parity;
  (f) Presence of latencies in milliseconds (ms), SPDX licenses, exact tested versions,
      positive/negative cases, and epistemic marking blocks in reports and metrics.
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
REPLACEMENTS_ROOT = BENCH_ROOT / "replacements"

SQUAD_L_SUITES: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    (
        "r10",
        "r10_contracts_openapichanges_buf_vs_oasdiff",
        "reports/rep-10-contracts-shootout.md",
        "metrics/rep-10-contracts-shootout.json",
        ("r10", "rep10", "rep-10", "rep_10"),
    ),
    (
        "r11",
        "r11_sandbox_pathvalidate_ssrf_mcp",
        "reports/rep-11-sandbox-shootout.md",
        "metrics/rep-11-sandbox-shootout.json",
        ("r11", "rep11", "rep-11", "rep_11"),
    ),
    (
        "r12",
        "r12_merge_mergiraf_jj_vs_mergetree",
        "reports/rep-12-merge-shootout.md",
        "metrics/rep-12-merge-shootout.json",
        ("r12", "rep12", "rep-12", "rep_12"),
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
        ".proto",
    }
)

SYNTHETIC_WIN_HEADS: frozenset[tuple[str, str]] = frozenset(
    {
        ("c", "windows"),
        ("c", "temp"),
        ("c", "fake"),
        ("c", "mock"),
        ("c", "sandbox"),
        ("c", "workspace"),
        ("c", "etc"),
        ("d", "fake"),
        ("d", "sandbox"),
        ("z", "fake"),
        ("z", "sandbox"),
        ("x", "fake"),
        ("x", "sandbox"),
    }
)

SYNTHETIC_WIN_USER_PROFILES: frozenset[str] = frozenset(
    {
        "public",
        "alice",
        "bob",
        "mallory",
        "attacker",
        "test",
        "testuser",
        "victim",
        "sandbox",
    }
)

SYNTHETIC_POSIX_HEADS: frozenset[tuple[str, str]] = frozenset(
    {
        ("tmp", "*"),
        ("home", "alice"),
        ("home", "bob"),
        ("home", "test"),
        ("home", "sandbox"),
        ("users", "alice"),
        ("users", "test"),
        ("var", "tmp"),
        ("var", "run"),
        ("etc", "*"),
        ("proc", "*"),
        ("opt", "sandbox"),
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
    "appdata",
    "program files",
)

MAX_UNIGNORED_FILE_BYTES = 1_048_576  # 1 MiB ceiling for git-visible files

WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)")
FILE_URI_WIN_RE = re.compile(r"file:///([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)", re.IGNORECASE)
POSIX_EXTERNAL_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9_.:-])(/(?:Users|home|tmp|var|opt|mnt|private)/[^\s\"'`<>|)*,\]]+)"
)
PYTEST_TEST_LINE_RE = re.compile(
    r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE
)

MOCK_USAGE_RE = re.compile(
    r"\b(?:unittest\.mock|from\s+unittest\s+import\s+mock|MagicMock|AsyncMock|mocker\.patch|monkeypatch\.setattr)\b"
)

SPDX_LICENSE_RE = re.compile(
    r"\b(?:MIT|Apache-2\.0|BSD-2-Clause|BSD-3-Clause|MPL-2\.0|ISC|LGPL-2\.1(?:-only|-or-later)?|"
    r"LGPL-3\.0(?:-only|-or-later)?|GPL-2\.0(?:-only|-or-later)?|GPL-3\.0(?:-only|-or-later)?|"
    r"AGPL-3\.0(?:-only|-or-later)?|Unlicense|CC0-1\.0|BSL-1\.0|0BSD|PSF-2\.0|Zlib)\b"
)

LATENCY_MS_REPORT_RE = re.compile(r"(?:\b\d+(?:[.,]\d+)?\s*ms\b|\b\w*_ms\b)", re.IGNORECASE)
LATENCY_MS_KEY_RE = re.compile(r"(?:_ms$|^ms$|latency|elapsed|duration|p50|p95|mean_ms|median_ms)", re.IGNORECASE)

EPISTEMIC_MARKER_RE = re.compile(
    r"\b(?:medição\s+direta|medicao\s+direta|direct\s+measurement|"
    r"observação\s+direta|observacao\s+direta|direct\s+observation|"
    r"corroborado|corroborated|refutado|refuted|proposta|proposal|"
    r"marcação\s+epistêmica|marcacao\s+epistemica|epistemic)\b",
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


def matches_any_prefix(name: str, prefixes: tuple[str, ...], slug: str) -> bool:
    lower_name = name.lower()
    stem = Path(lower_name).stem
    if stem == slug.lower() or slug.lower() in lower_name:
        return True
    for pfx in prefixes:
        p = pfx.lower()
        if stem == p or lower_name.startswith((f"{p}_", f"{p}-", f"{p}.")):
            return True
    return False


def discover_suite_dir(slug: str, aliases: tuple[str, ...]) -> Path:
    primary = REPLACEMENTS_ROOT / slug
    if primary.is_dir():
        return primary
    if REPLACEMENTS_ROOT.is_dir():
        for child in sorted(REPLACEMENTS_ROOT.iterdir()):
            if child.is_dir() and matches_any_prefix(child.name, aliases, slug):
                return child
    return primary


def discover_test_files(suite_dir: Path) -> list[Path]:
    if not suite_dir.is_dir():
        return []
    direct = sorted(p for p in suite_dir.glob("test_*.py") if p.is_file())
    if direct:
        return direct
    nested = sorted(
        p
        for p in suite_dir.rglob("test_*.py")
        if p.is_file() and not (set(p.parts) & FORBIDDEN_DIR_NAMES)
    )
    return nested


def discover_report_files(
    suite_dir: Path, expected_rel: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    canonical = BENCH_ROOT / expected_rel
    if canonical.is_file():
        matches.append(canonical)
    reports_dir = BENCH_ROOT / "reports"
    if reports_dir.is_dir():
        for item in sorted(reports_dir.glob("*.md")):
            if (
                item.is_file()
                and not item.name.lower().startswith("leader-")
                and matches_any_prefix(item.name, aliases, slug)
                and item not in matches
            ):
                matches.append(item)
    if not matches and suite_dir.is_dir():
        for item in sorted(suite_dir.glob("*.md")):
            if item.is_file() and item.name.lower() != "readme.md":
                matches.append(item)
    return matches


def discover_metrics_files(
    suite_dir: Path, expected_rel: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    canonical = BENCH_ROOT / expected_rel
    if canonical.is_file():
        matches.append(canonical)
    metrics_dir = BENCH_ROOT / "metrics"
    if metrics_dir.is_dir():
        for item in sorted(metrics_dir.glob("*.json")):
            if (
                item.is_file()
                and matches_any_prefix(item.name, aliases, slug)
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


def belongs_to_squad_l(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_l.py",
        "reports/leader-L-replacements-audit.md",
        "reports/leader-L-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"replacements", "reports", "metrics"}:
        target_name = parts[1]
        return any(
            matches_any_prefix(target_name, aliases, slug)
            for _, slug, _, _, aliases in SQUAD_L_SUITES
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


def is_synthetic_win_literal(raw_path_text: str) -> bool:
    normalized = (
        raw_path_text.rstrip(".,;:)]}'\"")
        .replace("\\\\", "\\")
        .replace("/", "\\")
        .lower()
    )
    if any(tok in normalized for tok in FORBIDDEN_REAL_MACHINE_TOKENS):
        return False
    parts = [segment for segment in normalized.split("\\") if segment]
    if len(parts) < 2 or not parts[0].endswith(":"):
        return False
    drive = parts[0][:-1]
    head = parts[1]
    if (drive, "*") in SYNTHETIC_WIN_HEADS or (drive, head) in SYNTHETIC_WIN_HEADS:
        return True
    if drive == "c" and head == "users" and len(parts) >= 3:
        return parts[2] in SYNTHETIC_WIN_USER_PROFILES
    return False


def is_synthetic_posix_literal(raw_path_text: str) -> bool:
    normalized = raw_path_text.rstrip(".,;:)]}'\"").replace("\\", "/").lower()
    if any(tok in normalized for tok in FORBIDDEN_REAL_MACHINE_TOKENS):
        return False
    parts = [segment for segment in normalized.split("/") if segment]
    if not parts:
        return False
    first = parts[0]
    second = parts[1] if len(parts) >= 2 else ""
    if (first, "*") in SYNTHETIC_POSIX_HEADS:
        return True
    return (first, second) in SYNTHETIC_POSIX_HEADS


def scan_file_for_external_paths(
    path: Path, allow_synthetic_vectors: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    violations: list[dict[str, Any]] = []
    synthetic_literals: list[dict[str, Any]] = []
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return (
            [{"file": rel_to_worktree(path), "line": 0, "issue": "non_utf8_or_binary_file"}],
            [],
        )

    is_code = path.suffix.lower() in CODE_EXTENSIONS
    for lineno, line in enumerate(content.splitlines(), start=1):
        for match in WIN_ABS_PATH_RE.finditer(line):
            found = match.group(1)
            inside = is_inside_worktree_str(found)
            if not inside:
                if allow_synthetic_vectors and is_synthetic_win_literal(found):
                    synthetic_literals.append(
                        {
                            "file": rel_to_worktree(path),
                            "line": lineno,
                            "match": found,
                            "kind": "synthetic_windows_sandbox_vector",
                        }
                    )
                else:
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
                if allow_synthetic_vectors and is_synthetic_win_literal(found):
                    synthetic_literals.append(
                        {
                            "file": rel_to_worktree(path),
                            "line": lineno,
                            "match": found,
                            "kind": "synthetic_file_uri_sandbox_vector",
                        }
                    )
                else:
                    violations.append(
                        {
                            "file": rel_to_worktree(path),
                            "line": lineno,
                            "match": found,
                            "issue": "external_file_uri_path",
                        }
                    )
            elif is_code:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": "hardcoded_worktree_file_uri_in_code",
                    }
                )
        for match in POSIX_EXTERNAL_ABS_RE.finditer(line):
            found = match.group(1)
            if allow_synthetic_vectors and is_synthetic_posix_literal(found):
                synthetic_literals.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "kind": "synthetic_posix_sandbox_vector",
                    }
                )
            else:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": "external_posix_absolute_path",
                    }
                )
    return violations, synthetic_literals


def scan_suite_for_mocks(suite_dir: Path) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if not suite_dir.is_dir():
        return hits
    for py_file in sorted(suite_dir.rglob("*.py")):
        if set(py_file.parts) & FORBIDDEN_DIR_NAMES:
            continue
        try:
            text = py_file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            m = MOCK_USAGE_RE.search(line)
            if m:
                hits.append(
                    {
                        "file": rel_to_worktree(py_file),
                        "line": lineno,
                        "token": m.group(0),
                        "snippet": stripped[:160],
                    }
                )
    return hits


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
    targets = [str(tf) for tf in test_files]
    for attempt in (1, 2):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(python_exe), "-m", "pytest", *targets, "-v", "--tb=short"],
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
        and (r1["counts"]["passed"] + r1["counts"]["xfailed"]) >= 2
        and r1["counts"]["failed"] == 0
        and r1["counts"]["errors"] == 0
        and r1["counts"]["xpassed"] == 0
    )
    return {
        "deterministic_pass": deterministic,
        "parity_100_percent": outcomes_per_run[0] == outcomes_per_run[1]
        and len(outcomes_per_run[0]) > 0,
        "runs": runs,
    }


def _extract_shootout_metadata(
    slug: str, parsed_metrics: list[tuple[Path, Any]], report_text: str
) -> dict[str, Any]:
    spdx_in_report = sorted(set(SPDX_LICENSE_RE.findall(report_text)))
    spdx_in_metrics: set[str] = set()
    latency_fields: dict[str, int | float] = {}
    version_fields: dict[str, str] = {}
    winner_fields: dict[str, Any] = {}

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                child_path = f"{path_str}.{k}" if path_str else k
                lk = k.lower()
                if isinstance(v, str):
                    for lic in SPDX_LICENSE_RE.findall(v):
                        spdx_in_metrics.add(lic)
                    if "version" in lk and len(v) <= 80:
                        version_fields[child_path] = v
                    if any(
                        w in lk
                        for w in (
                            "winner",
                            "recommended",
                            "recommendation",
                            "verdict",
                            "decision",
                            "selected",
                        )
                    ) and len(v) <= 240:
                        winner_fields[child_path] = v
                elif isinstance(v, (int, float)) and not isinstance(v, bool):
                    if LATENCY_MS_KEY_RE.search(k):
                        latency_fields[child_path] = v
                elif isinstance(v, (dict, list)):
                    if any(
                        w in lk
                        for w in ("winner", "recommended", "recommendation", "decision")
                    ):
                        winner_fields[child_path] = v
                    _walk(v, child_path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path_str}[{idx}]")

    for mp, data in parsed_metrics:
        _walk(data, mp.name)

    epistemic_markers = sorted(
        {m.group(0).lower() for m in EPISTEMIC_MARKER_RE.finditer(report_text)}
    )

    return {
        "suite": slug,
        "spdx_licenses_in_report": spdx_in_report,
        "spdx_licenses_in_metrics": sorted(spdx_in_metrics),
        "epistemic_markers_in_report": epistemic_markers,
        "latency_fields_count": len(latency_fields),
        "latency_fields_sample": dict(list(latency_fields.items())[:25]),
        "version_fields": version_fields,
        "winner_fields": winner_fields,
    }


def audit_report_and_metrics(
    slug: str,
    report_paths: list[Path],
    metrics_paths: list[Path],
    expected_report_rel: str,
    expected_metrics_rel: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    problems: list[str] = []
    if not (BENCH_ROOT / expected_report_rel).is_file():
        problems.append(f"missing_canonical_report:{expected_report_rel}")
    if not (BENCH_ROOT / expected_metrics_rel).is_file():
        problems.append(f"missing_canonical_metrics:{expected_metrics_rel}")

    combined_reports = [rp.read_text(encoding="utf-8") for rp in report_paths]
    report_text = "\n\n".join(combined_reports)
    lower_report = report_text.lower()

    if len(report_text.strip()) < 400:
        problems.append("report_too_short")
    if not LATENCY_MS_REPORT_RE.search(report_text):
        problems.append("report_missing_latency_ms")
    if not SPDX_LICENSE_RE.search(report_text):
        problems.append("report_missing_spdx_license")
    if not EPISTEMIC_MARKER_RE.search(report_text):
        problems.append("report_missing_epistemic_marking_block")
    if not any(
        tok in lower_report
        for tok in (
            "positiv",
            "pass",
            "válid",
            "valid",
            "clean",
            "allow",
            "benign",
            "legit",
            "legítim",
            "non-breaking",
            "compatible",
        )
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
            "attack",
            "ataque",
            "deny",
            "reject",
            "breaking",
            "conflict",
            "ssrf",
            "traversal",
        )
    ):
        problems.append("report_missing_negative_cases")

    parsed_metrics: list[tuple[Path, Any]] = []
    for mp in metrics_paths:
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            parsed_metrics.append((mp, data))
        except json.JSONDecodeError as exc:
            problems.append(f"invalid_metrics_json:{mp.name}:{exc}")

    if not any(isinstance(d, (dict, list)) and bool(d) for _, d in parsed_metrics):
        problems.append("metrics_json_not_nonempty_structure")

    metadata = _extract_shootout_metadata(slug, parsed_metrics, report_text)
    if metadata["latency_fields_count"] == 0:
        problems.append("metrics_missing_latency_ms_fields")
    if not metadata["version_fields"]:
        problems.append("metrics_missing_version_fields")

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
        },
        metadata,
    )


def verify_protocol_integrity() -> dict[str, Any]:
    script = WORKTREE_ROOT / "protocol" / "Sign-SmardDeterministicProtocol.ps1"
    if not script.is_file():
        return {
            "ok": False,
            "returncode": -1,
            "script": rel_to_worktree(script),
            "output": "missing_protocol_verifier_script",
        }
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-File", str(script), "-VerifyOnly"],
        cwd=str(WORKTREE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    return {
        "ok": proc.returncode == 0 and "OK_PROTOCOL_DIGESTS_VERIFIED" in combined,
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "script": rel_to_worktree(script),
        "output": combined,
    }


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    protocol_integrity = verify_protocol_integrity()
    unignored_all = list_unignored_bench_files()
    unignored_squad_l = [p for p in unignored_all if belongs_to_squad_l(p)]

    hygiene_issues_squad_l = audit_git_hygiene(unignored_squad_l)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    synthetic_literals_review: list[dict[str, Any]] = []
    for file_path in unignored_squad_l:
        is_validator_self = file_path.resolve() == SCRIPT_PATH
        file_violations, file_synthetics = scan_file_for_external_paths(
            file_path, allow_synthetic_vectors=not is_validator_self
        )
        path_violations.extend(file_violations)
        synthetic_literals_review.extend(file_synthetics)

    suites_report: dict[str, Any] = {}
    shootout_metadata_by_suite: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for prefix, slug, expected_report_rel, expected_metrics_rel, aliases in SQUAD_L_SUITES:
        suite_dir = discover_suite_dir(slug, aliases)
        test_files = discover_test_files(suite_dir)
        reports = discover_report_files(suite_dir, expected_report_rel, slug, aliases)
        metrics = discover_metrics_files(suite_dir, expected_metrics_rel, slug, aliases)
        mock_hits = scan_suite_for_mocks(suite_dir)

        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_files": [rel_to_worktree(tf) for tf in test_files],
            "report_md": [rel_to_worktree(p) for p in reports],
            "metrics_json": [rel_to_worktree(p) for p in metrics],
            "mock_scan_hits": mock_hits,
        }
        is_complete = bool(test_files and reports and metrics)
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

        content_check, meta = audit_report_and_metrics(
            slug, reports, metrics, expected_report_rel, expected_metrics_rel
        )
        if mock_hits:
            content_check["ok"] = False
            content_check["problems"].append(f"mock_usage_detected:{len(mock_hits)}_hits")

        shootout_metadata_by_suite[slug] = meta
        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_files)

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
        and protocol_integrity["ok"]
        and len(hygiene_issues_squad_l) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "protocol_integrity": protocol_integrity,
        "python_executable": rel_to_worktree(python_exe),
        "squad_l_unignored_file_count": len(unignored_squad_l),
        "hygiene_issues_squad_l": hygiene_issues_squad_l,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_l": path_violations,
        "synthetic_sandbox_literals_review": synthetic_literals_review,
        "suites": suites_report,
        "shootout_summary": shootout_metadata_by_suite,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad L replacement shootout suites "
            "(r10_contracts_openapichanges_buf_vs_oasdiff, "
            "r11_sandbox_pathvalidate_ssrf_mcp, "
            "r12_merge_mergiraf_jj_vs_mergetree)."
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
            summary["hygiene_issues_squad_l"] or summary["path_violations_squad_l"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
