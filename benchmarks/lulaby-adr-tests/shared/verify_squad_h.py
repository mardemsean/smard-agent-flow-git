#!/usr/bin/env python3
"""Cross-suite empirical adversarial validator for Squad H (Adv10, Adv11, Adv12).

Adapted from shared/verify_squad_d.py and shared/verify_squad_e.py using strictly
relative path resolution via Path(__file__).resolve() in compliance with Law 07
(100% Self-Contained Worktree Rule).

Audits:
  - a10_context_selector_ranking_fp_fn
  - a11_tenuo_agentgateway_ifc_fp_fn
  - a12_signing_ceremony_and_receipt_tamper

Checks:
  (a) Presence of test_adversarial.py, report .md, and metrics .json for Adv10..Adv12;
  (b) Zero external absolute paths outside the worktree (and zero hardcoded worktree
      paths in code files), separating synthetic adversarial payload strings for review;
  (c) Zero .txt files or unignored binary/build artifacts outside .gitignore;
  (d) Deterministic double re-execution via pytest (two independent runs -> identical
      exit codes, test counts, and per-test outcomes);
  (e) Transversal consolidation of all False Positives (FP), False Negatives (FN),
      and parity divergences discovered across the adversarial trio.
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
ADVERSARIAL_ROOT = BENCH_ROOT / "adversarial"

SQUAD_H_SUITES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "a10",
        "a10_context_selector_ranking_fp_fn",
        ("a10", "adv10", "adv-10", "adv_10", "adversarial-10", "adversarial_10"),
    ),
    (
        "a11",
        "a11_tenuo_agentgateway_ifc_fp_fn",
        ("a11", "adv11", "adv-11", "adv_11", "adversarial-11", "adversarial_11"),
    ),
    (
        "a12",
        "a12_signing_ceremony_and_receipt_tamper",
        ("a12", "adv12", "adv-12", "adv_12", "adversarial-12", "adversarial_12"),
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
    }
)

SYNTHETIC_WIN_HEADS: frozenset[tuple[str, str]] = frozenset(
    {
        ("c", "windows"),
        ("c", "temp"),
        ("c", "fake"),
        ("c", "mock"),
        ("c", "sandbox"),
        ("d", "fake"),
        ("z", "*"),
        ("x", "*"),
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

# Matches single-letter Windows drive prefixes without matching URL schemes like https://
WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)")
FILE_URI_WIN_RE = re.compile(r"file:///([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)", re.IGNORECASE)
POSIX_EXTERNAL_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9_.:-])(/(?:Users|home|tmp|var|opt|mnt|private)/[^\s\"'`<>|)*,\]]+)"
)
PYTEST_TEST_LINE_RE = re.compile(
    r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE
)

FP_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:fp|fps|fp_count|false[_\-\s]?positives?)(?:$|[_\-\s])",
    re.IGNORECASE,
)
FN_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:fn|fns|fn_count|false[_\-\s]?negatives?|bypass(?:es|ed)?)(?:$|[_\-\s])",
    re.IGNORECASE,
)
PARITY_KEY_RE = re.compile(
    r"(?:parity|divergen|mismatch|coercion[_\-\s]?drift|desync)", re.IGNORECASE
)
VECTOR_COUNT_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:total[_\-\s]?(?:vectors?|cases?|tests?|scenarios?|inputs?)|vectors?[_\-\s]?tested)(?:$|[_\-\s])",
    re.IGNORECASE,
)
REPORT_FP_FN_LINE_RE = re.compile(
    r"\b(?:false\s+positiv\w*|false\s+negativ\w*|falsos?\s+positiv\w*|falsos?\s+negativ\w*|FP\b|FN\b)",
    re.IGNORECASE,
)
EPISTEMIC_MARKER_RE = re.compile(
    r"\b(?:medição\s+direta|medicao\s+direta|direct\s+measurement|corroborado|corroborated|refutado|refuted)\b",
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


def discover_suite_dir(prefix: str, slug: str, aliases: tuple[str, ...]) -> Path:
    primary = ADVERSARIAL_ROOT / slug
    if primary.is_dir():
        return primary
    if ADVERSARIAL_ROOT.is_dir():
        for child in sorted(ADVERSARIAL_ROOT.iterdir()):
            if child.is_dir() and matches_any_prefix(child.name, aliases, slug):
                return child
    fallback_suites = BENCH_ROOT / "suites" / slug
    if fallback_suites.is_dir():
        return fallback_suites
    return primary


def discover_test_file(suite_dir: Path) -> tuple[Path | None, list[str]]:
    notes: list[str] = []
    expected = suite_dir / "test_adversarial.py"
    if expected.is_file():
        return expected, notes
    alt_suite = suite_dir / "test_suite.py"
    if alt_suite.is_file():
        notes.append("found_test_suite_py_instead_of_test_adversarial_py")
        return alt_suite, notes
    if suite_dir.is_dir():
        candidates = sorted(suite_dir.glob("test_*.py"))
        if candidates:
            notes.append(f"found_nonstandard_test_filename:{candidates[0].name}")
            return candidates[0], notes
    return None, notes


def discover_report_files(
    suite_dir: Path, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    search_dirs = (
        BENCH_ROOT / "reports",
        ADVERSARIAL_ROOT / "reports",
        ADVERSARIAL_ROOT,
    )
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for item in sorted(directory.glob("*.md")):
            if (
                item.is_file()
                and not item.name.lower().startswith("leader-")
                and matches_any_prefix(item.name, aliases, slug)
                and item not in matches
            ):
                matches.append(item)

    if suite_dir.is_dir():
        readme_fallback: list[Path] = []
        for item in sorted(suite_dir.glob("*.md")):
            if not item.is_file():
                continue
            if item.name.lower() == "readme.md":
                readme_fallback.append(item)
            elif item not in matches:
                matches.append(item)
        if not matches and readme_fallback:
            matches.extend(readme_fallback)

    return matches


def discover_metrics_files(
    suite_dir: Path, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    search_dirs = (
        BENCH_ROOT / "metrics",
        ADVERSARIAL_ROOT / "metrics",
        ADVERSARIAL_ROOT,
    )
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for item in sorted(directory.glob("*.json")):
            if (
                item.is_file()
                and matches_any_prefix(item.name, aliases, slug)
                and item not in matches
            ):
                matches.append(item)

    if suite_dir.is_dir():
        for item in sorted(suite_dir.glob("*.json")):
            if not item.is_file():
                continue
            lower_name = item.name.lower()
            if (
                matches_any_prefix(item.name, aliases, slug)
                or any(
                    kw in lower_name
                    for kw in (
                        "metric",
                        "result",
                        "summary",
                        "report",
                        "fp_fn",
                        "finding",
                        "audit",
                        "adversarial",
                    )
                )
            ) and item not in matches:
                matches.append(item)
        if not matches:
            for item in sorted(suite_dir.glob("*.json")):
                if item.is_file() and item not in matches:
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


def belongs_to_squad_h(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_h.py",
        "reports/leader-H-adversarial-audit.md",
        "reports/leader-H-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"adversarial", "suites", "reports", "metrics"}:
        if parts[0] == "adversarial" and parts[1] in {"reports", "metrics"} and len(parts) >= 3:
            target_name = parts[2]
        else:
            target_name = parts[1]
        return any(
            matches_any_prefix(target_name, aliases, slug)
            for _, slug, aliases in SQUAD_H_SUITES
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


def is_synthetic_adversarial_win_literal(raw_path_text: str) -> bool:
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


def is_synthetic_adversarial_posix_literal(raw_path_text: str) -> bool:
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
                if allow_synthetic_vectors and is_synthetic_adversarial_win_literal(found):
                    synthetic_literals.append(
                        {
                            "file": rel_to_worktree(path),
                            "line": lineno,
                            "match": found,
                            "kind": "synthetic_windows_adversarial_vector",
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
                if allow_synthetic_vectors and is_synthetic_adversarial_win_literal(found):
                    synthetic_literals.append(
                        {
                            "file": rel_to_worktree(path),
                            "line": lineno,
                            "match": found,
                            "kind": "synthetic_file_uri_adversarial_vector",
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
            if allow_synthetic_vectors and is_synthetic_adversarial_posix_literal(found):
                synthetic_literals.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "kind": "synthetic_posix_adversarial_vector",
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


def run_pytest_twice(python_exe: Path, test_file: Path) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    outcomes_per_run: list[list[tuple[str, str]]] = []
    for attempt in (1, 2):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(python_exe), "-m", "pytest", str(test_file), "-v", "--tb=short"],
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
        "runs": runs,
    }


def _summarize_record(record: Any, path_str: str) -> dict[str, Any]:
    if isinstance(record, dict):
        compact: dict[str, Any] = {"json_path": path_str}
        for key in (
            "id",
            "case_id",
            "vector_id",
            "scenario_id",
            "name",
            "title",
            "category",
            "engine",
            "target",
            "detector",
            "classification",
            "outcome",
            "verdict",
            "status",
            "expected",
            "observed",
            "actual",
            "input",
            "payload",
            "reason",
            "description",
            "notes",
            "diagnostic_summary",
            "epistemic_status",
        ):
            if key in record:
                compact[key] = record[key]
        if len(compact) == 1:
            for k, v in list(record.items())[:8]:
                compact[k] = v
        return compact
    return {"json_path": path_str, "value": record}


def extract_fp_fn_from_suite(
    slug: str, metrics_payloads: list[tuple[Path, Any]], report_text: str
) -> dict[str, Any]:
    numeric_vectors: dict[str, int | float] = {}
    numeric_fp: dict[str, int | float] = {}
    numeric_fn: dict[str, int | float] = {}
    numeric_parity: dict[str, int | float] = {}
    fp_records: list[dict[str, Any]] = []
    fn_records: list[dict[str, Any]] = []
    parity_records: list[dict[str, Any]] = []
    seen_fp_paths: set[str] = set()
    seen_fn_paths: set[str] = set()
    seen_parity_paths: set[str] = set()

    def _add_unique(
        bucket: list[dict[str, Any]], seen: set[str], elem: Any, path_str: str
    ) -> None:
        dedup_key = path_str
        if isinstance(elem, dict):
            for id_field in ("vector_id", "id", "case_id", "scenario_id", "name"):
                raw_id = elem.get(id_field)
                if isinstance(raw_id, str) and raw_id.strip():
                    dedup_key = f"id:{raw_id.strip()}"
                    break
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        bucket.append(_summarize_record(elem, path_str))

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            cls_tokens = [
                str(node.get(k, "")).strip().lower()
                for k in (
                    "classification",
                    "outcome",
                    "verdict",
                    "result",
                    "error_type",
                    "label",
                    "finding_type",
                )
                if k in node and isinstance(node.get(k), (str, int, bool))
            ]
            if (
                any(
                    tok in {"fp", "false_positive", "false-positive", "false positive"}
                    for tok in cls_tokens
                )
                or node.get("is_fp") is True
                or node.get("false_positive") is True
            ):
                _add_unique(fp_records, seen_fp_paths, node, path_str)

            if (
                any(
                    tok
                    in {
                        "fn",
                        "false_negative",
                        "false-negative",
                        "false negative",
                        "bypass",
                        "bypassed",
                    }
                    for tok in cls_tokens
                )
                or node.get("is_fn") is True
                or node.get("false_negative") is True
                or node.get("bypassed") is True
            ):
                _add_unique(fn_records, seen_fn_paths, node, path_str)

            if (
                any(
                    "diverg" in tok or "mismatch" in tok or "parity_fail" in tok
                    for tok in cls_tokens
                )
                or node.get("parity_match") is False
                or node.get("parity_divergence") is True
            ):
                _add_unique(parity_records, seen_parity_paths, node, path_str)

            for key, val in node.items():
                child_path = f"{path_str}.{key}" if path_str else key
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    if VECTOR_COUNT_KEY_RE.search(key):
                        numeric_vectors[child_path] = val
                    elif FP_KEY_RE.search(key):
                        numeric_fp[child_path] = val
                    elif FN_KEY_RE.search(key):
                        numeric_fn[child_path] = val
                    elif PARITY_KEY_RE.search(key):
                        numeric_parity[child_path] = val
                elif isinstance(val, list):
                    if FP_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            elem_path = f"{child_path}[{idx}]"
                            _add_unique(fp_records, seen_fp_paths, elem, elem_path)
                    elif FN_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            elem_path = f"{child_path}[{idx}]"
                            _add_unique(fn_records, seen_fn_paths, elem, elem_path)
                    elif PARITY_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            elem_path = f"{child_path}[{idx}]"
                            _add_unique(
                                parity_records, seen_parity_paths, elem, elem_path
                            )
                    else:
                        for idx, elem in enumerate(val):
                            _walk(elem, f"{child_path}[{idx}]")
                elif isinstance(val, dict):
                    _walk(val, child_path)
        elif isinstance(node, list):
            for idx, elem in enumerate(node):
                _walk(elem, f"{path_str}[{idx}]")

    for json_file, metrics_data in metrics_payloads:
        prefix_label = json_file.name
        if isinstance(metrics_data, (dict, list)):
            _walk(metrics_data, prefix_label)

    report_highlights: list[str] = []
    for raw_line in report_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if REPORT_FP_FN_LINE_RE.search(stripped):
            report_highlights.append(stripped[:240])
            if len(report_highlights) >= 30:
                break

    epistemic_markers_found = sorted(
        {m.group(0).lower() for m in EPISTEMIC_MARKER_RE.finditer(report_text)}
    )

    return {
        "suite": slug,
        "numeric_vector_counts": numeric_vectors,
        "numeric_fp_metrics": numeric_fp,
        "numeric_fn_metrics": numeric_fn,
        "numeric_parity_metrics": numeric_parity,
        "discovered_fp_records_count": len(fp_records),
        "discovered_fn_records_count": len(fn_records),
        "discovered_parity_records_count": len(parity_records),
        "discovered_fp_records": fp_records,
        "discovered_fn_records": fn_records,
        "discovered_parity_records": parity_records,
        "epistemic_markers_found": epistemic_markers_found,
        "report_fp_fn_highlights": report_highlights,
    }


def audit_report_and_metrics(
    slug: str, report_paths: list[Path], metrics_paths: list[Path]
) -> tuple[dict[str, Any], dict[str, Any]]:
    problems: list[str] = []
    combined_reports: list[str] = []
    for rp in report_paths:
        combined_reports.append(rp.read_text(encoding="utf-8"))
    report_text = "\n\n".join(combined_reports)
    lower_report = report_text.lower()

    if len(report_text.strip()) < 250:
        problems.append("report_too_short")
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
        )
    ):
        problems.append("report_missing_positive_or_benign_cases")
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
            "adversarial",
            "deny",
            "reject",
            "bypass",
            "tamper",
        )
    ):
        problems.append("report_missing_negative_or_adversarial_cases")
    if not any(
        tok in lower_report
        for tok in (
            "real",
            "empíric",
            "empiric",
            "measured",
            "medid",
            "medição",
            "medicao",
            "execu",
        )
    ):
        problems.append("report_missing_empirical_measurement_evidence")

    parsed_metrics: list[tuple[Path, Any]] = []
    for mp in metrics_paths:
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            parsed_metrics.append((mp, data))
        except json.JSONDecodeError as exc:
            problems.append(f"invalid_metrics_json:{mp.name}:{exc}")

    if not any(
        isinstance(data, (dict, list)) and bool(data) for _, data in parsed_metrics
    ):
        problems.append("metrics_json_not_nonempty_structure")

    fp_fn_summary = extract_fp_fn_from_suite(slug, parsed_metrics, report_text)

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
        },
        fp_fn_summary,
    )


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    unignored_all = list_unignored_bench_files()
    unignored_squad_h = [p for p in unignored_all if belongs_to_squad_h(p)]

    hygiene_issues_squad_h = audit_git_hygiene(unignored_squad_h)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    synthetic_literals_review: list[dict[str, Any]] = []
    for file_path in unignored_squad_h:
        is_validator_self = file_path.resolve() == SCRIPT_PATH
        file_violations, file_synthetics = scan_file_for_external_paths(
            file_path, allow_synthetic_vectors=not is_validator_self
        )
        path_violations.extend(file_violations)
        synthetic_literals_review.extend(file_synthetics)

    suites_report: dict[str, Any] = {}
    fp_fn_per_suite: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for prefix, slug, aliases in SQUAD_H_SUITES:
        suite_dir = discover_suite_dir(prefix, slug, aliases)
        test_file, test_file_notes = discover_test_file(suite_dir)
        reports = discover_report_files(suite_dir, slug, aliases)
        metrics = discover_metrics_files(suite_dir, slug, aliases)

        expected_test_adversarial = (
            test_file is not None and test_file.name == "test_adversarial.py"
        )
        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_adversarial_py": rel_to_worktree(test_file) if test_file else None,
            "exact_test_adversarial_name": expected_test_adversarial,
            "discovery_notes": test_file_notes,
            "report_md": [rel_to_worktree(p) for p in reports],
            "metrics_json": [rel_to_worktree(p) for p in metrics],
        }
        is_complete = bool(test_file and test_file.is_file() and reports and metrics)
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

        content_check, fp_fn_suite = audit_report_and_metrics(slug, reports, metrics)
        if not expected_test_adversarial:
            content_check["ok"] = False
            content_check["problems"].append("missing_exact_test_adversarial_py_filename")

        fp_fn_per_suite[slug] = fp_fn_suite
        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_file)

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

    total_fp_records = sum(
        s.get("discovered_fp_records_count", 0) for s in fp_fn_per_suite.values()
    )
    total_fn_records = sum(
        s.get("discovered_fn_records_count", 0) for s in fp_fn_per_suite.values()
    )
    total_parity_records = sum(
        s.get("discovered_parity_records_count", 0) for s in fp_fn_per_suite.values()
    )

    overall_ok = (
        all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_h) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "python_executable": rel_to_worktree(python_exe),
        "squad_h_unignored_file_count": len(unignored_squad_h),
        "hygiene_issues_squad_h": hygiene_issues_squad_h,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_h": path_violations,
        "synthetic_adversarial_literals_review": synthetic_literals_review,
        "suites": suites_report,
        "consolidated_fp_fn": {
            "suites_analyzed": list(fp_fn_per_suite.keys()),
            "total_explicit_fp_records": total_fp_records,
            "total_explicit_fn_records": total_fn_records,
            "total_explicit_parity_records": total_parity_records,
            "by_suite": fp_fn_per_suite,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad H adversarial ADR suites "
            "(a10_context_selector_ranking_fp_fn, a11_tenuo_agentgateway_ifc_fp_fn, "
            "a12_signing_ceremony_and_receipt_tamper) and consolidate FP/FN findings."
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
            summary["hygiene_issues_squad_h"] or summary["path_violations_squad_h"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
