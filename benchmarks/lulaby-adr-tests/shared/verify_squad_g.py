#!/usr/bin/env python3
"""Cross-suite empirical adversarial validator for Squad G (Adv07, Adv08, Adv09).

Adapted from shared/verify_squad_d.py and shared/verify_squad_e.py using strictly
relative path resolution via Path(__file__).resolve() in compliance with Law 07
(100% Self-Contained Worktree Rule).

Audits:
  - a07_gittuf_witness_ntfs_fp_fn
  - a08_mergetree_skew_concurrency_fp_fn
  - a09_contracts_openapi_ffi_config_fp_fn

Checks:
  (a) Presence of test_adversarial.py, report .md, and metrics .json for Adv07..Adv09;
  (b) Zero external absolute paths outside the worktree (and zero hardcoded worktree
      absolute paths in code files);
  (c) Zero .txt files or unignored binary/build artifacts outside .gitignore;
  (d) Deterministic double re-execution via pytest (two independent runs -> identical
      exit codes, test counts, and per-test outcomes);
  (e) Report quality (real execution evidence, exact version, latency in ms, positive
      and negative/adversarial cases) and transversal consolidation of all FP/FN
      and parity divergences across Adv07, Adv08, and Adv09.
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

SQUAD_G_SUITES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "a07",
        "a07_gittuf_witness_ntfs_fp_fn",
        (
            "a07",
            "adv07",
            "adv-07",
            "adv_07",
            "adversarial-07",
            "adversarial_07",
            "07-adversarial",
            "07_adversarial",
        ),
    ),
    (
        "a08",
        "a08_mergetree_skew_concurrency_fp_fn",
        (
            "a08",
            "adv08",
            "adv-08",
            "adv_08",
            "adversarial-08",
            "adversarial_08",
            "08-adversarial",
            "08_adversarial",
        ),
    ),
    (
        "a09",
        "a09_contracts_openapi_ffi_config_fp_fn",
        (
            "a09",
            "adv09",
            "adv-09",
            "adv_09",
            "adversarial-09",
            "adversarial_09",
            "09-adversarial",
            "09_adversarial",
        ),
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
        ".c",
        ".h",
    }
)

SYNTHETIC_WIN_HEADS: frozenset[tuple[str, str]] = frozenset(
    {
        ("c:", "windows"),
        ("c:", "temp"),
        ("c:", "fake"),
        ("c:", "fakepath"),
        ("c:", "nonexistent"),
        ("d:", "fake"),
        ("z:", "nonexistent"),
        ("x:", "nonexistent"),
    }
)

SYNTHETIC_WIN_USERS: frozenset[str] = frozenset(
    {"public", "alice", "bob", "test", "testuser", "victim", "sandbox"}
)

SYNTHETIC_POSIX_HEADS: frozenset[tuple[str, str]] = frozenset(
    {
        ("tmp", "fake"),
        ("tmp", "test"),
        ("home", "alice"),
        ("home", "test"),
        ("users", "alice"),
        ("users", "test"),
    }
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
    r"(?:^|[_\-\s])(?:fp|fps|false[_\-\s]?positives?)(?:$|[_\-\s]|_count|_rate|_total)",
    re.IGNORECASE,
)
FN_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:fn|fns|false[_\-\s]?negatives?|bypass(?:es|ed)?)(?:$|[_\-\s]|_count|_rate|_total)",
    re.IGNORECASE,
)
TP_TN_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:tp|tn|true[_\-\s]?positives?|true[_\-\s]?negatives?)(?:$|[_\-\s]|_count|_rate|_total)",
    re.IGNORECASE,
)
PARITY_KEY_RE = re.compile(
    r"(?:parity|divergen|mismatch|skew[_\-\s]?drift|desync)",
    re.IGNORECASE,
)
REPORT_FP_FN_LINE_RE = re.compile(
    r"\b(?:false\s+positiv\w*|false\s+negativ\w*|falsos?\s+positiv\w*|falsos?\s+negativ\w*|FP\b|FN\b|bypass\w*)",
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
                    tok in lower_name
                    for tok in ("metric", "result", "summary", "report", "fp_fn")
                )
            ) and item not in matches:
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


def belongs_to_squad_g(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_g.py",
        "reports/leader-G-adversarial-audit.md",
        "reports/leader-G-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"adversarial", "suites", "reports", "metrics"}:
        candidates = [parts[1]]
        if parts[0] == "adversarial" and len(parts) >= 3 and parts[1] in {"reports", "metrics"}:
            candidates.append(parts[2])
        for candidate_name in candidates:
            if any(
                matches_any_prefix(candidate_name, aliases, slug)
                for _, slug, aliases in SQUAD_G_SUITES
            ):
                return True
    return False


def is_inside_worktree_str(raw_path_text: str) -> bool:
    normalized = re.sub(r"[\\/]+", r"\\", raw_path_text.rstrip(".,;:)]}'\"\\")).lower()
    wt_norm = re.sub(r"[\\/]+", r"\\", str(WORKTREE_ROOT)).lower()
    return normalized == wt_norm or normalized.startswith(wt_norm + "\\")


def is_synthetic_win_vector(raw_path_text: str) -> bool:
    normalized = (
        raw_path_text.rstrip(".,;:)]}'\"")
        .replace("\\\\", "\\")
        .replace("/", "\\")
        .lower()
    )
    parts = [p for p in normalized.split("\\") if p]
    if len(parts) >= 2:
        head_drive = parts[0]
        second = parts[1].split(":")[0]  # handle NTFS ADS like fakepath:stream
        if (head_drive, second) in SYNTHETIC_WIN_HEADS:
            return True
        if head_drive == "c:" and second == "users" and len(parts) >= 3:
            if parts[2].split(":")[0] in SYNTHETIC_WIN_USERS:
                return True
    return False


def is_synthetic_posix_vector(raw_path_text: str) -> bool:
    normalized = raw_path_text.rstrip(".,;:)]}'\"").lower()
    parts = [p for p in normalized.split("/") if p]
    if len(parts) >= 2 and (parts[0], parts[1]) in SYNTHETIC_POSIX_HEADS:
        return True
    return False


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
            if re.match(r"^[A-Za-z]:\\r\\n$", found):
                continue
            inside = is_inside_worktree_str(found)
            if not inside:
                if allow_synthetic_vectors and is_synthetic_win_vector(found):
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
            else:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": (
                            "hardcoded_worktree_absolute_path_in_code"
                            if is_code
                            else "hardcoded_worktree_absolute_path_in_artifact"
                        ),
                    }
                )
        for match in FILE_URI_WIN_RE.finditer(line):
            found = match.group(1)
            if not is_inside_worktree_str(found):
                if allow_synthetic_vectors and is_synthetic_win_vector(found):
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
            if allow_synthetic_vectors and is_synthetic_posix_vector(found):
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
        "xfailed": 0,
        "xpassed": 0,
        "errors": 0,
    }
    for pattern_name, regex in (
        ("passed", r"(\d+)\s+passed"),
        ("failed", r"(\d+)\s+failed"),
        ("skipped", r"(\d+)\s+skipped"),
        ("xfailed", r"(\d+)\s+xfailed"),
        ("xpassed", r"(\d+)\s+xpassed"),
        ("errors", r"(\d+)\s+errors?"),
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
        and r1["counts"]["passed"] >= 2
        and r1["counts"]["failed"] == 0
        and r1["counts"]["xpassed"] == 0
        and r1["counts"]["errors"] == 0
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
            "domain",
            "tool",
            "engine",
            "target",
            "detector",
            "classification",
            "confusion_class",
            "outcome",
            "verdict",
            "status",
            "expected",
            "observed",
            "actual",
            "reason",
            "root_cause",
            "mitigation",
            "description",
            "notes",
        ):
            if key in record:
                compact[key] = record[key]
        if len(compact) == 1:
            for k, v in list(record.items())[:8]:
                compact[k] = v
        return compact
    return {"json_path": path_str, "value": record}


def extract_fp_fn_from_suite(
    slug: str, metrics_data: Any, report_text: str
) -> dict[str, Any]:
    numeric_fp: dict[str, int | float] = {}
    numeric_fn: dict[str, int | float] = {}
    numeric_tp_tn: dict[str, int | float] = {}
    numeric_parity: dict[str, int | float] = {}
    fp_records: list[dict[str, Any]] = []
    fn_records: list[dict[str, Any]] = []
    parity_records: list[dict[str, Any]] = []

    def _record_dedup_key(rec: dict[str, Any]) -> str:
        for k in ("vector_id", "scenario_id", "case_id", "id", "name"):
            if k in rec and rec[k]:
                return f"{k}:{rec[k]}"
        return f"path:{rec.get('json_path', '')}:{rec.get('value', '')}"

    seen_fp: set[str] = set()
    seen_fn: set[str] = set()
    seen_parity: set[str] = set()

    def _add_unique(target: list[dict[str, Any]], seen: set[str], rec: dict[str, Any]) -> None:
        dk = _record_dedup_key(rec)
        if dk not in seen:
            seen.add(dk)
            target.append(rec)

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            cls_tokens = [
                str(node.get(k, "")).strip().lower()
                for k in (
                    "classification",
                    "baseline_classification",
                    "confusion_class",
                    "confusion_cell",
                    "measured_outcome",
                    "outcome",
                    "verdict",
                    "result",
                    "error_type",
                    "label",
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
                _add_unique(fp_records, seen_fp, _summarize_record(node, path_str))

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
                _add_unique(fn_records, seen_fn, _summarize_record(node, path_str))

            if (
                any(
                    "diverg" in tok or "mismatch" in tok or "parity_fail" in tok
                    for tok in cls_tokens
                )
                or node.get("parity_match") is False
                or node.get("parity_divergence") is True
            ):
                _add_unique(parity_records, seen_parity, _summarize_record(node, path_str))

            for key, val in node.items():
                child_path = f"{path_str}.{key}" if path_str else key
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    if FP_KEY_RE.search(key):
                        numeric_fp[child_path] = val
                    elif FN_KEY_RE.search(key):
                        numeric_fn[child_path] = val
                    elif TP_TN_KEY_RE.search(key):
                        numeric_tp_tn[child_path] = val
                    elif PARITY_KEY_RE.search(key):
                        numeric_parity[child_path] = val
                elif isinstance(val, list):
                    is_dict_list = bool(val) and all(isinstance(x, dict) for x in val)
                    if is_dict_list and FP_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            _add_unique(
                                fp_records, seen_fp, _summarize_record(elem, f"{child_path}[{idx}]")
                            )
                    elif is_dict_list and FN_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            _add_unique(
                                fn_records, seen_fn, _summarize_record(elem, f"{child_path}[{idx}]")
                            )
                    elif is_dict_list and PARITY_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            _add_unique(
                                parity_records,
                                seen_parity,
                                _summarize_record(elem, f"{child_path}[{idx}]"),
                            )
                    else:
                        for idx, elem in enumerate(val):
                            _walk(elem, f"{child_path}[{idx}]")
                elif isinstance(val, dict):
                    _walk(val, child_path)
        elif isinstance(node, list):
            for idx, elem in enumerate(node):
                _walk(elem, f"{path_str}[{idx}]")

    if isinstance(metrics_data, (dict, list)):
        _walk(metrics_data, "")

    report_highlights: list[str] = []
    for raw_line in report_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if REPORT_FP_FN_LINE_RE.search(stripped):
            report_highlights.append(stripped[:240])
            if len(report_highlights) >= 30:
                break

    return {
        "suite": slug,
        "numeric_fp_metrics": numeric_fp,
        "numeric_fn_metrics": numeric_fn,
        "numeric_tp_tn_metrics": numeric_tp_tn,
        "numeric_parity_metrics": numeric_parity,
        "discovered_fp_records_count": len(fp_records),
        "discovered_fn_records_count": len(fn_records),
        "discovered_parity_records_count": len(parity_records),
        "discovered_fp_records": fp_records,
        "discovered_fn_records": fn_records,
        "discovered_parity_records": parity_records,
        "report_fp_fn_highlights": report_highlights,
    }


def audit_report_and_metrics(
    slug: str, report_path: Path, metrics_path: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    problems: list[str] = []
    report_text = report_path.read_text(encoding="utf-8")
    lower_report = report_text.lower()

    if len(report_text.strip()) < 250:
        problems.append("report_too_short")
    if (
        "ms" not in lower_report
        and "milissegundo" not in lower_report
        and "millisecond" not in lower_report
    ):
        problems.append("report_missing_latency_ms")
    if not re.search(r"\bv?\d+\.\d+(?:\.\d+)?\b", report_text):
        problems.append("report_missing_exact_version")
    if not any(
        tok in lower_report
        for tok in ("positiv", "pass", "válid", "valid", "clean", "allow", "benign", "legit")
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
            "adversarial",
            "deny",
            "reject",
            "bypass",
        )
    ):
        problems.append("report_missing_negative_cases")
    if not any(
        tok in lower_report
        for tok in ("real", "empíric", "empiric", "measured", "medid", "execu")
    ):
        problems.append("report_missing_empirical_measurement_section")

    metrics_data: Any = None
    try:
        metrics_data = json.loads(metrics_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        problems.append(f"invalid_metrics_json:{exc}")

    if not isinstance(metrics_data, dict) or not metrics_data:
        problems.append("metrics_json_not_nonempty_object")

    fp_fn_summary = extract_fp_fn_from_suite(slug, metrics_data, report_text)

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
    unignored_squad_g = [p for p in unignored_all if belongs_to_squad_g(p)]

    hygiene_issues_squad_g = audit_git_hygiene(unignored_squad_g)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    synthetic_literals_review: list[dict[str, Any]] = []
    for file_path in unignored_squad_g:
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

    for _prefix, slug, aliases in SQUAD_G_SUITES:
        suite_dir = discover_suite_dir(slug, aliases)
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

        content_check, fp_fn_suite = audit_report_and_metrics(slug, reports[0], metrics[0])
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
        and len(hygiene_issues_squad_g) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "python_executable": rel_to_worktree(python_exe),
        "squad_g_unignored_file_count": len(unignored_squad_g),
        "hygiene_issues_squad_g": hygiene_issues_squad_g,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_g": path_violations,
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
            "Validate Squad G adversarial ADR suites "
            "(a07_gittuf_witness_ntfs_fp_fn, a08_mergetree_skew_concurrency_fp_fn, "
            "a09_contracts_openapi_ffi_config_fp_fn) and consolidate FP/FN findings."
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
    args = parser.parse_args()

    summary = run_audit(skip_pytest=args.skip_pytest)
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.status_only:
        has_hard_hygiene_violation = bool(
            summary["hygiene_issues_squad_g"] or summary["path_violations_squad_g"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
