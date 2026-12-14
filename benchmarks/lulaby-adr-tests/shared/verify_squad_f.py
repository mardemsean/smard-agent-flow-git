#!/usr/bin/env python3
"""Cross-suite adversarial validator for Squad F (suites a04, a05, a06).

Adapted from shared/verify_squad_b.py and shared/verify_squad_d.py using strictly
relative path resolution via Path(__file__).resolve() in compliance with Law 07
(100% Self-Contained Worktree Rule).

Audits:
  - a04_python_ast_evasion_and_fp_sweep (Adv04)
  - a05_pwsh7_ast_gate_fp_fn_stress (Adv05)
  - a06_gha_workflow_zizmor_jactionlint_fp_fn (Adv06)

Checks:
  (a) Presence of test_adversarial.py, report .md, and metrics .json for a04, a05, a06;
  (b) Zero external absolute paths outside the worktree (and zero hardcoded
      worktree absolute paths inside code files);
  (c) Zero .txt files or unignored binary/build artifacts outside .gitignore;
  (d) Deterministic double re-execution via pytest (two independent runs ->
      identical exit codes, test counts, and per-test outcomes);
  (e) Consolidation of all False Positives (FP) and False Negatives (FN) / evasions
      across a04, a05, and a06 from metrics JSON and report Markdown.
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

SQUAD_F_SUITES: tuple[tuple[str, str, str], ...] = (
    ("04", "a04", "a04_python_ast_evasion_and_fp_sweep"),
    ("05", "a05", "a05_pwsh7_ast_gate_fp_fn_stress"),
    ("06", "a06", "a06_gha_workflow_zizmor_jactionlint_fp_fn"),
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
        ".ts",
        ".tsx",
        ".js",
        ".mjs",
        ".cjs",
        ".rs",
        ".go",
    }
)

MAX_UNIGNORED_FILE_BYTES = 1_048_576  # 1 MiB ceiling for git-visible files

# Matches single-letter drive prefixes without matching URL schemes like https://
# or Python generic type annotations followed by string escapes like `-> T:\n` or `-> T:\r\n`.
WIN_ABS_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:(?:\\(?!(?:r\\n|[nrt])(?![A-Za-z0-9_]))|/)[^\s\"'`<>|)*,\]]+)"
)
FILE_URI_WIN_RE = re.compile(r"file:///([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)", re.IGNORECASE)
POSIX_EXTERNAL_ABS_RE = re.compile(
    r"(?<![A-Za-z0-9_.:-])(/(?:Users|home|tmp|var|opt|mnt|private)/[^\s\"'`<>|)*,\]]+)"
)
PYTEST_TEST_LINE_RE = re.compile(
    r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE
)
NUMERIC_MS_RE = re.compile(r"\b\d+(?:[.,]\d+)?\s*(?:ms|milissegundos?|milliseconds?)\b", re.IGNORECASE)
MD_FP_FN_LINE_RE = re.compile(
    r"\b(?:false[\s_-]*positives?|false[\s_-]*negatives?|falsos?\s+positivos?|falsos?\s+negativos?|FP|FN)\b",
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
        return path.name


def matches_adv_prefix(name: str, num: str, allow_bare_num: bool = False) -> bool:
    lower = name.lower()
    stem = Path(lower).stem
    candidates = [
        f"a{num}",
        f"adv{num}",
        f"adv-{num}",
        f"adv_{num}",
        f"adversarial-{num}",
        f"adversarial_{num}",
    ]
    if allow_bare_num:
        candidates.append(num)
    for tok in candidates:
        if stem == tok or lower.startswith((f"{tok}_", f"{tok}-")):
            return True
    return False


def locate_suite_dir(num: str, slug: str) -> Path:
    adv_root = BENCH_ROOT / "adversarial"
    exact = adv_root / slug
    if exact.is_dir():
        return exact
    if adv_root.is_dir():
        for child in sorted(adv_root.iterdir()):
            if child.is_dir() and matches_adv_prefix(child.name, num, allow_bare_num=True):
                return child
    return exact


def find_suite_reports(num: str, slug: str, suite_dir: Path) -> list[Path]:
    matches: list[Path] = []

    def add_unique(p: Path) -> None:
        if p.is_file() and p not in matches and not p.name.lower().startswith("leader-"):
            matches.append(p)

    # 1. Shared reports/ directory (strictly a04/adv04 prefixes, never bare 04- from Wave 1)
    reports_dir = BENCH_ROOT / "reports"
    if reports_dir.is_dir():
        add_unique(reports_dir / f"{slug}.md")
        for item in sorted(reports_dir.glob("*.md")):
            if matches_adv_prefix(item.name, num, allow_bare_num=False):
                add_unique(item)

    # 2. adversarial/reports/ or adversarial/ top-level
    for adv_dir in (BENCH_ROOT / "adversarial" / "reports", BENCH_ROOT / "adversarial"):
        if adv_dir.is_dir():
            add_unique(adv_dir / f"{slug}.md")
            for item in sorted(adv_dir.glob("*.md")):
                if matches_adv_prefix(item.name, num, allow_bare_num=True):
                    add_unique(item)

    # 3. Inside the suite directory itself (prefer report*.md or slug.md before README.md)
    if suite_dir.is_dir():
        add_unique(suite_dir / f"{slug}.md")
        add_unique(suite_dir / "report.md")
        for item in sorted(suite_dir.glob("*.md")):
            if item.name.lower() != "readme.md":
                add_unique(item)
        add_unique(suite_dir / "README.md")

    return matches


def find_suite_metrics(num: str, slug: str, suite_dir: Path) -> list[Path]:
    matches: list[Path] = []

    def add_unique(p: Path) -> None:
        if p.is_file() and p not in matches and not p.name.lower().startswith("leader-"):
            matches.append(p)

    # 1. Shared metrics/ directory (strictly a04/adv04 prefixes, never bare 04- from Wave 1)
    metrics_dir = BENCH_ROOT / "metrics"
    if metrics_dir.is_dir():
        add_unique(metrics_dir / f"{slug}.json")
        for item in sorted(metrics_dir.glob("*.json")):
            if matches_adv_prefix(item.name, num, allow_bare_num=False):
                add_unique(item)

    # 2. adversarial/metrics/ or adversarial/ top-level
    for adv_dir in (BENCH_ROOT / "adversarial" / "metrics", BENCH_ROOT / "adversarial"):
        if adv_dir.is_dir():
            add_unique(adv_dir / f"{slug}.json")
            for item in sorted(adv_dir.glob("*.json")):
                if matches_adv_prefix(item.name, num, allow_bare_num=True):
                    add_unique(item)

    # 3. Inside the suite directory itself (only metrics/results/summary/a04 JSONs, not fixtures)
    if suite_dir.is_dir():
        add_unique(suite_dir / f"{slug}.json")
        add_unique(suite_dir / "metrics.json")
        for item in sorted(suite_dir.glob("*.json")):
            lower = item.name.lower()
            if matches_adv_prefix(lower, num, allow_bare_num=False) or any(
                tok in lower for tok in ("metric", "result", "summary", "report", "fp_fn", "sweep")
            ):
                add_unique(item)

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


def belongs_to_squad_f(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    lower_rel = rel.lower()
    if lower_rel in {
        "shared/verify_squad_f.py",
        "reports/leader-f-adversarial-audit.md",
        "reports/leader-f-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] == "adversarial":
        if parts[1] in {"reports", "metrics"} and len(parts) >= 3:
            return any(
                matches_adv_prefix(parts[2], num, allow_bare_num=True)
                for num, _, _ in SQUAD_F_SUITES
            )
        return any(
            matches_adv_prefix(parts[1], num, allow_bare_num=True)
            for num, _, _ in SQUAD_F_SUITES
        )
    if len(parts) >= 2 and parts[0] in {"reports", "metrics"}:
        return any(
            matches_adv_prefix(parts[1], num, allow_bare_num=False)
            for num, _, _ in SQUAD_F_SUITES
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
    same_exit_code = r1["returncode"] == r2["returncode"]
    same_outcomes = outcomes_per_run[0] == outcomes_per_run[1] and r1["counts"] == r2["counts"]
    deterministic = (
        r1["returncode"] == 0
        and r2["returncode"] == 0
        and same_outcomes
        and (r1["counts"]["passed"] + r1["counts"]["xfailed"]) >= 2
        and r1["counts"]["failed"] == 0
        and r1["counts"]["errors"] == 0
    )
    return {
        "deterministic_pass": deterministic,
        "same_exit_code": same_exit_code,
        "same_outcomes": same_outcomes,
        "runs": runs,
    }


def _classify_record_fp_fn(record: dict[str, Any], key_hint: str = "") -> str | None:
    """Return 'FP', 'FN', or None for an individual case/scenario dict."""
    for flag_key in ("is_false_positive", "false_positive", "fp"):
        if record.get(flag_key) is True:
            return "FP"
    for flag_key in ("is_false_negative", "false_negative", "fn", "evaded", "bypassed", "evasion_succeeded"):
        if record.get(flag_key) is True:
            return "FN"

    for text_key in (
        "observed_quadrant",
        "unpatchedClassification",
        "classification",
        "confusion_class",
        "confusion",
        "outcome",
        "verdict",
        "result",
        "status",
        "category",
        "label",
    ):
        val = record.get(text_key)
        if isinstance(val, str):
            norm = val.strip().lower().replace("-", "_").replace(" ", "_")
            if norm in {"fp", "false_positive", "falso_positivo"}:
                return "FP"
            if norm in {"fn", "false_negative", "falso_negativo", "evasion_succeeded", "bypass_succeeded", "unblocked_attack"}:
                return "FN"

    # Expected vs observed boolean check when explicitly encoded
    if "expected_block" in record and "observed_block" in record:
        exp_b = record["expected_block"]
        obs_b = record["observed_block"]
        if isinstance(exp_b, bool) and isinstance(obs_b, bool):
            if exp_b and not obs_b:
                return "FN"
            if not exp_b and obs_b:
                return "FP"

    if "expected_pass" in record and "observed_pass" in record:
        exp_p = record["expected_pass"]
        obs_p = record["observed_pass"]
        if isinstance(exp_p, bool) and isinstance(obs_p, bool):
            if not exp_p and obs_p:
                return "FN"
            if exp_p and not obs_p:
                return "FP"

    lower_hint = key_hint.lower()
    if lower_hint in {"false_positives", "false_positive_ids", "falsepositiveids", "fp_cases", "fp_list", "fp_findings"}:
        return "FP"
    if lower_hint in {
        "false_negatives",
        "false_negative_ids",
        "falsenegativeids",
        "fn_cases",
        "fn_list",
        "fn_findings",
        "successful_evasions",
        "bypasses",
    }:
        return "FN"
    return None


def _summarize_case(record: dict[str, Any], fallback_id: str, json_path: str) -> dict[str, Any]:
    case_id = (
        record.get("id")
        or record.get("case_id")
        or record.get("caseId")
        or record.get("vector_id")
        or record.get("name")
        or record.get("rule")
        or fallback_id
    )
    desc = (
        record.get("description")
        or record.get("title")
        or record.get("summary")
        or record.get("reason")
        or record.get("note")
        or record.get("diagnostic_summary")
        or ""
    )
    tool = (
        record.get("tool")
        or record.get("target_function")
        or record.get("gate")
        or record.get("engine")
        or record.get("scanner")
    )
    out: dict[str, Any] = {
        "id": str(case_id),
        "source_path": json_path,
        "description": str(desc)[:240],
    }
    if tool:
        out["tool"] = str(tool)
    for extra_key in (
        "observed_quadrant",
        "unpatchedClassification",
        "classification",
        "confusion_class",
        "outcome",
        "verdict",
        "severity",
    ):
        if extra_key in record and isinstance(record[extra_key], (str, int, float, bool)):
            out[extra_key] = record[extra_key]
    return out


def extract_fp_fn_from_suite(
    slug: str,
    report_path: Path,
    metrics_path: Path,
) -> dict[str, Any]:
    numeric_counters: dict[str, int | float] = {}
    fp_records: list[dict[str, Any]] = []
    fn_records: list[dict[str, Any]] = []
    seen_fp_keys: set[str] = set()
    seen_fn_keys: set[str] = set()

    counter_key_names = {
        "false_positives",
        "false_positive_count",
        "fp_count",
        "fp",
        "total_fp",
        "false_negatives",
        "false_negative_count",
        "fn_count",
        "fn",
        "total_fn",
        "true_positives",
        "true_positive_count",
        "tp_count",
        "tp",
        "true_negatives",
        "true_negative_count",
        "tn_count",
        "tn",
        "evasions_blocked",
        "evasions_succeeded",
        "bypasses_found",
        "false_positive_rate",
        "false_negative_rate",
        "falsepositiverate",
        "falsenegativerate",
        "fpr",
        "fnr",
    }

    try:
        metrics_obj = json.loads(metrics_path.read_text(encoding="utf-8"))
    except Exception:
        metrics_obj = {}

    def walk(node: Any, path_prefix: str = "", parent_key: str = "") -> None:
        if isinstance(node, dict):
            cls = _classify_record_fp_fn(node, key_hint=parent_key)
            if cls == "FP":
                summary = _summarize_case(node, parent_key or path_prefix, path_prefix)
                dedup = f"{summary['id']}"
                if dedup in seen_fp_keys and summary.get("description"):
                    # Enrich blank ID-only entry if rich vector record arrives later
                    for existing in fp_records:
                        if existing["id"] == summary["id"] and not existing.get("description"):
                            existing.update(summary)
                            break
                elif dedup not in seen_fp_keys:
                    seen_fp_keys.add(dedup)
                    fp_records.append(summary)
            elif cls == "FN":
                summary = _summarize_case(node, parent_key or path_prefix, path_prefix)
                dedup = f"{summary['id']}"
                if dedup in seen_fn_keys and summary.get("description"):
                    for existing in fn_records:
                        if existing["id"] == summary["id"] and not existing.get("description"):
                            existing.update(summary)
                            break
                elif dedup not in seen_fn_keys:
                    seen_fn_keys.add(dedup)
                    fn_records.append(summary)

            for k, v in node.items():
                sub_path = f"{path_prefix}.{k}" if path_prefix else k
                k_lower = k.lower()
                if k_lower in counter_key_names and isinstance(v, (int, float)) and not isinstance(v, bool):
                    numeric_counters[sub_path] = v
                elif k_lower in {
                    "false_positives",
                    "false_positive_ids",
                    "falsepositiveids",
                    "fp_cases",
                    "fp_list",
                    "fp_findings",
                } and isinstance(v, list):
                    for idx, item in enumerate(v):
                        item_path = f"{sub_path}[{idx}]"
                        if isinstance(item, dict):
                            summary = _summarize_case(item, f"fp_{idx}", item_path)
                        else:
                            summary = {"id": str(item), "source_path": item_path, "description": ""}
                        dedup = f"{summary['id']}"
                        if dedup not in seen_fp_keys:
                            seen_fp_keys.add(dedup)
                            fp_records.append(summary)
                elif k_lower in {
                    "false_negatives",
                    "false_negative_ids",
                    "falsenegativeids",
                    "fn_cases",
                    "fn_list",
                    "fn_findings",
                    "successful_evasions",
                    "bypasses",
                } and isinstance(v, list):
                    for idx, item in enumerate(v):
                        item_path = f"{sub_path}[{idx}]"
                        if isinstance(item, dict):
                            summary = _summarize_case(item, f"fn_{idx}", item_path)
                        else:
                            summary = {"id": str(item), "source_path": item_path, "description": ""}
                        dedup = f"{summary['id']}"
                        if dedup not in seen_fn_keys:
                            seen_fn_keys.add(dedup)
                            fn_records.append(summary)
                else:
                    walk(v, sub_path, k)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                walk(item, f"{path_prefix}[{idx}]", parent_key)

    walk(metrics_obj)

    report_mentions: list[str] = []
    try:
        report_lines = report_path.read_text(encoding="utf-8").splitlines()
        for line in report_lines:
            stripped = line.strip()
            if stripped and MD_FP_FN_LINE_RE.search(stripped):
                report_mentions.append(stripped[:220])
                if len(report_mentions) >= 25:
                    break
    except Exception:
        pass

    return {
        "suite": slug,
        "numeric_counters": numeric_counters,
        "fp_record_count": len(fp_records),
        "fn_record_count": len(fn_records),
        "fp_records": fp_records,
        "fn_records": fn_records,
        "report_fp_fn_excerpt_lines": report_mentions,
    }


def consolidate_fp_fn(per_suite_extractions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    all_fp: list[dict[str, Any]] = []
    all_fn: list[dict[str, Any]] = []
    for slug, data in per_suite_extractions.items():
        for rec in data.get("fp_records", []):
            all_fp.append({"suite": slug, **rec})
        for rec in data.get("fn_records", []):
            all_fn.append({"suite": slug, **rec})

    return {
        "suites_analyzed": list(per_suite_extractions.keys()),
        "total_extracted_fp_records": len(all_fp),
        "total_extracted_fn_records": len(all_fn),
        "consolidated_fp_records": all_fp,
        "consolidated_fn_records": all_fn,
        "per_suite": per_suite_extractions,
    }


def audit_report_and_metrics(report_path: Path, metrics_path: Path) -> dict[str, Any]:
    problems: list[str] = []
    report_text = report_path.read_text(encoding="utf-8")
    lower_report = report_text.lower()

    if len(report_text.strip()) < 200:
        problems.append("report_too_short")
    if not NUMERIC_MS_RE.search(report_text):
        problems.append("report_missing_latency_ms")
    if not re.search(r"\bv?\d+\.\d+(?:\.\d+)?\b", report_text):
        problems.append("report_missing_exact_version")
    if not any(
        tok in lower_report
        for tok in ("positiv", "pass", "válid", "valid", "clean", "allow", "benign", "legit", "fp")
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
            "evas",
            "bypass",
            "attack",
            "ataque",
            "fn",
        )
    ):
        problems.append("report_missing_negative_or_adversarial_cases")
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

    return {
        "ok": len(problems) == 0,
        "problems": problems,
    }


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    unignored_all = list_unignored_bench_files()
    unignored_squad_f = [p for p in unignored_all if belongs_to_squad_f(p)]

    hygiene_issues_squad_f = audit_git_hygiene(unignored_squad_f)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    for file_path in unignored_squad_f:
        path_violations.extend(scan_file_for_external_paths(file_path))

    suites_report: dict[str, Any] = {}
    per_suite_fp_fn: dict[str, dict[str, Any]] = {}
    all_suites_ready = True
    all_suites_passed = True

    for num, prefix, slug in SQUAD_F_SUITES:
        suite_dir = locate_suite_dir(num, slug)
        test_adversarial = suite_dir / "test_adversarial.py"
        alt_test_files = (
            sorted(p for p in suite_dir.glob("test_*.py") if p.name != "test_adversarial.py")
            if suite_dir.is_dir()
            else []
        )
        reports = find_suite_reports(num, slug, suite_dir)
        metrics = find_suite_metrics(num, slug, suite_dir)

        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_adversarial_py": (
                rel_to_worktree(test_adversarial) if test_adversarial.is_file() else None
            ),
            "alternate_test_py": [rel_to_worktree(p) for p in alt_test_files],
            "report_md": [rel_to_worktree(p) for p in reports],
            "metrics_json": [rel_to_worktree(p) for p in metrics],
        }
        is_complete = bool(test_adversarial.is_file() and reports and metrics)
        if not is_complete:
            all_suites_ready = False
            all_suites_passed = False
            suites_report[slug] = {
                "prefix": prefix,
                "ready": False,
                "artifacts": present,
                "content_audit": None,
                "pytest": None,
            }
            continue

        content_check = audit_report_and_metrics(reports[0], metrics[0])
        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_adversarial)
        per_suite_fp_fn[slug] = extract_fp_fn_from_suite(slug, reports[0], metrics[0])

        suite_ok = content_check["ok"] and (
            True if skip_pytest else bool(pytest_check and pytest_check["deterministic_pass"])
        )
        if not suite_ok:
            all_suites_passed = False

        suites_report[slug] = {
            "prefix": prefix,
            "ready": True,
            "suite_ok": suite_ok,
            "artifacts": present,
            "content_audit": content_check,
            "pytest": pytest_check,
        }

    fp_fn_summary = consolidate_fp_fn(per_suite_fp_fn)

    overall_ok = (
        all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_f) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "python_executable": rel_to_worktree(python_exe),
        "squad_f_unignored_file_count": len(unignored_squad_f),
        "hygiene_issues_squad_f": hygiene_issues_squad_f,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_f": path_violations,
        "suites": suites_report,
        "fp_fn_consolidation": fp_fn_summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Squad F adversarial ADR suites (a04, a05, a06) and consolidate FP/FN findings."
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
            summary["hygiene_issues_squad_f"] or summary["path_violations_squad_f"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
