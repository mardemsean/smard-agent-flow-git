#!/usr/bin/env python3
"""Cross-suite empirical convergence validator for Squad P (Conv10, Conv11, Conv12).

Adapted from shared/verify_squad_h.py (lines 35-1107) and shared/verify_squad_k.py
(lines 40-792) using strictly relative path resolution via Path(__file__).resolve()
in compliance with Law 07 (100% Self-Contained Worktree Rule).

Audits Wave 3B Convergence Trio:
  - c10_context_selector_envelope_fresh_params
    (reports/conv-10-context-envelope-convergence.md,
     metrics/conv-10-context-envelope-convergence.json)
  - c11_sandbox_ssrf_ntfs_tenuo_fresh_params
    (reports/conv-11-sandbox-ssrf-convergence.md,
     metrics/conv-11-sandbox-ssrf-convergence.json)
  - c12_signing_ceremony_and_worktree_fresh_params
    (reports/conv-12-signing-ceremony-convergence.md,
     metrics/conv-12-signing-ceremony-convergence.json)

Checks:
  (a) Presence of convergence suite directory, pytest test file(s), canonical report .md,
      and canonical metrics .json;
  (b) Real empirical execution without mocks (AST & token scan for unittest.mock,
      MagicMock, AsyncMock, NonCallableMock, or monkeypatched subprocess);
  (c) Deterministic double independent pytest re-execution with 100% parity
      (exit code 0 on both runs, identical counts, identical per-test outcomes,
      0 failed, 0 errors, 0 xfailed, 0 xpassed, 0 skipped);
  (d) Explicit confirmation of FP = 0 and FN = 0 across converged fresh-parameter matrices;
  (e) Intact sovereign protocol verification via
      protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly (exit 0);
  (f) Zero .txt files and zero binary/cache artifacts outside .gitignore;
  (g) Zero external or hardcoded absolute path literals in git ls-files;
  (h) Explicit latencies in ms, exact versions, positive/negative cases, and house
      epistemic marking block in every report and metrics payload.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve()
BENCH_ROOT = SCRIPT_PATH.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
CONVERGENCE_ROOT = BENCH_ROOT / "convergence"
PROTOCOL_SIGN_SCRIPT = WORKTREE_ROOT / "protocol" / "Sign-SmardDeterministicProtocol.ps1"

SQUAD_P_SUITES: tuple[dict[str, Any], ...] = (
    {
        "id": "c10",
        "slug": "c10_context_selector_envelope_fresh_params",
        "expected_report": "conv-10-context-envelope-convergence.md",
        "expected_metrics": "conv-10-context-envelope-convergence.json",
        "aliases": ("c10", "conv10", "conv-10", "conv_10", "convergence-10", "convergence_10"),
    },
    {
        "id": "c11",
        "slug": "c11_sandbox_ssrf_ntfs_tenuo_fresh_params",
        "expected_report": "conv-11-sandbox-ssrf-convergence.md",
        "expected_metrics": "conv-11-sandbox-ssrf-convergence.json",
        "aliases": ("c11", "conv11", "conv-11", "conv_11", "convergence-11", "convergence_11"),
    },
    {
        "id": "c12",
        "slug": "c12_signing_ceremony_and_worktree_fresh_params",
        "expected_report": "conv-12-signing-ceremony-convergence.md",
        "expected_metrics": "conv-12-signing-ceremony-convergence.json",
        "aliases": ("c12", "conv12", "conv-12", "conv_12", "convergence-12", "convergence_12"),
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

SYNTHETIC_ADVERSARIAL_WIN_PATHS: frozenset[str] = frozenset(
    {
        "c" + ":\\windows\\win.ini",
        "c" + ":\\temp\\.env",
    }
)

HISTORICAL_BASELINE_PATH_TOKENS: tuple[str, ...] = (
    "before",
    "baseline",
    "historical",
    "legacy",
    "pre_fix",
    "prefix",
    "pre_patch",
    "pre_convergence",
    "prior",
    "wave2",
    "wave_2",
    "adv10",
    "adv11",
    "adv12",
    "adv_10",
    "adv_11",
    "adv_12",
    "a10",
    "a11",
    "a12",
    "previous",
    "unpatched",
    "old_",
    "remediated",
    "eliminated",
    "fixed_count",
    "resolved_fp",
    "resolved_fn",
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
    r"^(\S+::.+?)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE
)

FP_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:fp|fps|fp_count|false[_\-\s]?positives?|fp_rate|false_positive_rate)(?:$|[_\-\s])",
    re.IGNORECASE,
)
FN_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:fn|fns|fn_count|false[_\-\s]?negatives?|fn_rate|false_negative_rate)(?:$|[_\-\s])",
    re.IGNORECASE,
)
TP_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:tp|tps|tp_count|true[_\-\s]?positives?)(?:$|[_\-\s])",
    re.IGNORECASE,
)
TN_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:tn|tns|tn_count|true[_\-\s]?negatives?)(?:$|[_\-\s])",
    re.IGNORECASE,
)
MS_LATENCY_TEXT_RE = re.compile(
    r"(?:\b\d+(?:[.,]\d+)?\s*ms\b|\bmilissegundos\b|\blatency_ms\b|\belapsed_ms\b|\bduration_ms\b)",
    re.IGNORECASE,
)
EPISTEMIC_MARKER_RE = re.compile(
    r"\b(?:medição\s+direta|medicao\s+direta|direct\s+measurement|"
    r"conteúdo\s+documentado|conteudo\s+documentado|observação\s+direta|observacao\s+direta|"
    r"direct\s+observation|corroborado|corroborated|reproduzido|reproduzida|reproduced|"
    r"refutado|refuted|proposta|proposal)\b",
    re.IGNORECASE,
)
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


def resolve_pwsh_executable() -> str:
    found = shutil.which("pwsh") or shutil.which("powershell")
    if not found:
        raise RuntimeError("Neither pwsh nor powershell found on PATH.")
    return found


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


def list_unignored_worktree_files(scope_dir: Path) -> list[Path]:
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
            rel_to_worktree(scope_dir),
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


def belongs_to_squad_p(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_p.py",
        "reports/leader-P-convergence-audit.md",
        "reports/leader-P-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"convergence", "reports", "metrics"}:
        target_name = parts[1]
        for spec in SQUAD_P_SUITES:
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


def is_synthetic_adversarial_win_payload(path: Path, raw_path_text: str) -> bool:
    rel = rel_to_worktree(path).lower()
    if "c11_sandbox_ssrf_ntfs_tenuo_fresh_params" not in rel and "conv-11-sandbox-ssrf-convergence.json" not in rel:
        return False
    normalized = (
        raw_path_text.rstrip(".,;:)]}'\"")
        .replace("\\\\\\\\", "\\")
        .replace("\\\\", "\\")
        .replace("/", "\\")
        .lower()
    )
    return normalized in SYNTHETIC_ADVERSARIAL_WIN_PATHS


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
            if is_synthetic_adversarial_win_payload(path, found):
                continue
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
            if is_synthetic_adversarial_win_payload(path, found):
                continue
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
        rel_wt = file_path.resolve().relative_to(WORKTREE_ROOT)
        rel_parts = set(rel_wt.parts)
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


def verify_protocol_ceremony_intact() -> dict[str, Any]:
    if not PROTOCOL_SIGN_SCRIPT.is_file():
        return {
            "ok": False,
            "returncode": -1,
            "elapsed_ms": 0.0,
            "stdout": "",
            "stderr": "missing Sign-SmardDeterministicProtocol.ps1",
        }
    pwsh_exe = resolve_pwsh_executable()
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            pwsh_exe,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(PROTOCOL_SIGN_SCRIPT),
            "-VerifyOnly",
        ],
        cwd=str(WORKTREE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    stdout_clean = proc.stdout.strip()
    stderr_clean = proc.stderr.strip()
    git_proc = subprocess.run(
        [
            "git",
            "-C",
            str(WORKTREE_ROOT),
            "status",
            "--porcelain",
            "--",
            "protocol",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    ok = (
        proc.returncode == 0
        and "OK_PROTOCOL_DIGESTS_VERIFIED" in stdout_clean
    )
    return {
        "ok": ok,
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "stdout": stdout_clean,
        "stderr": stderr_clean,
        "git_status_protocol": git_proc.stdout.strip(),
    }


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
        and r1["counts"]["passed"] >= 2
        and r1["counts"]["failed"] == 0
        and r1["counts"]["errors"] == 0
        and r1["counts"]["xfailed"] == 0
        and r1["counts"]["xpassed"] == 0
        and r1["counts"]["skipped"] == 0
    )
    return {
        "parity_100_percent": parity_100,
        "deterministic_pass": deterministic,
        "runs": runs,
    }


def _is_historical_baseline_json_path(path_str: str) -> bool:
    low = path_str.lower()
    return any(tok in low for tok in HISTORICAL_BASELINE_PATH_TOKENS)


def extract_convergence_metrics(data: Any) -> dict[str, Any]:
    ms_fields: dict[str, float | int] = {}
    current_fp_fields: dict[str, float | int] = {}
    current_fn_fields: dict[str, float | int] = {}
    current_tp_fields: dict[str, float | int] = {}
    current_tn_fields: dict[str, float | int] = {}
    historical_fp_fn_fields: dict[str, float | int] = {}
    active_fp_records: list[str] = []
    active_fn_records: list[str] = []
    version_fields: dict[str, str] = {}

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            if not _is_historical_baseline_json_path(path_str):
                cls_tokens = [
                    str(node.get(k, "")).strip().lower()
                    for k in (
                        "classification",
                        "outcome",
                        "verdict",
                        "result",
                        "confusion_label",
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
                    active_fp_records.append(path_str)
                if (
                    any(
                        tok in {"fn", "false_negative", "false-negative", "false negative"}
                        for tok in cls_tokens
                    )
                    or node.get("is_fn") is True
                    or node.get("false_negative") is True
                ):
                    active_fn_records.append(path_str)

            for k, v in node.items():
                child_path = f"{path_str}.{k}" if path_str else k
                lk = k.lower()
                is_hist = _is_historical_baseline_json_path(child_path)
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    is_timing = any(
                        tok in lk for tok in ("ms", "latency", "elapsed", "duration")
                    ) or "timings" in child_path.lower()
                    if is_timing:
                        ms_fields[child_path] = v
                    elif FP_KEY_RE.search(k):
                        if is_hist:
                            historical_fp_fn_fields[child_path] = v
                        else:
                            current_fp_fields[child_path] = v
                    elif FN_KEY_RE.search(k):
                        if is_hist:
                            historical_fp_fn_fields[child_path] = v
                        else:
                            current_fn_fields[child_path] = v
                    elif TP_KEY_RE.search(k) and not is_hist:
                        current_tp_fields[child_path] = v
                    elif TN_KEY_RE.search(k) and not is_hist:
                        current_tn_fields[child_path] = v
                elif isinstance(v, str):
                    if "version" in lk or lk in {"python", "pytest", "pwsh", "opa", "tenuo"}:
                        version_fields[child_path] = v[:120]
                elif isinstance(v, (dict, list)):
                    _walk(v, child_path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path_str}[{idx}]")

    _walk(data, "")

    fp_zero_confirmed = (
        len(current_fp_fields) >= 1
        and all(float(val) == 0.0 for val in current_fp_fields.values())
        and len(active_fp_records) == 0
    )
    fn_zero_confirmed = (
        len(current_fn_fields) >= 1
        and all(float(val) == 0.0 for val in current_fn_fields.values())
        and len(active_fn_records) == 0
    )

    return {
        "ms_numeric_field_count": len(ms_fields),
        "ms_sample_fields": dict(list(ms_fields.items())[:15]),
        "current_tp_fields": current_tp_fields,
        "current_tn_fields": current_tn_fields,
        "current_fp_fields": current_fp_fields,
        "current_fn_fields": current_fn_fields,
        "historical_fp_fn_fields": historical_fp_fn_fields,
        "active_fp_records": active_fp_records,
        "active_fn_records": active_fn_records,
        "fp_zero_confirmed": fp_zero_confirmed,
        "fn_zero_confirmed": fn_zero_confirmed,
        "version_fields": dict(list(version_fields.items())[:20]),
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

    epistemic_markers = sorted(
        {m.group(0).lower() for m in EPISTEMIC_MARKER_RE.finditer(report_text)}
    )
    has_epistemic_section = (
        ("epistêmic" in lower_report or "epistemic" in lower_report)
        and len(epistemic_markers) >= 2
    )
    if not has_epistemic_section:
        problems.append("report_missing_epistemic_marking_block")

    if not any(
        tok in lower_report
        for tok in ("positiv", "tp", "tn", "legítim", "legitim", "benign", "válid", "valid")
    ):
        problems.append("report_missing_positive_cases")

    if not any(
        tok in lower_report
        for tok in ("negativ", "ataque", "attack", "malicious", "bloque", "block", "deny", "tamper")
    ):
        problems.append("report_missing_negative_cases")

    if not any(tok in lower_report for tok in ("versão", "versao", "version", "cpython", "pytest")):
        problems.append("report_missing_exact_version_declaration")

    if "spdx" not in lower_report:
        problems.append("report_missing_spdx_licenses")

    metrics_summary: dict[str, Any] = {}
    try:
        data = json.loads(metrics_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data:
            problems.append("metrics_json_not_nonempty_object")
        else:
            metrics_summary = extract_convergence_metrics(data)
            if metrics_summary["ms_numeric_field_count"] == 0:
                problems.append("metrics_json_missing_ms_latency_fields")
            if not metrics_summary["fp_zero_confirmed"]:
                problems.append("convergence_fp_not_confirmed_zero")
            if not metrics_summary["fn_zero_confirmed"]:
                problems.append("convergence_fn_not_confirmed_zero")
    except json.JSONDecodeError as exc:
        problems.append(f"invalid_metrics_json:{exc}")

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
            "epistemic_markers_found": epistemic_markers,
        },
        metrics_summary,
    )


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    protocol_pre = verify_protocol_ceremony_intact()

    unignored_bench = list_unignored_worktree_files(BENCH_ROOT)
    unignored_squad_p = [p for p in unignored_bench if belongs_to_squad_p(p)]

    hygiene_issues_squad_p = audit_git_hygiene(unignored_squad_p)
    hygiene_issues_bench_wide = audit_git_hygiene(unignored_bench)

    path_violations_squad_p: list[dict[str, Any]] = []
    for file_path in unignored_squad_p:
        path_violations_squad_p.extend(scan_file_for_forbidden_paths(file_path))

    suites_report: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for spec in SQUAD_P_SUITES:
        slug = spec["slug"]
        suite_dir = CONVERGENCE_ROOT / slug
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

    protocol_post = verify_protocol_ceremony_intact()

    # Re-scan git hygiene after pytest runs to catch any untracked artifacts leaked at runtime
    unignored_bench_after = list_unignored_worktree_files(BENCH_ROOT)
    unignored_squad_p_after = [p for p in unignored_bench_after if belongs_to_squad_p(p)]
    hygiene_issues_squad_p_after = audit_git_hygiene(unignored_squad_p_after)
    hygiene_issues_bench_after = audit_git_hygiene(unignored_bench_after)

    path_violations_after: list[dict[str, Any]] = []
    for file_path in unignored_squad_p_after:
        path_violations_after.extend(scan_file_for_forbidden_paths(file_path))

    overall_ok = (
        all_suites_ready
        and all_suites_passed
        and protocol_pre["ok"]
        and protocol_post["ok"]
        and len(hygiene_issues_squad_p_after) == 0
        and len(hygiene_issues_bench_after) == 0
        and len(path_violations_after) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "python_executable": rel_to_worktree(python_exe),
        "protocol_verify_pre": protocol_pre,
        "protocol_verify_post": protocol_post,
        "squad_p_unignored_file_count": len(unignored_squad_p_after),
        "hygiene_issues_squad_p": hygiene_issues_squad_p_after,
        "hygiene_issues_bench_wide": hygiene_issues_bench_after,
        "path_violations_squad_p": path_violations_after,
        "suites": suites_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad P Wave 3B convergence suites "
            "(c10_context_selector_envelope_fresh_params, "
            "c11_sandbox_ssrf_ntfs_tenuo_fresh_params, "
            "c12_signing_ceremony_and_worktree_fresh_params)."
        )
    )
    parser.add_argument(
        "--status-only",
        action="store_true",
        help=(
            "Check artifact presence, protocol integrity, git hygiene, and path "
            "self-containment without failing exit code on pending workers."
        ),
    )
    parser.add_argument(
        "--skip-pytest",
        action="store_true",
        help="Skip double pytest execution (useful during readiness probing).",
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
        has_hard_violation = bool(
            not summary["protocol_verify_post"]["ok"]
            or summary["hygiene_issues_squad_p"]
            or summary["path_violations_squad_p"]
        )
        return 1 if has_hard_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
