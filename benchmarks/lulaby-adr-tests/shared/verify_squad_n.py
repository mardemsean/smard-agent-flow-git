#!/usr/bin/env python3
"""Cross-suite convergence validator for Squad N (Conv04, Conv05, Conv06).

Adapted from shared/verify_squad_f.py:1-959 and shared/verify_squad_i.py:1-1008
using strictly relative path resolution via Path(__file__).resolve() in compliance
with Law 07 (100% Self-Contained Worktree Rule).

Audits Wave 3B AST & CI/CD convergence suites:
  - c04_python314_ast_anchor_fresh_params
    (reports/conv-04-python314-ast-convergence.md, metrics/conv-04-python314-ast-convergence.json)
  - c05_pwsh7_ast_remediation_and_fresh_params
    (reports/conv-05-pwsh7-ast-convergence.md, metrics/conv-05-pwsh7-ast-convergence.json)
  - c06_gha_hardened_trinca_fresh_params
    (reports/conv-06-gha-trinca-convergence.md, metrics/conv-06-gha-trinca-convergence.json)

Checks:
  (a) Cryptographic SHA-256 immutability of protocol/* and benchmarks/lulaby-adr-tests/suites/*;
  (b) Real engine execution without fake mocks (no unittest.mock / MagicMock faking engines);
  (c) Deterministic double independent pytest execution with 100% per-test parity and 0 failures/xfails;
  (d) Confirmation of FP = 0 and FN = 0 across both Adv04..06 regression vectors and fresh unseen vectors;
  (e) Zero .txt files, zero binaries/caches outside .gitignore, and zero external or hardcoded
      absolute path literals in git-visible files (git ls-files --cached --others --exclude-standard);
  (f) Presence of measured latencies in milliseconds (ms), exact tested versions, positive/negative
      matrices, and explicit epistemic marking in reports.
"""

from __future__ import annotations

import argparse
import hashlib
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
CONVERGENCE_ROOT = BENCH_ROOT / "convergence"

# (num, prefix, dir_slug, expected_report_name, expected_metrics_name, expected_adv_vector_min)
SQUAD_N_SUITES: tuple[tuple[str, str, str, str, str, int], ...] = (
    (
        "04",
        "c04",
        "c04_python314_ast_anchor_fresh_params",
        "conv-04-python314-ast-convergence.md",
        "conv-04-python314-ast-convergence.json",
        150,
    ),
    (
        "05",
        "c05",
        "c05_pwsh7_ast_remediation_and_fresh_params",
        "conv-05-pwsh7-ast-convergence.md",
        "conv-05-pwsh7-ast-convergence.json",
        104,
    ),
    (
        "06",
        "c06",
        "c06_gha_hardened_trinca_fresh_params",
        "conv-06-gha-trinca-convergence.md",
        "conv-06-gha-trinca-convergence.json",
        48,
    ),
)

EXPECTED_PROTOCOL_FILES_SHA256: dict[str, str] = {
    "protocol/policy/smard_pr_gate.rego": "5acfd68c6be76200e14b1459a8ac563344c39abac264ca9ba426587ab50df4ac",
    "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md": "6847ede175100b07cff45c286a7e61478472a6bf3a81347d8d437e196ab8afe2",
    "protocol/Sign-SmardDeterministicProtocol.ps1": "b9648b86148ce9cf7ed0579760b2ba069b79b9ac7aedbe6763f71cebd4ecdd80",
    "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md": "02627ac21280e60a24eef8eeee87d52398c1b1d18af54a5ad067c34b20d9206e",
    "protocol/smard_gatekeeper.py": "fa0343989817635e31afc1625a5855f4e9b405d19ceff9a57e9194849c78f2a2",
}
EXPECTED_PROTOCOL_TREE_SHA256 = "a52b65d000086539db24c04191ce31fbd0bcc7e2986102734d882fbea63708cb"
EXPECTED_SUITES_COUNT = 113
EXPECTED_SUITES_TREE_SHA256 = "f20967e33f5548f2e6b1ff295ec6bbe9122da8b48f3741838e088f0648d9f162"

EXPECTED_KEY_SUITE_FILES_SHA256: dict[str, str] = {
    "benchmarks/lulaby-adr-tests/suites/s04_gha_security_zizmor_jactionlint/test_suite.py": (
        "ac9a55d3db90cdabc2bd1859241cf590f396fc0b0510c23b2ccf9217553c8ecd"
    ),
    "benchmarks/lulaby-adr-tests/suites/s04_gha_security_zizmor_jactionlint/fixtures/03b_limit_pwsh_second_order_iex.yml": (
        "1b170a0c6167eb3b8e4fc98db6d4a01dde26a90c312287a1027372e055c75d21"
    ),
    "benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1": (
        "f5b245f8208e74ad6093cdab94dfb024f176fd13eb2ddc89646caa7c8775c42e"
    ),
    "benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/test_suite.py": (
        "aa6957763643d46d4bf38400f8c48f9b60cfcafd97cf7068ad48a9ec73a2f850"
    ),
    "benchmarks/lulaby-adr-tests/suites/s06_arch_boundaries_py_ts_rust/test_suite.py": (
        "89077c1b18931c798a76f589a6bf900d12cf55190f55fd43f757f96933bba7ed"
    ),
}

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
        ".db",
        ".bolt",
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
        ".cedar",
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

# Matches single-letter Windows drive paths without matching URL schemes (https://)
# or PEP 695 generic type annotations followed by string escapes (`-> T:\n` or `-> T:\r\n`).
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
MOCK_IMPORT_RE = re.compile(
    r"\b(?:unittest\.mock|from\s+unittest\s+import\s+mock|MagicMock|AsyncMock|create_autospec|mocker\.patch)\b"
)
REAL_EXEC_SIGNAL_RE = re.compile(
    r"\b(?:ast\.parse|subprocess\.run|subprocess\.Popen|subprocess\.check_output|pwsh|zizmor|jactionlint|opa)\b",
    re.IGNORECASE,
)
NUMERIC_MS_RE = re.compile(
    r"\b\d+(?:[.,]\d+)?\s*(?:ms|milissegundos?|milliseconds?)\b", re.IGNORECASE
)
LATENCY_KEY_RE = re.compile(
    r"(?:ms$|_ms\b|wallms|latency|elapsed|duration|p50|p95|p99|median_ms|mean_ms)",
    re.IGNORECASE,
)
EPISTEMIC_MARKER_RE = re.compile(
    r"\b(?:"
    r"medição\s+direta|medicao\s+direta|direct\s+measurement|"
    r"observação\s+direta|observacao\s+direta|direct\s+observation|"
    r"conteúdo\s+documentado|conteudo\s+documentado|"
    r"corroborado|corroborated|"
    r"proposta|proposal|"
    r"dedução|deducao|deduction|dedutivo|deductive|"
    r"indutivo|inductive|"
    r"marcação\s+epistêmica|marcacao\s+epistemica|epistemic\s+marking|estatuto"
    r")\b",
    re.IGNORECASE,
)
VERSION_RE = re.compile(r"\bv?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?\b")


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


def compute_tree_sha256(root_dir: Path) -> tuple[int, str, dict[str, str]]:
    entries: dict[str, str] = {}
    if root_dir.is_dir():
        for file_path in sorted(root_dir.rglob("*")):
            if file_path.is_file() and not (set(file_path.parts) & FORBIDDEN_DIR_NAMES):
                rel = rel_to_worktree(file_path)
                entries[rel] = hashlib.sha256(file_path.read_bytes()).hexdigest()
    agg = hashlib.sha256(json.dumps(entries, sort_keys=True).encode("utf-8")).hexdigest()
    return len(entries), agg, entries


def audit_protocol_and_suites_integrity() -> dict[str, Any]:
    p_count, p_agg, p_map = compute_tree_sha256(WORKTREE_ROOT / "protocol")
    s_count, s_agg, s_map = compute_tree_sha256(BENCH_ROOT / "suites")

    protocol_diffs: list[dict[str, Any]] = []
    for rel_path, exp_hash in EXPECTED_PROTOCOL_FILES_SHA256.items():
        obs_hash = p_map.get(rel_path)
        if obs_hash != exp_hash:
            protocol_diffs.append(
                {"file": rel_path, "expected_sha256": exp_hash, "observed_sha256": obs_hash}
            )
    extra_protocol = sorted(set(p_map.keys()) - set(EXPECTED_PROTOCOL_FILES_SHA256.keys()))
    for rel_path in extra_protocol:
        protocol_diffs.append(
            {"file": rel_path, "expected_sha256": None, "observed_sha256": p_map[rel_path]}
        )

    key_suite_diffs: list[dict[str, Any]] = []
    for rel_path, exp_hash in EXPECTED_KEY_SUITE_FILES_SHA256.items():
        obs_hash = s_map.get(rel_path)
        if obs_hash != exp_hash:
            key_suite_diffs.append(
                {"file": rel_path, "expected_sha256": exp_hash, "observed_sha256": obs_hash}
            )

    protocol_ok = (
        p_count == len(EXPECTED_PROTOCOL_FILES_SHA256)
        and p_agg == EXPECTED_PROTOCOL_TREE_SHA256
        and len(protocol_diffs) == 0
    )
    suites_ok = (
        s_count == EXPECTED_SUITES_COUNT
        and s_agg == EXPECTED_SUITES_TREE_SHA256
        and len(key_suite_diffs) == 0
    )

    return {
        "ok": protocol_ok and suites_ok,
        "protocol_ok": protocol_ok,
        "protocol_file_count": p_count,
        "protocol_tree_sha256": p_agg,
        "expected_protocol_tree_sha256": EXPECTED_PROTOCOL_TREE_SHA256,
        "protocol_diffs": protocol_diffs,
        "suites_ok": suites_ok,
        "suites_file_count": s_count,
        "suites_tree_sha256": s_agg,
        "expected_suites_tree_sha256": EXPECTED_SUITES_TREE_SHA256,
        "key_suite_diffs": key_suite_diffs,
    }


def matches_conv_prefix(name: str, num: str) -> bool:
    lower = name.lower()
    stem = Path(lower).stem
    for tok in (f"c{num}", f"conv{num}", f"conv-{num}", f"conv_{num}", f"convergence-{num}", f"convergence_{num}"):
        if stem == tok or lower.startswith((f"{tok}_", f"{tok}-", f"{tok}.")):
            return True
    return False


def locate_suite_dir(num: str, slug: str) -> Path:
    exact = CONVERGENCE_ROOT / slug
    if exact.is_dir():
        return exact
    if CONVERGENCE_ROOT.is_dir():
        for child in sorted(CONVERGENCE_ROOT.iterdir()):
            if child.is_dir() and matches_conv_prefix(child.name, num):
                return child
    return exact


def discover_test_files(suite_dir: Path) -> list[Path]:
    if not suite_dir.is_dir():
        return []
    preferred: list[Path] = []
    for name in ("test_convergence.py", "test_suite.py"):
        candidate = suite_dir / name
        if candidate.is_file():
            preferred.append(candidate)
    for item in sorted(suite_dir.glob("test_*.py")):
        if item.is_file() and item not in preferred:
            preferred.append(item)
    if not preferred:
        for item in sorted(suite_dir.rglob("test_*.py")):
            if item.is_file() and not (set(item.parts) & FORBIDDEN_DIR_NAMES):
                preferred.append(item)
    return preferred


def find_suite_reports(num: str, expected_name: str, suite_dir: Path) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "reports" / expected_name
    if exact.is_file():
        matches.append(exact)
    for directory in (BENCH_ROOT / "reports", CONVERGENCE_ROOT / "reports", CONVERGENCE_ROOT):
        if directory.is_dir():
            for item in sorted(directory.glob("*.md")):
                if (
                    item.is_file()
                    and not item.name.lower().startswith("leader-")
                    and matches_conv_prefix(item.name, num)
                    and item not in matches
                ):
                    matches.append(item)
    if suite_dir.is_dir() and not matches:
        for item in sorted(suite_dir.glob("*.md")):
            if item.is_file() and item.name.lower() != "readme.md" and item not in matches:
                matches.append(item)
    return matches


def find_suite_metrics(num: str, expected_name: str, suite_dir: Path) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "metrics" / expected_name
    if exact.is_file():
        matches.append(exact)
    for directory in (BENCH_ROOT / "metrics", CONVERGENCE_ROOT / "metrics", CONVERGENCE_ROOT):
        if directory.is_dir():
            for item in sorted(directory.glob("*.json")):
                if (
                    item.is_file()
                    and matches_conv_prefix(item.name, num)
                    and item not in matches
                ):
                    matches.append(item)
    if suite_dir.is_dir() and not matches:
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


def belongs_to_squad_n(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    lower_rel = rel.lower()
    if lower_rel in {
        "shared/verify_squad_n.py",
        "reports/leader-n-convergence-audit.md",
        "reports/leader-n-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] == "convergence":
        target = parts[2] if parts[1] in {"reports", "metrics"} and len(parts) >= 3 else parts[1]
        return any(
            target.lower() == slug.lower() or matches_conv_prefix(target, num)
            for num, _, slug, _, _, _ in SQUAD_N_SUITES
        )
    if len(parts) >= 2 and parts[0] in {"reports", "metrics"}:
        target = parts[1]
        return any(
            target.lower() in {exp_rep.lower(), exp_met.lower()} or matches_conv_prefix(target, num)
            for num, _, _, exp_rep, exp_met, _ in SQUAD_N_SUITES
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
    """Strict zero-literal path check across all git-visible Squad N files.

    Rejects:
      - Any external Windows drive-prefixed path (`<Drive>:<sep>...`) in code, JSON, or Markdown;
      - Any hardcoded worktree Windows path (`<WorktreeDrive>:<sep>...`) in code, JSON, or Markdown;
      - Any Windows file URI (`file://<sep><Drive>:...`);
      - Any external POSIX host root path (`<slash>tmp`, `<slash>Users`, `<slash>home`, etc.).
    """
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
            else:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": (
                            "hardcoded_worktree_absolute_path_in_code"
                            if is_code
                            else "hardcoded_worktree_absolute_path_literal"
                        ),
                    }
                )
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


def audit_real_execution_no_fake_mocks(suite_dir: Path) -> dict[str, Any]:
    py_files = sorted(suite_dir.rglob("*.py")) if suite_dir.is_dir() else []
    mock_hits: list[dict[str, Any]] = []
    real_exec_signals: set[str] = set()
    scanned: list[str] = []

    for py_file in py_files:
        if any(part in FORBIDDEN_DIR_NAMES for part in py_file.parts):
            continue
        scanned.append(rel_to_worktree(py_file))
        try:
            text = py_file.read_text(encoding="utf-8")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for m in MOCK_IMPORT_RE.finditer(line):
                mock_hits.append(
                    {
                        "file": rel_to_worktree(py_file),
                        "line": lineno,
                        "token": m.group(0),
                        "snippet": stripped[:160],
                    }
                )
            for m in REAL_EXEC_SIGNAL_RE.finditer(line):
                real_exec_signals.add(m.group(0).lower())

    return {
        "ok": len(mock_hits) == 0 and len(real_exec_signals) >= 1,
        "python_files_scanned": scanned,
        "real_execution_signals": sorted(real_exec_signals),
        "mock_framework_hits": mock_hits,
    }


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
    str_targets = [str(p) for p in test_files]

    for attempt in (1, 2):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [str(python_exe), "-m", "pytest", *str_targets, "-v", "--tb=short"],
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
    deterministic_pass = (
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
        "deterministic_pass": deterministic_pass,
        "parity_100_percent": parity_100,
        "runs": runs,
    }


def extract_convergence_metrics(
    slug: str, expected_adv_min: int, metrics_obj: Any
) -> dict[str, Any]:
    """Extract FP/FN counters across baseline/unpatched vs remediated/converged and fresh vectors."""
    fp_fields: dict[str, int | float] = {}
    fn_fields: dict[str, int | float] = {}
    tp_fields: dict[str, int | float] = {}
    tn_fields: dict[str, int | float] = {}
    latency_fields: dict[str, int | float] = {}
    count_fields: dict[str, int | float] = {}

    fp_key_re = re.compile(r"(?:^|_)(?:fp|false_positives?|false_positive_count)(?:$|_)", re.IGNORECASE)
    fn_key_re = re.compile(r"(?:^|_)(?:fn|false_negatives?|false_negative_count)(?:$|_)", re.IGNORECASE)
    tp_key_re = re.compile(r"(?:^|_)(?:tp|true_positives?|true_positive_count)(?:$|_)", re.IGNORECASE)
    tn_key_re = re.compile(r"(?:^|_)(?:tn|true_negatives?|true_negative_count)(?:$|_)", re.IGNORECASE)
    cnt_key_re = re.compile(
        r"(?:total|count|vectors?|cases?|scenarios?|workflows?|scripts?)", re.IGNORECASE
    )

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                sub = f"{path_str}.{k}" if path_str else k
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    k_norm = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k).lower()
                    if fp_key_re.search(k_norm) and "rate" not in k_norm:
                        fp_fields[sub] = v
                    elif fn_key_re.search(k_norm) and "rate" not in k_norm:
                        fn_fields[sub] = v
                    elif tp_key_re.search(k_norm) and "rate" not in k_norm:
                        tp_fields[sub] = v
                    elif tn_key_re.search(k_norm) and "rate" not in k_norm:
                        tn_fields[sub] = v
                    if LATENCY_KEY_RE.search(k) and v > 0:
                        latency_fields[sub] = v
                    elif cnt_key_re.search(k_norm) and not LATENCY_KEY_RE.search(k):
                        count_fields[sub] = v
                elif isinstance(v, (dict, list)):
                    _walk(v, sub)
        elif isinstance(node, list):
            # Do not walk individual 300+ vector arrays if summary dicts exist, unless small
            if len(node) <= 30:
                for idx, elem in enumerate(node):
                    _walk(elem, f"{path_str}[{idx}]")

    _walk(metrics_obj, "")

    baseline_tokens = (
        "unpatched",
        "baseline",
        "original",
        "legacy",
        "before",
        "raw",
        "s04_dual",
        "zizmor_only",
        "jactionlint_only",
        "pedantic",
        "adv_unpatched",
        "v2_committed",
        "gatekeeper_v2",
    )
    converged_tokens = (
        "converg",
        "remediat",
        "hardened",
        "patched",
        "v2",
        "v3",
        "candidate",
        "fixed",
        "after",
        "fresh",
        "novel",
        "new_param",
        "combined",
        "overall",
        "trinca_hardened",
        "hardened_trinca",
    )

    non_baseline_fp_violations: dict[str, int | float] = {}
    non_baseline_fn_violations: dict[str, int | float] = {}
    converged_zero_fp_paths: list[str] = []
    converged_zero_fn_paths: list[str] = []

    for path_k, val in fp_fields.items():
        low_k = path_k.lower()
        if any(bt in low_k for bt in baseline_tokens):
            continue
        if val == 0:
            converged_zero_fp_paths.append(path_k)
        elif any(ct in low_k for ct in converged_tokens):
            non_baseline_fp_violations[path_k] = val

    for path_k, val in fn_fields.items():
        low_k = path_k.lower()
        if any(bt in low_k for bt in baseline_tokens):
            continue
        if val == 0:
            converged_zero_fn_paths.append(path_k)
        elif any(ct in low_k for ct in converged_tokens):
            non_baseline_fn_violations[path_k] = val

    has_fresh_signal = any(
        any(tok in k.lower() for tok in ("fresh", "novel", "new", "unseen", "inedit"))
        for k in list(fp_fields.keys()) + list(fn_fields.keys()) + list(count_fields.keys())
    )
    max_vector_count = max([int(v) for v in count_fields.values() if isinstance(v, (int, float))], default=0)

    zero_fp_fn_ok = (
        len(converged_zero_fp_paths) >= 1
        and len(converged_zero_fn_paths) >= 1
        and len(non_baseline_fp_violations) == 0
        and len(non_baseline_fn_violations) == 0
        and has_fresh_signal
        and max_vector_count > expected_adv_min
    )

    return {
        "suite": slug,
        "zero_fp_fn_confirmed": zero_fp_fn_ok,
        "expected_adv_vector_min": expected_adv_min,
        "max_reported_vector_count": max_vector_count,
        "has_fresh_corpus_metrics": has_fresh_signal,
        "converged_zero_fp_paths": converged_zero_fp_paths,
        "converged_zero_fn_paths": converged_zero_fn_paths,
        "non_baseline_fp_violations": non_baseline_fp_violations,
        "non_baseline_fn_violations": non_baseline_fn_violations,
        "all_fp_fields": fp_fields,
        "all_fn_fields": fn_fields,
        "all_tp_fields": tp_fields,
        "all_tn_fields": tn_fields,
        "positive_latency_fields_sample": dict(list(latency_fields.items())[:25]),
        "positive_latency_fields_count": len(latency_fields),
        "count_fields": dict(list(count_fields.items())[:30]),
    }


def audit_report_and_metrics(
    slug: str,
    expected_report_name: str,
    expected_metrics_name: str,
    expected_adv_min: int,
    reports: list[Path],
    metrics: list[Path],
) -> tuple[dict[str, Any], dict[str, Any]]:
    problems: list[str] = []
    if not any(p.name == expected_report_name for p in reports):
        problems.append(f"missing_exact_report_filename:{expected_report_name}")
    if not any(p.name == expected_metrics_name for p in metrics):
        problems.append(f"missing_exact_metrics_filename:{expected_metrics_name}")

    report_path = next((p for p in reports if p.name == expected_report_name), reports[0])
    metrics_path = next((p for p in metrics if p.name == expected_metrics_name), metrics[0])

    report_text = report_path.read_text(encoding="utf-8")
    lower_report = report_text.lower()

    if len(report_text.strip()) < 400:
        problems.append("report_too_short")
    if not NUMERIC_MS_RE.search(report_text):
        problems.append("report_missing_latency_ms")
    if not VERSION_RE.search(report_text):
        problems.append("report_missing_exact_version")
    if not EPISTEMIC_MARKER_RE.search(report_text):
        problems.append("report_missing_epistemic_marking")
    if re.search(r"\bfato\s+confirmado\b", lower_report):
        problems.append("report_uses_forbidden_epistemic_confirmed_fact_claim")
    if not any(tok in lower_report for tok in ("positiv", "allow", "legítim", "legitim", "benign", "tn")):
        problems.append("report_missing_positive_or_benign_cases")
    if not any(tok in lower_report for tok in ("negativ", "block", "bloque", "malicios", "ataque", "evas", "tp")):
        problems.append("report_missing_negative_or_adversarial_cases")
    if not any(tok in lower_report for tok in ("inédit", "inedit", "fresh", "novos", "novel", "unseen")):
        problems.append("report_missing_fresh_novel_params_discussion")

    metrics_obj: Any = None
    try:
        metrics_obj = json.loads(metrics_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        problems.append(f"invalid_metrics_json:{exc}")

    conv_telemetry: dict[str, Any] = {}
    if not isinstance(metrics_obj, dict) or not metrics_obj:
        problems.append("metrics_json_not_nonempty_object")
    else:
        conv_telemetry = extract_convergence_metrics(slug, expected_adv_min, metrics_obj)
        if conv_telemetry["positive_latency_fields_count"] == 0:
            problems.append("metrics_json_missing_positive_latency_ms")
        if not conv_telemetry["zero_fp_fn_confirmed"]:
            problems.append("metrics_json_zero_fp_fn_or_fresh_corpus_not_confirmed")

    epistemic_markers = sorted({m.group(0).lower() for m in EPISTEMIC_MARKER_RE.finditer(report_text)})
    latency_samples = [m.group(0) for m in NUMERIC_MS_RE.finditer(report_text)][:12]
    version_samples = sorted({m.group(0) for m in VERSION_RE.finditer(report_text)})[:16]

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
            "epistemic_markers_found": epistemic_markers,
            "report_latency_samples": latency_samples,
            "report_version_samples": version_samples,
        },
        conv_telemetry,
    )


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    integrity_check = audit_protocol_and_suites_integrity()

    unignored_all = list_unignored_bench_files()
    unignored_squad_n = [p for p in unignored_all if belongs_to_squad_n(p)]

    hygiene_issues_squad_n = audit_git_hygiene(unignored_squad_n)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations_squad_n: list[dict[str, Any]] = []
    for file_path in unignored_squad_n:
        path_violations_squad_n.extend(scan_file_for_external_paths(file_path))

    suites_report: dict[str, Any] = {}
    convergence_telemetry: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for num, prefix, slug, exp_rep, exp_met, exp_adv_min in SQUAD_N_SUITES:
        suite_dir = locate_suite_dir(num, slug)
        test_files = discover_test_files(suite_dir)
        reports = find_suite_reports(num, exp_rep, suite_dir)
        metrics = find_suite_metrics(num, exp_met, suite_dir)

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
                "prefix": prefix,
                "ready": False,
                "artifacts": present,
                "real_execution_audit": audit_real_execution_no_fake_mocks(suite_dir)
                if suite_dir.is_dir()
                else None,
                "content_audit": None,
                "pytest": None,
            }
            continue

        real_exec_check = audit_real_execution_no_fake_mocks(suite_dir)
        content_check, conv_metrics = audit_report_and_metrics(
            slug, exp_rep, exp_met, exp_adv_min, reports, metrics
        )
        convergence_telemetry[slug] = conv_metrics
        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_files)

        suite_ok = (
            real_exec_check["ok"]
            and content_check["ok"]
            and (True if skip_pytest else bool(pytest_check and pytest_check["deterministic_pass"]))
        )
        if not suite_ok:
            all_suites_passed = False

        suites_report[slug] = {
            "prefix": prefix,
            "ready": True,
            "suite_ok": suite_ok,
            "artifacts": present,
            "real_execution_audit": real_exec_check,
            "content_audit": content_check,
            "pytest": pytest_check,
        }

    overall_ok = (
        integrity_check["ok"]
        and all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_n) == 0
        and len(hygiene_issues_global) == 0
        and len(path_violations_squad_n) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "python_executable": rel_to_worktree(python_exe),
        "integrity_protocol_and_suites": integrity_check,
        "squad_n_unignored_file_count": len(unignored_squad_n),
        "hygiene_issues_squad_n": hygiene_issues_squad_n,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_n": path_violations_squad_n,
        "suites": suites_report,
        "convergence_telemetry": convergence_telemetry,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Squad N convergence suites (Conv04, Conv05, Conv06)."
    )
    parser.add_argument(
        "--status-only",
        action="store_true",
        help="Report live readiness and hygiene without failing exit code on pending workers.",
    )
    parser.add_argument(
        "--skip-pytest",
        action="store_true",
        help="Skip double pytest execution during live readiness probes.",
    )
    args = parser.parse_args()

    summary = run_audit(skip_pytest=args.skip_pytest)
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.status_only:
        has_hard_violation = bool(
            not summary["integrity_protocol_and_suites"]["ok"]
            or summary["hygiene_issues_squad_n"]
            or summary["path_violations_squad_n"]
        )
        return 1 if has_hard_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
