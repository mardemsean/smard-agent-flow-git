#!/usr/bin/env python3
"""Cross-suite empirical replacement validator for Squad I (Rep01, Rep02, Rep03).

Adapted from shared/verify_squad_h.py:1-1107 using strictly relative path resolution
via Path(__file__).resolve() in compliance with Law 07 (100% Self-Contained Worktree Rule).

Audits Wave 3A replacement shootouts:
  - r01_policy_cedar_vs_opa (reports/rep-01-policy-cedar-vs-opa.md, metrics/rep-01-policy-cedar-vs-opa.json)
  - r02_cve_trivy_grype_vs_osv (reports/rep-02-cve-trivy-grype-vs-osv.md, metrics/rep-02-cve-trivy-grype-vs-osv.json)
  - r03_secrets_trufflehog_gitleaks_ripsecrets (reports/rep-03-secrets-shootout.md, metrics/rep-03-secrets-shootout.json)

Checks:
  (a) Real binary/engine execution without fake mocks (no unittest.mock / MagicMock faking engines);
  (b) Deterministic double independent pytest execution with 100% parity;
  (c) Zero .txt files, zero binaries/caches outside .gitignore, and zero external or hardcoded
      absolute paths in git-visible files (git ls-files --cached --others --exclude-standard);
  (d) Presence of real latencies in ms, exact SPDX license identifiers, positive/negative cases,
      version strings, and an explicit epistemic marking block.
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

SQUAD_I_SUITES: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    (
        "r01",
        "r01_policy_cedar_vs_opa",
        "rep-01-policy-cedar-vs-opa.md",
        "rep-01-policy-cedar-vs-opa.json",
        ("r01", "rep01", "rep-01", "rep_01", "cedar-vs-opa", "cedar_vs_opa"),
    ),
    (
        "r02",
        "r02_cve_trivy_grype_vs_osv",
        "rep-02-cve-trivy-grype-vs-osv.md",
        "rep-02-cve-trivy-grype-vs-osv.json",
        ("r02", "rep02", "rep-02", "rep_02", "trivy-grype-vs-osv", "trivy_grype_vs_osv"),
    ),
    (
        "r03",
        "r03_secrets_trufflehog_gitleaks_ripsecrets",
        "rep-03-secrets-shootout.md",
        "rep-03-secrets-shootout.json",
        (
            "r03",
            "rep03",
            "rep-03",
            "rep_03",
            "secrets-shootout",
            "secrets_shootout",
            "trufflehog_gitleaks_ripsecrets",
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

WIN_ABS_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)")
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
    r"\b(?:subprocess\.run|subprocess\.Popen|subprocess\.check_output|cedarpy|regorus|opa|trivy|grype|osv[-_]scanner|trufflehog|gitleaks|ripsecrets)\b",
    re.IGNORECASE,
)

LATENCY_MD_RE = re.compile(r"\b\d+(?:[.,]\d+)?\s*ms\b", re.IGNORECASE)
LATENCY_KEY_RE = re.compile(
    r"(?:ms$|_ms\b|latency|elapsed|duration|p50|p95|p99|median_ms|mean_ms)",
    re.IGNORECASE,
)

SPDX_LICENSE_RE = re.compile(
    r"\b(?:"
    r"Apache-2\.0|"
    r"MIT|"
    r"MPL-2\.0|"
    r"BSD-2-Clause|"
    r"BSD-3-Clause|"
    r"ISC|"
    r"AGPL-3\.0(?:-only|-or-later)?|"
    r"GPL-3\.0(?:-only|-or-later)?|"
    r"GPL-2\.0(?:-only|-or-later)?|"
    r"LGPL-3\.0(?:-only|-or-later)?|"
    r"LGPL-2\.1(?:-only|-or-later)?|"
    r"Unlicense|"
    r"CC0-1\.0|"
    r"0BSD|"
    r"Zlib|"
    r"BSL-1\.1|"
    r"Elastic-2\.0"
    r")\b"
)

EPISTEMIC_MARKER_RE = re.compile(
    r"\b(?:"
    r"medição\s+direta|medicao\s+direta|direct\s+measurement|"
    r"observação\s+direta|observacao\s+direta|direct\s+observation|"
    r"corroborado|corroborated|"
    r"proposta|proposal|"
    r"dedução|deducao|deduction|dedutivo|deductive|"
    r"indutivo|inductive|"
    r"marcação\s+epistêmica|marcacao\s+epistemica|epistemic\s+marking|estatuto\s+epistêmico"
    r")\b",
    re.IGNORECASE,
)

VERSION_RE = re.compile(r"\bv?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\b")

CONFUSION_TOKEN_RE = re.compile(r"\b(TP|TN|FP|FN)\b")

PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
PROTOCOL_SIGNER = PROTOCOL_DIR / "Sign-SmardDeterministicProtocol.ps1"


def verify_protocol_intact() -> dict[str, Any]:
    """Run the protocol signer in -VerifyOnly mode; exit 0 means protocol/* is untouched."""
    if not PROTOCOL_SIGNER.is_file():
        return {"ok": False, "returncode": None, "issue": "protocol_signer_missing"}
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(PROTOCOL_SIGNER), "-VerifyOnly"],
        cwd=str(WORKTREE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    git_diff = subprocess.run(
        ["git", "-C", str(WORKTREE_ROOT), "status", "--porcelain", "--", "protocol", ".gitattributes"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    dirty = [ln for ln in git_diff.stdout.splitlines() if ln.strip() and "__pycache__" not in ln]
    return {
        "ok": proc.returncode == 0 and not dirty,
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "git_dirty_protected_paths": dirty,
        "tail": "\n".join(f"{proc.stdout}\n{proc.stderr}".strip().splitlines()[-6:]),
    }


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


def discover_test_file(suite_dir: Path) -> tuple[Path | None, list[str]]:
    notes: list[str] = []
    expected = suite_dir / "test_replacement.py"
    if expected.is_file():
        return expected, notes
    for fallback_name in ("test_suite.py", "test_shootout.py"):
        alt = suite_dir / fallback_name
        if alt.is_file():
            notes.append(f"found_{fallback_name}_instead_of_test_replacement_py")
            return alt, notes
    if suite_dir.is_dir():
        candidates = sorted(suite_dir.glob("test_*.py"))
        if candidates:
            notes.append(f"found_nonstandard_test_filename:{candidates[0].name}")
            return candidates[0], notes
    return None, notes


def discover_report_files(
    suite_dir: Path, expected_report_name: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "reports" / expected_report_name
    if exact.is_file():
        matches.append(exact)

    for directory in (BENCH_ROOT / "reports", REPLACEMENTS_ROOT / "reports", REPLACEMENTS_ROOT):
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

    if suite_dir.is_dir() and not matches:
        for item in sorted(suite_dir.glob("*.md")):
            if item.is_file() and item not in matches:
                matches.append(item)
    return matches


def discover_metrics_files(
    suite_dir: Path, expected_metrics_name: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "metrics" / expected_metrics_name
    if exact.is_file():
        matches.append(exact)

    for directory in (BENCH_ROOT / "metrics", REPLACEMENTS_ROOT / "metrics", REPLACEMENTS_ROOT):
        if not directory.is_dir():
            continue
        for item in sorted(directory.glob("*.json")):
            if (
                item.is_file()
                and matches_any_prefix(item.name, aliases, slug)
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


def belongs_to_squad_i(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_i.py",
        "reports/leader-I-replacements-audit.md",
        "reports/leader-I-audit.md",
    }:
        return True
    parts = rel.split("/")
    if parts[0] == "replacements" and len(parts) >= 2:
        target_name = parts[2] if parts[1] in {"reports", "metrics"} and len(parts) >= 3 else parts[1]
        return any(
            matches_any_prefix(target_name, aliases, slug)
            for _, slug, _, _, aliases in SQUAD_I_SUITES
        )
    if parts[0] in {"reports", "metrics"} and len(parts) >= 2:
        target_name = parts[1]
        return any(
            target_name.lower() in {exp_rep.lower(), exp_met.lower()}
            or matches_any_prefix(target_name, aliases, slug)
            for _, slug, exp_rep, exp_met, aliases in SQUAD_I_SUITES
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
                            "kind": "synthetic_windows_test_literal",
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
                            "kind": "synthetic_file_uri_test_literal",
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
                        "kind": "synthetic_posix_test_literal",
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


def audit_real_execution_no_fake_mocks(suite_dir: Path) -> dict[str, Any]:
    py_files = sorted(suite_dir.rglob("*.py")) if suite_dir.is_dir() else []
    mock_hits: list[dict[str, Any]] = []
    real_exec_signals: set[str] = set()

    for py_file in py_files:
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

    ok = len(mock_hits) == 0 and len(real_exec_signals) >= 1
    return {
        "ok": ok,
        "python_files_scanned": [rel_to_worktree(p) for p in py_files if not any(part in FORBIDDEN_DIR_NAMES for part in p.parts)],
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
        and r1["counts"]["skipped"] == 0
    )
    return {
        "deterministic_pass": deterministic,
        "parity_100_percent": (
            r1["returncode"] == r2["returncode"]
            and r1["counts"] == r2["counts"]
            and outcomes_per_run[0] == outcomes_per_run[1]
        ),
        "runs": runs,
    }


def extract_shootout_telemetry(
    slug: str, metrics_payloads: list[tuple[Path, Any]], report_text: str
) -> dict[str, Any]:
    latency_metrics: dict[str, float | int] = {}
    spdx_in_json: set[str] = set()
    winner_fields: dict[str, Any] = {}

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                child_path = f"{path_str}.{key}" if path_str else key
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    if LATENCY_KEY_RE.search(key) and val > 0:
                        latency_metrics[child_path] = val
                elif isinstance(val, str):
                    for spdx_match in SPDX_LICENSE_RE.finditer(val):
                        spdx_in_json.add(spdx_match.group(0))
                    if re.search(
                        r"(?:winner|recommended|recommendation|verdict|selected_engine|champion)",
                        key,
                        re.IGNORECASE,
                    ):
                        winner_fields[child_path] = val[:240]
                elif isinstance(val, (dict, list)):
                    if re.search(
                        r"(?:winner|recommended|recommendation|verdict)",
                        key,
                        re.IGNORECASE,
                    ) and isinstance(val, dict):
                        winner_fields[child_path] = {
                            k: v
                            for k, v in list(val.items())[:8]
                            if isinstance(v, (str, int, float, bool))
                        }
                    _walk(val, child_path)
        elif isinstance(node, list):
            for idx, elem in enumerate(node):
                _walk(elem, f"{path_str}[{idx}]")

    for json_file, payload in metrics_payloads:
        _walk(payload, json_file.name)

    spdx_in_report = sorted({m.group(0) for m in SPDX_LICENSE_RE.finditer(report_text)})
    latencies_in_report = [m.group(0) for m in LATENCY_MD_RE.finditer(report_text)]
    epistemic_markers = sorted(
        {m.group(0).lower() for m in EPISTEMIC_MARKER_RE.finditer(report_text)}
    )
    versions_found = sorted({m.group(0) for m in VERSION_RE.finditer(report_text)})[:20]

    return {
        "suite": slug,
        "latency_ms_mentions_in_report_count": len(latencies_in_report),
        "latency_ms_samples_in_report": latencies_in_report[:12],
        "positive_latency_fields_in_json_count": len(latency_metrics),
        "positive_latency_fields_in_json_sample": dict(list(latency_metrics.items())[:20]),
        "spdx_licenses_in_report": spdx_in_report,
        "spdx_licenses_in_json": sorted(spdx_in_json),
        "epistemic_markers_in_report": epistemic_markers,
        "versions_detected_sample": versions_found,
        "winner_fields_in_json": winner_fields,
    }


def audit_report_and_metrics(
    slug: str,
    expected_report_name: str,
    expected_metrics_name: str,
    report_paths: list[Path],
    metrics_paths: list[Path],
) -> tuple[dict[str, Any], dict[str, Any]]:
    problems: list[str] = []
    if not any(rp.name == expected_report_name for rp in report_paths):
        problems.append(f"missing_exact_report_filename:{expected_report_name}")
    if not any(mp.name == expected_metrics_name for mp in metrics_paths):
        problems.append(f"missing_exact_metrics_filename:{expected_metrics_name}")

    combined_reports = [rp.read_text(encoding="utf-8") for rp in report_paths]
    report_text = "\n\n".join(combined_reports)
    lower_report = report_text.lower()

    if len(report_text.strip()) < 400:
        problems.append("report_too_short")

    if not any(
        tok in lower_report
        for tok in ("positiv", "allow", "permit", "clean", "benign", "válid", "valid", "legítim", "legitim")
    ):
        problems.append("report_missing_positive_cases")

    if not any(
        tok in lower_report
        for tok in ("negativ", "deny", "forbid", "block", "bloque", "cve", "vuln", "secret", "leak", "falh")
    ):
        problems.append("report_missing_negative_cases")

    parsed_metrics: list[tuple[Path, Any]] = []
    for mp in metrics_paths:
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            parsed_metrics.append((mp, data))
        except json.JSONDecodeError as exc:
            problems.append(f"invalid_metrics_json:{mp.name}:{exc}")

    if not any(isinstance(data, (dict, list)) and bool(data) for _, data in parsed_metrics):
        problems.append("metrics_json_empty_or_invalid")

    telemetry = extract_shootout_telemetry(slug, parsed_metrics, report_text)

    if telemetry["latency_ms_mentions_in_report_count"] == 0:
        problems.append("report_missing_latency_in_ms")
    if telemetry["positive_latency_fields_in_json_count"] == 0:
        problems.append("metrics_json_missing_positive_latency_ms")
    if len(telemetry["spdx_licenses_in_report"]) == 0:
        problems.append("report_missing_exact_spdx_license_identifiers")
    if len(telemetry["epistemic_markers_in_report"]) < 2:
        problems.append("report_missing_explicit_epistemic_marking_block")
    if len(telemetry["versions_detected_sample"]) == 0:
        problems.append("report_missing_exact_tool_versions")
    confusion_tokens = {m.group(1) for m in CONFUSION_TOKEN_RE.finditer(report_text)}
    telemetry["confusion_matrix_tokens_in_report"] = sorted(confusion_tokens)
    if confusion_tokens != {"TP", "TN", "FP", "FN"}:
        problems.append("report_missing_tp_tn_fp_fn_matrix")

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
        },
        telemetry,
    )


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    unignored_all = list_unignored_bench_files()
    unignored_squad_i = [p for p in unignored_all if belongs_to_squad_i(p)]

    hygiene_issues_squad_i = audit_git_hygiene(unignored_squad_i)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    synthetic_literals_review: list[dict[str, Any]] = []
    for file_path in unignored_squad_i:
        is_validator_self = file_path.resolve() == SCRIPT_PATH
        file_violations, file_synthetics = scan_file_for_external_paths(
            file_path, allow_synthetic_vectors=not is_validator_self
        )
        path_violations.extend(file_violations)
        synthetic_literals_review.extend(file_synthetics)

    suites_report: dict[str, Any] = {}
    telemetry_per_suite: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for prefix, slug, exp_report, exp_metrics, aliases in SQUAD_I_SUITES:
        suite_dir = discover_suite_dir(slug, aliases)
        test_file, test_file_notes = discover_test_file(suite_dir)
        reports = discover_report_files(suite_dir, exp_report, slug, aliases)
        metrics = discover_metrics_files(suite_dir, exp_metrics, slug, aliases)

        exact_test_replacement = (
            test_file is not None and test_file.name == "test_replacement.py"
        )
        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_replacement_py": rel_to_worktree(test_file) if test_file else None,
            "exact_test_replacement_name": exact_test_replacement,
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
                "real_execution_audit": audit_real_execution_no_fake_mocks(suite_dir)
                if suite_dir.is_dir()
                else None,
                "content_audit": None,
                "pytest": None,
            }
            continue

        real_exec_check = audit_real_execution_no_fake_mocks(suite_dir)
        content_check, telemetry = audit_report_and_metrics(
            slug, exp_report, exp_metrics, reports, metrics
        )
        if not exact_test_replacement:
            content_check["ok"] = False
            content_check["problems"].append("missing_exact_test_replacement_py_filename")
        if not real_exec_check["ok"]:
            content_check["ok"] = False
            content_check["problems"].append("failed_real_execution_or_fake_mock_detected")

        telemetry_per_suite[slug] = telemetry
        pytest_check = None if skip_pytest else run_pytest_twice(python_exe, test_file)

        suite_ok = (
            real_exec_check["ok"]
            and content_check["ok"]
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
            "real_execution_audit": real_exec_check,
            "content_audit": content_check,
            "pytest": pytest_check,
        }

    protocol_check = verify_protocol_intact()

    overall_ok = (
        all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_i) == 0
        and len(path_violations) == 0
        and protocol_check["ok"]
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "protocol_intact": protocol_check,
        "python_executable": rel_to_worktree(python_exe),
        "squad_i_unignored_file_count": len(unignored_squad_i),
        "hygiene_issues_squad_i": hygiene_issues_squad_i,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_i": path_violations,
        "synthetic_test_literals_review": synthetic_literals_review,
        "suites": suites_report,
        "shootout_telemetry": telemetry_per_suite,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad I replacement shootouts "
            "(r01_policy_cedar_vs_opa, r02_cve_trivy_grype_vs_osv, "
            "r03_secrets_trufflehog_gitleaks_ripsecrets)."
        )
    )
    parser.add_argument(
        "--status-only",
        action="store_true",
        help="Check artifact readiness, git hygiene, and path self-containment without failing on pending workers.",
    )
    parser.add_argument(
        "--skip-pytest",
        action="store_true",
        help="Skip double pytest execution during initial readiness check.",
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
            summary["hygiene_issues_squad_i"] or summary["path_violations_squad_i"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
