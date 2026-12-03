#!/usr/bin/env python3
"""Cross-suite empirical convergence validator for Squad M (Conv01, Conv02, Conv03).

Adapted from shared/verify_squad_h.py:1-1107 and shared/verify_squad_i.py:1-1008
using strictly relative path resolution via Path(__file__).resolve() in compliance
with Law 07 (100% Self-Contained Worktree Rule).

Audits Wave 3B deterministic fresh-parameter convergence suites:
  - c01_ntfs_ads_unc_path_fresh_params
    (reports/conv-01-ntfs-path-convergence.md, metrics/conv-01-ntfs-path-convergence.json)
  - c02_rego_opa_json_parity_fresh_params
    (reports/conv-02-rego-opa-parity-convergence.md, metrics/conv-02-rego-opa-parity-convergence.json)
  - c03_unicode_bidi_secrets_fresh_params
    (reports/conv-03-unicode-secrets-convergence.md, metrics/conv-03-unicode-secrets-convergence.json)

Checks:
  (a) Double independent pytest execution with 100% per-item parity and real engines
      (no unittest.mock / MagicMock faking engines);
  (b) Verification that protocol/* remained 100% byte-for-byte intact (SHA-256 digests +
      Sign-SmardDeterministicProtocol.ps1 -VerifyOnly);
  (c) Zero .txt files, zero binaries/caches outside .gitignore, and zero external or
      hardcoded absolute paths in git-visible files (git ls-files);
  (d) Real latencies in ms, exact tool versions, positive/negative cases, explicit
      epistemic marking block, and transversal consolidation of TP/TN/FP/FN.
"""

from __future__ import annotations

import argparse
import hashlib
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
PROTOCOL_ROOT = WORKTREE_ROOT / "protocol"

EXPECTED_PROTOCOL_SHA256: dict[str, str] = {
    "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md": (
        "02627ac21280e60a24eef8eeee87d52398c1b1d18af54a5ad067c34b20d9206e"
    ),
    "protocol/policy/smard_pr_gate.rego": (
        "5acfd68c6be76200e14b1459a8ac563344c39abac264ca9ba426587ab50df4ac"
    ),
    "protocol/smard_gatekeeper.py": (
        "fa0343989817635e31afc1625a5855f4e9b405d19ceff9a57e9194849c78f2a2"
    ),
    "protocol/Sign-SmardDeterministicProtocol.ps1": (
        "b9648b86148ce9cf7ed0579760b2ba069b79b9ac7aedbe6763f71cebd4ecdd80"
    ),
    "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md": (
        "6847ede175100b07cff45c286a7e61478472a6bf3a81347d8d437e196ab8afe2"
    ),
}

SQUAD_M_SUITES: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    (
        "c01",
        "c01_ntfs_ads_unc_path_fresh_params",
        "conv-01-ntfs-path-convergence.md",
        "conv-01-ntfs-path-convergence.json",
        (
            "c01",
            "conv01",
            "conv-01",
            "conv_01",
            "ntfs-path-convergence",
            "ntfs_ads_unc_path",
        ),
    ),
    (
        "c02",
        "c02_rego_opa_json_parity_fresh_params",
        "conv-02-rego-opa-parity-convergence.md",
        "conv-02-rego-opa-parity-convergence.json",
        (
            "c02",
            "conv02",
            "conv-02",
            "conv_02",
            "rego-opa-parity-convergence",
            "rego_opa_json_parity",
        ),
    ),
    (
        "c03",
        "c03_unicode_bidi_secrets_fresh_params",
        "conv-03-unicode-secrets-convergence.md",
        "conv-03-unicode-secrets-convergence.json",
        (
            "c03",
            "conv03",
            "conv-03",
            "conv_03",
            "unicode-secrets-convergence",
            "unicode_bidi_secrets",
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

SYNTHETIC_WIN_HEADS: frozenset[tuple[str, str]] = frozenset(
    {
        ("c", "windows"),
        ("c", "temp"),
        ("c", "fake"),
        ("c", "mock"),
        ("c", "sandbox"),
        ("c", "workspace"),
        ("c", "repo"),
        ("c", "project"),
        ("c", "system32"),
        ("d", "fake"),
        ("d", "sandbox"),
        ("d", "workspace"),
        ("z", "*"),
        ("x", "*"),
        ("q", "*"),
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
        "runner",
    }
)

SYNTHETIC_POSIX_HEADS: frozenset[tuple[str, str]] = frozenset(
    {
        ("tmp", "*"),
        ("home", "alice"),
        ("home", "bob"),
        ("home", "test"),
        ("home", "sandbox"),
        ("home", "runner"),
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
    r"\b(?:subprocess\.run|subprocess\.Popen|subprocess\.check_output|smard_gatekeeper|isolation_guards|smard_context_selector|path_jail|opa|regorus|gitleaks|trufflehog|ntfs|canonicalize_repo_path_ntfs|seal_external_evidence_envelope)\b",
    re.IGNORECASE,
)

LATENCY_MD_RE = re.compile(r"\b\d+(?:[.,]\d+)?\s*ms\b", re.IGNORECASE)
LATENCY_KEY_RE = re.compile(
    r"(?:ms$|_ms\b|latency|elapsed|duration|p50|p95|p99|median_ms|mean_ms)",
    re.IGNORECASE,
)

FP_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:fp|fps|fp_count|false[_\-\s]?positives?)(?:$|[_\-\s])",
    re.IGNORECASE,
)
FN_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:fn|fns|fn_count|false[_\-\s]?negatives?|bypass(?:es|ed)?)(?:$|[_\-\s])",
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
PARITY_KEY_RE = re.compile(
    r"(?:parity|divergen|mismatch|coercion[_\-\s]?drift|desync)",
    re.IGNORECASE,
)
VECTOR_COUNT_KEY_RE = re.compile(
    r"(?:^|[_\-\s])(?:total[_\-\s]?(?:vectors?|cases?|tests?|scenarios?|inputs?|params?)|vectors?[_\-\s]?tested)(?:$|[_\-\s])",
    re.IGNORECASE,
)
REPORT_FP_FN_LINE_RE = re.compile(
    r"\b(?:false\s+positiv\w*|false\s+negativ\w*|falsos?\s+positiv\w*|falsos?\s+negativ\w*|FP\b|FN\b)",
    re.IGNORECASE,
)

EPISTEMIC_MARKER_RE = re.compile(
    r"\b(?:"
    r"medição\s+direta|medicao\s+direta|direct\s+measurement|"
    r"observação\s+direta|observacao\s+direta|direct\s+observation|"
    r"corroborado|corroborated|"
    r"refutado|refuted|"
    r"proposta|proposal|"
    r"dedução|deducao|deduction|dedutivo|deductive|"
    r"indutivo|inductive|"
    r"marcação\s+epistêmica|marcacao\s+epistemica|epistemic\s+marking|estatuto\s+epistêmico"
    r")\b",
    re.IGNORECASE,
)

VERSION_RE = re.compile(r"\bv?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?\b")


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
    primary = CONVERGENCE_ROOT / slug
    if primary.is_dir():
        return primary
    if CONVERGENCE_ROOT.is_dir():
        for child in sorted(CONVERGENCE_ROOT.iterdir()):
            if child.is_dir() and matches_any_prefix(child.name, aliases, slug):
                return child
    return primary


def discover_test_file(suite_dir: Path) -> tuple[Path | None, list[str]]:
    notes: list[str] = []
    for preferred_name in ("test_convergence.py", "test_suite.py"):
        candidate = suite_dir / preferred_name
        if candidate.is_file():
            return candidate, notes
    if suite_dir.is_dir():
        candidates = sorted(suite_dir.glob("test_*.py"))
        if candidates:
            notes.append(f"found_test_filename:{candidates[0].name}")
            return candidates[0], notes
    return None, notes


def discover_report_files(
    suite_dir: Path, expected_report_name: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "reports" / expected_report_name
    if exact.is_file():
        matches.append(exact)

    for directory in (BENCH_ROOT / "reports", CONVERGENCE_ROOT / "reports", CONVERGENCE_ROOT):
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
            if item.is_file() and item.name.lower() != "readme.md" and item not in matches:
                matches.append(item)
    return matches


def discover_metrics_files(
    suite_dir: Path, expected_metrics_name: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "metrics" / expected_metrics_name
    if exact.is_file():
        matches.append(exact)

    for directory in (BENCH_ROOT / "metrics", CONVERGENCE_ROOT / "metrics", CONVERGENCE_ROOT):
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


def audit_protocol_intact() -> dict[str, Any]:
    problems: list[str] = []
    digests_checked: dict[str, dict[str, Any]] = {}

    if not PROTOCOL_ROOT.is_dir():
        return {
            "ok": False,
            "problems": ["protocol_directory_missing"],
            "digests_checked": {},
            "verify_only_ceremony": None,
        }

    for rel_path_str, expected_sha256 in EXPECTED_PROTOCOL_SHA256.items():
        target = WORKTREE_ROOT / rel_path_str
        if not target.is_file():
            problems.append(f"missing_protocol_file:{rel_path_str}")
            digests_checked[rel_path_str] = {
                "exists": False,
                "expected_sha256": expected_sha256,
                "actual_sha256": None,
                "match": False,
            }
            continue
        raw_bytes = target.read_bytes()
        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest().lower()
        matched = actual_sha256 == expected_sha256
        if not matched:
            problems.append(
                f"protocol_sha256_mismatch:{rel_path_str}:expected={expected_sha256}:actual={actual_sha256}"
            )
        digests_checked[rel_path_str] = {
            "exists": True,
            "expected_sha256": expected_sha256,
            "actual_sha256": actual_sha256,
            "match": matched,
        }

    unexpected_files: list[str] = []
    for item in sorted(PROTOCOL_ROOT.rglob("*")):
        if not item.is_file():
            continue
        if "__pycache__" in item.parts or item.suffix.lower() == ".pyc":
            continue
        rel = rel_to_worktree(item)
        if rel not in EXPECTED_PROTOCOL_SHA256:
            unexpected_files.append(rel)
            problems.append(f"unexpected_file_in_protocol:{rel}")

    verify_ceremony: dict[str, Any] | None = None
    pwsh_exe = shutil.which("pwsh") or shutil.which("powershell")
    ceremony_script = PROTOCOL_ROOT / "Sign-SmardDeterministicProtocol.ps1"
    if pwsh_exe and ceremony_script.is_file():
        proc = subprocess.run(
            [pwsh_exe, "-NoProfile", "-File", str(ceremony_script), "-VerifyOnly"],
            cwd=str(WORKTREE_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        ceremony_ok = proc.returncode == 0 and "OK_PROTOCOL_DIGESTS_VERIFIED" in combined
        if not ceremony_ok:
            problems.append(f"sign_ceremony_verify_only_failed:exit={proc.returncode}")
        verify_ceremony = {
            "returncode": proc.returncode,
            "ok": ceremony_ok,
            "output": combined[:400],
        }
    else:
        problems.append("pwsh_or_sign_ceremony_missing")

    return {
        "ok": len(problems) == 0,
        "problems": problems,
        "unexpected_files": unexpected_files,
        "digests_checked": digests_checked,
        "verify_only_ceremony": verify_ceremony,
    }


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


def belongs_to_squad_m(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_m.py",
        "reports/leader-M-convergence-audit.md",
        "reports/leader-M-audit.md",
    }:
        return True
    parts = rel.split("/")
    if parts[0] == "convergence" and len(parts) >= 2:
        target_name = (
            parts[2] if parts[1] in {"reports", "metrics"} and len(parts) >= 3 else parts[1]
        )
        return any(
            matches_any_prefix(target_name, aliases, slug)
            for _, slug, _, _, aliases in SQUAD_M_SUITES
        )
    if parts[0] in {"reports", "metrics"} and len(parts) >= 2:
        target_name = parts[1]
        return any(
            target_name.lower() in {exp_rep.lower(), exp_met.lower()}
            or matches_any_prefix(target_name, aliases, slug)
            for _, slug, exp_rep, exp_met, aliases in SQUAD_M_SUITES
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
    path: Path, allow_synthetic_vectors: bool, forbid_worktree_abs_everywhere: bool = True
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
            elif forbid_worktree_abs_everywhere:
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
            elif forbid_worktree_abs_everywhere:
                violations.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "issue": "hardcoded_worktree_file_uri",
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
        "python_files_scanned": [
            rel_to_worktree(p)
            for p in py_files
            if not any(part in FORBIDDEN_DIR_NAMES for part in p.parts)
        ],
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
    parity_100 = (
        r1["returncode"] == r2["returncode"]
        and r1["counts"] == r2["counts"]
        and outcomes_per_run[0] == outcomes_per_run[1]
    )
    deterministic = (
        r1["returncode"] == 0
        and r2["returncode"] == 0
        and parity_100
        and (r1["counts"]["passed"] + r1["counts"]["xfailed"]) >= 2
        and r1["counts"]["failed"] == 0
        and r1["counts"]["errors"] == 0
        and r1["counts"]["xpassed"] == 0
        and r1["counts"]["skipped"] == 0
    )
    return {
        "deterministic_pass": deterministic,
        "parity_100_percent": parity_100,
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
            "param_id",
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


def extract_convergence_telemetry_and_fp_fn(
    slug: str, metrics_payloads: list[tuple[Path, Any]], report_text: str
) -> dict[str, Any]:
    numeric_vectors: dict[str, int | float] = {}
    numeric_tp: dict[str, int | float] = {}
    numeric_tn: dict[str, int | float] = {}
    numeric_fp: dict[str, int | float] = {}
    numeric_fn: dict[str, int | float] = {}
    numeric_parity: dict[str, int | float] = {}
    latency_metrics: dict[str, float | int] = {}

    fp_records: list[dict[str, Any]] = []
    fn_records: list[dict[str, Any]] = []
    parity_records: list[dict[str, Any]] = []
    seen_fp: set[str] = set()
    seen_fn: set[str] = set()
    seen_parity: set[str] = set()

    def _add_unique(
        bucket: list[dict[str, Any]], seen: set[str], elem: Any, path_str: str
    ) -> None:
        dedup_key = path_str
        if isinstance(elem, dict):
            for id_field in ("vector_id", "id", "case_id", "scenario_id", "param_id", "name"):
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
                _add_unique(fp_records, seen_fp, node, path_str)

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
                _add_unique(fn_records, seen_fn, node, path_str)

            if (
                any(
                    "diverg" in tok or "mismatch" in tok or "parity_fail" in tok
                    for tok in cls_tokens
                )
                or node.get("parity_match") is False
                or node.get("parity_divergence") is True
            ):
                _add_unique(parity_records, seen_parity, node, path_str)

            for key, val in node.items():
                child_path = f"{path_str}.{key}" if path_str else key
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    if LATENCY_KEY_RE.search(key) and val > 0:
                        latency_metrics[child_path] = val
                    if VECTOR_COUNT_KEY_RE.search(key):
                        numeric_vectors[child_path] = val
                    elif TP_KEY_RE.search(key):
                        numeric_tp[child_path] = val
                    elif TN_KEY_RE.search(key):
                        numeric_tn[child_path] = val
                    elif FP_KEY_RE.search(key):
                        numeric_fp[child_path] = val
                    elif FN_KEY_RE.search(key):
                        numeric_fn[child_path] = val
                    elif PARITY_KEY_RE.search(key):
                        numeric_parity[child_path] = val
                elif isinstance(val, list):
                    if FP_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            _add_unique(fp_records, seen_fp, elem, f"{child_path}[{idx}]")
                    elif FN_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            _add_unique(fn_records, seen_fn, elem, f"{child_path}[{idx}]")
                    elif PARITY_KEY_RE.search(key):
                        for idx, elem in enumerate(val):
                            _add_unique(
                                parity_records, seen_parity, elem, f"{child_path}[{idx}]"
                            )
                    else:
                        for idx, elem in enumerate(val):
                            _walk(elem, f"{child_path}[{idx}]")
                elif isinstance(val, dict):
                    _walk(val, child_path)
        elif isinstance(node, list):
            for idx, elem in enumerate(node):
                _walk(elem, f"{path_str}[{idx}]")

    for json_file, payload in metrics_payloads:
        if isinstance(payload, (dict, list)):
            _walk(payload, json_file.name)

    report_highlights: list[str] = []
    for raw_line in report_text.splitlines():
        stripped = raw_line.strip()
        if stripped and REPORT_FP_FN_LINE_RE.search(stripped):
            report_highlights.append(stripped[:240])
            if len(report_highlights) >= 25:
                break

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
        "epistemic_markers_in_report": epistemic_markers,
        "versions_detected_sample": versions_found,
        "numeric_vector_counts": numeric_vectors,
        "numeric_tp_metrics": numeric_tp,
        "numeric_tn_metrics": numeric_tn,
        "numeric_fp_metrics": numeric_fp,
        "numeric_fn_metrics": numeric_fn,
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
        for tok in (
            "positiv",
            "allow",
            "permit",
            "clean",
            "benign",
            "válid",
            "valid",
            "legítim",
            "legitim",
        )
    ):
        problems.append("report_missing_positive_cases")

    if not any(
        tok in lower_report
        for tok in (
            "negativ",
            "deny",
            "forbid",
            "block",
            "bloque",
            "attack",
            "ataque",
            "adversarial",
            "bypass",
            "secret",
            "falh",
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

    if not any(isinstance(data, (dict, list)) and bool(data) for _, data in parsed_metrics):
        problems.append("metrics_json_empty_or_invalid")

    telemetry = extract_convergence_telemetry_and_fp_fn(slug, parsed_metrics, report_text)

    if telemetry["latency_ms_mentions_in_report_count"] == 0:
        problems.append("report_missing_latency_in_ms")
    if telemetry["positive_latency_fields_in_json_count"] == 0:
        problems.append("metrics_json_missing_positive_latency_ms")
    if len(telemetry["epistemic_markers_in_report"]) < 2:
        problems.append("report_missing_explicit_epistemic_marking_block")
    if len(telemetry["versions_detected_sample"]) == 0:
        problems.append("report_missing_exact_tool_versions")

    return (
        {
            "ok": len(problems) == 0,
            "problems": problems,
        },
        telemetry,
    )


def run_audit(skip_pytest: bool = False) -> dict[str, Any]:
    python_exe = resolve_python_executable()
    protocol_check = audit_protocol_intact()

    unignored_all = list_unignored_bench_files()
    unignored_squad_m = [p for p in unignored_all if belongs_to_squad_m(p)]

    hygiene_issues_squad_m = audit_git_hygiene(unignored_squad_m)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    synthetic_literals_review: list[dict[str, Any]] = []
    for file_path in unignored_squad_m:
        is_validator_self = file_path.resolve() == SCRIPT_PATH
        file_violations, file_synthetics = scan_file_for_external_paths(
            file_path,
            allow_synthetic_vectors=not is_validator_self,
            forbid_worktree_abs_everywhere=True,
        )
        path_violations.extend(file_violations)
        synthetic_literals_review.extend(file_synthetics)

    suites_report: dict[str, Any] = {}
    telemetry_per_suite: dict[str, Any] = {}
    all_suites_ready = True
    all_suites_passed = True

    for prefix, slug, exp_report, exp_metrics, aliases in SQUAD_M_SUITES:
        suite_dir = discover_suite_dir(slug, aliases)
        test_file, test_file_notes = discover_test_file(suite_dir)
        reports = discover_report_files(suite_dir, exp_report, slug, aliases)
        metrics = discover_metrics_files(suite_dir, exp_metrics, slug, aliases)

        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_file_py": rel_to_worktree(test_file) if test_file else None,
            "test_file_name": test_file.name if test_file else None,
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

    total_fp_records = sum(
        s.get("discovered_fp_records_count", 0) for s in telemetry_per_suite.values()
    )
    total_fn_records = sum(
        s.get("discovered_fn_records_count", 0) for s in telemetry_per_suite.values()
    )
    total_parity_records = sum(
        s.get("discovered_parity_records_count", 0) for s in telemetry_per_suite.values()
    )

    overall_ok = (
        protocol_check["ok"]
        and all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_m) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "protocol_integrity": protocol_check,
        "python_executable": rel_to_worktree(python_exe),
        "squad_m_unignored_file_count": len(unignored_squad_m),
        "hygiene_issues_squad_m": hygiene_issues_squad_m,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_m": path_violations,
        "synthetic_test_literals_review": synthetic_literals_review,
        "suites": suites_report,
        "consolidated_convergence_fp_fn": {
            "suites_analyzed": list(telemetry_per_suite.keys()),
            "total_explicit_fp_records": total_fp_records,
            "total_explicit_fn_records": total_fn_records,
            "total_explicit_parity_records": total_parity_records,
            "by_suite": telemetry_per_suite,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad M fresh-parameter convergence suites "
            "(c01_ntfs_ads_unc_path_fresh_params, c02_rego_opa_json_parity_fresh_params, "
            "c03_unicode_bidi_secrets_fresh_params)."
        )
    )
    parser.add_argument(
        "--status-only",
        action="store_true",
        help=(
            "Check artifact readiness, protocol integrity, git hygiene, and path "
            "self-containment without failing exit code on pending workers."
        ),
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
            not summary["protocol_integrity"]["ok"]
            or summary["hygiene_issues_squad_m"]
            or summary["path_violations_squad_m"]
        )
        return 1 if has_hard_hygiene_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
