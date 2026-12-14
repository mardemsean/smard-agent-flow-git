#!/usr/bin/env python3
"""Cross-suite empirical convergence validator for Squad O (Conv07, Conv08, Conv09).

Adapted from shared/verify_squad_g.py:1-1062 and shared/verify_squad_i.py:1-1008
using strictly relative path resolution via Path(__file__).resolve() in compliance
with Law 07 (100% Self-Contained Worktree Rule).

Audits Wave 3B fresh-parameter convergence suites:
  - c07_git_allparent_attestation_fresh_params
    (reports/conv-07-git-attestation-convergence.md, metrics/conv-07-git-attestation-convergence.json)
  - c08_mergetree_semantic_queue_fresh_params
    (reports/conv-08-mergetree-queue-convergence.md, metrics/conv-08-mergetree-queue-convergence.json)
  - c09_crosslang_ffi_contracts_fresh_params
    (reports/conv-09-crosslang-contracts-convergence.md, metrics/conv-09-crosslang-contracts-convergence.json)

Checks:
  (a) Cryptographic SHA-256 integrity of read-only targets protocol/* and suites/*;
  (b) Real binary/compiler execution without fake mocks (no unittest.mock / MagicMock);
  (c) Independent double pytest execution with 100% parity (exit 0, identical counts & per-test outcomes);
  (d) Proven converged confusion matrix with FP = 0 and FN = 0 on fresh/unseen parameters;
  (e) Zero .txt files, zero binaries/caches outside .gitignore, and zero external or hardcoded
      absolute paths in git-visible files (git ls-files --cached --others --exclude-standard);
  (f) Report & metrics quality: latencies in ms, exact tool versions, positive vs negative cases,
      and an explicit epistemic marking block.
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
PROTOCOL_ROOT = WORKTREE_ROOT / "protocol"
SUITES_ROOT = BENCH_ROOT / "suites"

# Baseline SHA-256 digests of protocol/* (non-cache files) recorded before Wave 3B completion.
EXPECTED_PROTOCOL_SHA256: dict[str, str] = {
    "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md": (
        "6847ede175100b07cff45c286a7e61478472a6bf3a81347d8d437e196ab8afe2"
    ),
    "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md": (
        "02627ac21280e60a24eef8eeee87d52398c1b1d18af54a5ad067c34b20d9206e"
    ),
    "protocol/Sign-SmardDeterministicProtocol.ps1": (
        "b9648b86148ce9cf7ed0579760b2ba069b79b9ac7aedbe6763f71cebd4ecdd80"
    ),
    "protocol/policy/smard_pr_gate.rego": (
        "5acfd68c6be76200e14b1459a8ac563344c39abac264ca9ba426587ab50df4ac"
    ),
    "protocol/smard_gatekeeper.py": (
        "fa0343989817635e31afc1625a5855f4e9b405d19ceff9a57e9194849c78f2a2"
    ),
}

# Combined SHA-256 over sorted "<sha256>  <posix_relpath>" of all 113 non-cache files in suites/*.
EXPECTED_SUITES_FILE_COUNT = 113
EXPECTED_SUITES_COMBINED_SHA256 = (
    "724021bb453c8e1307e86e4f1ca9e1bf4c23e665fef23731f99f3a4d698e9afe"
)

EXPECTED_S07_S09_KEY_SHA256: dict[str, str] = {
    "benchmarks/lulaby-adr-tests/suites/s07_pr_policy_opa_conftest_diffcover_osv/gate_helpers.py": (
        "07fb1610b0a8102c462e4599ae51e632058b7119f9b257e213efb9868b31997c"
    ),
    "benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py": (
        "ba4416c20a3640c5a63e4ab82ff24c5b30ba3355e5c82c4dbba572e6a2cab60d"
    ),
    "benchmarks/lulaby-adr-tests/suites/s09_cross_lang_contracts_ffi_config/verify_config_contract.py": (
        "cb7a8bf969620418f94f799fc19c7dd0c29130abdeb38b5ac0aee93f22cc7093"
    ),
    "benchmarks/lulaby-adr-tests/suites/s09_cross_lang_contracts_ffi_config/verify_ffi_contract.py": (
        "d2bee0c12938ffc37df563f5bc9b5e662b0f7b8236174ec725a8eb49bf659c23"
    ),
    "benchmarks/lulaby-adr-tests/suites/s09_cross_lang_contracts_ffi_config/verify_openapi_contract.py": (
        "87011e028e817907d44b2af0f562d4c2636d01d56d7ede6cf6e7567228368804"
    ),
}

SQUAD_O_SUITES: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    (
        "c07",
        "c07_git_allparent_attestation_fresh_params",
        "conv-07-git-attestation-convergence.md",
        "conv-07-git-attestation-convergence.json",
        (
            "c07",
            "conv07",
            "conv-07",
            "conv_07",
            "git-attestation-convergence",
            "git_allparent_attestation",
        ),
    ),
    (
        "c08",
        "c08_mergetree_semantic_queue_fresh_params",
        "conv-08-mergetree-queue-convergence.md",
        "conv-08-mergetree-queue-convergence.json",
        (
            "c08",
            "conv08",
            "conv-08",
            "conv_08",
            "mergetree-queue-convergence",
            "mergetree_semantic_queue",
        ),
    ),
    (
        "c09",
        "c09_crosslang_ffi_contracts_fresh_params",
        "conv-09-crosslang-contracts-convergence.md",
        "conv-09-crosslang-contracts-convergence.json",
        (
            "c09",
            "conv09",
            "conv-09",
            "conv_09",
            "crosslang-contracts-convergence",
            "crosslang_ffi_contracts",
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
        ("c:", "mock"),
        ("c:", "sandbox"),
        ("c:", "nonexistent"),
        ("d:", "fake"),
        ("z:", "nonexistent"),
        ("x:", "nonexistent"),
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
        ("tmp", "fake"),
        ("tmp", "test"),
        ("tmp", "sandbox"),
        ("home", "alice"),
        ("home", "bob"),
        ("home", "test"),
        ("home", "sandbox"),
        ("users", "alice"),
        ("users", "test"),
        ("var", "tmp"),
    }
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
    r"\b(?:subprocess\.run|subprocess\.Popen|subprocess\.check_output|gittuf|witness|opa|oasdiff|osv[-_]scanner|rustc|tsc|pyright|git)\b",
    re.IGNORECASE,
)

LATENCY_MD_RE = re.compile(r"\b\d+(?:[.,]\d+)?\s*ms\b", re.IGNORECASE)
LATENCY_KEY_RE = re.compile(
    r"(?:ms$|_ms\b|latency|elapsed|duration|p50|p95|p99|median_ms|mean_ms)",
    re.IGNORECASE,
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
        return path.as_posix()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_protocol_and_suites_integrity() -> dict[str, Any]:
    """Verify protocol/* and benchmarks/lulaby-adr-tests/suites/* remain 100% intact."""
    protocol_mismatches: list[dict[str, str]] = []
    actual_protocol_files: dict[str, str] = {}
    if PROTOCOL_ROOT.is_dir():
        for item in sorted(PROTOCOL_ROOT.rglob("*")):
            if not item.is_file():
                continue
            if any(part in {"__pycache__", ".pytest_cache"} for part in item.parts):
                continue
            rel = rel_to_worktree(item)
            actual_protocol_files[rel] = sha256_file(item)
    else:
        protocol_mismatches.append({"path": "protocol", "issue": "protocol_directory_missing"})

    for exp_rel, exp_hash in EXPECTED_PROTOCOL_SHA256.items():
        got_hash = actual_protocol_files.get(exp_rel)
        if got_hash is None:
            protocol_mismatches.append({"path": exp_rel, "issue": "missing_protocol_file"})
        elif got_hash != exp_hash:
            protocol_mismatches.append(
                {
                    "path": exp_rel,
                    "issue": "sha256_mismatch",
                    "expected": exp_hash,
                    "actual": got_hash,
                }
            )
    for got_rel in sorted(set(actual_protocol_files) - set(EXPECTED_PROTOCOL_SHA256)):
        protocol_mismatches.append({"path": got_rel, "issue": "unexpected_extra_protocol_file"})

    suites_mismatches: list[dict[str, str]] = []
    suite_lines: list[str] = []
    actual_suite_hashes: dict[str, str] = {}
    if SUITES_ROOT.is_dir():
        suite_files = [
            p
            for p in SUITES_ROOT.rglob("*")
            if p.is_file() and not any(part in {"__pycache__", ".pytest_cache"} for part in p.parts)
        ]
        # Sort case-insensitively by Windows path string to match PowerShell Sort-Object FullName
        suite_files.sort(key=lambda p: str(p).lower())
        for item in suite_files:
            rel = rel_to_worktree(item)
            file_hash = sha256_file(item)
            actual_suite_hashes[rel] = file_hash
            suite_lines.append(f"{file_hash}  {rel}")
    else:
        suites_mismatches.append({"path": "suites", "issue": "suites_directory_missing"})

    combined_suites_sha256 = hashlib.sha256("\n".join(suite_lines).encode("utf-8")).hexdigest()
    if len(actual_suite_hashes) != EXPECTED_SUITES_FILE_COUNT:
        suites_mismatches.append(
            {
                "path": "benchmarks/lulaby-adr-tests/suites",
                "issue": "file_count_mismatch",
                "expected": str(EXPECTED_SUITES_FILE_COUNT),
                "actual": str(len(actual_suite_hashes)),
            }
        )
    for key_rel, exp_hash in EXPECTED_S07_S09_KEY_SHA256.items():
        got_hash = actual_suite_hashes.get(key_rel)
        if got_hash != exp_hash:
            suites_mismatches.append(
                {
                    "path": key_rel,
                    "issue": "key_suite_file_modified_or_missing",
                    "expected": exp_hash,
                    "actual": str(got_hash),
                }
            )
    if combined_suites_sha256 != EXPECTED_SUITES_COMBINED_SHA256:
        suites_mismatches.append(
            {
                "path": "benchmarks/lulaby-adr-tests/suites/*",
                "issue": "combined_sha256_mismatch",
                "expected": EXPECTED_SUITES_COMBINED_SHA256,
                "actual": combined_suites_sha256,
            }
        )

    ok = len(protocol_mismatches) == 0 and len(suites_mismatches) == 0
    return {
        "ok": ok,
        "protocol_checked_files": len(actual_protocol_files),
        "protocol_mismatches": protocol_mismatches,
        "suites_checked_files": len(actual_suite_hashes),
        "suites_combined_sha256": combined_suites_sha256,
        "suites_mismatches": suites_mismatches,
    }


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
    for candidate_name in ("test_convergence.py", "test_suite.py"):
        candidate = suite_dir / candidate_name
        if candidate.is_file():
            return candidate, notes
    if suite_dir.is_dir():
        candidates = sorted(suite_dir.glob("test_*.py"))
        if candidates:
            notes.append(f"found_test_filename:{candidates[0].name}")
            return candidates[0], notes
    return None, notes


def discover_report_files(
    suite_dir: Path, expected_report: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "reports" / expected_report
    if exact.is_file():
        matches.append(exact)
    for directory in (BENCH_ROOT / "reports", CONVERGENCE_ROOT / "reports"):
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
        for item in sorted(suite_dir.glob("*.md")):
            if item.is_file() and item.name.lower() != "readme.md" and item not in matches:
                matches.append(item)
    return matches


def discover_metrics_files(
    suite_dir: Path, expected_metrics: str, slug: str, aliases: tuple[str, ...]
) -> list[Path]:
    matches: list[Path] = []
    exact = BENCH_ROOT / "metrics" / expected_metrics
    if exact.is_file():
        matches.append(exact)
    for directory in (BENCH_ROOT / "metrics", CONVERGENCE_ROOT / "metrics"):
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
            if item.is_file() and matches_any_prefix(item.name, aliases, slug) and item not in matches:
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


def belongs_to_squad_o(path: Path) -> bool:
    rel = path.resolve().relative_to(BENCH_ROOT).as_posix()
    if rel in {
        "shared/verify_squad_o.py",
        "reports/leader-O-convergence-audit.md",
        "reports/leader-O-audit.md",
    }:
        return True
    parts = rel.split("/")
    if len(parts) >= 2 and parts[0] in {"convergence", "reports", "metrics"}:
        candidate_name = parts[1]
        for _, slug, exp_rep, exp_met, aliases in SQUAD_O_SUITES:
            if candidate_name in {exp_rep, exp_met} or matches_any_prefix(
                candidate_name, aliases, slug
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
        second = parts[1].split(":")[0]
        if (head_drive, second) in SYNTHETIC_WIN_HEADS:
            return True
        if head_drive in {"z:", "x:"}:
            return True
        if head_drive == "c:" and second == "users" and len(parts) >= 3:
            if parts[2].split(":")[0] in SYNTHETIC_WIN_USER_PROFILES:
                return True
    return False


def is_synthetic_posix_vector(raw_path_text: str) -> bool:
    normalized = raw_path_text.rstrip(".,;:)]}'\"").lower()
    parts = [p for p in normalized.split("/") if p]
    if len(parts) >= 2:
        if parts[0] == "tmp":
            return True
        if (parts[0], parts[1]) in SYNTHETIC_POSIX_HEADS:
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
                            "kind": "synthetic_windows_test_vector",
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
                            "kind": "synthetic_file_uri_test_vector",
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
            else:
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
            if allow_synthetic_vectors and is_synthetic_posix_vector(found):
                synthetic_literals.append(
                    {
                        "file": rel_to_worktree(path),
                        "line": lineno,
                        "match": found,
                        "kind": "synthetic_posix_test_vector",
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

    scanned_files: list[str] = []
    for py_file in py_files:
        if any(part in FORBIDDEN_DIR_NAMES for part in py_file.parts):
            continue
        scanned_files.append(rel_to_worktree(py_file))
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
        "python_files_scanned": scanned_files,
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
        and r1["counts"]["passed"] >= 4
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


def extract_convergence_telemetry(
    slug: str, metrics_payloads: list[tuple[Path, Any]], report_text: str
) -> dict[str, Any]:
    latency_metrics: dict[str, float | int] = {}
    fp_fields: dict[str, int | float] = {}
    fn_fields: dict[str, int | float] = {}
    tp_fields: dict[str, int | float] = {}
    tn_fields: dict[str, int | float] = {}

    fp_key_re = re.compile(
        r"(?:^|[._\-])(?:fp|false_positives?|fp_count|converged_fp|hardened_fp)(?:$|[._\-])",
        re.IGNORECASE,
    )
    fn_key_re = re.compile(
        r"(?:^|[._\-])(?:fn|false_negatives?|fn_count|converged_fn|hardened_fn)(?:$|[._\-])",
        re.IGNORECASE,
    )
    tp_key_re = re.compile(
        r"(?:^|[._\-])(?:tp|true_positives?|tp_count|converged_tp|hardened_tp)(?:$|[._\-])",
        re.IGNORECASE,
    )
    tn_key_re = re.compile(
        r"(?:^|[._\-])(?:tn|true_negatives?|tn_count|converged_tn|hardened_tn)(?:$|[._\-])",
        re.IGNORECASE,
    )
    baseline_ignore_re = re.compile(
        r"(?:baseline|legacy|unhardened|before|wave2|adv0[789]|prior|old)",
        re.IGNORECASE,
    )

    def _walk(node: Any, path_str: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                child_path = f"{path_str}.{key}" if path_str else key
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    if LATENCY_KEY_RE.search(key) and val > 0:
                        latency_metrics[child_path] = val
                    if fp_key_re.search(key):
                        fp_fields[child_path] = val
                    elif fn_key_re.search(key):
                        fn_fields[child_path] = val
                    elif tp_key_re.search(key):
                        tp_fields[child_path] = val
                    elif tn_key_re.search(key):
                        tn_fields[child_path] = val
                elif isinstance(val, (dict, list)):
                    _walk(val, child_path)
        elif isinstance(node, list):
            for idx, elem in enumerate(node):
                _walk(elem, f"{path_str}[{idx}]")

    for json_file, payload in metrics_payloads:
        _walk(payload, json_file.name)

    converged_fp_fields = {
        k: v for k, v in fp_fields.items() if not baseline_ignore_re.search(k)
    }
    converged_fn_fields = {
        k: v for k, v in fn_fields.items() if not baseline_ignore_re.search(k)
    }

    zero_fp_proven = bool(converged_fp_fields) and all(
        v == 0 for v in converged_fp_fields.values()
    )
    zero_fn_proven = bool(converged_fn_fields) and all(
        v == 0 for v in converged_fn_fields.values()
    )

    latencies_in_report = [m.group(0) for m in LATENCY_MD_RE.finditer(report_text)]
    epistemic_markers = sorted(
        {m.group(0).lower() for m in EPISTEMIC_MARKER_RE.finditer(report_text)}
    )
    versions_found = sorted({m.group(0) for m in VERSION_RE.finditer(report_text)})[:25]

    return {
        "suite": slug,
        "zero_fp_proven_in_converged_metrics": zero_fp_proven,
        "zero_fn_proven_in_converged_metrics": zero_fn_proven,
        "converged_fp_fields": converged_fp_fields,
        "converged_fn_fields": converged_fn_fields,
        "all_fp_fields": fp_fields,
        "all_fn_fields": fn_fields,
        "tp_fields": tp_fields,
        "tn_fields": tn_fields,
        "latency_ms_mentions_in_report_count": len(latencies_in_report),
        "latency_ms_samples_in_report": latencies_in_report[:12],
        "positive_latency_fields_in_json_count": len(latency_metrics),
        "positive_latency_fields_in_json_sample": dict(list(latency_metrics.items())[:20]),
        "epistemic_markers_in_report": epistemic_markers,
        "versions_detected_sample": versions_found,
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
        for tok in ("positiv", "allow", "permit", "clean", "benign", "válid", "valid", "legítim", "legitim", "tp")
    ):
        problems.append("report_missing_positive_cases")

    if not any(
        tok in lower_report
        for tok in ("negativ", "deny", "forbid", "block", "bloque", "attack", "ataque", "falh", "tn")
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

    telemetry = extract_convergence_telemetry(slug, parsed_metrics, report_text)

    if not telemetry["zero_fp_proven_in_converged_metrics"]:
        problems.append("converged_fp_zero_not_proven_in_metrics")
    if not telemetry["zero_fn_proven_in_converged_metrics"]:
        problems.append("converged_fn_zero_not_proven_in_metrics")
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
    integrity_pre = verify_protocol_and_suites_integrity()

    unignored_all = list_unignored_bench_files()
    unignored_squad_o = [p for p in unignored_all if belongs_to_squad_o(p)]

    hygiene_issues_squad_o = audit_git_hygiene(unignored_squad_o)
    hygiene_issues_global = audit_git_hygiene(unignored_all)

    path_violations: list[dict[str, Any]] = []
    synthetic_literals_review: list[dict[str, Any]] = []
    for file_path in unignored_squad_o:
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

    for _prefix, slug, exp_report, exp_metrics, aliases in SQUAD_O_SUITES:
        suite_dir = discover_suite_dir(slug, aliases)
        test_file, test_file_notes = discover_test_file(suite_dir)
        reports = discover_report_files(suite_dir, exp_report, slug, aliases)
        metrics = discover_metrics_files(suite_dir, exp_metrics, slug, aliases)

        present = {
            "suite_dir": rel_to_worktree(suite_dir) if suite_dir.is_dir() else None,
            "test_file": rel_to_worktree(test_file) if test_file else None,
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
                "real_execution_audit": (
                    audit_real_execution_no_fake_mocks(suite_dir) if suite_dir.is_dir() else None
                ),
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

    # Re-verify protocol/* and suites/* AFTER running pytest to prove test runs do not mutate them
    integrity_post = verify_protocol_and_suites_integrity()
    integrity_ok = integrity_pre["ok"] and integrity_post["ok"]

    # Re-scan unignored Squad O files after pytest in case pytest generated or updated metrics JSON
    if not skip_pytest:
        unignored_all = list_unignored_bench_files()
        unignored_squad_o = [p for p in unignored_all if belongs_to_squad_o(p)]
        hygiene_issues_squad_o = audit_git_hygiene(unignored_squad_o)
        hygiene_issues_global = audit_git_hygiene(unignored_all)
        path_violations = []
        synthetic_literals_review = []
        for file_path in unignored_squad_o:
            is_validator_self = file_path.resolve() == SCRIPT_PATH
            file_violations, file_synthetics = scan_file_for_external_paths(
                file_path, allow_synthetic_vectors=not is_validator_self
            )
            path_violations.extend(file_violations)
            synthetic_literals_review.extend(file_synthetics)

    overall_ok = (
        integrity_ok
        and all_suites_ready
        and all_suites_passed
        and len(hygiene_issues_squad_o) == 0
        and len(path_violations) == 0
    )

    return {
        "overall_ok": overall_ok,
        "all_suites_ready": all_suites_ready,
        "protocol_and_suites_integrity": {
            "pre_run_ok": integrity_pre["ok"],
            "post_run_ok": integrity_post["ok"],
            "details": integrity_post,
        },
        "python_executable": rel_to_worktree(python_exe),
        "squad_o_unignored_file_count": len(unignored_squad_o),
        "hygiene_issues_squad_o": hygiene_issues_squad_o,
        "hygiene_issues_bench_wide": hygiene_issues_global,
        "path_violations_squad_o": path_violations,
        "synthetic_test_literals_review": synthetic_literals_review,
        "suites": suites_report,
        "convergence_telemetry": telemetry_per_suite,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Squad O fresh-parameter convergence suites "
            "(c07_git_allparent_attestation_fresh_params, "
            "c08_mergetree_semantic_queue_fresh_params, "
            "c09_crosslang_ffi_contracts_fresh_params)."
        )
    )
    parser.add_argument(
        "--status-only",
        action="store_true",
        help="Check artifact readiness, integrity, git hygiene, and self-containment without failing on pending workers.",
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
        has_hard_violation = bool(
            not summary["protocol_and_suites_integrity"]["post_run_ok"]
            or summary["hygiene_issues_squad_o"]
            or summary["path_violations_squad_o"]
        )
        return 1 if has_hard_violation else 0
    return 0 if summary["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
