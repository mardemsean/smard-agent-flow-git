"""Deterministic PR gate helpers for Suite 07 (OPA, Conftest, diff-cover, OSV-Scanner).

All paths are resolved strictly relative to Path(__file__).resolve() in compliance
with the 100% Self-Contained Worktree Rule.

Reference upstream implementations inspected on disk:
- codeowners 0.9.0 (__init__.py:15-184), direct port of hmarr/codeowners match.go:33
- diff_cover 11.0.5 (diff_cover_tool.py:291-309), separate XML vs LCOV requirement
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import PurePath, Path
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s07"
TMP_SUITE_ROOT = BENCH_ROOT / ".tmp_runs" / "s07"

OPA_EXE = TOOLS_DIR / "opa.exe"
CONFTEST_EXE = TOOLS_DIR / "conftest.exe"
OSV_SCANNER_EXE = TOOLS_DIR / "osv-scanner.exe"
S07_VENV_DIR = TOOLS_DIR / "venv"
S07_PYTHON_EXE = S07_VENV_DIR / "Scripts" / "python.exe"
DIFF_COVER_EXE = S07_VENV_DIR / "Scripts" / "diff-cover.exe"

CAPABILITIES_HERMETIC_PATH = SUITE_DIR / "capabilities_hermetic.json"
POLICIES_DIR = SUITE_DIR / "policies"
PR_GATE_REGO = POLICIES_DIR / "pr_gate.rego"
FIXTURES_DIR = SUITE_DIR / "fixtures"

FORBIDDEN_OPA_BUILTINS: frozenset[str] = frozenset(
    {
        "http.send",
        "net.lookup_ip_addr",
        "time.now_ns",
        "opa.runtime",
    }
)

UTF8_BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True)
class CommandOutcome:
    args: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: float


def run_timed(
    args: list[str | Path],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> CommandOutcome:
    str_args = [str(a) for a in args]
    t0 = time.perf_counter()
    proc = subprocess.run(
        str_args,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return CommandOutcome(
        args=str_args,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        elapsed_ms=elapsed_ms,
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def has_utf8_bom(path: Path) -> bool:
    with path.open("rb") as fh:
        prefix = fh.read(3)
    return prefix == UTF8_BOM


def load_s07_codeowners_cls() -> Any:
    """Load CodeOwners class from the isolated s07 venv site-packages."""
    try:
        from codeowners import CodeOwners  # type: ignore[import-not-found]

        return CodeOwners
    except ImportError:
        init_py = S07_VENV_DIR / "Lib" / "site-packages" / "codeowners" / "__init__.py"
        if not init_py.is_file():
            raise RuntimeError(f"Isolated codeowners module missing at {init_py.name}")
        spec = importlib.util.spec_from_file_location("s07_codeowners", init_py)
        if spec is None or spec.loader is None:
            raise RuntimeError("Unable to create module spec for s07_codeowners")
        module = importlib.util.module_from_spec(spec)
        sys.modules["s07_codeowners"] = module
        spec.loader.exec_module(module)
        return module.CodeOwners


def normalize_repo_relpath(raw_path: str) -> str:
    """Normalize Windows backslashes and leading ./ segments to POSIX repo paths."""
    unified = raw_path.replace("\\", "/").strip()
    while unified.startswith("./"):
        unified = unified[2:]
    return PurePath(unified).as_posix()


def evaluate_codeowners_strict(
    codeowners_path: Path,
    modified_files: list[str],
    approved_owners: set[str] | None = None,
) -> dict[str, Any]:
    """Evaluate CODEOWNERS deterministically, failing closed on UTF-8 BOM and unowned paths."""
    bom_detected = has_utf8_bom(codeowners_path)
    if bom_detected:
        return {
            "ok": False,
            "bom_detected": True,
            "unowned_files": list(modified_files),
            "missing_approvals": [],
            "owners_by_file": {},
        }

    # Cross-check structural syntax via Conftest built-in codeowners parser
    parse_outcome = run_timed(
        [CONFTEST_EXE, "parse", "--parser", "codeowners", codeowners_path]
    )
    if parse_outcome.returncode != 0:
        return {
            "ok": False,
            "bom_detected": False,
            "parse_error": parse_outcome.stderr.strip() or parse_outcome.stdout.strip(),
            "unowned_files": list(modified_files),
            "missing_approvals": [],
            "owners_by_file": {},
        }

    codeowners_cls = load_s07_codeowners_cls()
    matcher = codeowners_cls(codeowners_path.read_text(encoding="utf-8"))
    approved = {o.strip() for o in (approved_owners or set())}

    unowned: list[str] = []
    missing_approvals: set[str] = set()
    owners_by_file: dict[str, list[str]] = {}

    for raw_file in modified_files:
        norm_path = normalize_repo_relpath(raw_file)
        matched = matcher.of(norm_path)
        owner_handles = [handle for _kind, handle in matched]
        owners_by_file[norm_path] = owner_handles
        if not owner_handles:
            unowned.append(norm_path)
        elif approved_owners is not None and not (set(owner_handles) & approved):
            missing_approvals.update(owner_handles)

    return {
        "ok": len(unowned) == 0 and len(missing_approvals) == 0,
        "bom_detected": False,
        "unowned_files": unowned,
        "missing_approvals": sorted(missing_approvals),
        "owners_by_file": owners_by_file,
        "conftest_parse_ms": parse_outcome.elapsed_ms,
    }


def extract_osv_vuln_tuples(osv_json_stdout: str) -> set[tuple[str, str, str]]:
    """Extract (package_name, version, vuln_id) tuples from osv-scanner JSON output."""
    start_idx = osv_json_stdout.find("{")
    if start_idx == -1:
        return set()
    payload = json.loads(osv_json_stdout[start_idx:])
    tuples: set[tuple[str, str, str]] = set()
    for result in payload.get("results", []):
        for pkg_entry in result.get("packages", []):
            pkg_info = pkg_entry.get("package", {})
            pkg_name = pkg_info.get("name", "")
            pkg_ver = pkg_info.get("version", "")
            for vuln in pkg_entry.get("vulnerabilities", []):
                vuln_id = vuln.get("id", "")
                if vuln_id:
                    tuples.add((pkg_name, pkg_ver, vuln_id))
    return tuples


def scan_lockfile_hermetic(
    lockfile_path: Path,
    no_resolve: bool = True,
) -> dict[str, Any]:
    """Scan a lockfile with osv-scanner after enforcing UTF-8 BOM fail-closed preflight."""
    if has_utf8_bom(lockfile_path):
        return {
            "ok": False,
            "returncode": 2,
            "bom_detected": True,
            "vulns": set(),
            "elapsed_ms": 0.0,
            "error": "UTF8_BOM_REJECTED_BEFORE_OSV_SCAN",
        }

    cmd: list[str | Path] = [
        OSV_SCANNER_EXE,
        "scan",
        "source",
        "-L",
        lockfile_path,
        "--format",
        "json",
    ]
    if no_resolve:
        cmd.append("--no-resolve")

    outcome = run_timed(cmd)
    vulns = extract_osv_vuln_tuples(outcome.stdout) if outcome.returncode in (0, 1) else set()
    return {
        "ok": outcome.returncode == 0 and len(vulns) == 0,
        "returncode": outcome.returncode,
        "bom_detected": False,
        "vulns": vulns,
        "elapsed_ms": outcome.elapsed_ms,
        "stdout": outcome.stdout,
        "stderr": outcome.stderr,
    }


def differential_osv_gate(
    base_lockfile: Path,
    pr_lockfile: Path,
    no_resolve: bool = True,
) -> dict[str, Any]:
    """Compare base vs PR lockfile advisories and fail closed on any newly introduced CVE or BOM."""
    base_res = scan_lockfile_hermetic(base_lockfile, no_resolve=no_resolve)
    pr_res = scan_lockfile_hermetic(pr_lockfile, no_resolve=no_resolve)

    if base_res["bom_detected"] or pr_res["bom_detected"]:
        return {
            "gate_exit": 2,
            "bom_detected": True,
            "new_vulns": [],
            "base_vulns_count": len(base_res["vulns"]),
            "pr_vulns_count": len(pr_res["vulns"]),
            "base_elapsed_ms": base_res["elapsed_ms"],
            "pr_elapsed_ms": pr_res["elapsed_ms"],
        }

    if pr_res["returncode"] not in (0, 1):
        return {
            "gate_exit": pr_res["returncode"],
            "bom_detected": False,
            "new_vulns": [],
            "base_vulns_count": len(base_res["vulns"]),
            "pr_vulns_count": 0,
            "base_elapsed_ms": base_res["elapsed_ms"],
            "pr_elapsed_ms": pr_res["elapsed_ms"],
        }

    introduced = sorted(pr_res["vulns"] - base_res["vulns"])
    gate_exit = 1 if introduced else 0
    return {
        "gate_exit": gate_exit,
        "bom_detected": False,
        "new_vulns": [
            {"package": pkg, "version": ver, "id": vid}
            for pkg, ver, vid in introduced
        ],
        "base_vulns_count": len(base_res["vulns"]),
        "pr_vulns_count": len(pr_res["vulns"]),
        "base_elapsed_ms": base_res["elapsed_ms"],
        "pr_elapsed_ms": pr_res["elapsed_ms"],
    }
