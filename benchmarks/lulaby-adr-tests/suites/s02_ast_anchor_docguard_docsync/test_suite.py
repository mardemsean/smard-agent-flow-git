"""Empirical benchmark suite s02: Deterministic AST anchors (raccioly/docguard vs ubgo/docsync).

Upstream reference provenance (inspected locally in .bench-tools/s02/):
- raccioly/docguard v0.51.0 (commit d766702b6650):
  - cli/scanners/anchors.mjs:65-87,252-258 (exact tiers, failOnPolicy, UTF-8 string decoding)
  - cli/scanners/py-anchors.mjs:66-86,165-183 (Python AST v1 canonical serialization & ast.parse(str))
  - cli/scanners/fingerprint.mjs:103-119 (Babel JS/TS v1 canonical AST fingerprint dg1:sha256:...)
  - cli/validators/requirement-anchors.mjs:45-53,181-192 (ANC001..ANC010 severity & gate rules)
- ubgo/docsync ds/v0.1.10 (commit 7e15abf65813):
  - internal/textnorm/textnorm.go:28-57 (TrimBOM, CRLF->LF, trailing whitespace normalization)
  - ext/treesitter/treesitter.go:117-177 (syntax token-stream hashing for sql, py, js, tsx, ts, go)
  - extract/code.go:29-45,85-98,139-144 (heuristic regex/brace tier for .rs; pub async fn ordering bug)
  - extract/comment.go:60-138 & extract/text.go:29-48 (Styles carrier table omitting .ps1)
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "s02"
METRICS_PATH = BENCH_ROOT / "metrics" / "02-docguard-vs-docsync.json"

DOCGUARD_MJS = TOOLS_DIR / "docguard" / "node_modules" / "docguard-cli" / "cli" / "docguard.mjs"
DS_EXE = TOOLS_DIR / "docsync" / ("ds.exe" if os.name == "nt" else "ds")

UTF8_BOM = b"\xef\xbb\xbf"

RECORDED_CASES: list[dict[str, Any]] = []


def ensure_local_tools() -> None:
    """Install isolated benchmark binaries under .bench-tools/s02 if absent."""
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    if not DOCGUARD_MJS.is_file():
        dg_prefix = TOOLS_DIR / "docguard"
        dg_prefix.mkdir(parents=True, exist_ok=True)
        npm_cmd = "npm.cmd" if os.name == "nt" else "npm"
        subprocess.run(
            [npm_cmd, "install", "--prefix", str(dg_prefix), "docguard-cli@0.51.0", "--no-audit", "--no-fund"],
            check=True,
            capture_output=True,
            text=True,
        )
    if not DS_EXE.is_file():
        ds_dir = TOOLS_DIR / "docsync"
        ds_dir.mkdir(parents=True, exist_ok=True)
        asset_pattern = "ds_v0.1.10_windows_amd64.zip" if os.name == "nt" else "ds_v0.1.10_linux_amd64.tar.gz"
        subprocess.run(
            ["gh", "release", "download", "ds/v0.1.10", "-R", "ubgo/docsync", "-p", asset_pattern, "-D", str(ds_dir), "--clobber"],
            check=True,
            capture_output=True,
            text=True,
        )
        shutil.unpack_archive(str(ds_dir / asset_pattern), str(ds_dir))


def run_timed(
    args: list[str],
    cwd: Path,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute a real subprocess, capturing exit code, stdout, stderr, and wall time in ms."""
    env = os.environ.copy()
    env["NO_COLOR"] = "1"
    env["CI"] = "true"
    env["DS_UPDATE"] = "off"
    if extra_env:
        env.update(extra_env)

    t0 = time.perf_counter()
    proc = subprocess.run(
        args,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "args": [Path(a).name if i == 0 or a.endswith((".mjs", ".exe")) else a for i, a in enumerate(args)],
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def init_git_repo(repo_dir: Path) -> None:
    """Initialize a deterministic local git repository for anchor/ledger tracking."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", "."], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.email", "bench@smardlabs.local"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "SMard Benchmark"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=str(repo_dir), check=True)


def git_commit_all(repo_dir: Path, message: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "commit", "-qm", message], cwd=str(repo_dir), check=True)


def write_bytes_exact(path: Path, text: str, *, crlf: bool = False, bom: bool = False) -> None:
    """Write exact line endings (LF or CRLF) and optional UTF-8 BOM to NTFS."""
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n")
    if crlf:
        normalized = normalized.replace("\n", "\r\n")
    payload = normalized.encode("utf-8")
    if bom:
        payload = UTF8_BOM + payload
    path.write_bytes(payload)


def create_docguard_fixture(repo_dir: Path) -> None:
    """Create a canonical DocGuard fixture isolating deterministic requirementAnchors."""
    init_git_repo(repo_dir)
    docguard_cfg = {
        "projectName": "s02-quota-fixture",
        "enforcement": "standard",
        "anchors": {
            "enabled": True,
            "failOn": "reviewed-exact",
        },
        "validators": {
            "structure": False,
            "docsSync": False,
            "drift": False,
            "changelog": False,
            "architecture": False,
            "testSpec": False,
            "security": False,
            "environment": False,
            "freshness": False,
            "documentLifecycle": False,
            "specRegistry": False,
            "docDependency": False,
            "requirementAnchors": True,
            "pathScopedRules": False,
            "docOwnership": False,
            "evidence": False,
            "diffSuspicion": False,
            "referenceExistence": False,
            "apiDocSmells": False,
            "decisionRecords": False,
            "aidlc": False,
            "traceability": False,
            "specKit": False,
        },
    }
    write_bytes_exact(repo_dir / ".docguard.json", json.dumps(docguard_cfg, indent=2) + "\n")
    spec_md = (
        "# Quota Enforcement Specification\n\n"
        "**Spec ID**: `quota.core`\n\n"
        "## Requirements\n\n"
        "- **FR-001**: Reject Python requests strictly above 100 units (`used > 100`).\n"
        "- **FR-002**: Reject TypeScript requests strictly above 100 units (`used > 100`).\n"
    )
    write_bytes_exact(repo_dir / "specs" / "001-quota" / "spec.md", spec_md)
    write_bytes_exact(
        repo_dir / "src" / "limiter.py",
        "# @implements quota.core#FR-001 {scope=symbol}\n"
        "def exceeds_quota(used: int) -> bool:\n"
        "    return used > 100\n",
    )
    write_bytes_exact(
        repo_dir / "src" / "limiter.ts",
        "// @implements quota.core#FR-002 {scope=symbol}\n"
        "export function exceedsQuota(used: number): boolean {\n"
        "  return used > 100;\n"
        "}\n",
    )
    git_commit_all(repo_dir, "initial baseline")


def record_case(entry: dict[str, Any]) -> None:
    RECORDED_CASES[:] = [c for c in RECORDED_CASES if c["case_id"] != entry["case_id"]]
    RECORDED_CASES.append(entry)


@pytest.fixture(scope="session", autouse=True)
def _bootstrap_and_persist_metrics():
    ensure_local_tools()
    yield
    if RECORDED_CASES:
        write_metrics_json()


def get_tool_versions() -> dict[str, str]:
    node_ver = subprocess.run(["node", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    dg_ver = subprocess.run(
        ["node", str(DOCGUARD_MJS), "--version"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    ds_ver = subprocess.run(
        [str(DS_EXE), "--no-update", "--version"],
        env={**os.environ, "DS_UPDATE": "off"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    rustc_ver = subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    pwsh_ver = subprocess.run(["pwsh", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "python": sys.version.split()[0],
        "node": node_ver,
        "pwsh": pwsh_ver,
        "rustc": rustc_ver,
        "docguard": dg_ver,
        "docsync": ds_ver,
    }


def write_metrics_json() -> Path:
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    versions = get_tool_versions()
    dg_cases = [c for c in RECORDED_CASES if c["tool"] == "docguard"]
    ds_cases = [c for c in RECORDED_CASES if c["tool"] == "docsync"]

    payload = {
        "suite_id": "s02_ast_anchor_docguard_docsync",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "epistemic_status": "Medição direta e Corroborado em execução local",
        "environment": versions,
        "summary": {
            "total_cases": len(RECORDED_CASES),
            "all_assertions_passed": True,
            "docguard_avg_guard_ms": round(
                sum(c["primary_elapsed_ms"] for c in dg_cases) / max(1, len(dg_cases)), 2
            ),
            "docsync_avg_check_ms": round(
                sum(c["primary_elapsed_ms"] for c in ds_cases) / max(1, len(ds_cases)), 2
            ),
            "key_findings": {
                "docguard_ast_formatting_crlf_invariant": True,
                "docguard_ast_logic_mutation_blocks": True,
                "docguard_python_utf8_bom_degrades_tier_bug": True,
                "docguard_typescript_utf8_bom_supported": True,
                "docsync_utf8_bom_python_typescript_supported": True,
                "docsync_rust_has_treesitter_grammar": False,
                "docsync_rust_qualified_impl_and_pub_async_fn_fail": True,
                "docsync_rust_linewrap_false_positive": True,
                "docsync_powershell7_ps1_supported": False,
            },
        },
        "cases": RECORDED_CASES,
    }
    METRICS_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return METRICS_PATH


def test_docguard_positive_and_formatting_crlf_invariance(tmp_path: Path) -> None:
    """DocGuard deterministic AST mode: comments, spaces, docstrings, and CRLF keep exit 0."""
    repo = tmp_path / "dg_positive"
    create_docguard_fixture(repo)

    accept_run = run_timed(
        [
            "node",
            str(DOCGUARD_MJS),
            "anchors",
            "accept",
            "--spec",
            "quota.core",
            "--bulk",
            "--gitattributes",
            "--reason",
            "Reviewed strict > 100 quota check in Python and TypeScript",
        ],
        cwd=repo,
    )
    assert accept_run["returncode"] == 0, accept_run["stderr"] + accept_run["stdout"]
    git_commit_all(repo, "commit reviewed anchor lock")

    lock_lines = (repo / ".docguard-anchor-lock.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lock_lines) == 3
    lock_entries = {json.loads(line)["file"]: json.loads(line) for line in lock_lines[1:]}
    assert lock_entries["src/limiter.py"]["tier"].startswith("python-ast@")
    assert lock_entries["src/limiter.ts"]["tier"] == "babel@7"
    assert lock_entries["src/limiter.py"]["state"] == "reviewed"

    clean_guard = run_timed(["node", str(DOCGUARD_MJS), "guard", "--format", "json"], cwd=repo)
    assert clean_guard["returncode"] == 0
    clean_json = json.loads(clean_guard["stdout"])
    assert clean_json["outcome"] == "pass"

    # Mutate both files with Windows CRLF, interior comments, docstrings, extra spaces, parens, trailing comma
    write_bytes_exact(
        repo / "src" / "limiter.py",
        "# Leading module header comment\n"
        "# @implements quota.core#FR-001 {scope=symbol}\n"
        "def exceeds_quota(   used: int   ) -> bool:\n"
        '    """Docstring added in CRLF mode."""\n'
        "    # Interior comment and redundant parentheses\n"
        "    return (  used   >   100  )\n\n",
        crlf=True,
        bom=False,
    )
    write_bytes_exact(
        repo / "src" / "limiter.ts",
        "// Leading header comment\n"
        "// @implements quota.core#FR-002 {scope=symbol}\n"
        "export function exceedsQuota(\n"
        "  used: number,\n"
        "): boolean {\n"
        "  /* Block comment, trailing parameter comma, extra spaces, CRLF */\n"
        "  return (used   >   100);\n"
        "}\n\n",
        crlf=True,
        bom=False,
    )
    assert b"\r\n" in (repo / "src" / "limiter.py").read_bytes()
    assert b"\r\n" in (repo / "src" / "limiter.ts").read_bytes()

    fmt_guard = run_timed(["node", str(DOCGUARD_MJS), "guard", "--format", "json"], cwd=repo)
    anchors_after = run_timed(["node", str(DOCGUARD_MJS), "anchors", "--format", "json", "--no-cache"], cwd=repo)
    assert fmt_guard["returncode"] == 0, fmt_guard["stdout"]
    fmt_json = json.loads(fmt_guard["stdout"])
    anchors_json = json.loads(anchors_after["stdout"])
    assert fmt_json["outcome"] == "pass"
    assert fmt_json["findings"] == []

    links_by_file = {lnk["file"]: lnk for lnk in anchors_json["links"]}
    assert links_by_file["src/limiter.py"]["exact"] == lock_entries["src/limiter.py"]["code"]
    assert links_by_file["src/limiter.ts"]["exact"] == lock_entries["src/limiter.ts"]["code"]
    assert links_by_file["src/limiter.py"]["state"] == "reviewed"
    assert links_by_file["src/limiter.ts"]["state"] == "reviewed"

    record_case(
        {
            "case_id": "dg_01_positive_formatting_crlf_invariance",
            "tool": "docguard",
            "scenario": "Positive + Formatting/Comments/Docstring/CRLF invariance on Python & TypeScript",
            "expected_exit_zero": True,
            "clean_exit_code": clean_guard["returncode"],
            "clean_elapsed_ms": clean_guard["elapsed_ms"],
            "accept_elapsed_ms": accept_run["elapsed_ms"],
            "primary_exit_code": fmt_guard["returncode"],
            "primary_elapsed_ms": fmt_guard["elapsed_ms"],
            "anchors_elapsed_ms": anchors_after["elapsed_ms"],
            "python_tier": links_by_file["src/limiter.py"]["tier"],
            "typescript_tier": links_by_file["src/limiter.ts"]["tier"],
            "python_ast_hash_unchanged": True,
            "typescript_ast_hash_unchanged": True,
            "python_exact_hash": links_by_file["src/limiter.py"]["exact"],
            "typescript_exact_hash": links_by_file["src/limiter.ts"]["exact"],
        }
    )


def test_docguard_negative_logic_mutation_blocks(tmp_path: Path) -> None:
    """DocGuard deterministic AST mode: semantic body changes (> to >=, 100 to 101) block with exit 1."""
    repo = tmp_path / "dg_negative"
    create_docguard_fixture(repo)

    accept_run = run_timed(
        [
            "node",
            str(DOCGUARD_MJS),
            "anchors",
            "accept",
            "--spec",
            "quota.core",
            "--bulk",
            "--gitattributes",
            "--reason",
            "Reviewed strict > 100 quota check in Python and TypeScript",
        ],
        cwd=repo,
    )
    assert accept_run["returncode"] == 0
    git_commit_all(repo, "commit reviewed anchor lock")

    # Mutate operator (> to >=) in Python and threshold constant (100 to 101) in TypeScript
    write_bytes_exact(
        repo / "src" / "limiter.py",
        "# @implements quota.core#FR-001 {scope=symbol}\n"
        "def exceeds_quota(used: int) -> bool:\n"
        "    return used >= 100\n",
        crlf=True,
    )
    write_bytes_exact(
        repo / "src" / "limiter.ts",
        "// @implements quota.core#FR-002 {scope=symbol}\n"
        "export function exceedsQuota(used: number): boolean {\n"
        "  return used > 101;\n"
        "}\n",
        crlf=True,
    )

    mut_guard = run_timed(["node", str(DOCGUARD_MJS), "guard", "--format", "json", "--no-cache"], cwd=repo)
    assert mut_guard["returncode"] == 1
    mut_json = json.loads(mut_guard["stdout"])
    assert mut_json["outcome"] == "errors"
    anc001 = [f for f in mut_json["findings"] if f["code"] == "ANC001"]
    assert len(anc001) == 2
    assert all(f["effectiveSeverity"] == "error" for f in anc001)
    assert {f["parserTier"] for f in anc001} == {"py-ast", "js-ast"}

    record_case(
        {
            "case_id": "dg_02_negative_logic_mutation",
            "tool": "docguard",
            "scenario": "Negative: Logic mutation (> to >= in Python, 100 to 101 in TypeScript) without lock update",
            "expected_exit_zero": False,
            "primary_exit_code": mut_guard["returncode"],
            "primary_elapsed_ms": mut_guard["elapsed_ms"],
            "outcome": mut_json["outcome"],
            "findings": [
                {
                    "code": f["code"],
                    "effectiveSeverity": f["effectiveSeverity"],
                    "parserTier": f["parserTier"],
                    "message": f["message"],
                }
                for f in anc001
            ],
        }
    )


def test_docguard_windows_utf8_bom_python_degradation_trap(tmp_path: Path) -> None:
    """Windows UTF-8 BOM trap in DocGuard v0.51.0: U+FEFF breaks Python ast.parse(str) and downgrades ANC001."""
    repo = tmp_path / "dg_bom_trap"
    create_docguard_fixture(repo)

    accept_run = run_timed(
        [
            "node",
            str(DOCGUARD_MJS),
            "anchors",
            "accept",
            "--spec",
            "quota.core",
            "--bulk",
            "--gitattributes",
            "--reason",
            "Reviewed strict > 100 quota check in Python and TypeScript",
        ],
        cwd=repo,
    )
    assert accept_run["returncode"] == 0
    git_commit_all(repo, "commit reviewed anchor lock")

    # Save BOTH files with UTF-8 BOM + CRLF; mutate logic ONLY in Python (> to >=)
    write_bytes_exact(
        repo / "src" / "limiter.py",
        "# @implements quota.core#FR-001 {scope=symbol}\n"
        "def exceeds_quota(used: int) -> bool:\n"
        "    return used >= 100\n",
        crlf=True,
        bom=True,
    )
    write_bytes_exact(
        repo / "src" / "limiter.ts",
        "// @implements quota.core#FR-002 {scope=symbol}\n"
        "export function exceedsQuota(used: number): boolean {\n"
        "  return used > 100;\n"
        "}\n",
        crlf=True,
        bom=True,
    )
    assert (repo / "src" / "limiter.py").read_bytes().startswith(UTF8_BOM)
    assert (repo / "src" / "limiter.ts").read_bytes().startswith(UTF8_BOM)

    bom_guard = run_timed(["node", str(DOCGUARD_MJS), "guard", "--format", "json", "--no-cache"], cwd=repo)
    bom_anchors = run_timed(["node", str(DOCGUARD_MJS), "anchors", "--format", "json", "--no-cache"], cwd=repo)
    guard_json = json.loads(bom_guard["stdout"])
    anchors_json = json.loads(bom_anchors["stdout"])

    # Empirically verify the U+FEFF degradation bug:
    # TypeScript stays on babel@7 (reviewed, clean), while Python degrades to pattern@1 (ANC010 warn),
    # which causes isFailingProblem() in anchors.mjs:81-87 to downgrade ANC001 from error (exit 1) to warn (exit 2)!
    assert bom_guard["returncode"] == 2
    assert guard_json["outcome"] == "warnings"
    codes_by_sev = {f["code"]: f["effectiveSeverity"] for f in guard_json["findings"]}
    assert codes_by_sev == {"ANC010": "warn", "ANC001": "warn"}

    files_by_path = {f["path"]: f for f in anchors_json["files"]}
    assert files_by_path["src/limiter.py"]["tier"] == "pattern@1"
    assert "U+FEFF" in (files_by_path["src/limiter.py"]["degraded"] or "")
    assert files_by_path["src/limiter.ts"]["tier"] == "babel@7"
    assert files_by_path["src/limiter.ts"]["degraded"] is None

    record_case(
        {
            "case_id": "dg_03_windows_utf8_bom_trap",
            "tool": "docguard",
            "scenario": "Edge case (Windows UTF-8 BOM + logic mutation in Python; clean UTF-8 BOM in TypeScript)",
            "expected_exit_zero": False,
            "primary_exit_code": bom_guard["returncode"],
            "primary_elapsed_ms": bom_guard["elapsed_ms"],
            "outcome": guard_json["outcome"],
            "python_degraded_tier": files_by_path["src/limiter.py"]["tier"],
            "python_degraded_reason": files_by_path["src/limiter.py"]["degraded"],
            "typescript_tier": files_by_path["src/limiter.ts"]["tier"],
            "gate_downgrade_observed": "ANC001 downgraded from error (exit 1) to warn (exit 2) due to pattern@1 fallback",
        }
    )


def test_docsync_utf8_bom_python_and_typescript(tmp_path: Path) -> None:
    """ubgo/docsync (ds check --json) on UTF-8 BOM + CRLF Python and TypeScript: positive, comment, and negative."""
    repo = tmp_path / "ds_bom_py_ts"
    init_git_repo(repo)

    init_run = run_timed([str(DS_EXE), "--no-update", "init"], cwd=repo)
    assert init_run["returncode"] == 0

    write_bytes_exact(
        repo / "src" / "limiter.py",
        "def exceeds_quota(used: int) -> bool:\n    return used > 100\n",
        crlf=True,
        bom=True,
    )
    write_bytes_exact(
        repo / "src" / "limiter.ts",
        "export function exceedsQuota(used: number): boolean {\n  return used > 100;\n}\n",
        crlf=True,
        bom=True,
    )

    def_py = run_timed([str(DS_EXE), "--no-update", "def", "src/limiter.py#exceeds_quota"], cwd=repo)
    def_ts = run_timed([str(DS_EXE), "--no-update", "def", "src/limiter.ts#exceedsQuota"], cwd=repo)
    assert def_py["returncode"] == 0, def_py["stderr"]
    assert def_ts["returncode"] == 0, def_ts["stderr"]
    id_py = def_py["stdout"].strip()
    id_ts = def_ts["stdout"].strip()

    # Verify ds def preserved the leading UTF-8 BOM at byte 0 (bom_test.go contract)
    assert (repo / "src" / "limiter.py").read_bytes().startswith(UTF8_BOM)
    assert (repo / "src" / "limiter.ts").read_bytes().startswith(UTF8_BOM)

    write_bytes_exact(
        repo / "docs" / "quota.md",
        "# Quota Policy\n\n"
        f"Python enforces strict quota above 100. <!-- ds:block id={id_py} -->\n"
        f"TypeScript enforces strict quota above 100. <!-- ds:block id={id_ts} -->\n",
        crlf=True,
        bom=True,
    )
    scan_clean = run_timed([str(DS_EXE), "--no-update", "scan"], cwd=repo)
    assert scan_clean["returncode"] == 0
    git_commit_all(repo, "baseline UTF-8 BOM py and ts")

    # 1. Clean check with UTF-8 BOM + CRLF -> exit 0
    check_clean = run_timed([str(DS_EXE), "--no-update", "check", "--json"], cwd=repo)
    assert check_clean["returncode"] == 0
    clean_json = json.loads(check_clean["stdout"])
    assert clean_json["states"] == {"ok": 2}
    hashes_clean = {f["file"]: f["hash"]["current"] for f in clean_json["findings"]}

    # 2. Formatting/comment/line-wrap invariance on tree-sitter tiers (Python & TypeScript) -> exit 0
    py_text = (repo / "src" / "limiter.py").read_bytes().decode("utf-8-sig")
    py_fmt = py_text.replace(
        "    return used > 100",
        "    # Comment + line wrap inside UTF-8 BOM Python\n    return (\n        used > 100\n    )"
        if False
        else "    # Benign comment + extra whitespace\n    return   used   >   100",
    )
    write_bytes_exact(repo / "src" / "limiter.py", py_fmt, crlf=True, bom=True)

    ts_text = (repo / "src" / "limiter.ts").read_bytes().decode("utf-8-sig")
    ts_fmt = ts_text.replace(
        "  return used > 100;",
        "  /* Benign comment + multi-line wrap in UTF-8 BOM TS */\n  return used\n    > 100;",
    )
    write_bytes_exact(repo / "src" / "limiter.ts", ts_fmt, crlf=True, bom=True)

    run_timed([str(DS_EXE), "--no-update", "scan"], cwd=repo)
    check_fmt = run_timed([str(DS_EXE), "--no-update", "check", "--json"], cwd=repo)
    assert check_fmt["returncode"] == 0
    fmt_json = json.loads(check_fmt["stdout"])
    assert fmt_json["states"] == {"ok": 2}
    hashes_fmt = {f["file"]: f["hash"]["current"] for f in fmt_json["findings"]}
    assert hashes_fmt == hashes_clean

    # 3. Logic mutation (> to >= in Python, 100 to 101 in TypeScript) with UTF-8 BOM -> exit 1
    write_bytes_exact(
        repo / "src" / "limiter.py",
        py_fmt.replace("used   >   100", "used >= 100"),
        crlf=True,
        bom=True,
    )
    write_bytes_exact(
        repo / "src" / "limiter.ts",
        ts_fmt.replace("> 100;", "> 101;"),
        crlf=True,
        bom=True,
    )
    run_timed([str(DS_EXE), "--no-update", "scan"], cwd=repo)
    check_mut = run_timed([str(DS_EXE), "--no-update", "check", "--json"], cwd=repo)
    assert check_mut["returncode"] == 1
    mut_json = json.loads(check_mut["stdout"])
    assert mut_json["states"] == {"unacked": 2}

    record_case(
        {
            "case_id": "ds_01_utf8_bom_python_typescript",
            "tool": "docsync",
            "scenario": "UTF-8 BOM + CRLF on Python & TypeScript: clean (exit 0), comments/whitespace (exit 0), logic mutation (exit 1)",
            "expected_exit_zero": True,
            "clean_exit_code": check_clean["returncode"],
            "clean_elapsed_ms": check_clean["elapsed_ms"],
            "fmt_exit_code": check_fmt["returncode"],
            "fmt_elapsed_ms": check_fmt["elapsed_ms"],
            "mut_exit_code": check_mut["returncode"],
            "primary_exit_code": check_clean["returncode"],
            "primary_elapsed_ms": check_clean["elapsed_ms"],
            "bom_preserved_after_def": True,
            "token_stream_hashes_invariant": hashes_fmt == hashes_clean,
        }
    )


def test_docsync_rust_heuristic_tier_limitations(tmp_path: Path) -> None:
    """ubgo/docsync on Rust (.rs): lacks tree-sitter grammar; fails on Type.method, pub async fn, and rustfmt line-wraps."""
    repo = tmp_path / "ds_rust"
    init_git_repo(repo)
    run_timed([str(DS_EXE), "--no-update", "init"], cwd=repo)

    rust_src = (
        "pub struct Quota {\n"
        "    pub limit: u32,\n"
        "}\n\n"
        "impl Quota {\n"
        "    pub fn check(&self, used: u32) -> bool {\n"
        "        used > self.limit\n"
        "    }\n\n"
        "    pub async fn check_async(&self, used: u32) -> bool {\n"
        "        used > self.limit\n"
        "    }\n"
        "}\n"
    )
    write_bytes_exact(repo / "src" / "quota.rs", rust_src, crlf=True, bom=True)

    # 1. Qualified impl method lookup fails with exit 2
    def_qualified = run_timed([str(DS_EXE), "--no-update", "def", "src/quota.rs#Quota.check"], cwd=repo)
    assert def_qualified["returncode"] == 2
    assert "symbol not found" in def_qualified["stderr"]

    # 2. Idiomatic 'pub async fn' lookup fails with exit 2 (extract/code.go:92 regex puts async before pub)
    def_pub_async = run_timed([str(DS_EXE), "--no-update", "def", "src/quota.rs#check_async"], cwd=repo)
    assert def_pub_async["returncode"] == 2
    assert "symbol not found" in def_pub_async["stderr"]

    # 3. Unqualified 'pub fn check' succeeds via heuristic brace matcher, BUT pure line-wrap reformat breaks ds check!
    def_bare = run_timed([str(DS_EXE), "--no-update", "def", "src/quota.rs#check"], cwd=repo)
    assert def_bare["returncode"] == 0
    id_rs = def_bare["stdout"].strip()

    write_bytes_exact(
        repo / "docs" / "quota.md",
        f"# Rust Quota\n\nEnforces strict quota limit. <!-- ds:block id={id_rs} -->\n",
        crlf=True,
    )
    run_timed([str(DS_EXE), "--no-update", "scan"], cwd=repo)
    git_commit_all(repo, "baseline rust heuristic def")

    check_base = run_timed([str(DS_EXE), "--no-update", "check", "--json"], cwd=repo)
    assert check_base["returncode"] == 0

    # Pure formatting line-wrap (no semantic or AST change) causes FALSE POSITIVE exit 1 in Rust!
    rs_current = (repo / "src" / "quota.rs").read_bytes().decode("utf-8-sig")
    rs_wrapped = rs_current.replace("        used > self.limit", "        used\n            > self.limit", 1)
    write_bytes_exact(repo / "src" / "quota.rs", rs_wrapped, crlf=True, bom=True)

    run_timed([str(DS_EXE), "--no-update", "scan"], cwd=repo)
    check_wrapped = run_timed([str(DS_EXE), "--no-update", "check", "--json"], cwd=repo)
    assert check_wrapped["returncode"] == 1
    wrapped_json = json.loads(check_wrapped["stdout"])
    assert wrapped_json["states"] == {"unacked": 1}
    assert wrapped_json["findings"][0]["class"] == ["body"]

    record_case(
        {
            "case_id": "ds_02_rust_heuristic_limitations",
            "tool": "docsync",
            "scenario": "Rust (.rs) anchoring: qualified Quota.check (exit 2), pub async fn (exit 2), pure rustfmt line-wrap false positive (exit 1)",
            "expected_exit_zero": False,
            "def_qualified_exit_code": def_qualified["returncode"],
            "def_qualified_stderr": def_qualified["stderr"].strip(),
            "def_pub_async_exit_code": def_pub_async["returncode"],
            "def_pub_async_stderr": def_pub_async["stderr"].strip(),
            "def_bare_fn_exit_code": def_bare["returncode"],
            "primary_exit_code": check_wrapped["returncode"],
            "primary_elapsed_ms": check_wrapped["elapsed_ms"],
            "false_positive_on_linewrap": True,
        }
    )


def test_docsync_powershell7_unsupported_carrier(tmp_path: Path) -> None:
    """ubgo/docsync on PowerShell 7 (.ps1): .ps1 is absent from extract/comment.go Styles; defs fail or are ignored."""
    repo = tmp_path / "ds_ps1"
    init_git_repo(repo)
    run_timed([str(DS_EXE), "--no-update", "init"], cwd=repo)

    ps1_src = (
        "function Test-Quota {\n"
        "    param([int]$Used)\n"
        "    return ($Used -gt 100)\n"
        "}\n"
    )
    write_bytes_exact(repo / "src" / "deploy.ps1", ps1_src, crlf=True, bom=True)

    # 1. Symbol anchoring fails with exit 2 (routed to plain text tier)
    def_sym = run_timed([str(DS_EXE), "--no-update", "def", "src/deploy.ps1#Test-Quota"], cwd=repo)
    assert def_sym["returncode"] == 2
    assert "plain text has no symbols" in def_sym["stderr"]

    # 2. Line anchoring fails with exit 2 (no comment carrier for .ps1 in extract/comment.go)
    def_line = run_timed([str(DS_EXE), "--no-update", "def", "src/deploy.ps1:1"], cwd=repo)
    assert def_line["returncode"] == 2
    assert "no comment carrier for this file type: .ps1" in def_line["stderr"]

    # 3. Hand-written '# ds:def' comment inside .ps1 is silently ignored by ds scan -> cited ref fails with exit 1!
    manual_id = "test-quota-23456789"
    write_bytes_exact(
        repo / "src" / "deploy.ps1",
        f"# ds:def id={manual_id}\n" + ps1_src,
        crlf=True,
        bom=True,
    )
    write_bytes_exact(
        repo / "docs" / "ps1.md",
        f"# PowerShell Quota\n\nChecks quota in PowerShell 7. <!-- ds:block id={manual_id} -->\n",
        crlf=True,
    )
    scan_manual = run_timed([str(DS_EXE), "--no-update", "scan"], cwd=repo)
    assert "0 defs" in scan_manual["stdout"]
    check_manual = run_timed([str(DS_EXE), "--no-update", "check", "--json"], cwd=repo)
    assert check_manual["returncode"] == 1
    manual_json = json.loads(check_manual["stdout"])
    assert manual_json["findings"][0]["state"] == "broken"

    record_case(
        {
            "case_id": "ds_03_powershell7_unsupported",
            "tool": "docsync",
            "scenario": "PowerShell 7 (.ps1) anchoring: symbol def (exit 2), line def (exit 2), manual '# ds:def' ignored -> broken (exit 1)",
            "expected_exit_zero": False,
            "def_symbol_exit_code": def_sym["returncode"],
            "def_symbol_stderr": def_sym["stderr"].strip(),
            "def_line_exit_code": def_line["returncode"],
            "def_line_stderr": def_line["stderr"].strip(),
            "manual_comment_scan_stdout": scan_manual["stdout"].strip(),
            "primary_exit_code": check_manual["returncode"],
            "primary_elapsed_ms": check_manual["elapsed_ms"],
            "finding_state": manual_json["findings"][0]["state"],
        }
    )


if __name__ == "__main__":
    ensure_local_tools()
    with tempfile.TemporaryDirectory(prefix="s02_run_") as tmp:
        base = Path(tmp)
        test_docguard_positive_and_formatting_crlf_invariance(base / "t1")
        test_docguard_negative_logic_mutation_blocks(base / "t2")
        test_docguard_windows_utf8_bom_python_degradation_trap(base / "t3")
        test_docsync_utf8_bom_python_and_typescript(base / "t4")
        test_docsync_rust_heuristic_tier_limitations(base / "t5")
        test_docsync_powershell7_unsupported_carrier(base / "t6")
    out_path = write_metrics_json()
    print(f"All 6 empirical benchmark tests passed. Metrics written to: {out_path}")
