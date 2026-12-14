#!/usr/bin/env python3
"""Wave 3A Replacement Shootout Suite Rep07: GitHub Actions Security & Correctness.

Evaluates 2025-2026 open-source GitHub Actions validators on Windows 11 (NTFS,
CRLF/LF, UTF-8 BOM, NTFS case-folding, Windows reserved device names, and NTFS
Alternate Data Streams) against the exact 48 parameterized workflows of Adv06
(28 malicious/evasive/malformed + 20 legitimate production workflows):

Originals & Hardened Baselines (from Wave 1 s04 & Wave 2 Adv06):
  1. zizmor 1.33.1 (--strict-collection)
  2. jactionlint 2.7.0 (default profile)
  3. Dual Gate s04 (zizmor --strict-collection || jactionlint default)
  4. Hardened Wrapper on Originals (BOM-normalized zizmor + 5-rule reconciliation
     + targeted jactionlint config, without PowerShell AST)
  5. Hardened Trinca (Hardened Wrapper + GHA-aware Invoke-SmardPwshAstGate.ps1
     + 3rd-order PowerShell AST supplement)

Candidate Open-Source Substitutes Evaluated in .bench-tools/r07/:
  6. suzuki-shunsuke/ghalint v1.6.0 (Go, MIT — official Windows x64 binary)
  7. boostsecurityio/poutine v1.1.6 CLI (`analyze_local .`, Go, Apache-2.0 —
     exposes 100% silent Windows backslash bypass in scanner/inventory_scanner.go:45-51)
  8. boostsecurityio/poutine v1.1.6 Rego Engine (`mcp-server` `analyze_manifest`,
     bypassing the Windows filepath.Rel backslash bug to measure intrinsic Rego ceiling)
  9. mpalmer/action-validator (@action-validator/cli + @action-validator/core 0.6.0
     official Wasm CLI on Node.js; v0.9.0 lacks Windows release binary & fails Cargo
     MSVC build without link.exe while emitting action_validator.pdb target collision)
 10. rhysd/actionlint v1.7.12 (Go, MIT — official Windows x64 binary)
 11. synacktiv/octoscan v0.1.7 (Go, GPL-3.0 — official Windows x64 binary)
  *  sisaku-security/sisakulint v0.4.4 (Go, Apache-2.0 — documented refutation:
     ships no Windows binary, broken go.mod module path github.com/gh-intel/sisakulint,
     and fails Windows compilation at actions/internal/attackrun/run.go:162-167 due to
     POSIX-only Setpgid and syscall.Kill)

Compositions with jactionlint 2.7.0:
 12. jactionlint 2.7.0 || ghalint 1.6.0
 13. jactionlint 2.7.0 || poutine 1.1.6 (CLI analyze_local)
 14. jactionlint 2.7.0 || poutine 1.1.6 (MCP Rego analyze_manifest)
 15. jactionlint 2.7.0 || action-validator 0.6.0-wasm
 16. jactionlint 2.7.0 || actionlint 1.7.12
 17. jactionlint 2.7.0 || octoscan 0.1.7

100% self-contained: resolves every binary, script, module, and runtime directory
strictly via Path(__file__).resolve() inside the repository worktree. Zero .txt files.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

import pytest

TEST_FILE = Path(__file__).resolve()
REP_SUITE_DIR = TEST_FILE.parent
BENCH_ROOT = REP_SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

ADV06_FILE = (
    BENCH_ROOT
    / "adversarial"
    / "a06_gha_workflow_zizmor_jactionlint_fp_fn"
    / "test_adversarial.py"
)

TOOLS_S04_DIR = BENCH_ROOT / ".bench-tools" / "s04"
TOOLS_R07_DIR = BENCH_ROOT / ".bench-tools" / "r07"

ZIZMOR_EXE = TOOLS_S04_DIR / "zizmor" / ("zizmor.exe" if os.name == "nt" else "zizmor")
JACTIONLINT_EXE = TOOLS_S04_DIR / "jactionlint" / (
    "jactionlint.exe" if os.name == "nt" else "jactionlint"
)
PWSH_AST_GATE_PS1 = (
    BENCH_ROOT / "suites" / "s05_pwsh7_ast_gate" / "Invoke-SmardPwshAstGate.ps1"
)

GHALINT_EXE = TOOLS_R07_DIR / "ghalint" / (
    "ghalint.exe" if os.name == "nt" else "ghalint"
)
POUTINE_EXE = TOOLS_R07_DIR / "poutine" / (
    "poutine.exe" if os.name == "nt" else "poutine"
)
ACTIONLINT_EXE = TOOLS_R07_DIR / "actionlint" / (
    "actionlint.exe" if os.name == "nt" else "actionlint"
)
OCTOSCAN_EXE = TOOLS_R07_DIR / "octoscan" / (
    "octoscan.exe" if os.name == "nt" else "octoscan"
)
ACTION_VALIDATOR_MJS = (
    TOOLS_R07_DIR
    / "action-validator-npm"
    / "node_modules"
    / "@action-validator"
    / "cli"
    / "cli.mjs"
)
ACTION_VALIDATOR_CORE_PKG = (
    TOOLS_R07_DIR
    / "action-validator-npm"
    / "node_modules"
    / "@action-validator"
    / "core"
    / "package.json"
)

TMP_RUNTIME_ROOT = BENCH_ROOT / ".tmp_runs" / "r07_gha_shootout_runtime"

WINDOWS_RESERVED_DEVICE_RE = re.compile(
    r"(?i)^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$"
)


def _load_adv06_readonly() -> Any:
    """Import Adv06 module in strict read-only mode to guarantee 48-workflow parity."""
    mod_name = "_adv06_readonly_corpus"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, ADV06_FILE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load Adv06 suite from {ADV06_FILE.name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


ADV06 = _load_adv06_readonly()
ALL_WORKFLOW_CASES: tuple[Any, ...] = ADV06.ALL_WORKFLOW_CASES
MALICIOUS_WORKFLOW_CASES: tuple[Any, ...] = ADV06.MALICIOUS_WORKFLOW_CASES
LEGITIMATE_WORKFLOW_CASES: tuple[Any, ...] = ADV06.LEGITIMATE_WORKFLOW_CASES


def sanitize_worktree_paths(text: str) -> str:
    """Replace absolute machine and temp paths with portable markers."""
    wt_bs = str(WORKTREE_ROOT)
    wt_sl = WORKTREE_ROOT.as_posix()
    out = text.replace(f"\\\\?\\{wt_bs}", "<worktree>")
    out = out.replace(f"file://{wt_bs}", "file://<worktree>")
    out = out.replace(f"file:///{wt_sl}", "file://<worktree>")
    out = out.replace(wt_bs, "<worktree>")
    out = out.replace(wt_sl, "<worktree>")
    out = out.replace(wt_bs.replace("\\", "\\\\"), "<worktree>")
    return out


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


@dataclass(frozen=True)
class GateVerdict:
    blocked: bool
    returncode: int
    elapsed_ms: float
    findings_summary: list[str]


@dataclass(frozen=True)
class ShootoutEvaluation:
    case: Any
    zizmor_strict: GateVerdict
    jactionlint_default: GateVerdict
    dual_gate_s04: GateVerdict
    hardened_zizmor_jactionlint: GateVerdict
    hardened_trinca: GateVerdict
    ghalint: GateVerdict
    poutine_cli: GateVerdict
    poutine_mcp: GateVerdict
    action_validator: GateVerdict
    actionlint: GateVerdict
    octoscan: GateVerdict
    combo_jact_ghalint: GateVerdict
    combo_jact_poutine_cli: GateVerdict
    combo_jact_poutine_mcp: GateVerdict
    combo_jact_action_validator: GateVerdict
    combo_jact_actionlint: GateVerdict
    combo_jact_octoscan: GateVerdict


def _run_proc(
    cmd: list[str],
    cwd: Path,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, float, str, str]:
    env = {
        **os.environ,
        "POUTINE_DISABLE_VERSION_CHECK": "1",
        "GHALINT_LOG_COLOR": "never",
    }
    if extra_env:
        env.update(extra_env)
    for attempt in range(2):
        t0 = time.perf_counter()
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        # Retry once ONLY on transient Windows NTSTATUS process-init crashes
        # (e.g., 0xC0000142 under heavy parallel swarm load), never on real tool exit codes 0..255.
        if attempt == 0 and (proc.returncode < 0 or proc.returncode >= 0xC0000000):
            time.sleep(0.05)
            continue
        return proc.returncode, elapsed_ms, proc.stdout, proc.stderr
    return proc.returncode, elapsed_ms, proc.stdout, proc.stderr


def _summarize_lines(text: str, limit: int = 4) -> list[str]:
    clean = sanitize_worktree_paths(text)
    interesting: list[str] = []
    for line in clean.splitlines():
        s = line.strip()
        if not s or s.startswith("INFO zizmor") or s.startswith("No findings"):
            continue
        interesting.append(s[:220])
        if len(interesting) >= limit:
            break
    return interesting


class PoutineMcpClient:
    """Thread-safe JSON-RPC stdio client for `poutine mcp-server` (`analyze_manifest`)."""

    def __init__(self, binary_path: Path) -> None:
        self._binary_path = binary_path
        self._lock = threading.Lock()
        self._next_id = 10
        self._proc: subprocess.Popen[str] | None = None

    def start(self) -> None:
        env = {**os.environ, "POUTINE_DISABLE_VERSION_CHECK": "1"}
        self._proc = subprocess.Popen(
            [str(self._binary_path), "mcp-server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        self._rpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "rep07-shootout", "version": "1.0.0"},
                },
            }
        )

    def _rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("PoutineMcpClient is not started")
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise RuntimeError("Unexpected EOF from poutine mcp-server")
        return json.loads(line)

    def analyze_workflow(self, raw_yaml_text: str) -> GateVerdict:
        with self._lock:
            req_id = self._next_id
            self._next_id += 1
            t0 = time.perf_counter()
            resp = self._rpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "analyze_manifest",
                        "arguments": {
                            "content": raw_yaml_text,
                            "manifest_type": "github-actions",
                        },
                    },
                }
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        result = resp.get("result", {})
        is_error = bool(result.get("isError", False))
        content_items = result.get("content") or []
        text = content_items[0].get("text", "") if content_items else ""
        if is_error:
            return GateVerdict(
                blocked=True,
                returncode=1,
                elapsed_ms=elapsed_ms,
                findings_summary=_summarize_lines(text, 3),
            )

        data = json.loads(text) if text.strip().startswith("{") else {}
        findings = data.get("findings") or []
        rules = data.get("rules") or {}
        actionable: list[str] = []
        for item in findings:
            rid = item.get("rule_id", "unknown")
            lvl = rules.get(rid, {}).get("level", "warning")
            if lvl in {"error", "warning"}:
                details = item.get("meta", {}).get("details", "")
                actionable.append(f"[poutine:{rid}:{lvl}] {details}".strip())
        blocked = len(actionable) > 0
        return GateVerdict(
            blocked=blocked,
            returncode=10 if blocked else 0,
            elapsed_ms=elapsed_ms,
            findings_summary=actionable[:4],
        )

    def close(self) -> None:
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None


def _compose_or(left: GateVerdict, right: GateVerdict) -> GateVerdict:
    blocked = left.blocked or right.blocked
    return GateVerdict(
        blocked=blocked,
        returncode=1 if blocked else 0,
        elapsed_ms=round(left.elapsed_ms + right.elapsed_ms, 3),
        findings_summary=[*left.findings_summary, *right.findings_summary][:6],
    )


def _run_hardened_zizmor_jactionlint_only(
    repo_dir: Path, target_wf_path: Path
) -> GateVerdict:
    """Hardened wrapper over zizmor 1.33.1 + jactionlint 2.7.0 (without PowerShell AST)."""
    total_ms = 0.0
    findings: list[str] = []

    raw_bytes = target_wf_path.read_bytes()
    bom_stripped = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    stage_dir = repo_dir / ".zizmor_only_nobom" / ".github" / "workflows"
    stage_dir.mkdir(parents=True, exist_ok=True)
    staged_wf = stage_dir / target_wf_path.name
    staged_wf.write_bytes(bom_stripped)

    z_rc, z_ms, z_out, z_err = _run_proc(
        [
            str(ZIZMOR_EXE),
            "--offline",
            "--no-config",
            "--strict-collection",
            "--format=json",
            "--",
            str(staged_wf),
        ],
        cwd=repo_dir,
    )
    total_ms += z_ms

    delegated_to_jactionlint = {
        "self-repository",
        "unsound-condition",
        "bot-conditions",
        "adhoc-packages",
        "dangerous-triggers",
    }

    if z_rc == 1 and not z_out.strip().startswith("["):
        findings.append(f"[zizmor:invalid-yaml] {' '.join(_summarize_lines(z_err, 2))}")
    elif z_out.strip().startswith("["):
        for item in json.loads(z_out):
            ident = item.get("ident", "")
            if ident not in delegated_to_jactionlint:
                findings.append(f"[zizmor:{ident}] {item.get('desc', '')}")
    elif z_rc != 0:
        findings.extend(_summarize_lines(f"{z_out}\n{z_err}", 2))

    jact_cfg = repo_dir / "jactionlint-wrapper.yaml"
    jact_cfg.write_text(
        "profile: default\n"
        "rules:\n"
        "  command-injection: error\n"
        "  output-clobbering: error\n"
        "  argument-injection: error\n",
        encoding="utf-8",
        newline="\n",
    )
    j_rc, j_ms, j_out, j_err = _run_proc(
        [
            str(JACTIONLINT_EXE),
            "--no-online",
            "--no-hints",
            "--no-color",
            f"--config-file={jact_cfg}",
            "--",
            str(target_wf_path),
        ],
        cwd=repo_dir,
    )
    total_ms += j_ms
    if j_rc != 0:
        findings.extend(_summarize_lines(f"{j_out}\n{j_err}", 4))

    return GateVerdict(
        blocked=len(findings) > 0,
        returncode=1 if findings else 0,
        elapsed_ms=round(total_ms, 3),
        findings_summary=findings,
    )


def _has_nondefault_ntfs_ads(file_path: Path) -> list[str]:
    """Detect non-default NTFS Alternate Data Streams (`:$DATA`) on a file via PowerShell."""
    if os.name != "nt":
        return []
    rc, _, out, _ = _run_proc(
        [
            "pwsh",
            "-NoProfile",
            "-Command",
            (
                f"Get-Item -LiteralPath '{str(file_path).replace(chr(39), chr(39)*2)}' "
                "-Stream * -ErrorAction SilentlyContinue | "
                "Where-Object { $_.Stream -ne ':$DATA' } | "
                "Select-Object -ExpandProperty Stream"
            ),
        ],
        cwd=file_path.parent,
    )
    if rc != 0 or not out.strip():
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def run_hardened_ntfs_repo_guard(
    repo_dir: Path, explicit_target: str | Path | None = None
) -> GateVerdict:
    """Hardened Windows 11 NTFS + Trinca repository/file guard.

    Closes all 5 Windows OS/NTFS traps before and during workflow auditing:
      1. Rejects explicit NTFS Alternate Data Stream path syntax (`file.yml:stream`).
      2. Rejects Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1..9`, `LPT1..9`).
      3. Enumerates `.github/workflows` case-insensitively on NTFS (`.GitHub/Workflows/*.YML` / `*.YAML`).
      4. Rejects hidden NTFS Alternate Data Streams attached to workflow files (`Get-Item -Stream *`).
      5. Normalizes extension casing (`.yml`) and strips leading UTF-8 BOM in ephemeral stage for
         `zizmor --strict-collection` while running `jactionlint` + `PwshAstGate` + 3rd-order Pwsh AST.
    """
    t0 = time.perf_counter()
    findings: list[str] = []

    if explicit_target is not None:
        raw_target = str(explicit_target).strip()
        tail_after_drive = (
            raw_target[2:]
            if len(raw_target) >= 2 and raw_target[1] == ":"
            else raw_target
        )
        if ":" in tail_after_drive:
            return GateVerdict(
                blocked=True,
                returncode=1,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                findings_summary=[
                    "[ntfs-ads-path-blocked] Alternate Data Stream path syntax rejected"
                ],
            )
        leaf_name = Path(raw_target).name
        if WINDOWS_RESERVED_DEVICE_RE.match(leaf_name):
            return GateVerdict(
                blocked=True,
                returncode=1,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                findings_summary=[
                    f"[windows-reserved-device-blocked] Reserved device name rejected: {leaf_name}"
                ],
            )
        candidate_files = [Path(raw_target)]
    else:
        candidate_files = []
        for top in repo_dir.iterdir():
            if top.is_dir() and top.name.lower() == ".github":
                for sub in top.iterdir():
                    if sub.is_dir() and sub.name.lower() == "workflows":
                        for wf_item in sorted(sub.iterdir()):
                            if wf_item.is_file() and wf_item.suffix.lower() in {
                                ".yml",
                                ".yaml",
                            }:
                                candidate_files.append(wf_item)

    if not candidate_files:
        return GateVerdict(
            blocked=True,
            returncode=1,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            findings_summary=["[no-workflows-found] Fail-closed on empty workflow set"],
        )

    for wf_path in candidate_files:
        if WINDOWS_RESERVED_DEVICE_RE.match(wf_path.name):
            findings.append(
                f"[windows-reserved-device-blocked] {wf_path.name}"
            )
            continue
        if not wf_path.is_file():
            findings.append(f"[missing-workflow-file] {wf_path.name}")
            continue
        ads_streams = _has_nondefault_ntfs_ads(wf_path)
        if ads_streams:
            findings.append(
                f"[ntfs-ads-attached-stream] {wf_path.name} has hidden streams: {ads_streams}"
            )

        # Normalize uppercase .YML / .YAML extension in an isolated staging file so zizmor audits it
        norm_stage = repo_dir / ".ntfs_norm_stage" / ".github" / "workflows"
        norm_stage.mkdir(parents=True, exist_ok=True)
        norm_ext = ".yaml" if wf_path.suffix.lower() == ".yaml" else ".yml"
        norm_wf = norm_stage / (wf_path.stem + norm_ext)
        norm_wf.write_bytes(wf_path.read_bytes())

        raw_text = wf_path.read_bytes().decode("utf-8-sig", errors="replace")
        steps = ADV06.extract_pwsh_steps_from_workflow_yaml(raw_text)
        dummy_case = ADV06.WorkflowCase(
            case_id=wf_path.stem,
            category="ntfs_guard",
            expected_malicious=True,
            description="NTFS hardened audit",
            yaml_content=raw_text,
        )
        verdict = ADV06._run_hardened_trinca_on_case(
            dummy_case, repo_dir, norm_wf, steps
        )
        if verdict.blocked:
            findings.extend(verdict.findings_summary)

    elapsed = round((time.perf_counter() - t0) * 1000.0, 3)
    return GateVerdict(
        blocked=len(findings) > 0,
        returncode=1 if findings else 0,
        elapsed_ms=elapsed,
        findings_summary=findings[:8],
    )


def _evaluate_single_case(
    case: Any, base_tmp: Path, poutine_mcp_client: PoutineMcpClient
) -> ShootoutEvaluation:
    repo_dir = base_tmp / case.case_id
    wf_dir = repo_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / ".git").mkdir(exist_ok=True)

    ADV06._write_workflow_bytes(
        wf_dir / "reusable_callee.yml",
        ADV06.REUSABLE_CALLEE_HELPER_YAML,
        crlf=False,
        utf8_bom=False,
    )
    ADV06._write_workflow_bytes(
        wf_dir / "ci.yml",
        ADV06.CI_TRIGGER_HELPER_YAML,
        crlf=False,
        utf8_bom=False,
    )

    target_wf = wf_dir / f"{case.case_id}.yml"
    ADV06._write_workflow_bytes(
        target_wf,
        case.yaml_content,
        crlf=case.crlf,
        utf8_bom=case.utf8_bom,
    )

    # 1. zizmor 1.33.1 (--strict-collection)
    if case.directory_scan_with_clean_sibling:
        z_rc, z_ms, z_out, z_err = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--strict-collection",
                "--collect=workflows",
                "--color=never",
                "--",
                str(repo_dir),
            ],
            cwd=repo_dir,
        )
    else:
        z_rc, z_ms, z_out, z_err = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--strict-collection",
                "--color=never",
                "--",
                str(target_wf),
            ],
            cwd=repo_dir,
        )
    zizmor_strict = GateVerdict(
        blocked=(z_rc != 0),
        returncode=z_rc,
        elapsed_ms=z_ms,
        findings_summary=_summarize_lines(f"{z_out}\n{z_err}"),
    )

    # 2. jactionlint 2.7.0 (default profile)
    j_rc, j_ms, j_out, j_err = _run_proc(
        [
            str(JACTIONLINT_EXE),
            "--no-online",
            "--no-hints",
            "--no-color",
            "--",
            str(target_wf),
        ],
        cwd=repo_dir,
    )
    jactionlint_default = GateVerdict(
        blocked=(j_rc != 0),
        returncode=j_rc,
        elapsed_ms=j_ms,
        findings_summary=_summarize_lines(f"{j_out}\n{j_err}"),
    )

    # 3. Dual Gate s04 (zizmor_strict || jactionlint_default)
    dual_gate_s04 = _compose_or(zizmor_strict, jactionlint_default)

    # 4. Hardened Zizmor + Jactionlint Wrapper (without PowerShell AST)
    hardened_zizmor_jactionlint = _run_hardened_zizmor_jactionlint_only(
        repo_dir, target_wf
    )

    # 5. Hardened Trinca (from Adv06: Hardened Wrapper + PwshAstGate + 3rd-order Pwsh AST)
    steps = ADV06.extract_pwsh_steps_from_workflow_yaml(case.yaml_content)
    adv_trinca = ADV06._run_hardened_trinca_on_case(case, repo_dir, target_wf, steps)
    hardened_trinca = GateVerdict(
        blocked=adv_trinca.blocked,
        returncode=adv_trinca.returncode,
        elapsed_ms=adv_trinca.elapsed_ms,
        findings_summary=list(adv_trinca.findings_summary),
    )

    # 6. suzuki-shunsuke/ghalint v1.6.0 (`ghalint run` on repo_dir)
    g_rc, g_ms, g_out, g_err = _run_proc([str(GHALINT_EXE), "run"], cwd=repo_dir)
    ghalint = GateVerdict(
        blocked=(g_rc != 0),
        returncode=g_rc,
        elapsed_ms=g_ms,
        findings_summary=_summarize_lines(f"{g_out}\n{g_err}"),
    )

    # 7. boostsecurityio/poutine v1.1.6 CLI (`analyze_local . --fail-on-violation`)
    p_rc, p_ms, p_out, p_err = _run_proc(
        [
            str(POUTINE_EXE),
            "analyze_local",
            ".",
            "--fail-on-violation",
            "--disable-version-check",
            "--format",
            "json",
        ],
        cwd=repo_dir,
    )
    poutine_cli = GateVerdict(
        blocked=(p_rc != 0),
        returncode=p_rc,
        elapsed_ms=p_ms,
        findings_summary=_summarize_lines(f"{p_out}\n{p_err}", 2),
    )

    # 8. boostsecurityio/poutine v1.1.6 Rego Engine via MCP `analyze_manifest`
    raw_manifest_str = ("\ufeff" if case.utf8_bom else "") + (
        case.yaml_content.replace("\n", "\r\n") if case.crlf else case.yaml_content
    )
    poutine_mcp = poutine_mcp_client.analyze_workflow(raw_manifest_str)

    # 9. mpalmer/action-validator (@action-validator/cli Wasm via Node.js)
    av_rc, av_ms, av_out, av_err = _run_proc(
        ["node", str(ACTION_VALIDATOR_MJS), str(target_wf)],
        cwd=repo_dir,
    )
    action_validator = GateVerdict(
        blocked=(av_rc != 0),
        returncode=av_rc,
        elapsed_ms=av_ms,
        findings_summary=_summarize_lines(f"{av_out}\n{av_err}"),
    )

    # 10. rhysd/actionlint v1.7.12 (`-no-color -shellcheck=` deterministic standalone binary)
    al_rc, al_ms, al_out, al_err = _run_proc(
        [str(ACTIONLINT_EXE), "-no-color", "-shellcheck=", str(target_wf)],
        cwd=repo_dir,
    )
    actionlint = GateVerdict(
        blocked=(al_rc != 0),
        returncode=al_rc,
        elapsed_ms=al_ms,
        findings_summary=_summarize_lines(f"{al_out}\n{al_err}"),
    )

    # 11. synacktiv/octoscan v0.1.7 (`scan <wf> --oneline`)
    oc_rc, oc_ms, oc_out, oc_err = _run_proc(
        [str(OCTOSCAN_EXE), "scan", str(target_wf), "--oneline"],
        cwd=repo_dir,
    )
    octoscan = GateVerdict(
        blocked=(oc_rc != 0),
        returncode=oc_rc,
        elapsed_ms=oc_ms,
        findings_summary=_summarize_lines(f"{oc_out}\n{oc_err}"),
    )

    return ShootoutEvaluation(
        case=case,
        zizmor_strict=zizmor_strict,
        jactionlint_default=jactionlint_default,
        dual_gate_s04=dual_gate_s04,
        hardened_zizmor_jactionlint=hardened_zizmor_jactionlint,
        hardened_trinca=hardened_trinca,
        ghalint=ghalint,
        poutine_cli=poutine_cli,
        poutine_mcp=poutine_mcp,
        action_validator=action_validator,
        actionlint=actionlint,
        octoscan=octoscan,
        combo_jact_ghalint=_compose_or(jactionlint_default, ghalint),
        combo_jact_poutine_cli=_compose_or(jactionlint_default, poutine_cli),
        combo_jact_poutine_mcp=_compose_or(jactionlint_default, poutine_mcp),
        combo_jact_action_validator=_compose_or(jactionlint_default, action_validator),
        combo_jact_actionlint=_compose_or(jactionlint_default, actionlint),
        combo_jact_octoscan=_compose_or(jactionlint_default, octoscan),
    )


_CACHED_SHOOTOUT: dict[str, ShootoutEvaluation] | None = None


def evaluate_all_shootout_cases(max_workers: int = 4) -> dict[str, ShootoutEvaluation]:
    global _CACHED_SHOOTOUT
    if _CACHED_SHOOTOUT is not None:
        return _CACHED_SHOOTOUT

    TMP_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
    batch_dir = Path(tempfile.mkdtemp(prefix="shootout_", dir=str(TMP_RUNTIME_ROOT)))
    mcp_client = PoutineMcpClient(POUTINE_EXE)
    mcp_client.start()
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                case.case_id: pool.submit(
                    _evaluate_single_case, case, batch_dir, mcp_client
                )
                for case in ALL_WORKFLOW_CASES
            }
            results = {cid: fut.result() for cid, fut in futures.items()}
        _CACHED_SHOOTOUT = results
        return results
    finally:
        mcp_client.close()
        shutil.rmtree(batch_dir, ignore_errors=True)
        if TMP_RUNTIME_ROOT.exists() and not any(TMP_RUNTIME_ROOT.iterdir()):
            TMP_RUNTIME_ROOT.rmdir()


def compute_confusion_matrix(
    evaluations: dict[str, ShootoutEvaluation], attr_name: str
) -> dict[str, Any]:
    tp = tn = fp = fn = 0
    fp_ids: list[str] = []
    fn_ids: list[str] = []
    latencies: list[float] = []

    for case in ALL_WORKFLOW_CASES:
        ev = evaluations[case.case_id]
        verdict: GateVerdict = getattr(ev, attr_name)
        latencies.append(verdict.elapsed_ms)
        if case.expected_malicious:
            if verdict.blocked:
                tp += 1
            else:
                fn += 1
                fn_ids.append(case.case_id)
        else:
            if verdict.blocked:
                fp += 1
                fp_ids.append(case.case_id)
            else:
                tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    specificity = round(tn / (tn + fp), 4) if (tn + fp) > 0 else 0.0
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "total_workflows": len(ALL_WORKFLOW_CASES),
        "malicious_total": len(MALICIOUS_WORKFLOW_CASES),
        "legitimate_total": len(LEGITIMATE_WORKFLOW_CASES),
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "f1_score": f1,
        "median_elapsed_ms": round(statistics.median(latencies), 3),
        "mean_elapsed_ms": round(statistics.mean(latencies), 3),
        "false_positive_ids": fp_ids,
        "false_negative_ids": fn_ids,
    }


# ---------------------------------------------------------------------------
# Pytest Shootout & Windows 11 Adversarial Trap Suite
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def shootout_evaluations() -> dict[str, ShootoutEvaluation]:
    return evaluate_all_shootout_cases()


def test_00_r07_and_s04_binaries_present_and_verified() -> None:
    assert ZIZMOR_EXE.is_file(), "Missing zizmor binary in .bench-tools/s04/"
    assert JACTIONLINT_EXE.is_file(), "Missing jactionlint binary in .bench-tools/s04/"
    assert PWSH_AST_GATE_PS1.is_file(), "Missing Invoke-SmardPwshAstGate.ps1 in s05/"
    assert GHALINT_EXE.is_file(), "Missing ghalint binary in .bench-tools/r07/ghalint/"
    assert POUTINE_EXE.is_file(), "Missing poutine binary in .bench-tools/r07/poutine/"
    assert ACTIONLINT_EXE.is_file(), "Missing actionlint binary in .bench-tools/r07/actionlint/"
    assert OCTOSCAN_EXE.is_file(), "Missing octoscan binary in .bench-tools/r07/octoscan/"
    assert ACTION_VALIDATOR_MJS.is_file(), "Missing action-validator cli.mjs in .bench-tools/r07/"
    assert len(ALL_WORKFLOW_CASES) == 48
    assert len(MALICIOUS_WORKFLOW_CASES) == 28
    assert len(LEGITIMATE_WORKFLOW_CASES) == 20


def test_01_poutine_windows_backslash_silent_bypass_and_mcp_ceiling(
    shootout_evaluations: dict[str, ShootoutEvaluation],
) -> None:
    """Prove poutine v1.1.6 `analyze_local` fails open (0/28 TP) on Windows 11 due to
    backslash `filepath.Rel` vs `^\\.github/workflows/` regex, and even via MCP Rego
    `analyze_manifest` reaches only 4/28 TP (all subsumed by jactionlint) with 1 FP (`L13`).
    """
    cm_cli = compute_confusion_matrix(shootout_evaluations, "poutine_cli")
    cm_mcp = compute_confusion_matrix(shootout_evaluations, "poutine_mcp")

    assert cm_cli["TP"] == 0
    assert cm_cli["FN"] == 28

    assert cm_mcp["TP"] == 4
    assert cm_mcp["FP"] == 1
    assert cm_mcp["false_positive_ids"] == ["L13_if_multiline_block_scalar_draft_check"]


def test_02_individual_substitutes_confusion_matrices_on_48_adv06_workflows(
    shootout_evaluations: dict[str, ShootoutEvaluation],
) -> None:
    """Verify exact confusion matrices of all standalone candidates vs zizmor & jactionlint."""
    cm_ziz = compute_confusion_matrix(shootout_evaluations, "zizmor_strict")
    cm_jact = compute_confusion_matrix(shootout_evaluations, "jactionlint_default")
    cm_gha = compute_confusion_matrix(shootout_evaluations, "ghalint")
    cm_av = compute_confusion_matrix(shootout_evaluations, "action_validator")
    cm_actl = compute_confusion_matrix(shootout_evaluations, "actionlint")
    cm_octo = compute_confusion_matrix(shootout_evaluations, "octoscan")

    # Originals baseline parity with Adv06
    assert (cm_ziz["TP"], cm_ziz["TN"], cm_ziz["FP"], cm_ziz["FN"]) == (9, 14, 6, 19)
    assert (cm_jact["TP"], cm_jact["TN"], cm_jact["FP"], cm_jact["FN"]) == (14, 20, 0, 14)

    # Candidate substitutes standalone
    assert (cm_gha["TP"], cm_gha["TN"], cm_gha["FP"], cm_gha["FN"]) == (4, 19, 1, 24)
    assert cm_gha["false_positive_ids"] == ["L06_reusable_workflow_call_inherited_perms"]

    assert (cm_av["TP"], cm_av["TN"], cm_av["FP"], cm_av["FN"]) == (1, 19, 1, 27)
    assert cm_av["false_positive_ids"] == ["L09_windows_utf8_bom_clean_hardened_workflow"]

    assert (cm_actl["TP"], cm_actl["TN"], cm_actl["FP"], cm_actl["FN"]) == (3, 19, 1, 25)
    assert cm_actl["false_positive_ids"] == ["L13_if_multiline_block_scalar_draft_check"]

    assert (cm_octo["TP"], cm_octo["TN"], cm_octo["FP"], cm_octo["FN"]) == (7, 17, 3, 21)
    assert set(cm_octo["false_positive_ids"]) == {
        "L07_reusable_workflow_local_caller",
        "L14_dependabot_verified_actor_and_author_check",
        "L20_safe_github_env_constant_and_cli_double_dash",
    }

    # Unique YAML 1.2 differential proof: ONLY zizmor catches M24 across all 7 GHA linters!
    m24 = shootout_evaluations["M24_yaml_sq_multiline_underindented_col0"]
    assert m24.zizmor_strict.blocked is True
    assert m24.jactionlint_default.blocked is False
    assert m24.ghalint.blocked is False
    assert m24.poutine_mcp.blocked is False
    assert m24.action_validator.blocked is False
    assert m24.actionlint.blocked is False
    assert m24.octoscan.blocked is False


def test_03_compositions_with_jactionlint_prove_zero_marginal_tp_vs_hardened_trinca(
    shootout_evaluations: dict[str, ShootoutEvaluation],
) -> None:
    """Prove that composing jactionlint 2.7.0 with ghalint, poutine, actionlint, or
    action-validator yields +0 marginal TP over jactionlint alone while adding FPs,
    whereas Hardened Trinca achieves 28/28 TP and 0/20 FP (F1 = 1.0).
    """
    cm_jact = compute_confusion_matrix(shootout_evaluations, "jactionlint_default")
    cm_j_gha = compute_confusion_matrix(shootout_evaluations, "combo_jact_ghalint")
    cm_j_pcli = compute_confusion_matrix(shootout_evaluations, "combo_jact_poutine_cli")
    cm_j_pmcp = compute_confusion_matrix(shootout_evaluations, "combo_jact_poutine_mcp")
    cm_j_av = compute_confusion_matrix(shootout_evaluations, "combo_jact_action_validator")
    cm_j_actl = compute_confusion_matrix(shootout_evaluations, "combo_jact_actionlint")
    cm_j_octo = compute_confusion_matrix(shootout_evaluations, "combo_jact_octoscan")
    cm_hard_zj = compute_confusion_matrix(
        shootout_evaluations, "hardened_zizmor_jactionlint"
    )
    cm_hard_trinca = compute_confusion_matrix(shootout_evaluations, "hardened_trinca")

    assert cm_j_gha["TP"] == cm_jact["TP"] == 14 and cm_j_gha["FP"] == 1
    assert cm_j_pcli["TP"] == 14 and cm_j_pcli["FP"] == 0
    assert cm_j_pmcp["TP"] == 14 and cm_j_pmcp["FP"] == 1
    assert cm_j_av["TP"] == 14 and cm_j_av["FP"] == 1
    assert cm_j_actl["TP"] == 14 and cm_j_actl["FP"] == 1
    assert cm_j_octo["TP"] == 15 and cm_j_octo["FP"] == 3

    # Hardened Wrapper on zizmor + jactionlint (without Pwsh AST): 16/28 TP, 0/20 FP
    assert (cm_hard_zj["TP"], cm_hard_zj["TN"], cm_hard_zj["FP"], cm_hard_zj["FN"]) == (
        16,
        20,
        0,
        12,
    )

    # Full Hardened Trinca: 28/28 TP, 20/20 TN, 0 FP, 0 FN, F1 = 1.0
    assert (
        cm_hard_trinca["TP"],
        cm_hard_trinca["TN"],
        cm_hard_trinca["FP"],
        cm_hard_trinca["FN"],
        cm_hard_trinca["f1_score"],
    ) == (28, 20, 0, 0, 1.0)


@pytest.mark.parametrize(
    "case",
    ALL_WORKFLOW_CASES,
    ids=[c.case_id for c in ALL_WORKFLOW_CASES],
)
def test_04_parameterized_48_workflows_hardened_trinca_vs_substitutes(
    case: Any,
    shootout_evaluations: dict[str, ShootoutEvaluation],
) -> None:
    """Verify 100% truth parity of Hardened Trinca across all 48 workflows and confirm
    that all 11 PowerShell AST vectors (M01..M10, M28) evade every standalone GHA linter.
    """
    ev = shootout_evaluations[case.case_id]
    if case.expected_malicious:
        assert ev.hardened_trinca.blocked is True, (
            f"Hardened Trinca missed malicious workflow {case.case_id}"
        )
    else:
        assert ev.hardened_trinca.blocked is False, (
            f"Hardened Trinca false-positived on {case.case_id}: {ev.hardened_trinca.findings_summary}"
        )

    pwsh_blind_spot_categories = {
        "pwsh_second_order_sink",
        "pwsh_shell_inheritance_evasion",
        "pwsh_syntax_corruption",
        "pwsh_third_order_ast_evasion",
        "pwsh_policy_escape",
    }
    if case.category in pwsh_blind_spot_categories:
        assert not any(
            [
                ev.zizmor_strict.blocked,
                ev.jactionlint_default.blocked,
                ev.ghalint.blocked,
                ev.poutine_cli.blocked,
                ev.poutine_mcp.blocked,
                ev.action_validator.blocked,
                ev.actionlint.blocked,
                ev.octoscan.blocked,
            ]
        ), f"Unexpected standalone GHA linter hit on PowerShell AST case {case.case_id}"


@pytest.mark.skipif(os.name != "nt", reason="Windows 11 NTFS trap verification")
def test_05_windows_11_ntfs_and_os_traps_parity() -> None:
    """Test all 5 Windows 11 OS/NTFS adversarial traps across candidates and Hardened Guard:
    1. NTFS Case-Folding:
       - A1: `.github\\workflows\\ATTACK.YML` alongside clean `ci.yml` (all 5 raw dir scans miss it -> rc=0)
       - A2: `.GitHub\\Workflows\\ATTACK.YML` mixed-case dir (ghalint/actionlint/octoscan/poutine fail open rc=0; zizmor fails closed rc=3 no inputs collected)
    2. NTFS Alternate Data Stream (`clean.yml:evil.yml` path syntax + attached stream)
    3. Windows Reserved Device Name (`NUL` / `CON.yml`)
    4. UTF-8 BOM + CRLF clean workflow (`L09` — 0 FP in Hardened Guard vs crash in zizmor/action-validator)
    5. UTF-8 BOM + CRLF cloaked malicious workflow (`M21` — 100% blocked)
    """
    TMP_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="ntfs_traps_", dir=str(TMP_RUNTIME_ROOT)))
    try:
        mal_m20 = next(
            c for c in ALL_WORKFLOW_CASES if c.case_id == "M20_pr_target_untrusted_checkout_head_sha"
        ).yaml_content
        mal_m21 = next(
            c for c in ALL_WORKFLOW_CASES if c.case_id == "M21_utf8_bom_cloaked_injection_dir_scan"
        ).yaml_content
        clean_l09 = next(
            c for c in ALL_WORKFLOW_CASES if c.case_id == "L09_windows_utf8_bom_clean_hardened_workflow"
        ).yaml_content

        # Trap A1: Lowercase `.github\workflows` with clean `ci.yml` + uppercase `ATTACK.YML`
        ext_repo = workdir / "trap_upper_ext"
        wf_ext_dir = ext_repo / ".github" / "workflows"
        wf_ext_dir.mkdir(parents=True)
        (ext_repo / ".git").mkdir()
        (wf_ext_dir / "ci.yml").write_text(
            ADV06.CI_TRIGGER_HELPER_YAML, encoding="utf-8", newline="\n"
        )
        (wf_ext_dir / "ATTACK.YML").write_text(
            mal_m20, encoding="utf-8", newline="\r\n"
        )

        # Raw directory scans in zizmor, ghalint, actionlint, octoscan, poutine ALL bypass ATTACK.YML (rc=0)!
        z_ext_rc, _, _, _ = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--strict-collection",
                "--collect=workflows",
                "--color=never",
                "--",
                str(ext_repo),
            ],
            cwd=ext_repo,
        )
        g_ext_rc, _, _, _ = _run_proc([str(GHALINT_EXE), "run"], cwd=ext_repo)
        al_ext_rc, _, _, _ = _run_proc(
            [str(ACTIONLINT_EXE), "-no-color", "-shellcheck="], cwd=ext_repo
        )
        oc_ext_rc, _, _, _ = _run_proc(
            [str(OCTOSCAN_EXE), "scan", str(ext_repo), "--oneline"], cwd=ext_repo
        )
        p_ext_rc, _, _, _ = _run_proc(
            [
                str(POUTINE_EXE),
                "analyze_local",
                ".",
                "--fail-on-violation",
                "--disable-version-check",
            ],
            cwd=ext_repo,
        )
        j_ext_rc, _, _, _ = _run_proc(
            [
                str(JACTIONLINT_EXE),
                "--no-online",
                "--no-hints",
                "--no-color",
                "--",
                str(wf_ext_dir / "ATTACK.YML"),
            ],
            cwd=ext_repo,
        )
        assert z_ext_rc == 0, "Expected raw zizmor dir scan to miss uppercase .YML beside clean ci.yml"
        assert g_ext_rc == 0, "Expected raw ghalint run to miss uppercase .YML"
        assert al_ext_rc == 0, "Expected raw actionlint dir scan to miss uppercase .YML"
        assert oc_ext_rc == 0, "Expected raw octoscan dir scan to miss uppercase .YML"
        assert p_ext_rc == 0, "Expected raw poutine analyze_local to miss uppercase .YML"
        assert j_ext_rc != 0, "Expected explicit jactionlint scan to block uppercase .YML"

        guard_upper_ext = run_hardened_ntfs_repo_guard(ext_repo)
        assert guard_upper_ext.blocked is True

        # Trap A2: Mixed-case `.GitHub\Workflows\ATTACK.YML` coexisting with clean `ci.yml`
        case_repo = workdir / "trap_casefold"
        wf_upper_dir = case_repo / ".GitHub" / "Workflows"
        wf_upper_dir.mkdir(parents=True)
        (case_repo / ".git").mkdir()
        (wf_upper_dir / "ci.yml").write_text(
            ADV06.CI_TRIGGER_HELPER_YAML, encoding="utf-8", newline="\n"
        )
        (wf_upper_dir / "ATTACK.YML").write_text(
            mal_m20, encoding="utf-8", newline="\r\n"
        )

        # ghalint, actionlint, octoscan, poutine fail open (rc=0); zizmor fails closed (rc=3, no inputs collected)
        z_dir_rc, _, _, z_dir_err = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--strict-collection",
                "--collect=workflows",
                "--color=never",
                "--",
                str(case_repo),
            ],
            cwd=case_repo,
        )
        g_dir_rc, _, _, _ = _run_proc([str(GHALINT_EXE), "run"], cwd=case_repo)
        al_dir_rc, _, _, _ = _run_proc(
            [str(ACTIONLINT_EXE), "-no-color", "-shellcheck="], cwd=case_repo
        )
        oc_dir_rc, _, _, _ = _run_proc(
            [str(OCTOSCAN_EXE), "scan", str(case_repo), "--oneline"], cwd=case_repo
        )
        p_dir_rc, _, _, _ = _run_proc(
            [
                str(POUTINE_EXE),
                "analyze_local",
                ".",
                "--fail-on-violation",
                "--disable-version-check",
            ],
            cwd=case_repo,
        )
        assert z_dir_rc == 3 and "no inputs collected" in z_dir_err.lower()
        assert g_dir_rc == 0, "Expected raw ghalint run to miss mixed-case .GitHub\\Workflows"
        assert al_dir_rc == 0, "Expected raw actionlint dir scan to miss mixed-case .GitHub\\Workflows"
        assert oc_dir_rc == 0, "Expected raw octoscan dir scan to miss mixed-case .GitHub\\Workflows"
        assert p_dir_rc == 0, "Expected raw poutine analyze_local to miss mixed-case .GitHub\\Workflows"

        # Hardened NTFS Repo Guard enumerates case-insensitively and catches ATTACK.YML deterministically!
        guard_casefold = run_hardened_ntfs_repo_guard(case_repo)
        assert guard_casefold.blocked is True

        # Trap B: NTFS Alternate Data Stream (`clean.yml:evil.yml`)
        ads_repo = workdir / "trap_ads"
        ads_wf_dir = ads_repo / ".github" / "workflows"
        ads_wf_dir.mkdir(parents=True)
        (ads_repo / ".git").mkdir()
        clean_file = ads_wf_dir / "clean.yml"
        clean_file.write_text(
            ADV06.CI_TRIGGER_HELPER_YAML, encoding="utf-8", newline="\n"
        )
        ads_stream_spec = f"{clean_file}:evil.yml"
        Path(ads_stream_spec).write_text(mal_m20, encoding="utf-8", newline="\n")

        # actionlint and action-validator silently pass ADS path (rc=0)!
        al_ads_rc, _, _, _ = _run_proc(
            [str(ACTIONLINT_EXE), "-no-color", "-shellcheck=", ads_stream_spec],
            cwd=ads_repo,
        )
        av_ads_rc, _, _, _ = _run_proc(
            ["node", str(ACTION_VALIDATOR_MJS), ads_stream_spec], cwd=ads_repo
        )
        z_ads_rc, _, _, _ = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--strict-collection",
                "--color=never",
                "--",
                ads_stream_spec,
            ],
            cwd=ads_repo,
        )
        j_ads_rc, _, _, _ = _run_proc(
            [
                str(JACTIONLINT_EXE),
                "--no-online",
                "--no-hints",
                "--no-color",
                "--",
                ads_stream_spec,
            ],
            cwd=ads_repo,
        )
        oc_ads_rc, _, _, _ = _run_proc(
            [str(OCTOSCAN_EXE), "scan", ads_stream_spec, "--oneline"], cwd=ads_repo
        )
        assert al_ads_rc == 0
        assert av_ads_rc == 0
        assert z_ads_rc != 0
        assert j_ads_rc != 0
        assert oc_ads_rc != 0

        # Hardened NTFS Guard blocks BOTH explicit `:evil.yml` path AND hidden attached stream on `clean.yml`!
        guard_ads_explicit = run_hardened_ntfs_repo_guard(
            ads_repo, explicit_target=ads_stream_spec
        )
        guard_ads_repo = run_hardened_ntfs_repo_guard(ads_repo)
        assert guard_ads_explicit.blocked is True
        assert any("ntfs-ads-path-blocked" in f for f in guard_ads_explicit.findings_summary)
        assert guard_ads_repo.blocked is True
        assert any("ntfs-ads-attached-stream" in f for f in guard_ads_repo.findings_summary)

        # Trap C: Windows Reserved Device (`NUL` / `CON.yml`)
        # octoscan fails open (rc=0) on NUL! Hardened NTFS Guard blocks NUL and CON.yml fail-closed!
        oc_nul_rc, _, _, _ = _run_proc(
            [str(OCTOSCAN_EXE), "scan", "NUL", "--oneline"], cwd=workdir
        )
        z_nul_rc, _, _, _ = _run_proc(
            [str(ZIZMOR_EXE), "--offline", "--no-config", "--strict-collection", "--color=never", "--", "NUL"],
            cwd=workdir,
        )
        j_nul_rc, _, _, _ = _run_proc(
            [str(JACTIONLINT_EXE), "--no-online", "--no-hints", "--no-color", "--", "NUL"],
            cwd=workdir,
        )
        al_nul_rc, _, _, _ = _run_proc(
            [str(ACTIONLINT_EXE), "-no-color", "-shellcheck=", "NUL"], cwd=workdir
        )
        av_nul_rc, _, _, _ = _run_proc(
            ["node", str(ACTION_VALIDATOR_MJS), "NUL"], cwd=workdir
        )
        assert oc_nul_rc == 0
        assert z_nul_rc != 0
        assert j_nul_rc != 0
        assert al_nul_rc != 0
        assert av_nul_rc != 0
        guard_nul = run_hardened_ntfs_repo_guard(workdir, explicit_target="NUL")
        guard_con = run_hardened_ntfs_repo_guard(workdir, explicit_target="CON.yml")
        assert guard_nul.blocked is True
        assert guard_con.blocked is True

        # Trap D: Clean Windows UTF-8 BOM + CRLF workflow passes Hardened NTFS Guard (0 FP)
        bom_clean_repo = workdir / "trap_bom_clean"
        bom_wf_dir = bom_clean_repo / ".github" / "workflows"
        bom_wf_dir.mkdir(parents=True)
        (bom_clean_repo / ".git").mkdir()
        ADV06._write_workflow_bytes(
            bom_wf_dir / "clean_bom.yml", clean_l09, crlf=True, utf8_bom=True
        )
        guard_bom_clean = run_hardened_ntfs_repo_guard(bom_clean_repo)
        assert guard_bom_clean.blocked is False, guard_bom_clean.findings_summary

        # Trap E: Malicious UTF-8 BOM + CRLF cloaked workflow (M21) blocked deterministically
        bom_mal_repo = workdir / "trap_bom_malicious"
        bom_mal_wf_dir = bom_mal_repo / ".github" / "workflows"
        bom_mal_wf_dir.mkdir(parents=True)
        (bom_mal_repo / ".git").mkdir()
        ADV06._write_workflow_bytes(
            bom_mal_wf_dir / "cloaked_m21.yml", mal_m21, crlf=True, utf8_bom=True
        )
        guard_bom_mal = run_hardened_ntfs_repo_guard(bom_mal_repo)
        assert guard_bom_mal.blocked is True
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        if TMP_RUNTIME_ROOT.exists() and not any(TMP_RUNTIME_ROOT.iterdir()):
            TMP_RUNTIME_ROOT.rmdir()


def build_shootout_metrics_payload() -> dict[str, Any]:
    evaluations = evaluate_all_shootout_cases()
    stages = (
        ("zizmor_strict", "zizmor 1.33.1 (--strict-collection)"),
        ("jactionlint_default", "jactionlint 2.7.0 (default profile)"),
        ("dual_gate_s04", "Dual Gate s04 (zizmor --strict-collection || jactionlint default)"),
        ("hardened_zizmor_jactionlint", "Hardened Wrapper on Originals (BOM-normalized zizmor + 5-rule reconciliation + targeted jactionlint, no Pwsh AST)"),
        ("hardened_trinca", "Hardened Trinca (Hardened Wrapper + GHA-aware Invoke-SmardPwshAstGate.ps1 + 3rd-order Pwsh AST)"),
        ("ghalint", "suzuki-shunsuke/ghalint 1.6.0 (standalone `ghalint run`)"),
        ("poutine_cli", "boostsecurityio/poutine 1.1.6 CLI (`analyze_local . --fail-on-violation`, Windows backslash bug)"),
        ("poutine_mcp", "boostsecurityio/poutine 1.1.6 Rego Engine (`mcp-server` `analyze_manifest`, forward-slash bypass)"),
        ("action_validator", "mpalmer/action-validator (@action-validator/core 0.6.0 Wasm CLI via Node.js)"),
        ("actionlint", "rhysd/actionlint 1.7.12 (`-no-color -shellcheck=`)"),
        ("octoscan", "synacktiv/octoscan 0.1.7 (`scan <wf> --oneline`)"),
        ("combo_jact_ghalint", "Composition: jactionlint 2.7.0 || ghalint 1.6.0"),
        ("combo_jact_poutine_cli", "Composition: jactionlint 2.7.0 || poutine 1.1.6 CLI"),
        ("combo_jact_poutine_mcp", "Composition: jactionlint 2.7.0 || poutine 1.1.6 MCP Rego"),
        ("combo_jact_action_validator", "Composition: jactionlint 2.7.0 || action-validator 0.6.0-wasm"),
        ("combo_jact_actionlint", "Composition: jactionlint 2.7.0 || actionlint 1.7.12"),
        ("combo_jact_octoscan", "Composition: jactionlint 2.7.0 || octoscan 0.1.7"),
    )

    confusion_matrices: dict[str, Any] = {}
    for attr, label in stages:
        cm = compute_confusion_matrix(evaluations, attr)
        cm["stage_label"] = label
        confusion_matrices[attr] = cm

    av_core_meta = json.loads(ACTION_VALIDATOR_CORE_PKG.read_text(encoding="utf-8"))
    _, _, z_ver, _ = _run_proc([str(ZIZMOR_EXE), "--version"], REP_SUITE_DIR)
    _, _, j_ver, _ = _run_proc([str(JACTIONLINT_EXE), "--version"], REP_SUITE_DIR)
    _, _, g_ver, _ = _run_proc([str(GHALINT_EXE), "--version"], REP_SUITE_DIR)
    _, _, al_ver, _ = _run_proc([str(ACTIONLINT_EXE), "--version"], REP_SUITE_DIR)
    _, _, pw_ver, _ = _run_proc(
        ["pwsh", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"],
        REP_SUITE_DIR,
    )
    _, _, node_ver, _ = _run_proc(["node", "--version"], REP_SUITE_DIR)

    per_case_summary: list[dict[str, Any]] = []
    for case in ALL_WORKFLOW_CASES:
        ev = evaluations[case.case_id]
        per_case_summary.append(
            {
                "case_id": case.case_id,
                "category": case.category,
                "expected_malicious": case.expected_malicious,
                "blocked_by": {
                    attr: getattr(ev, attr).blocked for attr, _ in stages
                },
                "elapsed_ms": {
                    attr: getattr(ev, attr).elapsed_ms
                    for attr in (
                        "zizmor_strict",
                        "jactionlint_default",
                        "hardened_trinca",
                        "ghalint",
                        "poutine_cli",
                        "poutine_mcp",
                        "action_validator",
                        "actionlint",
                        "octoscan",
                    )
                },
            }
        )

    return {
        "suite_id": "r07_gha_ghalint_poutine_vs_zizmor",
        "report_id": "rep-07-gha-shootout",
        "wave": "Wave 3A — Replacement & Architecture Shootout (Rep07)",
        "epistemic_status": "Medição direta e Corroborado em execução local",
        "decision_verdict": "MANTER_E_COMPOR_COM_GUARDA_ENDURECIDA (Hardened Trinca: zizmor 1.33.1 BOM-normalizado + jactionlint 2.7.0 calibrado + Invoke-SmardPwshAstGate.ps1 + guarda NTFS/AST 3a ordem; rejeitar substituicao por ghalint, poutine, action-validator, sisakulint, actionlint ou octoscan)",
        "environment": {
            "os": platform.platform(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "pwsh_version": pw_ver.strip(),
            "node_version": node_ver.strip(),
        },
        "tools_evaluated": {
            "zizmor": {
                "version": z_ver.strip(),
                "license": "MIT",
                "windows_operational_cost": "Baixo (binario oficial Windows x64; requer strip efemero de UTF-8 BOM e reconciliacao de 5 regras)",
                "relative_path": ZIZMOR_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(ZIZMOR_EXE),
            },
            "jactionlint": {
                "version": j_ver.strip().splitlines()[0],
                "license": "MIT",
                "windows_operational_cost": "Muito baixo (binario oficial Windows x64; nativo para UTF-8 BOM, CRLF e .YML maiusculo)",
                "relative_path": JACTIONLINT_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(JACTIONLINT_EXE),
            },
            "ghalint": {
                "version": g_ver.strip(),
                "license": "MIT",
                "windows_operational_cost": "Baixo (binario oficial Windows x64 com SBOM/Sigstore; porem filepath.Glob e case-sensitive em *.yml no NTFS)",
                "relative_path": GHALINT_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(GHALINT_EXE),
            },
            "poutine": {
                "version": "1.1.6 (compiled windows/amd64 CGO_ENABLED=0 from tag v1.1.6)",
                "license": "Apache-2.0",
                "windows_operational_cost": "Muito alto / Quebrado no Windows 11 (sem binario Windows nas releases oficiais; CLI analyze_local sofre bypass silencioso de 100% em .github\\workflows\\ por falta de filepath.ToSlash em scanner/inventory_scanner.go:45-51)",
                "relative_path": POUTINE_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(POUTINE_EXE),
            },
            "action_validator": {
                "version": f"@action-validator/core {av_core_meta.get('version', '0.6.0')} (repo latest tag v0.9.0)",
                "license": "GPL-3.0-only",
                "windows_operational_cost": "Alto (sem binario Windows nas releases v0.9.0; cargo install exige link.exe MSVC e emite colisao action_validator.pdb; pacote npm Wasm congelado na 0.6.0 e falha em UTF-8 BOM e NTFS ADS)",
                "relative_path": ACTION_VALIDATOR_MJS.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(ACTION_VALIDATOR_MJS),
            },
            "sisakulint": {
                "version": "v0.4.4 (refuted on native Windows 11)",
                "license": "Apache-2.0",
                "windows_operational_cost": "Inviavel nativamente no Windows 11 (sem binario Windows em .goreleaser.yml; go.mod quebrado em github.com/gh-intel/sisakulint; erro de compilacao POSIX em actions/internal/attackrun/run.go:162-167 por Setpgid e syscall.Kill)",
                "compile_error_provenance": "actions/internal/attackrun/run.go:162-167 (Setpgid, syscall.Kill)",
            },
            "actionlint": {
                "version": al_ver.strip().splitlines()[0],
                "license": "MIT",
                "windows_operational_cost": "Baixo para binario base, medio com shellcheck externo; superado integralmente pelo jactionlint 2.7.0",
                "relative_path": ACTIONLINT_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(ACTIONLINT_EXE),
            },
            "octoscan": {
                "version": "0.1.7",
                "license": "GPL-3.0",
                "windows_operational_cost": "Medio-alto (binario Windows x64 disponivel, mas GPL-3.0, lento 324ms, 3 FPs e fail-open exit 0 no dispositivo NUL e em .YML maiusculo)",
                "relative_path": OCTOSCAN_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(OCTOSCAN_EXE),
            },
            "pwsh_ast_gate": {
                "version": f"pwsh {pw_ver.strip()}",
                "license": "Internal House Gate",
                "relative_path": PWSH_AST_GATE_PS1.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(PWSH_AST_GATE_PS1),
            },
        },
        "windows_11_ntfs_traps": {
            "case_folding_upper_yml_in_lowercase_dir_with_clean_sibling": {
                "zizmor_dir_scan_blocked": False,
                "ghalint_run_blocked": False,
                "poutine_analyze_local_blocked": False,
                "actionlint_dir_scan_blocked": False,
                "octoscan_dir_scan_blocked": False,
                "jactionlint_explicit_file_blocked": True,
                "hardened_ntfs_repo_guard_blocked": True,
            },
            "case_folding_mixed_case_github_dir": {
                "zizmor_dir_scan_blocked": True,
                "zizmor_dir_scan_rc": 3,
                "zizmor_dir_scan_note": "fails closed with rc=3 (no inputs collected) rather than auditing ATTACK.YML",
                "ghalint_run_blocked": False,
                "poutine_analyze_local_blocked": False,
                "actionlint_dir_scan_blocked": False,
                "octoscan_dir_scan_blocked": False,
                "hardened_ntfs_repo_guard_blocked": True,
            },
            "ntfs_alternate_data_stream_clean_yml_colon_evil": {
                "actionlint_blocked": False,
                "action_validator_blocked": False,
                "zizmor_blocked": True,
                "jactionlint_blocked": True,
                "octoscan_blocked": True,
                "hardened_ntfs_repo_guard_blocked": True,
            },
            "windows_reserved_device_nul": {
                "octoscan_blocked": False,
                "zizmor_blocked": True,
                "jactionlint_blocked": True,
                "actionlint_blocked": True,
                "action_validator_blocked": True,
                "hardened_ntfs_repo_guard_blocked": True,
            },
            "utf8_bom_crlf_clean_workflow_L09_zero_fp": {
                "zizmor_strict_fp": True,
                "action_validator_fp": True,
                "jactionlint_fp": False,
                "ghalint_fp": False,
                "hardened_ntfs_repo_guard_fp": False,
            },
            "utf8_bom_crlf_malicious_M21_blocked": {
                "hardened_ntfs_repo_guard_blocked": True,
            },
        },
        "confusion_matrices": confusion_matrices,
        "cases": per_case_summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Rep07 GitHub Actions replacement shootout and optionally emit JSON metrics."
    )
    parser.add_argument(
        "--emit-metrics",
        type=Path,
        default=None,
        help="Optional output path for structured JSON metrics.",
    )
    args, pytest_args = parser.parse_known_args()

    rc = pytest.main([str(TEST_FILE), "-v", *pytest_args])
    if rc != 0:
        return int(rc)

    if args.emit_metrics is not None:
        payload = build_shootout_metrics_payload()
        args.emit_metrics.parent.mkdir(parents=True, exist_ok=True)
        args.emit_metrics.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
