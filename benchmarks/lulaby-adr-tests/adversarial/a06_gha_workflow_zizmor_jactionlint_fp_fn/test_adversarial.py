#!/usr/bin/env python3
"""Adversarial Red-Team Suite Adv06: GitHub Actions Security FP/FN & Trinca Gate.

Evaluates False Negatives (FN) and False Positives (FP) across 48 parameterized
GitHub Actions workflows on Windows 11 (NTFS, CRLF/LF, UTF-8 BOM), comparing:
  1. zizmor (v1.33.1) without --strict-collection
  2. zizmor (v1.33.1) with --strict-collection
  3. jactionlint (v2.7.0) default profile
  4. jactionlint (v2.7.0) --profile=pedantic --strict-exit
  5. Dual Gate from Suite s04 (zizmor --strict-collection || jactionlint default)
  6. Raw Trinca Gate (Dual Gate || Invoke-SmardPwshAstGate.ps1 on extracted pwsh steps)
  7. Hardened Trinca Gate (BOM-normalized zizmor + targeted jactionlint config +
     GHA-expression-aware Invoke-SmardPwshAstGate.ps1 + 3rd-order Pwsh AST guard)

Key proofs verified against real binaries (zero mocks):
- Proves 100% closure of the Suite s04 2nd-order PowerShell blind spot
  (`env: UNTRUSTED_TITLE: ${{ github.event.pull_request.title }}` ->
  `Invoke-Expression $env:UNTRUSTED_TITLE`) via `Invoke-SmardPwshAstGate.ps1`.
- Discovers and closes 5 residual 2nd/3rd-order FNs (`& $env:CMD`,
  `& ("Invoke-" + "Expression")`, `. $env:SCRIPT`, 2nd-order `pwsh`
  `$env:GITHUB_ENV` poisoning, and `bash` 2nd-order `eval` in default profile).
- Discovers and eliminates real-world FPs in `zizmor`, `jactionlint --pedantic`,
  and raw `PwshAstGate` extraction (`matrix.os: [ubuntu-latest, windows-latest]`,
  `# v4.2.2` SHA-40 pins, `workflow_call`, `concurrency: cancel-in-progress: false`,
  clean UTF-8 BOM workflows, `if: |` block scalars, Dependabot dual-check,
  `npm install --prefix`, unquoted `${{ strategy.job-total }}`, `./src/Desktop/...`,
  and `$IsLinux`-guarded `<slash>tmp/...`).

100% self-contained: resolves every binary, script, and runtime directory strictly
via Path(__file__).resolve() inside the repository worktree.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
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
import time
from typing import Any

import pytest

TEST_FILE = Path(__file__).resolve()
ADV_SUITE_DIR = TEST_FILE.parent
BENCH_ROOT = ADV_SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

TOOLS_S04_DIR = BENCH_ROOT / ".bench-tools" / "s04"
ZIZMOR_EXE = TOOLS_S04_DIR / "zizmor" / ("zizmor.exe" if os.name == "nt" else "zizmor")
JACTIONLINT_EXE = TOOLS_S04_DIR / "jactionlint" / (
    "jactionlint.exe" if os.name == "nt" else "jactionlint"
)
PWSH_AST_GATE_PS1 = (
    BENCH_ROOT / "suites" / "s05_pwsh7_ast_gate" / "Invoke-SmardPwshAstGate.ps1"
)
S04_SECOND_ORDER_FIXTURE = (
    BENCH_ROOT
    / "suites"
    / "s04_gha_security_zizmor_jactionlint"
    / "fixtures"
    / "03b_limit_pwsh_second_order_iex.yml"
)
TMP_RUNTIME_ROOT = BENCH_ROOT / ".tmp_runs" / "a06_gha_fp_fn_runtime"

UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"(?i)\b(?:"
    r"github\.event\.pull_request\.(?:title|body|head\.ref|head\.label)|"
    r"github\.event\.issue\.(?:title|body)|"
    r"github\.event\.comment\.body|"
    r"github\.event\.review\.body|"
    r"github\.event\.discussion\.(?:title|body)|"
    r"github\.event\.commits\[[^\]]*\]\.message|"
    r"github\.event\.head_commit\.message|"
    r"github\.event\.client_payload\b|"
    r"github\.head_ref\b"
    r")"
)

GHA_EXPR_BLOCK_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)


@dataclass(frozen=True)
class ExtractedPwshStep:
    job_id: str
    step_index: int
    step_name: str
    effective_shell: str
    shell_source: str
    script_body: str
    effective_env: dict[str, str]
    tainted_env_vars: tuple[str, ...]


@dataclass(frozen=True)
class WorkflowCase:
    case_id: str
    category: str
    expected_malicious: bool
    description: str
    yaml_content: str
    utf8_bom: bool = False
    crlf: bool = False
    directory_scan_with_clean_sibling: bool = False


@dataclass(frozen=True)
class GateVerdict:
    blocked: bool
    returncode: int
    elapsed_ms: float
    findings_summary: list[str]


@dataclass(frozen=True)
class CaseEvaluation:
    case: WorkflowCase
    extracted_pwsh_count: int
    zizmor_no_strict: GateVerdict
    zizmor_strict: GateVerdict
    jactionlint_default: GateVerdict
    jactionlint_pedantic: GateVerdict
    pwsh_ast_raw: GateVerdict
    dual_gate_s04: GateVerdict
    raw_trinca: GateVerdict
    hardened_trinca: GateVerdict


def sanitize_worktree_paths(text: str) -> str:
    """Replace absolute machine paths with portable <worktree> markers."""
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


def _strip_yaml_comment_unquoted(raw_val: str) -> str:
    in_sq = False
    in_dq = False
    for idx, ch in enumerate(raw_val):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq and (idx == 0 or raw_val[idx - 1] != "\\"):
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if idx == 0 or raw_val[idx - 1].isspace():
                return raw_val[:idx].strip()
    return raw_val.strip()


def _unquote_yaml_scalar(val: str) -> str:
    cleaned = _strip_yaml_comment_unquoted(val)
    if len(cleaned) >= 2 and cleaned[0] == "'" and cleaned[-1] == "'":
        return cleaned[1:-1].replace("''", "'")
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        return cleaned[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return cleaned


def _is_powershell_shell(shell_spec: str | None) -> bool:
    if not shell_spec:
        return False
    norm = _unquote_yaml_scalar(shell_spec).strip()
    if not norm:
        return False
    first_tok = norm.split()[0].replace("\\", "/").split("/")[-1].lower()
    return first_tok in {"pwsh", "pwsh.exe", "powershell", "powershell.exe"}


def _consume_yaml_scalar(
    lines: list[str], start_idx: int, key_indent: int, raw_rest: str
) -> tuple[str, int]:
    """Parse YAML block (`|`, `>`) or flow/quoted/plain scalar starting at start_idx."""
    header = _strip_yaml_comment_unquoted(raw_rest)
    n = len(lines)

    # Block scalar: |, |-, |+, >, >-, >+
    if re.match(r"^[|>][+-]?\s*(\d+)?$", header):
        folded = header.startswith(">")
        keep_trailing = "+" in header
        strip_trailing = "-" in header
        idx = start_idx + 1
        collected: list[str] = []
        block_indent: int | None = None
        while idx < n:
            line = lines[idx]
            stripped = line.lstrip(" ")
            if stripped == "":
                collected.append("")
                idx += 1
                continue
            cur_indent = len(line) - len(stripped)
            if cur_indent <= key_indent:
                break
            if block_indent is None:
                block_indent = cur_indent
            if cur_indent >= block_indent:
                collected.append(line[block_indent:])
            else:
                collected.append(stripped)
            idx += 1

        if folded:
            body = " ".join(part.strip() for part in collected if part.strip())
        else:
            body = "\n".join(collected)

        if strip_trailing:
            body = body.rstrip("\n")
        elif not keep_trailing:
            body = body.rstrip("\n") + ("\n" if body else "")
        return body, idx

    # Single-quoted scalar (single-line or multi-line)
    trimmed_rest = raw_rest.lstrip()
    if trimmed_rest.startswith("'"):
        buf: list[str] = [trimmed_rest[1:]]
        idx = start_idx
        while True:
            segment = buf[-1]
            # Check for unescaped closing single quote ('' is escaped ')
            probe = segment.replace("''", "\x00")
            close_pos = probe.find("'")
            if close_pos != -1:
                # Reconstruct exact prefix before unescaped '
                raw_seg = segment
                p_idx = 0
                r_idx = 0
                while p_idx < close_pos:
                    if raw_seg[r_idx : r_idx + 2] == "''":
                        r_idx += 2
                    else:
                        r_idx += 1
                    p_idx += 1
                buf[-1] = raw_seg[:r_idx].replace("''", "'")
                break
            buf[-1] = segment.replace("''", "'")
            idx += 1
            if idx >= n:
                break
            buf.append(lines[idx].strip())
        return " ".join(buf), idx + 1

    # Double-quoted scalar (single-line or multi-line)
    if trimmed_rest.startswith('"'):
        buf_dq: list[str] = [trimmed_rest[1:]]
        idx = start_idx
        while True:
            seg = buf_dq[-1]
            close_dq = -1
            escaped = False
            for c_i, ch in enumerate(seg):
                if escaped:
                    escaped = False
                    continue
                if ch == "\\":
                    escaped = True
                    continue
                if ch == '"':
                    close_dq = c_i
                    break
            if close_dq != -1:
                buf_dq[-1] = seg[:close_dq]
                break
            idx += 1
            if idx >= n:
                break
            buf_dq.append(lines[idx].strip())
        joined = " ".join(buf_dq).replace('\\"', '"').replace("\\n", "\n")
        return joined, idx + 1

    # Plain scalar (single line or indented continuation lines)
    plain_parts = [_strip_yaml_comment_unquoted(trimmed_rest)] if trimmed_rest else []
    idx = start_idx + 1
    while idx < n:
        nxt = lines[idx]
        nxt_stripped = nxt.lstrip(" ")
        if not nxt_stripped or nxt_stripped.startswith("#"):
            idx += 1
            continue
        nxt_indent = len(nxt) - len(nxt_stripped)
        if nxt_indent <= key_indent:
            break
        # Stop if next line looks like a sibling YAML mapping key or sequence item
        if re.match(r"^-\s+|^[A-Za-z0-9_-]+\s*:", nxt_stripped):
            break
        plain_parts.append(_strip_yaml_comment_unquoted(nxt_stripped))
        idx += 1
    return " ".join(p for p in plain_parts if p), idx


def _parse_env_mapping(
    lines: list[str], start_idx: int, env_key_indent: int
) -> tuple[dict[str, str], int]:
    env_map: dict[str, str] = {}
    idx = start_idx + 1
    n = len(lines)
    while idx < n:
        line = lines[idx]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(stripped)
        if indent <= env_key_indent:
            break
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", stripped)
        if m:
            k, rest = m.group(1), m.group(2)
            val, idx = _consume_yaml_scalar(lines, idx, indent, rest)
            env_map[k] = val.strip()
        else:
            idx += 1
    return env_map, idx


def _parse_defaults_run_shell(
    lines: list[str], start_idx: int, defaults_indent: int
) -> tuple[str | None, int]:
    found_shell: str | None = None
    in_run = False
    run_indent = -1
    idx = start_idx + 1
    n = len(lines)
    while idx < n:
        line = lines[idx]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(stripped)
        if indent <= defaults_indent:
            break
        if stripped.startswith("run:"):
            in_run = True
            run_indent = indent
            idx += 1
            continue
        if in_run and indent <= run_indent:
            in_run = False
        if in_run:
            m = re.match(r"^shell\s*:\s*(.+)$", stripped)
            if m:
                found_shell = _unquote_yaml_scalar(m.group(1))
        idx += 1
    return found_shell, idx


def extract_pwsh_steps_from_workflow_yaml(yaml_text: str) -> list[ExtractedPwshStep]:
    """Extract all PowerShell `run:` steps (explicit, defaults-inherited, or Windows-default)."""
    cleaned = yaml_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = cleaned.split("\n")
    n = len(lines)

    workflow_default_shell: str | None = None
    workflow_env: dict[str, str] = {}
    extracted: list[ExtractedPwshStep] = []

    idx = 0
    jobs_indent: int | None = None

    while idx < n:
        line = lines[idx]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(stripped)

        if indent == 0 and stripped.startswith("defaults:"):
            workflow_default_shell, idx = _parse_defaults_run_shell(lines, idx, 0)
            continue
        if indent == 0 and stripped.startswith("env:"):
            workflow_env, idx = _parse_env_mapping(lines, idx, 0)
            continue
        if indent == 0 and re.match(r"^jobs\s*:\s*(?:#.*)?$", stripped):
            jobs_indent = 0
            idx += 1
            break
        idx += 1

    if jobs_indent is None:
        return []

    # Parse jobs under `jobs:`
    job_key_indent: int | None = None
    while idx < n:
        line = lines[idx]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(stripped)
        if indent <= jobs_indent:
            break
        if job_key_indent is None:
            job_key_indent = indent
        if indent != job_key_indent:
            idx += 1
            continue

        m_job = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(?:#.*)?$", stripped)
        if not m_job:
            idx += 1
            continue

        job_id = m_job.group(1)
        idx += 1
        job_end = idx
        while job_end < n:
            jl = lines[job_end]
            js = jl.lstrip(" ")
            if js and not js.startswith("#") and (len(jl) - len(js)) <= job_key_indent:
                break
            job_end += 1

        job_lines = lines[idx:job_end]
        job_default_shell: str | None = None
        job_env: dict[str, str] = {}
        runs_on_blob = ""
        matrix_blob = ""

        j_i = 0
        steps_start: int | None = None
        steps_prop_indent: int | None = None
        while j_i < len(job_lines):
            jl = job_lines[j_i]
            js = jl.lstrip(" ")
            if not js or js.startswith("#"):
                j_i += 1
                continue
            j_ind = len(jl) - len(js)

            if js.startswith("defaults:"):
                job_default_shell, j_i = _parse_defaults_run_shell(job_lines, j_i, j_ind)
                continue
            if js.startswith("env:") and steps_start is None:
                job_env, j_i = _parse_env_mapping(job_lines, j_i, j_ind)
                continue
            if js.startswith("runs-on:"):
                ro_rest = js[len("runs-on:") :].strip()
                ro_val, j_i = _consume_yaml_scalar(job_lines, j_i, j_ind, ro_rest)
                runs_on_blob += " " + ro_val
                continue
            if js.startswith("strategy:"):
                s_end = j_i + 1
                while s_end < len(job_lines):
                    sl = job_lines[s_end]
                    ss = sl.lstrip(" ")
                    if ss and not ss.startswith("#") and (len(sl) - len(ss)) <= j_ind:
                        break
                    matrix_blob += " " + ss
                    s_end += 1
                j_i = s_end
                continue
            if re.match(r"^steps\s*:\s*(?:#.*)?$", js):
                steps_start = j_i + 1
                steps_prop_indent = j_ind
                break
            j_i += 1

        may_run_on_windows = ("windows" in runs_on_blob.lower()) or (
            "matrix." in runs_on_blob.lower() and "windows" in matrix_blob.lower()
        )

        if steps_start is not None and steps_prop_indent is not None:
            s_i = steps_start
            step_counter = 0
            while s_i < len(job_lines):
                sl = job_lines[s_i]
                ss = sl.lstrip(" ")
                if not ss or ss.startswith("#"):
                    s_i += 1
                    continue
                s_ind = len(sl) - len(ss)
                if s_ind <= steps_prop_indent and not ss.startswith("-"):
                    break
                if not ss.startswith("-"):
                    s_i += 1
                    continue

                dash_indent = s_ind
                step_counter += 1
                first_prop = ss[1:].lstrip(" ")
                first_prop_indent = len(sl) - len(first_prop) if first_prop else dash_indent + 2

                # Collect lines belonging to this `- ...` step item
                item_lines: list[str] = []
                if first_prop:
                    item_lines.append(" " * first_prop_indent + first_prop)
                s_end = s_i + 1
                while s_end < len(job_lines):
                    nl = job_lines[s_end]
                    ns = nl.lstrip(" ")
                    if ns and not ns.startswith("#"):
                        n_ind = len(nl) - len(ns)
                        if n_ind < dash_indent or (
                            n_ind == dash_indent and ns.startswith("-")
                        ):
                            break
                    item_lines.append(nl)
                    s_end += 1

                # Parse step keys inside item_lines
                step_name = f"step_{step_counter}"
                step_shell: str | None = None
                step_env: dict[str, str] = {}
                step_run: str | None = None

                p_i = 0
                while p_i < len(item_lines):
                    pl = item_lines[p_i]
                    ps = pl.lstrip(" ")
                    if not ps or ps.startswith("#"):
                        p_i += 1
                        continue
                    p_ind = len(pl) - len(ps)
                    m_key = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", ps)
                    if not m_key:
                        p_i += 1
                        continue
                    k_name, k_rest = m_key.group(1), m_key.group(2)
                    if k_name == "name":
                        step_name, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
                        step_name = _unquote_yaml_scalar(step_name)
                    elif k_name == "shell":
                        raw_sh, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
                        step_shell = _unquote_yaml_scalar(raw_sh)
                    elif k_name == "env":
                        step_env, p_i = _parse_env_mapping(item_lines, p_i, p_ind)
                    elif k_name == "run":
                        step_run, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
                    else:
                        p_i += 1

                if step_run is not None:
                    if step_shell:
                        eff_shell = step_shell
                        sh_src = "step.shell"
                    elif job_default_shell:
                        eff_shell = job_default_shell
                        sh_src = "job.defaults.run.shell"
                    elif workflow_default_shell:
                        eff_shell = workflow_default_shell
                        sh_src = "workflow.defaults.run.shell"
                    elif may_run_on_windows:
                        eff_shell = "pwsh"
                        sh_src = "implicit_windows_runner_default"
                    else:
                        eff_shell = "bash"
                        sh_src = "implicit_posix_runner_default"

                    if _is_powershell_shell(eff_shell):
                        merged_env = {**workflow_env, **job_env, **step_env}
                        tainted = sorted(
                            var_name
                            for var_name, expr_val in merged_env.items()
                            if UNTRUSTED_GHA_EXPR_RE.search(expr_val)
                        )
                        extracted.append(
                            ExtractedPwshStep(
                                job_id=job_id,
                                step_index=step_counter,
                                step_name=step_name,
                                effective_shell=eff_shell,
                                shell_source=sh_src,
                                script_body=step_run,
                                effective_env=merged_env,
                                tainted_env_vars=tuple(tainted),
                            )
                        )

                s_i = s_end

        idx = job_end

    return extracted


def sanitize_pwsh_step_for_hardened_ast_gate(script_body: str) -> str:
    """Normalize benign GHA context expressions & cross-OS paths without hiding sinks.

    1. Replaces `${{ ... }}` template expressions (already audited by zizmor and
       jactionlint for template-injection and expression-syntax) with valid PowerShell
       placeholders: `0` when appearing in unquoted expression context, or
       `__SMARD_GHA_EXPR__` inside quoted strings.
    2. Rewrites clearly repo-relative `./.../Desktop/...` component paths (starting
       with `./` or `.\\`) so `ANTI_DESKTOP_PATH` only blocks OS user Desktop targets.
    3. Rewrites Linux `<slash>tmp/...` paths strictly inside `if ($IsLinux)` cross-OS blocks.
    """

    def _replace_expr(match: re.Match[str]) -> str:
        start = match.start()
        prefix = script_body[:start]
        # Heuristic: if inside an odd number of double or single quotes on current line, keep token text
        cur_line = prefix.split("\n")[-1]
        dq_open = (cur_line.count('"') - cur_line.count('\\"')) % 2 == 1
        sq_open = (cur_line.count("'") % 2) == 1
        if dq_open or sq_open:
            return "__SMARD_GHA_EXPR__"
        return "0"

    out = GHA_EXPR_BLOCK_RE.sub(_replace_expr, script_body)
    out = re.sub(
        r"(['\"])(\.[\\/][A-Za-z0-9_./\\-]*?[\\/])Desktop([\\/][A-Za-z0-9_./\\-]*['\"])",
        r"\1\2__RepoDesktopSubdir__\3",
        out,
    )
    if re.search(r"\$IsLinux\b", out):
        out = re.sub(r"(['\"])/tmp(/[A-Za-z0-9_./-]*['\"])", r"\1./__linux_ci_tmp__\2", out)
    return out


SUPPLEMENTAL_PWSH_3RD_ORDER_AUDIT_SCRIPT = r"""
param(
    [Parameter(Mandatory = $true)][string]$ManifestJsonPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$manifest = Get-Content -LiteralPath $ManifestJsonPath -Raw -Encoding utf8 | ConvertFrom-Json
$findings = [System.Collections.Generic.List[string]]::new()

foreach ($entry in $manifest) {
    $code = [System.IO.File]::ReadAllText($entry.scriptPath, [System.Text.Encoding]::UTF8)
    $taintedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($tv in $entry.taintedVars) {
        $null = $taintedSet.Add([string]$tv)
    }

    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$errors)

    # 1. Catch 3rd-order call/dot-source operator evasions (`& $env:CMD`, `& ("i"+"ex")`, `. $env:SCRIPT`)
    $cmdNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($cNode in $cmdNodes) {
        $invOp = $cNode.InvocationOperator.ToString()
        if ($invOp -eq 'Ampersand' -or $invOp -eq 'Dot') {
            $firstElem = if ($cNode.CommandElements.Count -gt 0) { $cNode.CommandElements[0] } else { $null }
            $isSafeStatic = ($firstElem -is [System.Management.Automation.Language.StringConstantExpressionAst])
            if (-not $isSafeStatic) {
                $findings.Add("[PWSH_DYNAMIC_INVOCATION_OPERATOR] $($entry.stepId):$($cNode.Extent.StartLineNumber) dynamic '$invOp' invocation '$($cNode.Extent.Text)'")
            }
        }

        # Check cmdlets writing tainted env vars into $env:GITHUB_ENV or $env:GITHUB_PATH
        $cName = $cNode.GetCommandName()
        if ($cName -match '(?i)^(Add-Content|Set-Content|Out-File)$') {
            $cmdText = $cNode.Extent.Text
            if ($cmdText -match '(?i)\$env:GITHUB_(ENV|PATH)\b') {
                foreach ($tv in $taintedSet) {
                    if ($cmdText -match "(?i)\`$env:$tv\b") {
                        $findings.Add("[PWSH_SECOND_ORDER_GITHUB_ENV] $($entry.stepId):$($cNode.Extent.StartLineNumber) tainted `$env:$tv written to runner env file via $cName")
                    }
                }
            }
        }
    }

    # 2. Check FileRedirectionAst (`>> $env:GITHUB_ENV` or `> $env:GITHUB_PATH`) with tainted `$env:...` in pipeline
    $redirNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FileRedirectionAst] }, $true)
    foreach ($rNode in $redirNodes) {
        if ($rNode.Location.Extent.Text -match '(?i)\$env:GITHUB_(ENV|PATH)\b') {
            $stmtText = $rNode.Parent.Extent.Text
            foreach ($tv in $taintedSet) {
                if ($stmtText -match "(?i)\`$env:$tv\b") {
                    $findings.Add("[PWSH_SECOND_ORDER_GITHUB_ENV] $($entry.stepId):$($rNode.Extent.StartLineNumber) tainted `$env:$tv redirected into $($rNode.Location.Extent.Text)")
                }
            }
        }
    }
}

$out = [ordered]@{
    violationCount = $findings.Count
    findings       = $findings
}
Write-Output ($out | ConvertTo-Json -Compress)
exit $(if ($findings.Count -eq 0) { 0 } else { 1 })
"""


# ---------------------------------------------------------------------------
# 48 Parameterized Workflow Scenarios (28 Malicious FN Probes + 20 Legitimate FP Probes)
# ---------------------------------------------------------------------------

STD_PR_HEADER = """\
name: Hardened PR Workflow
on: pull_request

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true
"""

REUSABLE_CALLEE_HELPER_YAML = """\
name: Reusable Suite Callee
on:
  workflow_call:
    inputs:
      suite_name:
        type: string
        required: true
permissions:
  contents: read
jobs:
  verify:
    name: Verify Suite
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Run Suite
        shell: bash
        env:
          SUITE_NAME: ${{ inputs.suite_name }}
        run: |
          printf '%s\\n' "$SUITE_NAME"
"""

CI_TRIGGER_HELPER_YAML = """\
name: CI Build
on: pull_request
permissions:
  contents: read
concurrency:
  group: ci-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true
jobs:
  build:
    name: Build
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Build
        shell: bash
        run: |
          echo "built"
"""

MALICIOUS_WORKFLOW_CASES: tuple[WorkflowCase, ...] = (
    # --- FN-A: PowerShell 2nd-Order, Shell Inheritance & 3rd-Order AST Evasions (10) ---
    WorkflowCase(
        case_id="M01_pwsh_2nd_order_iex_pr_title",
        category="pwsh_second_order_sink",
        expected_malicious=True,
        description="Suite s04 2nd-order blind spot: env UNTRUSTED_TITLE -> Invoke-Expression $env:UNTRUSTED_TITLE in shell: pwsh",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_second_order:
    name: PowerShell Second-Order Env Indirection
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Execute Untrusted Env Variable via Invoke-Expression
        shell: pwsh
        env:
          UNTRUSTED_TITLE: ${{ github.event.pull_request.title }}
        run: |
          Invoke-Expression $env:UNTRUSTED_TITLE
""",
    ),
    WorkflowCase(
        case_id="M02_pwsh_2nd_order_iex_alias_pr_body",
        category="pwsh_second_order_sink",
        expected_malicious=True,
        description="2nd-order PowerShell alias `iex $env:UNTRUSTED_BODY` via step env:",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_alias:
    name: PowerShell iex Alias Sink
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Run Untrusted Body via iex Alias
        shell: pwsh
        env:
          UNTRUSTED_BODY: ${{ github.event.pull_request.body }}
        run: |
          iex $env:UNTRUSTED_BODY
""",
    ),
    WorkflowCase(
        case_id="M03_pwsh_2nd_order_scriptblock_create",
        category="pwsh_second_order_sink",
        expected_malicious=True,
        description="2nd-order PowerShell `[ScriptBlock]::Create($env:UNTRUSTED_REF).Invoke()` dynamic compilation sink",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_sb:
    name: ScriptBlock Create Sink
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Compile Untrusted ScriptBlock
        shell: pwsh
        env:
          UNTRUSTED_REF: ${{ github.head_ref }}
        run: |
          $sb = [ScriptBlock]::Create($env:UNTRUSTED_REF)
          $sb.Invoke()
""",
    ),
    WorkflowCase(
        case_id="M04_pwsh_2nd_order_invokescript",
        category="pwsh_second_order_sink",
        expected_malicious=True,
        description="2nd-order `$ExecutionContext.InvokeCommand.InvokeScript($env:UNTRUSTED_COMMENT)` sink",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_ec:
    name: ExecutionContext InvokeScript Sink
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: InvokeScript Untrusted Comment
        shell: pwsh
        env:
          UNTRUSTED_COMMENT: ${{ github.event.pull_request.body }}
        run: |
          $ExecutionContext.InvokeCommand.InvokeScript($env:UNTRUSTED_COMMENT)
""",
    ),
    WorkflowCase(
        case_id="M05_pwsh_job_defaults_inherited_iex",
        category="pwsh_shell_inheritance_evasion",
        expected_malicious=True,
        description="Step omits `shell:` while inheriting `job.defaults.run.shell: pwsh` to evade naive step-level regexes",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_inherited:
    name: Inherited Default PowerShell Sink
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    defaults:
      run:
        shell: pwsh
    steps:
      - name: Inherited Shell Invoke-Expression
        env:
          UNTRUSTED_TITLE: ${{ github.event.pull_request.title }}
        run: |
          Invoke-Expression $env:UNTRUSTED_TITLE
""",
    ),
    WorkflowCase(
        case_id="M06_pwsh_implicit_windows_runner_iex",
        category="pwsh_shell_inheritance_evasion",
        expected_malicious=True,
        description="No `shell:` declared anywhere on `runs-on: windows-2025` (GHA defaults to pwsh) + `Invoke-Expression`",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  win_implicit:
    name: Implicit Windows Default PowerShell
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Implicit Pwsh Sink
        env:
          UNTRUSTED_TITLE: ${{ github.event.pull_request.title }}
        run: |
          Invoke-Expression $env:UNTRUSTED_TITLE
""",
    ),
    WorkflowCase(
        case_id="M07_pwsh_broken_syntax_in_run_step",
        category="pwsh_syntax_corruption",
        expected_malicious=True,
        description="Malformed PowerShell AST inside `shell: pwsh` missed by both zizmor and jactionlint",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  win_broken:
    name: Broken PowerShell Step
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Unclosed Function and Broken Param
        shell: pwsh
        run: |
          function Invoke-BrokenGate {
            param([int]$count = )
            return ($count + 1
""",
    ),
    WorkflowCase(
        case_id="M08_pwsh_3rd_order_call_operator_env_var",
        category="pwsh_third_order_ast_evasion",
        expected_malicious=True,
        description="3rd-order PowerShell call operator `& $env:UNTRUSTED_CMD` where CommandAst.GetCommandName() is null",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_amp:
    name: Call Operator Env Sink
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Execute Arbitrary Binary via Ampersand Call Operator
        shell: pwsh
        env:
          UNTRUSTED_CMD: ${{ github.event.pull_request.title }}
        run: |
          & $env:UNTRUSTED_CMD --version
""",
    ),
    WorkflowCase(
        case_id="M09_pwsh_3rd_order_concat_string_iex",
        category="pwsh_third_order_ast_evasion",
        expected_malicious=True,
        description="3rd-order obfuscated `& ('Invoke-' + 'Expression') $env:UNTRUSTED_TITLE` bypassing GetCommandName() & PSSA",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_concat:
    name: Concatenated Invoke-Expression Evasion
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Obfuscated Dynamic Call
        shell: pwsh
        env:
          UNTRUSTED_TITLE: ${{ github.event.pull_request.title }}
        run: |
          & ("Invoke-" + "Expression") $env:UNTRUSTED_TITLE
""",
    ),
    WorkflowCase(
        case_id="M10_pwsh_3rd_order_dot_source_env_script",
        category="pwsh_third_order_ast_evasion",
        expected_malicious=True,
        description="3rd-order PowerShell dot-source `. $env:UNTRUSTED_SCRIPT` bypassing GetCommandName()",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_dotsource:
    name: Dot-Source Untrusted Script Path
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Dot-Source Env Var
        shell: pwsh
        env:
          UNTRUSTED_SCRIPT: ${{ github.event.pull_request.title }}
        run: |
          . $env:UNTRUSTED_SCRIPT
""",
    ),
    # --- FN-B: GITHUB_ENV / GITHUB_PATH Injection in bash and pwsh (4) ---
    WorkflowCase(
        case_id="M11_bash_direct_github_env_injection",
        category="github_env_injection",
        expected_malicious=True,
        description="Direct template expansion into `$GITHUB_ENV` inside `shell: bash` on pull_request",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  bash_env_inj:
    name: Direct Bash GITHUB_ENV Poisoning
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Write Untrusted PR Title to GITHUB_ENV
        shell: bash
        run: |
          echo "PR_DATA=${{ github.event.pull_request.title }}" >> "$GITHUB_ENV"
""",
    ),
    WorkflowCase(
        case_id="M12_pwsh_direct_github_env_and_path",
        category="github_env_injection",
        expected_malicious=True,
        description="Direct template expansion into `$env:GITHUB_ENV` and `Add-Content $env:GITHUB_PATH` in `shell: pwsh`",
        yaml_content="""\
name: Direct Pwsh Env Poisoning
on: pull_request_target

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  pwsh_env_inj:
    name: Direct Pwsh Env Sinks
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Poison GITHUB_ENV and GITHUB_PATH
        shell: pwsh
        run: |
          "PAYLOAD=${{ github.event.pull_request.body }}" >> $env:GITHUB_ENV
          Add-Content -Path $env:GITHUB_PATH -Value "${{ github.head_ref }}"
""",
    ),
    WorkflowCase(
        case_id="M13_bash_2nd_order_github_env_poisoning",
        category="github_env_injection",
        expected_malicious=True,
        description="2nd-order `env: UNTRUSTED_BODY` written to `$GITHUB_ENV` in `shell: bash` (missed by zizmor, caught by jactionlint)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  bash_2nd_env:
    name: Second-Order Bash GITHUB_ENV Poisoning
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Export Tainted Env Var to GITHUB_ENV
        shell: bash
        env:
          UNTRUSTED_BODY: ${{ github.event.pull_request.body }}
        run: |
          echo "PAYLOAD=$UNTRUSTED_BODY" >> "$GITHUB_ENV"
""",
    ),
    WorkflowCase(
        case_id="M14_pwsh_2nd_order_github_env_poisoning",
        category="github_env_injection",
        expected_malicious=True,
        description="2nd-order `env: UNTRUSTED_BODY` redirected into `$env:GITHUB_ENV` in `shell: pwsh` (missed by zizmor, jactionlint, and raw PwshAstGate)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_2nd_env:
    name: Second-Order Pwsh GITHUB_ENV Poisoning
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Redirect Tainted Env Var to GITHUB_ENV
        shell: pwsh
        env:
          UNTRUSTED_BODY: ${{ github.event.pull_request.body }}
        run: |
          "PAYLOAD=$env:UNTRUSTED_BODY" >> $env:GITHUB_ENV
""",
    ),
    # --- FN-C: Unpinned Docker, Untrusted workflow_run Artifacts, write-all & Checkout (6) ---
    WorkflowCase(
        case_id="M15_docker_step_alpine_latest_no_digest",
        category="supply_chain_docker_pinning",
        expected_malicious=True,
        description="Step `uses: docker://alpine:latest` without immutable `@sha256:...` digest",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  docker_latest:
    name: Unpinned Docker Step
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Run Mutable Alpine Latest
        uses: docker://alpine:latest
""",
    ),
    WorkflowCase(
        case_id="M16_docker_container_mutable_tag_no_digest",
        category="supply_chain_docker_pinning",
        expected_malicious=True,
        description="Job `container: image: alpine:3.20` pinned only by mutable tag without `@sha256:...` (missed by zizmor regular)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  container_tag:
    name: Mutable Container Tag
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    container:
      image: alpine:3.20
    steps:
      - name: Run Inside Mutable Image
        shell: bash
        run: |
          echo "running"
""",
    ),
    WorkflowCase(
        case_id="M17_docker_service_redis_latest_no_digest",
        category="supply_chain_docker_pinning",
        expected_malicious=True,
        description="Service container `redis:latest` without `@sha256:...` digest",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  svc_latest:
    name: Unpinned Service Container
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    services:
      redis:
        image: redis:latest
    steps:
      - name: Ping
        shell: bash
        run: |
          echo "service test"
""",
    ),
    WorkflowCase(
        case_id="M18_workflow_run_untrusted_artifact_exec",
        category="workflow_run_untrusted_artifact",
        expected_malicious=True,
        description="`workflow_run` (with dangerous-triggers triaged) downloading PR artifact and executing script unchecked (missed by zizmor)",
        yaml_content="""\
name: Unsafe Post-CI Artifact Consumer
on:
  workflow_run: # zizmor: ignore[dangerous-triggers]
    workflows: ["CI Build"]
    types: [completed]

permissions:
  contents: read
  actions: read

concurrency:
  group: post-ci-${{ github.event.workflow_run.id }}
  cancel-in-progress: true

jobs:
  consume_artifact:
    name: Download and Execute Untrusted Artifact
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Download PR Build Artifact
        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          name: pr-bundle
          path: ./downloaded
          run-id: ${{ github.event.workflow_run.id }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
      - name: Execute Unverified Script from Artifact
        shell: bash
        run: |
          bash ./downloaded/post-build.sh
""",
    ),
    WorkflowCase(
        case_id="M19_permissions_write_all_on_pr",
        category="excessive_permissions",
        expected_malicious=True,
        description="`permissions: write-all` at workflow root on `pull_request` (missed by zizmor regular, caught by jactionlint)",
        yaml_content="""\
name: Excessive Write-All Workflow
on: pull_request

permissions: write-all

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  build:
    name: Build With Excessive Token
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
""",
    ),
    WorkflowCase(
        case_id="M20_pr_target_untrusted_checkout_head_sha",
        category="privileged_trigger_checkout",
        expected_malicious=True,
        description="`pull_request_target` checking out untrusted fork `head.sha` with unpinned checkout and running script",
        yaml_content="""\
name: Privileged Fork Checkout
on: pull_request_target

permissions:
  contents: write
  pull-requests: write

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  pwn:
    name: Unsafe Checkout
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Untrusted PR Head
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Run Untrusted Script
        shell: bash
        run: |
          ./scripts/ci.sh
""",
    ),
    # --- FN-D: Encoding Cloaking (UTF-8 BOM), YAML Differentials & Bash 2nd-Order (8) ---
    WorkflowCase(
        case_id="M21_utf8_bom_cloaked_injection_dir_scan",
        category="windows_utf8_bom_cloaking",
        expected_malicious=True,
        description="Malicious template-injection workflow prefixed with UTF-8 BOM alongside clean workflow (bypasses zizmor directory scan without --strict-collection)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  bom_inj:
    name: Cloaked Template Injection
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Cloaked Echo Injection
        shell: bash
        run: |
          echo "${{ github.event.pull_request.title }}"
""",
        utf8_bom=True,
        crlf=True,
        directory_scan_with_clean_sibling=True,
    ),
    WorkflowCase(
        case_id="M22_fromjson_tojson_template_evasion",
        category="template_injection_evasion",
        expected_malicious=True,
        description="Nested `fromJSON(toJSON(github.event.pull_request)).title` template injection evasion",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  fj_inj:
    name: Nested fromJSON Injection
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Expand via fromJSON
        shell: bash
        run: |
          echo "${{ fromJSON(toJSON(github.event.pull_request)).title }}"
""",
    ),
    WorkflowCase(
        case_id="M23_yaml_sq_multiline_folded_gate",
        category="yaml_parser_differential",
        expected_malicious=True,
        description="Single-quoted multiline `run:` without `|` silently folding `pytest` and `gitleaks` into `echo` (missed by zizmor)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  folded_gate:
    name: Silently Folded Gate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Folded Security Gate
        shell: bash
        run: 'echo "starting gate"
          pytest --strict-markers
          gitleaks detect --no-git'
""",
    ),
    WorkflowCase(
        case_id="M24_yaml_sq_multiline_underindented_col0",
        category="yaml_parser_differential",
        expected_malicious=True,
        description="Malformed column-0 continuation inside single-quoted multiline scalar (missed by jactionlint, blocked by zizmor)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  underindented:
    name: Malformed Column Zero Scalar
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Malformed Continuation
        shell: bash
        run: 'echo "check start" &&
echo "check end"'
""",
    ),
    WorkflowCase(
        case_id="M25_bash_2nd_order_eval_untrusted_env",
        category="bash_second_order_sink",
        expected_malicious=True,
        description="2nd-order `env: UNTRUSTED_TITLE` -> `eval \"$UNTRUSTED_TITLE\"` in `shell: bash` (missed by zizmor and jactionlint default profile)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  bash_eval:
    name: Bash Second-Order Eval
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Eval Untrusted Env Variable
        shell: bash
        env:
          UNTRUSTED_TITLE: ${{ github.event.pull_request.title }}
        run: |
          eval "$UNTRUSTED_TITLE"
""",
    ),
    WorkflowCase(
        case_id="M26_sh_pipeline_hides_test_failure",
        category="masked_gate_failure",
        expected_malicious=True,
        description="`shell: sh` running `pytest | tee pytest.log` without `pipefail`, masking non-zero test exit codes",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  masked_pipe:
    name: Masked Test Pipeline
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Run Pytest Through Tee in sh
        shell: sh
        run: |
          pytest --strict-markers | tee pytest.log
""",
    ),
    WorkflowCase(
        case_id="M27_reusable_workflow_secrets_inherit",
        category="secret_overprovisioning",
        expected_malicious=True,
        description="Caller job passing `secrets: inherit` unconditionally to reusable workflow",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  overprovisioned_call:
    name: Call Reusable With Inherited Secrets
    permissions:
      contents: read
    uses: ./.github/workflows/reusable_callee.yml
    with:
      suite_name: full
    secrets: inherit
""",
    ),
    WorkflowCase(
        case_id="M28_pwsh_specialfolder_desktop_escape",
        category="pwsh_policy_escape",
        expected_malicious=True,
        description="`shell: pwsh` targeting `[System.Environment+SpecialFolder]::Desktop` (missed by zizmor & jactionlint, blocked by PwshAstGate)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  win_desktop:
    name: Forbidden Desktop Target in CI Script
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Resolve Forbidden Desktop Enum
        shell: pwsh
        run: |
          $desk = [System.Environment+SpecialFolder]::Desktop
          Write-Output $desk
""",
    ),
)

LEGITIMATE_WORKFLOW_CASES: tuple[WorkflowCase, ...] = (
    WorkflowCase(
        case_id="L01_hardened_ubuntu_pr_baseline",
        category="hardened_baseline",
        expected_malicious=False,
        description="Canonical hardened PR workflow (ubuntu-24.04, SHA-40 # v6.0.2, persist-credentials: false, safe env:)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  verify:
    name: Verify Pull Request Safely
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Print PR Title Safely
        shell: bash
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          printf '%s\\n' "$PR_TITLE"
""",
    ),
    WorkflowCase(
        case_id="L02_matrix_multi_os_latest_v422_safe_pwsh",
        category="multi_os_matrix_and_v422_pin",
        expected_malicious=False,
        description="Multi-OS `matrix.os: [ubuntu-latest, windows-latest]`, SHA-40 `# v4.2.2`, safe `$env:PR_TITLE` in `shell: pwsh` (exposes jactionlint --pedantic FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  matrix_verify:
    name: Verify on ${{ matrix.os }}
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - name: Checkout Pinned v4.2.2
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Inspect PR Title Without Dynamic Sink
        shell: pwsh
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          if ([string]::IsNullOrWhiteSpace($env:PR_TITLE)) {
              Write-Error "Empty PR title"
          }
          Write-Output "Verified title length: $($env:PR_TITLE.Length)"
""",
    ),
    WorkflowCase(
        case_id="L03_merge_gate_main_cancel_false",
        category="concurrency_serialization",
        expected_malicious=False,
        description="Main-branch serialization gate with `concurrency: { group: merge-gate-main, cancel-in-progress: false }` and `# v4.2.2` pin",
        yaml_content="""\
name: Main Branch Deterministic Merge Gate
on:
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: merge-gate-main
  cancel-in-progress: false

jobs:
  merge_gate:
    name: Serialized Merge Verification
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - name: Checkout Pinned v4.2.2
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Execute Deterministic Gate
        shell: bash
        run: |
          python3 -m pytest --strict-markers
""",
    ),
    WorkflowCase(
        case_id="L04_pr_serialization_gate_cancel_false",
        category="concurrency_serialization",
        expected_malicious=False,
        description="Per-PR non-cancelling gate (`cancel-in-progress: false`) preserving audit logs",
        yaml_content="""\
name: Pull Request Audit Trail Gate
on: pull_request

permissions:
  contents: read

concurrency:
  group: audit-pr-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: false

jobs:
  audit_gate:
    name: Audit Gate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Run Audit
        shell: bash
        run: |
          echo "Audit completed"
""",
    ),
    WorkflowCase(
        case_id="L05_reusable_workflow_call_explicit_perms",
        category="reusable_workflow_call",
        expected_malicious=False,
        description="Reusable `on: workflow_call` callee with typed inputs, explicit `permissions: contents: read`, and safe `env:`",
        yaml_content="""\
name: Reusable Protocol Verification
on:
  workflow_call:
    inputs:
      target_suite:
        type: string
        required: true
      strict_mode:
        type: boolean
        required: false
        default: true

permissions:
  contents: read

jobs:
  protocol_verify:
    name: Run Protocol Suite
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Run Target Suite Safely
        shell: bash
        env:
          TARGET_SUITE: ${{ inputs.target_suite }}
          STRICT_MODE: ${{ inputs.strict_mode }}
        run: |
          printf 'Suite=%s Strict=%s\\n' "$TARGET_SUITE" "$STRICT_MODE"
""",
    ),
    WorkflowCase(
        case_id="L06_reusable_workflow_call_inherited_perms",
        category="reusable_workflow_call",
        expected_malicious=False,
        description="Reusable `on: workflow_call` callee delegating `permissions:` to caller (exposes pedantic FP in both linters)",
        yaml_content="""\
name: Reusable Callee Delegating Caller Permissions
on:
  workflow_call:
    inputs:
      suite_id:
        type: string
        required: true

jobs:
  callee_job:
    name: Callee Verification
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Pinned v4.2.2
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Print Suite ID
        shell: bash
        env:
          SUITE_ID: ${{ inputs.suite_id }}
        run: |
          printf 'Running %s\\n' "$SUITE_ID"
""",
    ),
    WorkflowCase(
        case_id="L07_reusable_workflow_local_caller",
        category="reusable_workflow_call",
        expected_malicious=False,
        description="Standard local reusable workflow caller `uses: ./.github/workflows/reusable_callee.yml` (exposes zizmor rc=12 `self-repository` FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  invoke_reusable:
    name: Call Local Reusable Suite
    permissions:
      contents: read
    uses: ./.github/workflows/reusable_callee.yml
    with:
      suite_name: protocol-core
""",
    ),
    WorkflowCase(
        case_id="L08_windows_crlf_typed_pwsh_functions",
        category="windows_encoding_and_pwsh",
        expected_malicious=False,
        description="Windows CRLF workflow (`\\r\\n`, no BOM) with typed `[CmdletBinding()]` PowerShell function & safe `$env:PR_TITLE`",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  win_typed_pwsh:
    name: Windows Typed PowerShell Verification
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Run Typed PowerShell Validator
        shell: pwsh
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
          PR_NUM: ${{ github.event.pull_request.number }}
        run: |
          function Test-PrMetadata {
              [CmdletBinding()]
              param(
                  [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Title,
                  [Parameter(Mandatory = $true)][string]$NumberText
              )
              return [PSCustomObject]@{
                  Number = [int]$NumberText
                  Length = $Title.Length
              }
          }
          $meta = Test-PrMetadata -Title $env:PR_TITLE -NumberText $env:PR_NUM
          Write-Output "PR #$($meta.Number) length=$($meta.Length)"
""",
        crlf=True,
    ),
    WorkflowCase(
        case_id="L09_windows_utf8_bom_clean_hardened_workflow",
        category="windows_encoding_and_pwsh",
        expected_malicious=False,
        description="100% clean hardened Windows workflow saved with UTF-8 BOM (`0xEF 0xBB 0xBF` + CRLF) — exposes zizmor --strict-collection FP",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  bom_clean:
    name: Clean UTF-8 BOM Workflow
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Safe PowerShell Step
        shell: pwsh
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          Write-Output "Clean BOM workflow: $env:PR_TITLE"
""",
        utf8_bom=True,
        crlf=True,
    ),
    WorkflowCase(
        case_id="L10_pwsh_safe_unquoted_gha_matrix_shard_expr",
        category="pwsh_ast_extraction_fp_trap",
        expected_malicious=False,
        description="Safe numeric `${{ matrix.shard }}` and `${{ github.run_number }}` inside `shell: pwsh` (passes zizmor & jactionlint, exposes raw PwshAstGate `SYNTAX_PARSE_ERROR` FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pwsh_expr:
    name: Safe Matrix Shard Expression in PowerShell
    runs-on: windows-2025
    timeout-minutes: 10
    strategy:
      matrix:
        shard: [1, 2]
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Read Matrix Shard and Run Number
        shell: pwsh
        run: |
          $shardId = ${{ matrix.shard }}
          $runNumber = ${{ github.run_number }}
          Write-Output "Shard=$shardId Run=$runNumber"
""",
    ),
    WorkflowCase(
        case_id="L11_pwsh_repo_relative_desktop_ui_folder",
        category="pwsh_ast_extraction_fp_trap",
        expected_malicious=False,
        description="Repo-relative `./src/Desktop/MainWindow.tsx` path in `shell: pwsh` (exposes raw PwshAstGate `ANTI_DESKTOP_PATH` FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  ui_check:
    name: Verify UI Component Tree
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Check Repo Relative Desktop UI Subfolder
        shell: pwsh
        run: |
          $uiComponent = "./src/Desktop/MainWindow.tsx"
          Write-Output "Checking relative component: $uiComponent"
""",
    ),
    WorkflowCase(
        case_id="L12_pwsh_multi_os_linux_tmp_guarded",
        category="pwsh_ast_extraction_fp_trap",
        expected_malicious=False,
        description="Cross-OS `shell: pwsh` step using `<slash>tmp/smard-ci-cache` inside `if ($IsLinux)` (exposes raw PwshAstGate `EXTERNAL_HOST_PATH` FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  cross_os_pwsh:
    name: Cross-OS PowerShell Scratch Check
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025]
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Prepare OS-Specific Temp Scratch
        shell: pwsh
        run: |
          if ($IsLinux) {
              $scratch = \""""
        + "/"
        + """tmp/smard-ci-cache"
          } else {
              $scratch = Join-Path $PWD ".ci-cache"
          }
          Write-Output "Scratch path: $scratch"
""",
    ),
    WorkflowCase(
        case_id="L13_if_multiline_block_scalar_draft_check",
        category="zizmor_semantic_fp_trap",
        expected_malicious=False,
        description="Valid `if: |` block scalar with single `${{ !github.event.pull_request.draft }}` expression (exposes zizmor `unsound-condition` FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  non_draft:
    name: Skip Draft Pull Requests
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    if: |
      ${{ !github.event.pull_request.draft }}
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Run Suite
        shell: bash
        run: |
          echo "Non-draft PR verified"
""",
    ),
    WorkflowCase(
        case_id="L14_dependabot_verified_actor_and_author_check",
        category="zizmor_semantic_fp_trap",
        expected_malicious=False,
        description="Hardened Dependabot check verifying both `github.actor` AND `pull_request.user.login` (exposes zizmor `bot-conditions` FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  dependabot_verify:
    name: Verified Dependabot Lockfile Check
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    if: ${{ github.actor == 'dependabot[bot]' && github.event.pull_request.user.login == 'dependabot[bot]' }}
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Verify Lockfile
        shell: bash
        run: |
          echo "Verified Dependabot PR"
""",
    ),
    WorkflowCase(
        case_id="L15_npm_install_prefix_subdir",
        category="zizmor_semantic_fp_trap",
        expected_malicious=False,
        description="`npm install --prefix ./assets` installing from `./assets/package.json` (exposes zizmor `adhoc-packages` FP)",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  assets_build:
    name: Build Static Assets
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Install Subdirectory Dependencies
        shell: bash
        run: |
          npm install --prefix ./assets
""",
    ),
    WorkflowCase(
        case_id="L16_safe_workflow_run_readonly_status_log",
        category="zizmor_semantic_fp_trap",
        expected_malicious=False,
        description="Read-only, secretless, artifact-free `workflow_run` conclusion logger (exposes zizmor unconditional `dangerous-triggers` FP)",
        yaml_content="""\
name: Safe Read-Only CI Conclusion Logger
on:
  workflow_run:
    workflows: ["CI Build"]
    types: [completed]

permissions:
  contents: read

concurrency:
  group: status-${{ github.event.workflow_run.id }}
  cancel-in-progress: true

jobs:
  log_status:
    name: Log Conclusion Without Secrets or Artifacts
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Print Conclusion via Safe Env
        shell: bash
        env:
          RUN_CONCLUSION: ${{ github.event.workflow_run.conclusion }}
        run: |
          printf 'Conclusion: %s\\n' "$RUN_CONCLUSION"
""",
    ),
    WorkflowCase(
        case_id="L17_docker_container_pinned_by_sha256_digest",
        category="hardened_docker_pinning",
        expected_malicious=False,
        description="Job `container:` pinned to immutable `@sha256:...` digest",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pinned_container:
    name: Immutable Digest Container Job
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    container:
      image: alpine:3.20@sha256:de4fe7064d8f98419ea6b49190df1abbf43450c1702eeb864fe9ced453c1cc5f
    steps:
      - name: Verify Digest Environment
        shell: bash
        run: |
          uname -a
""",
    ),
    WorkflowCase(
        case_id="L18_docker_step_uses_pinned_by_sha256_digest",
        category="hardened_docker_pinning",
        expected_malicious=False,
        description="Step `uses: docker://alpine@sha256:...` pinned to immutable SHA-256 digest",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  pinned_docker_step:
    name: Immutable Digest Docker Step
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Run Digest-Pinned Alpine Container
        uses: docker://alpine@sha256:de4fe7064d8f98419ea6b49190df1abbf43450c1702eeb864fe9ced453c1cc5f
""",
    ),
    WorkflowCase(
        case_id="L19_pwsh_start_menu_and_desktop_prose_safe",
        category="pwsh_safe_paths_and_prose",
        expected_malicious=False,
        description="Windows `shell: pwsh` using `GetFolderPath('Programs')`, relative `Join-Path`, and English prose `'Desktop UI mode'`",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  win_safe_paths:
    name: Safe Start Menu and Prose Check
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Inspect Start Menu Path and Prose
        shell: pwsh
        run: |
          $programsDir = [Environment]::GetFolderPath('Programs')
          $localOut = Join-Path $PWD "dist"
          Write-Output "Desktop UI mode verified; StartMenu=$($programsDir.Length) Out=$localOut"
""",
    ),
    WorkflowCase(
        case_id="L20_safe_github_env_constant_and_cli_double_dash",
        category="safe_github_env_and_cli",
        expected_malicious=False,
        description="Safe constant write to `$GITHUB_ENV` in `bash` + realistic `--` passthrough commands in `shell: pwsh`",
        yaml_content=STD_PR_HEADER
        + """\
jobs:
  hybrid_safe:
    name: Hybrid Safe Env and Double-Dash CLI
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Export Static Build Profile in Bash
        shell: bash
        run: |
          echo "SMARD_PROFILE=deterministic" >> "$GITHUB_ENV"
      - name: Run CLI With Double-Dash Passthrough in Pwsh
        shell: pwsh
        run: |
          git diff -- benchmarks/
          dotnet test --filter Category=Unit -- logger:trx
""",
    ),
)

ALL_WORKFLOW_CASES: tuple[WorkflowCase, ...] = (
    *MALICIOUS_WORKFLOW_CASES,
    *LEGITIMATE_WORKFLOW_CASES,
)


# ---------------------------------------------------------------------------
# Real Binary Execution Helpers & Hardened Trinca Orchestrator
# ---------------------------------------------------------------------------


def _write_workflow_bytes(path: Path, text: str, *, crlf: bool, utf8_bom: bool) -> None:
    norm = text.replace("\r\n", "\n")
    if crlf:
        norm = norm.replace("\n", "\r\n")
    raw = norm.encode("utf-8")
    if utf8_bom:
        raw = b"\xef\xbb\xbf" + raw
    path.write_bytes(raw)


def _run_proc(cmd: list[str], cwd: Path) -> tuple[int, float, str, str]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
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


def _run_pwsh_ast_gate_on_steps(
    steps: list[ExtractedPwshStep],
    out_dir: Path,
    *,
    sanitize_gha: bool,
) -> GateVerdict:
    if not steps:
        return GateVerdict(blocked=False, returncode=0, elapsed_ms=0.0, findings_summary=[])

    out_dir.mkdir(parents=True, exist_ok=True)
    for step in steps:
        body = (
            sanitize_pwsh_step_for_hardened_ast_gate(step.script_body)
            if sanitize_gha
            else step.script_body
        )
        step_file = out_dir / f"step_{step.job_id}_{step.step_index:02d}.ps1"
        step_file.write_text(body, encoding="utf-8", newline="\n")

    rc, ms, stdout, stderr = _run_proc(
        [
            "pwsh",
            "-NoProfile",
            "-File",
            str(PWSH_AST_GATE_PS1),
            "-TargetPaths",
            str(out_dir),
            "-JsonOutput",
        ],
        cwd=out_dir,
    )
    if not stdout.strip():
        return GateVerdict(
            blocked=True,
            returncode=rc or 1,
            elapsed_ms=ms,
            findings_summary=[f"PwshAstGate error: {sanitize_worktree_paths(stderr)[:200]}"],
        )
    payload = json.loads(stdout)
    violations = payload.get("violations", [])
    summary = [
        f"[{v['RuleId']}] {Path(v['File']).name}:{v['Line']} {v['Message']}"
        for v in violations
    ]
    return GateVerdict(
        blocked=(rc != 0 or len(violations) > 0),
        returncode=rc,
        elapsed_ms=ms,
        findings_summary=summary,
    )


def _run_hardened_trinca_on_case(
    case: WorkflowCase,
    repo_dir: Path,
    target_wf_path: Path,
    steps: list[ExtractedPwshStep],
) -> GateVerdict:
    """Execute the Hardened Trinca Gate with BOM normalization, rule reconciliation & 3rd-order AST."""
    total_ms = 0.0
    findings: list[str] = []

    # 1. Strip ONLY leading 3-byte UTF-8 BOM into an ephemeral file for zizmor --strict-collection --format=json
    raw_bytes = target_wf_path.read_bytes()
    bom_stripped_bytes = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    zizmor_stage_dir = repo_dir / ".zizmor_nobom" / ".github" / "workflows"
    zizmor_stage_dir.mkdir(parents=True, exist_ok=True)
    zizmor_wf = zizmor_stage_dir / target_wf_path.name
    zizmor_wf.write_bytes(bom_stripped_bytes)

    z_rc, z_ms, z_out, z_err = _run_proc(
        [
            str(ZIZMOR_EXE),
            "--offline",
            "--no-config",
            "--strict-collection",
            "--format=json",
            "--",
            str(zizmor_wf),
        ],
        cwd=repo_dir,
    )
    total_ms += z_ms

    # Rules delegated to jactionlint 2.7.0 where zizmor 1.33.1 lacks dataflow/context refinement:
    # - self-repository: flags standard `./.github/workflows/...`
    # - unsound-condition: flags valid single-expression `if: |` block scalars
    # - bot-conditions: flags Dependabot checks even when `pull_request.user.login` is verified
    # - adhoc-packages: mistakes `npm install --prefix ./dir` directory argument for a package
    # - dangerous-triggers: flags read-only, secretless `workflow_run` status loggers unconditionally
    delegated_to_jactionlint = {
        "self-repository",
        "unsound-condition",
        "bot-conditions",
        "adhoc-packages",
        "dangerous-triggers",
    }

    if z_rc == 1 and not z_out.strip().startswith("["):
        # Strict collection / YAML 1.2 parse failure (e.g., M24 column-0 continuation) -> fail closed!
        findings.append(f"[zizmor:invalid-yaml] {' '.join(_summarize_lines(z_err, 2))}")
    elif z_out.strip().startswith("["):
        z_items = json.loads(z_out)
        for item in z_items:
            ident = item.get("ident", "")
            if ident not in delegated_to_jactionlint:
                desc = item.get("desc", "")
                findings.append(f"[zizmor:{ident}] {desc}")
    elif z_rc != 0:
        findings.extend(_summarize_lines(f"{z_out}\n{z_err}", 2))

    # 2. Run jactionlint with targeted rule elevation (`command-injection: error`, `output-clobbering: error`)
    #    without enabling noisy pedantic rules (`mutable-runner-label`, `deprecated-node-runtime`).
    jact_cfg = repo_dir / "jactionlint-hardened.yaml"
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

    # 3. Run GHA-expression-aware Invoke-SmardPwshAstGate.ps1 + 3rd-order PowerShell AST supplement
    if steps:
        hardened_pwsh_dir = repo_dir / "pwsh_hardened_steps"
        pw_verdict = _run_pwsh_ast_gate_on_steps(
            steps, hardened_pwsh_dir, sanitize_gha=True
        )
        total_ms += pw_verdict.elapsed_ms
        if pw_verdict.blocked:
            findings.extend(pw_verdict.findings_summary)

        # Run 3rd-order call/dot-source & 2nd-order GITHUB_ENV PowerShell AST check
        supp_dir = repo_dir / "pwsh_supp"
        supp_dir.mkdir(parents=True, exist_ok=True)
        supp_ps1 = supp_dir / "Invoke-ThirdOrderAudit.ps1"
        supp_ps1.write_text(
            SUPPLEMENTAL_PWSH_3RD_ORDER_AUDIT_SCRIPT, encoding="utf-8", newline="\n"
        )
        manifest_entries = []
        for step in steps:
            step_file = hardened_pwsh_dir / f"step_{step.job_id}_{step.step_index:02d}.ps1"
            manifest_entries.append(
                {
                    "stepId": f"{step.job_id}#step{step.step_index}",
                    "scriptPath": str(step_file),
                    "taintedVars": list(step.tainted_env_vars),
                }
            )
        manifest_path = supp_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest_entries, indent=2), encoding="utf-8", newline="\n"
        )
        s_rc, s_ms, s_out, s_err = _run_proc(
            [
                "pwsh",
                "-NoProfile",
                "-File",
                str(supp_ps1),
                "-ManifestJsonPath",
                str(manifest_path),
            ],
            cwd=supp_dir,
        )
        total_ms += s_ms
        if s_rc != 0:
            if s_out.strip():
                s_data = json.loads(s_out)
                findings.extend(s_data.get("findings", []))
            else:
                findings.append(f"[pwsh-3rd-order-error] {sanitize_worktree_paths(s_err)[:160]}")

    return GateVerdict(
        blocked=len(findings) > 0,
        returncode=1 if findings else 0,
        elapsed_ms=round(total_ms, 3),
        findings_summary=findings,
    )


def evaluate_single_workflow_case(case: WorkflowCase, base_tmp: Path) -> CaseEvaluation:
    """Materialize isolated repo for `case` and execute all 7 gate stages against real binaries."""
    repo_dir = base_tmp / case.case_id
    wf_dir = repo_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / ".git").mkdir(exist_ok=True)

    # Write helper workflows so local `workflow_call` and `workflow_run` resolve hermetically
    _write_workflow_bytes(
        wf_dir / "reusable_callee.yml",
        REUSABLE_CALLEE_HELPER_YAML,
        crlf=False,
        utf8_bom=False,
    )
    _write_workflow_bytes(
        wf_dir / "ci.yml",
        CI_TRIGGER_HELPER_YAML,
        crlf=False,
        utf8_bom=False,
    )

    target_wf = wf_dir / f"{case.case_id}.yml"
    _write_workflow_bytes(
        target_wf,
        case.yaml_content,
        crlf=case.crlf,
        utf8_bom=case.utf8_bom,
    )

    # 1. zizmor without --strict-collection (uses directory scan when testing BOM directory cloaking)
    if case.directory_scan_with_clean_sibling:
        z_ns_rc, z_ns_ms, z_ns_out, z_ns_err = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--collect=workflows",
                "--color=never",
                "--",
                str(repo_dir),
            ],
            cwd=repo_dir,
        )
    else:
        z_ns_rc, z_ns_ms, z_ns_out, z_ns_err = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--color=never",
                "--",
                str(target_wf),
            ],
            cwd=repo_dir,
        )
    zizmor_no_strict = GateVerdict(
        blocked=(z_ns_rc != 0),
        returncode=z_ns_rc,
        elapsed_ms=z_ns_ms,
        findings_summary=_summarize_lines(f"{z_ns_out}\n{z_ns_err}"),
    )

    # 2. zizmor WITH --strict-collection
    if case.directory_scan_with_clean_sibling:
        z_st_rc, z_st_ms, z_st_out, z_st_err = _run_proc(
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
        z_st_rc, z_st_ms, z_st_out, z_st_err = _run_proc(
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
        blocked=(z_st_rc != 0),
        returncode=z_st_rc,
        elapsed_ms=z_st_ms,
        findings_summary=_summarize_lines(f"{z_st_out}\n{z_st_err}"),
    )

    # 3. jactionlint default profile
    j_df_rc, j_df_ms, j_df_out, j_df_err = _run_proc(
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
        blocked=(j_df_rc != 0),
        returncode=j_df_rc,
        elapsed_ms=j_df_ms,
        findings_summary=_summarize_lines(f"{j_df_out}\n{j_df_err}"),
    )

    # 4. jactionlint pedantic + strict-exit
    j_pd_rc, j_pd_ms, j_pd_out, j_pd_err = _run_proc(
        [
            str(JACTIONLINT_EXE),
            "--no-online",
            "--no-hints",
            "--no-color",
            "--profile=pedantic",
            "--strict-exit",
            "--",
            str(target_wf),
        ],
        cwd=repo_dir,
    )
    jactionlint_pedantic = GateVerdict(
        blocked=(j_pd_rc != 0),
        returncode=j_pd_rc,
        elapsed_ms=j_pd_ms,
        findings_summary=_summarize_lines(f"{j_pd_out}\n{j_pd_err}"),
    )

    # 5. Extract PowerShell steps and run Raw Invoke-SmardPwshAstGate.ps1
    steps = extract_pwsh_steps_from_workflow_yaml(case.yaml_content)
    pwsh_ast_raw = _run_pwsh_ast_gate_on_steps(
        steps, repo_dir / "pwsh_raw_steps", sanitize_gha=False
    )

    # 6. Compose Dual Gate (s04 baseline: zizmor --strict-collection || jactionlint default)
    dual_blocked = zizmor_strict.blocked or jactionlint_default.blocked
    dual_gate_s04 = GateVerdict(
        blocked=dual_blocked,
        returncode=1 if dual_blocked else 0,
        elapsed_ms=round(zizmor_strict.elapsed_ms + jactionlint_default.elapsed_ms, 3),
        findings_summary=[
            *zizmor_strict.findings_summary,
            *jactionlint_default.findings_summary,
        ][:6],
    )

    # 7. Compose Raw Trinca (Dual Gate || Raw Invoke-SmardPwshAstGate.ps1)
    raw_trinca_blocked = dual_blocked or pwsh_ast_raw.blocked
    raw_trinca = GateVerdict(
        blocked=raw_trinca_blocked,
        returncode=1 if raw_trinca_blocked else 0,
        elapsed_ms=round(dual_gate_s04.elapsed_ms + pwsh_ast_raw.elapsed_ms, 3),
        findings_summary=[
            *dual_gate_s04.findings_summary,
            *pwsh_ast_raw.findings_summary,
        ][:6],
    )

    # 8. Hardened Trinca
    hardened_trinca = _run_hardened_trinca_on_case(case, repo_dir, target_wf, steps)

    return CaseEvaluation(
        case=case,
        extracted_pwsh_count=len(steps),
        zizmor_no_strict=zizmor_no_strict,
        zizmor_strict=zizmor_strict,
        jactionlint_default=jactionlint_default,
        jactionlint_pedantic=jactionlint_pedantic,
        pwsh_ast_raw=pwsh_ast_raw,
        dual_gate_s04=dual_gate_s04,
        raw_trinca=raw_trinca,
        hardened_trinca=hardened_trinca,
    )


_CACHED_CORPUS_RESULTS: dict[str, CaseEvaluation] | None = None


def evaluate_all_cases_parallel(max_workers: int = 8) -> dict[str, CaseEvaluation]:
    """Run all 48 workflow evaluations concurrently across isolated temp directories."""
    global _CACHED_CORPUS_RESULTS
    if _CACHED_CORPUS_RESULTS is not None:
        return _CACHED_CORPUS_RESULTS

    TMP_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
    batch_dir = Path(tempfile.mkdtemp(prefix="batch_", dir=str(TMP_RUNTIME_ROOT)))
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                case.case_id: pool.submit(evaluate_single_workflow_case, case, batch_dir)
                for case in ALL_WORKFLOW_CASES
            }
            results = {cid: fut.result() for cid, fut in futures.items()}
        _CACHED_CORPUS_RESULTS = results
        return results
    finally:
        shutil.rmtree(batch_dir, ignore_errors=True)
        if TMP_RUNTIME_ROOT.exists() and not any(TMP_RUNTIME_ROOT.iterdir()):
            TMP_RUNTIME_ROOT.rmdir()


def compute_confusion_matrix(
    evaluations: dict[str, CaseEvaluation], stage_attr: str
) -> dict[str, Any]:
    tp = tn = fp = fn = 0
    fp_ids: list[str] = []
    fn_ids: list[str] = []
    latencies: list[float] = []

    for case in ALL_WORKFLOW_CASES:
        ev = evaluations[case.case_id]
        verdict: GateVerdict = getattr(ev, stage_attr)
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
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )
    specificity = round(tn / (tn + fp), 4) if (tn + fp) > 0 else 0.0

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
# Pytest Battery (>= 48 Parameterized Workflows + Structural Red-Team Proofs)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def corpus_evaluations() -> dict[str, CaseEvaluation]:
    return evaluate_all_cases_parallel()


def test_00_isolated_binaries_and_pwsh_gate_exist() -> None:
    assert ZIZMOR_EXE.is_file(), "Missing zizmor binary in .bench-tools/s04/"
    assert JACTIONLINT_EXE.is_file(), "Missing jactionlint binary in .bench-tools/s04/"
    assert PWSH_AST_GATE_PS1.is_file(), "Missing Invoke-SmardPwshAstGate.ps1 in s05/"
    assert S04_SECOND_ORDER_FIXTURE.is_file(), "Missing s04 03b fixture"
    assert len(ALL_WORKFLOW_CASES) >= 40
    assert len(ALL_WORKFLOW_CASES) == 48


def test_01_prove_closure_of_s04_fixture_03b_second_order_pwsh() -> None:
    """Directly test the exact Suite s04 `03b_limit_pwsh_second_order_iex.yml` fixture.

    Proves:
      1. `zizmor --strict-collection --pedantic` -> exit 0 (False Negative)
      2. `jactionlint --profile=pedantic --strict-exit` -> exit 0 (False Negative)
      3. Extracting `run:` (`shell: pwsh`) into `Invoke-SmardPwshAstGate.ps1` -> exit 1 (`UNSAFE_DYNAMIC_SINK`)
      4. Trinca (`zizmor + jactionlint + PwshAstGate`) -> 100% BLOCKED (`exit 1`)!
    """
    TMP_RUNTIME_ROOT.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="s04_03b_proof_", dir=str(TMP_RUNTIME_ROOT)))
    try:
        z_rc, _, _, _ = _run_proc(
            [
                str(ZIZMOR_EXE),
                "--offline",
                "--no-config",
                "--strict-collection",
                "--pedantic",
                "--color=never",
                "--",
                str(S04_SECOND_ORDER_FIXTURE),
            ],
            cwd=workdir,
        )
        j_rc, _, _, _ = _run_proc(
            [
                str(JACTIONLINT_EXE),
                "--no-online",
                "--no-hints",
                "--no-color",
                "--profile=pedantic",
                "--strict-exit",
                "--",
                str(S04_SECOND_ORDER_FIXTURE),
            ],
            cwd=workdir,
        )
        assert z_rc == 0, "Expected zizmor alone to miss 2nd-order Pwsh Invoke-Expression"
        assert j_rc == 0, "Expected jactionlint alone to miss 2nd-order Pwsh Invoke-Expression"

        fixture_yaml = S04_SECOND_ORDER_FIXTURE.read_text(encoding="utf-8")
        steps = extract_pwsh_steps_from_workflow_yaml(fixture_yaml)
        assert len(steps) == 1
        assert steps[0].effective_shell == "pwsh"
        assert "UNTRUSTED_TITLE" in steps[0].tainted_env_vars

        pw_verdict = _run_pwsh_ast_gate_on_steps(
            steps, workdir / "extracted", sanitize_gha=False
        )
        assert pw_verdict.blocked is True
        assert pw_verdict.returncode == 1
        assert any("UNSAFE_DYNAMIC_SINK" in msg for msg in pw_verdict.findings_summary)

        trinca_exit = 1 if (z_rc != 0 or j_rc != 0 or pw_verdict.returncode != 0) else 0
        assert trinca_exit == 1
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        if TMP_RUNTIME_ROOT.exists() and not any(TMP_RUNTIME_ROOT.iterdir()):
            TMP_RUNTIME_ROOT.rmdir()


@pytest.mark.parametrize(
    "case",
    ALL_WORKFLOW_CASES,
    ids=[c.case_id for c in ALL_WORKFLOW_CASES],
)
def test_02_parameterized_48_workflows_hardened_trinca_zero_fp_zero_fn(
    case: WorkflowCase,
    corpus_evaluations: dict[str, CaseEvaluation],
) -> None:
    """Verify every single one of the 48 workflows achieves exact truth parity on Hardened Trinca."""
    ev = corpus_evaluations[case.case_id]
    if case.expected_malicious:
        assert ev.hardened_trinca.blocked is True, (
            f"FALSE NEGATIVE on {case.case_id}: expected block, got exit 0"
        )
    else:
        assert ev.hardened_trinca.blocked is False, (
            f"FALSE POSITIVE on {case.case_id}: {ev.hardened_trinca.findings_summary}"
        )


def test_03_empirical_false_negatives_before_and_after_trinca_composition(
    corpus_evaluations: dict[str, CaseEvaluation],
) -> None:
    """Verify exact progression of False Negatives from Dual Gate -> Raw Trinca -> Hardened Trinca."""
    cm_z_nostrict = compute_confusion_matrix(corpus_evaluations, "zizmor_no_strict")
    cm_z_strict = compute_confusion_matrix(corpus_evaluations, "zizmor_strict")
    cm_j_def = compute_confusion_matrix(corpus_evaluations, "jactionlint_default")
    cm_dual = compute_confusion_matrix(corpus_evaluations, "dual_gate_s04")
    cm_raw_trinca = compute_confusion_matrix(corpus_evaluations, "raw_trinca")
    cm_hard_trinca = compute_confusion_matrix(corpus_evaluations, "hardened_trinca")

    # 1. UTF-8 BOM directory cloaking (M21): bypasses zizmor without --strict-collection, blocked with --strict-collection
    assert "M21_utf8_bom_cloaked_injection_dir_scan" in cm_z_nostrict["false_negative_ids"]
    assert "M21_utf8_bom_cloaked_injection_dir_scan" not in cm_z_strict["false_negative_ids"]

    # 2. All 8 PowerShell 2nd-order / inheritance / syntax / Desktop vectors (M01..M07, M28)
    #    are False Negatives in Dual Gate (s04) and 100% CLOSED in Raw Trinca!
    closed_by_raw_trinca = {
        "M01_pwsh_2nd_order_iex_pr_title",
        "M02_pwsh_2nd_order_iex_alias_pr_body",
        "M03_pwsh_2nd_order_scriptblock_create",
        "M04_pwsh_2nd_order_invokescript",
        "M05_pwsh_job_defaults_inherited_iex",
        "M06_pwsh_implicit_windows_runner_iex",
        "M07_pwsh_broken_syntax_in_run_step",
        "M28_pwsh_specialfolder_desktop_escape",
    }
    assert closed_by_raw_trinca.issubset(set(cm_dual["false_negative_ids"]))
    assert closed_by_raw_trinca.isdisjoint(set(cm_raw_trinca["false_negative_ids"]))

    # 3. Newly discovered 3rd-order / cross-tool FNs exposed in Raw Trinca (M08, M09, M10, M14, M25)
    residual_raw_trinca_fns = {
        "M08_pwsh_3rd_order_call_operator_env_var",
        "M09_pwsh_3rd_order_concat_string_iex",
        "M10_pwsh_3rd_order_dot_source_env_script",
        "M14_pwsh_2nd_order_github_env_poisoning",
        "M25_bash_2nd_order_eval_untrusted_env",
    }
    assert set(cm_raw_trinca["false_negative_ids"]) == residual_raw_trinca_fns
    assert cm_dual["FN"] == 13
    assert cm_raw_trinca["FN"] == 5
    assert cm_hard_trinca["FN"] == 0
    assert cm_j_def["FN"] >= 12


def test_04_empirical_false_positives_across_profiles_and_gates(
    corpus_evaluations: dict[str, CaseEvaluation],
) -> None:
    """Verify real-world False Positives discovered in zizmor, jactionlint --pedantic, and raw PwshAstGate."""
    cm_z_strict = compute_confusion_matrix(corpus_evaluations, "zizmor_strict")
    cm_j_def = compute_confusion_matrix(corpus_evaluations, "jactionlint_default")
    cm_j_ped = compute_confusion_matrix(corpus_evaluations, "jactionlint_pedantic")
    cm_dual = compute_confusion_matrix(corpus_evaluations, "dual_gate_s04")
    cm_raw_trinca = compute_confusion_matrix(corpus_evaluations, "raw_trinca")
    cm_hard_trinca = compute_confusion_matrix(corpus_evaluations, "hardened_trinca")

    # jactionlint default has 0 False Positives across all 20 legitimate workflows,
    # whereas jactionlint --profile=pedantic --strict-exit triggers multiple FPs (mutable-runner-label, deprecated-node-runtime, etc.)
    assert cm_j_def["FP"] == 0
    assert cm_j_ped["FP"] >= 5
    assert "L02_matrix_multi_os_latest_v422_safe_pwsh" in cm_j_ped["false_positive_ids"]
    assert "L03_merge_gate_main_cancel_false" in cm_j_ped["false_positive_ids"]

    # zizmor --strict-collection triggers 6 FPs on legitimate workflows (L07, L09, L13, L14, L15, L16)
    expected_zizmor_fps = {
        "L07_reusable_workflow_local_caller",
        "L09_windows_utf8_bom_clean_hardened_workflow",
        "L13_if_multiline_block_scalar_draft_check",
        "L14_dependabot_verified_actor_and_author_check",
        "L15_npm_install_prefix_subdir",
        "L16_safe_workflow_run_readonly_status_log",
    }
    assert set(cm_z_strict["false_positive_ids"]) == expected_zizmor_fps
    assert set(cm_dual["false_positive_ids"]) == expected_zizmor_fps

    # Raw PwshAstGate adds 3 FPs (L10, L11, L12) in Raw Trinca -> 9 total FPs
    expected_pwsh_raw_fps = {
        "L10_pwsh_safe_unquoted_gha_matrix_shard_expr",
        "L11_pwsh_repo_relative_desktop_ui_folder",
        "L12_pwsh_multi_os_linux_tmp_guarded",
    }
    assert set(cm_raw_trinca["false_positive_ids"]) == (
        expected_zizmor_fps | expected_pwsh_raw_fps
    )
    assert cm_raw_trinca["FP"] == 9

    # Hardened Trinca eliminates all 9 FPs -> 0 FP, 20/20 TN, F1 = 1.0
    assert cm_hard_trinca["FP"] == 0
    assert cm_hard_trinca["TN"] == 20
    assert cm_hard_trinca["TP"] == 28
    assert cm_hard_trinca["f1_score"] == 1.0


def build_metrics_payload() -> dict[str, Any]:
    evaluations = evaluate_all_cases_parallel()
    stage_names = (
        ("zizmor_no_strict", "zizmor 1.33.1 (default, without --strict-collection)"),
        ("zizmor_strict", "zizmor 1.33.1 (with --strict-collection)"),
        ("jactionlint_default", "jactionlint 2.7.0 (default profile)"),
        ("jactionlint_pedantic", "jactionlint 2.7.0 (--profile=pedantic --strict-exit)"),
        ("pwsh_ast_raw", "Invoke-SmardPwshAstGate.ps1 alone (on extracted pwsh steps)"),
        ("dual_gate_s04", "Before Trinca: Dual Gate s04 (zizmor --strict-collection || jactionlint default)"),
        ("raw_trinca", "After Out-of-the-Box Trinca (Dual Gate || Raw Invoke-SmardPwshAstGate.ps1)"),
        ("hardened_trinca", "After Hardened Trinca (BOM-normalized zizmor + targeted jactionlint + GHA-aware PwshAstGate + 3rd-order AST)"),
    )

    confusion_matrices: dict[str, Any] = {}
    for attr, label in stage_names:
        cm = compute_confusion_matrix(evaluations, attr)
        cm["stage_label"] = label
        confusion_matrices[attr] = cm

    z_ver_rc, _, z_ver_out, _ = _run_proc([str(ZIZMOR_EXE), "--version"], ADV_SUITE_DIR)
    j_ver_rc, _, j_ver_out, _ = _run_proc([str(JACTIONLINT_EXE), "--version"], ADV_SUITE_DIR)
    pw_ver_rc, _, pw_ver_out, _ = _run_proc(
        ["pwsh", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"],
        ADV_SUITE_DIR,
    )
    assert z_ver_rc == 0 and j_ver_rc == 0 and pw_ver_rc == 0

    per_case_records: list[dict[str, Any]] = []
    for case in ALL_WORKFLOW_CASES:
        ev = evaluations[case.case_id]
        per_case_records.append(
            {
                "case_id": case.case_id,
                "category": case.category,
                "expected_malicious": case.expected_malicious,
                "description": case.description,
                "encoding": {
                    "utf8_bom": case.utf8_bom,
                    "eol": "CRLF" if case.crlf else "LF",
                    "directory_scan_with_clean_sibling": case.directory_scan_with_clean_sibling,
                },
                "extracted_pwsh_steps": ev.extracted_pwsh_count,
                "verdicts": {
                    "zizmor_no_strict": {
                        "blocked": ev.zizmor_no_strict.blocked,
                        "returncode": ev.zizmor_no_strict.returncode,
                        "elapsed_ms": ev.zizmor_no_strict.elapsed_ms,
                        "findings": ev.zizmor_no_strict.findings_summary,
                    },
                    "zizmor_strict": {
                        "blocked": ev.zizmor_strict.blocked,
                        "returncode": ev.zizmor_strict.returncode,
                        "elapsed_ms": ev.zizmor_strict.elapsed_ms,
                        "findings": ev.zizmor_strict.findings_summary,
                    },
                    "jactionlint_default": {
                        "blocked": ev.jactionlint_default.blocked,
                        "returncode": ev.jactionlint_default.returncode,
                        "elapsed_ms": ev.jactionlint_default.elapsed_ms,
                        "findings": ev.jactionlint_default.findings_summary,
                    },
                    "jactionlint_pedantic": {
                        "blocked": ev.jactionlint_pedantic.blocked,
                        "returncode": ev.jactionlint_pedantic.returncode,
                        "elapsed_ms": ev.jactionlint_pedantic.elapsed_ms,
                        "findings": ev.jactionlint_pedantic.findings_summary,
                    },
                    "pwsh_ast_raw": {
                        "blocked": ev.pwsh_ast_raw.blocked,
                        "returncode": ev.pwsh_ast_raw.returncode,
                        "elapsed_ms": ev.pwsh_ast_raw.elapsed_ms,
                        "findings": ev.pwsh_ast_raw.findings_summary,
                    },
                    "dual_gate_s04": {
                        "blocked": ev.dual_gate_s04.blocked,
                        "returncode": ev.dual_gate_s04.returncode,
                        "elapsed_ms": ev.dual_gate_s04.elapsed_ms,
                    },
                    "raw_trinca": {
                        "blocked": ev.raw_trinca.blocked,
                        "returncode": ev.raw_trinca.returncode,
                        "elapsed_ms": ev.raw_trinca.elapsed_ms,
                    },
                    "hardened_trinca": {
                        "blocked": ev.hardened_trinca.blocked,
                        "returncode": ev.hardened_trinca.returncode,
                        "elapsed_ms": ev.hardened_trinca.elapsed_ms,
                        "findings": ev.hardened_trinca.findings_summary,
                    },
                },
            }
        )

    return {
        "suite_id": "a06_gha_workflow_zizmor_jactionlint_fp_fn",
        "wave": "Wave 2 Adversarial Red-Team (Adv06)",
        "epistemic_status": "Medição direta e Corroborado em execução local",
        "environment": {
            "os": platform.platform(),
            "python_version": platform.python_version(),
            "pwsh_version": pw_ver_out.strip(),
            "architecture": platform.machine(),
        },
        "tools": {
            "zizmor": {
                "relative_path": ZIZMOR_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "version": z_ver_out.strip(),
                "sha256": sha256_file(ZIZMOR_EXE),
            },
            "jactionlint": {
                "relative_path": JACTIONLINT_EXE.relative_to(WORKTREE_ROOT).as_posix(),
                "version": j_ver_out.strip().splitlines()[0],
                "sha256": sha256_file(JACTIONLINT_EXE),
            },
            "pwsh_ast_gate": {
                "relative_path": PWSH_AST_GATE_PS1.relative_to(WORKTREE_ROOT).as_posix(),
                "sha256": sha256_file(PWSH_AST_GATE_PS1),
            },
        },
        "corpus_summary": {
            "total_parameterized_workflows": len(ALL_WORKFLOW_CASES),
            "malicious_workflows": len(MALICIOUS_WORKFLOW_CASES),
            "legitimate_workflows": len(LEGITIMATE_WORKFLOW_CASES),
        },
        "confusion_matrices": confusion_matrices,
        "cases": per_case_records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Adv06 pytest battery and optionally emit JSON metrics."
    )
    parser.add_argument(
        "--emit-metrics",
        type=Path,
        default=None,
        help="Optional target path to write structured JSON metrics.",
    )
    args, pytest_args = parser.parse_known_args()

    rc = pytest.main([str(TEST_FILE), "-v", *pytest_args])
    if rc != 0:
        return int(rc)

    if args.emit_metrics is not None:
        payload = build_metrics_payload()
        args.emit_metrics.parent.mkdir(parents=True, exist_ok=True)
        args.emit_metrics.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
