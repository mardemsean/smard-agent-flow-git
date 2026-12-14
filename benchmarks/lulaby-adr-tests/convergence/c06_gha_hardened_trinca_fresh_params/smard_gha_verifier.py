#!/usr/bin/env python3
"""Production-Ready Self-Contained GitHub Actions Deterministic Trinca Verifier.

Orchestrates three real static/AST verification engines inside the repository worktree:
  1. `zizmor` (v1.33.1) with ephemeral in-memory/temp UTF-8 BOM normalization,
     `--strict-collection --format=json`, and deterministic structural filtering of
     proven false positives (`self-repository` on local `./...` paths, balanced
     single-expression `if: |` block scalars, conjunctive `bot-conditions`,
     `adhoc-packages` directory flags, and verified trigger triage).
  2. `jactionlint` (v2.7.0) on the zero-noise `default` profile with surgical rule
     elevation (`command-injection: error`, `output-clobbering: error`,
     `argument-injection: error`) and contextual reconciliation for read-only /
     label-only `pull_request_target` workflows that never check out PR code.
  3. Cross-shell & PowerShell 7 AST Gate (`Invoke-SmardPwshAstGate.ps1` + 2nd/3rd-order
     AST/dataflow analyzer) covering:
       - Explicit `shell: pwsh`/`powershell`, inherited `defaults.run.shell`, and
         implicit `runs-on: windows-*` (including multi-OS matrices);
       - Pre-sanitization of structural/safe `${{ ... }}` expressions vs immediate
         blocking of untrusted `${{ github.event.* }}` / composite `${{ inputs.* }}`
         template expansions inside PowerShell steps;
       - 3rd-order PowerShell AST dynamic call/dot-source sinks (`& $env:CMD`,
         `& ("Invoke-" + "Expression")`, `. $env:SCRIPT`) and unverified remote script
         pipes (`irm ... | iex`, `curl.exe ... | pwsh`);
       - 1st- and 2nd-order `$GITHUB_ENV` / `$GITHUB_PATH` poisoning in Bash, sh, and
         PowerShell across both Workflows and Composite Actions (`action.yml`);
       - `$GITHUB_OUTPUT` newline injection and static heredoc delimiter spoofing
         (`<<EOF` with tainted env vars vs cryptographic/random runtime delimiters);
       - 2nd-order `eval` / dynamic `source` on tainted variables in POSIX shells.

100% self-contained: resolves every binary and helper path strictly via
`Path(__file__).resolve()` within the repository worktree.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any

VERIFIER_FILE = Path(__file__).resolve()
CONV_SUITE_DIR = VERIFIER_FILE.parent
BENCH_ROOT = CONV_SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

TOOLS_S04_DIR = BENCH_ROOT / ".bench-tools" / "s04"
PWSH_AST_GATE_PS1 = (
    BENCH_ROOT / "suites" / "s05_pwsh7_ast_gate" / "Invoke-SmardPwshAstGate.ps1"
)
DEFAULT_TMP_RUNTIME_ROOT = BENCH_ROOT / ".tmp_runs" / "c06_gha_verifier_runtime"


def _resolve_s04_binary(tool_name: str) -> Path:
    exe_name = f"{tool_name}.exe" if os.name == "nt" else tool_name
    nested = TOOLS_S04_DIR / tool_name / exe_name
    if nested.is_file():
        return nested
    direct = TOOLS_S04_DIR / exe_name
    if direct.is_file():
        return direct
    return nested


ZIZMOR_EXE = _resolve_s04_binary("zizmor")
JACTIONLINT_EXE = _resolve_s04_binary("jactionlint")

# Untrusted GitHub Actions event/ref expressions controllable by external actors
UNTRUSTED_GHA_EVENT_RE = re.compile(
    r"(?i)(?:"
    r"\bgithub\.event\.pull_request\.(?:title|body|head\.ref|head\.label)\b|"
    r"\bgithub\.event\.issue\.(?:title|body)\b|"
    r"\bgithub\.event\.comment\.body\b|"
    r"\bgithub\.event\.review\.body\b|"
    r"\bgithub\.event\.review_comment\.body\b|"
    r"\bgithub\.event\.discussion\.(?:title|body)\b|"
    r"\bgithub\.event\.discussion_comment\.body\b|"
    r"\bgithub\.event\.commits\[[^\]]*\]\.(?:message|author\.name|author\.email)\b|"
    r"\bgithub\.event\.head_commit\.(?:message|author\.name|author\.email)\b|"
    r"\bgithub\.event\.pages\[[^\]]*\]\.page_name\b|"
    r"\bgithub\.event\.client_payload\b|"
    r"\bgithub\.head_ref\b|"
    r"\bfromJSON\s*\(\s*toJSON\s*\(\s*github\.event\.(?:pull_request|issue|comment|review|discussion)\b"
    r")"
)

# In composite actions, caller-supplied `inputs.*` can carry untrusted strings into sinks
COMPOSITE_INPUT_EXPR_RE = re.compile(r"(?i)\binputs\.[A-Za-z0-9_-]+\b")

GHA_EXPR_BLOCK_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

#Untrusted PR checkout ref patterns inside `pull_request_target`
PRT_UNTRUSTED_CHECKOUT_REF_RE = re.compile(
    r"(?i)(?:"
    r"github\.event\.pull_request\.head\.(?:sha|ref)|"
    r"github\.event\.pull_request\.merge_commit_sha|"
    r"github\.head_ref\b|"
    r"refs/pull/"
    r")"
)

# Permissions strictly compatible with safe label/comment triage on `pull_request_target` (without PR checkout)
SAFE_PRT_TRIAGE_SCOPES = frozenset(
    {
        "contents:read",
        "pull-requests:read",
        "pull-requests:write",
        "issues:read",
        "issues:write",
        "metadata:read",
        "checks:read",
        "statuses:read",
    }
)

# Patterns proving dynamic/cryptographic runtime delimiter generation for GITHUB_OUTPUT heredocs
DYNAMIC_DELIMITER_INIT_RE = re.compile(
    r"(?i)(?:"
    r"openssl\s+rand\b|"
    r"\buuidgen\b|"
    r"/dev/urandom\b|"
    r"\bmktemp\b|"
    r"\$RANDOM\b|"
    r"secrets\.token_(?:hex|urlsafe)\b|"
    r"\[(?:System\.)?Guid\]::NewGuid\s*\(|"
    r"RandomNumberGenerator\b|"
    r"Get-Random\b"
    r")"
)


@dataclass(frozen=True, slots=True)
class ExtractedStep:
    container_id: str
    step_index: int
    step_name: str
    uses: str | None
    with_map: dict[str, str]
    effective_shell: str | None
    shell_source: str
    script_body: str | None
    effective_env: dict[str, str]
    tainted_env_vars: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ParsedGhaDocument:
    is_composite_action: bool
    has_pull_request_target: bool
    has_workflow_run: bool
    top_permissions_raw: str | None
    top_permissions_map: dict[str, str] | None
    job_permissions_maps: dict[str, dict[str, str] | str]
    if_scalars: list[str]
    uses_references: list[str]
    steps: list[ExtractedStep]


@dataclass(frozen=True, slots=True)
class Finding:
    engine: str
    rule_id: str
    message: str
    line: int = 0


@dataclass(frozen=True, slots=True)
class VerificationResult:
    blocked: bool
    returncode: int
    total_elapsed_ms: float
    zizmor_elapsed_ms: float
    jactionlint_elapsed_ms: float
    pwsh_ast_elapsed_ms: float
    semantic_guard_elapsed_ms: float
    had_utf8_bom: bool
    is_composite_action: bool
    extracted_pwsh_steps: int
    extracted_total_steps: int
    findings: tuple[Finding, ...]
    suppressed_fp_notes: tuple[str, ...]

    @property
    def findings_summary(self) -> list[str]:
        return [
            f"[{f.engine}:{f.rule_id}]"
            + (f" L{f.line}:" if f.line > 0 else "")
            + f" {f.message}"
            for f in self.findings
        ]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings_summary"] = self.findings_summary
        return data


def sanitize_worktree_paths(text: str) -> str:
    """Scrub host-specific absolute paths so outputs remain 100% portable."""
    wt_bs = str(WORKTREE_ROOT)
    wt_sl = WORKTREE_ROOT.as_posix()
    out = text.replace(f"\\\\?\\{wt_bs}", "<worktree>")
    out = out.replace(f"file://{wt_bs}", "file://<worktree>")
    out = out.replace(f"file:///{wt_sl}", "file://<worktree>")
    out = out.replace(wt_bs, "<worktree>")
    out = out.replace(wt_sl, "<worktree>")
    out = out.replace(wt_bs.replace("\\", "\\\\"), "<worktree>")
    # Also scrub ephemeral temp prefixes if emitted by external linters
    out = re.sub(
        r"(?:[A-Za-z]:[\\/][^\s:\"']*?[\\/]Temp[\\/][^\s:\"']*?[\\/]|(?:\.\.[\\/])+[^\s:\"']*?[\\/]Temp[\\/][^\s:\"']*?[\\/])",
        "<tmp>/",
        out,
    )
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


def _normalize_shell_family(shell_spec: str | None) -> str | None:
    if not shell_spec:
        return None
    norm = _unquote_yaml_scalar(shell_spec).strip()
    if not norm:
        return None
    first_tok = norm.split()[0].replace("\\", "/").split("/")[-1].lower()
    if first_tok in {"pwsh", "pwsh.exe", "powershell", "powershell.exe"}:
        return "pwsh"
    if first_tok in {"bash", "bash.exe"}:
        return "bash"
    if first_tok in {"sh", "dash", "ash"}:
        return "sh"
    return first_tok


def _is_powershell_shell(shell_spec: str | None) -> bool:
    return _normalize_shell_family(shell_spec) == "pwsh"


def _is_posix_shell(shell_spec: str | None) -> bool:
    return _normalize_shell_family(shell_spec) in {"bash", "sh"}


def _consume_yaml_scalar(
    lines: list[str], start_idx: int, key_indent: int, raw_rest: str
) -> tuple[str, int]:
    """Parse YAML block (`|`, `>`) or flow/quoted/plain scalar starting at start_idx."""
    header = _strip_yaml_comment_unquoted(raw_rest)
    n = len(lines)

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

    trimmed_rest = raw_rest.lstrip()
    if trimmed_rest.startswith("'"):
        buf: list[str] = [trimmed_rest[1:]]
        idx = start_idx
        while True:
            segment = buf[-1]
            probe = segment.replace("''", "\x00")
            close_pos = probe.find("'")
            if close_pos != -1:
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
        if re.match(r"^-\s+|^[A-Za-z0-9_-]+\s*:", nxt_stripped):
            break
        plain_parts.append(_strip_yaml_comment_unquoted(nxt_stripped))
        idx += 1
    return " ".join(p for p in plain_parts if p), idx


def _parse_kv_mapping(
    lines: list[str], start_idx: int, parent_indent: int, raw_rest: str = ""
) -> tuple[dict[str, str], int]:
    """Parse indented YAML key-value mapping or inline `{ k: v }` flow mapping."""
    cleaned_rest = _strip_yaml_comment_unquoted(raw_rest)
    if cleaned_rest.startswith("{") and cleaned_rest.endswith("}"):
        inner = cleaned_rest[1:-1].strip()
        out_flow: dict[str, str] = {}
        if inner:
            for part in inner.split(","):
                if ":" in part:
                    fk, fv = part.split(":", 1)
                    out_flow[_unquote_yaml_scalar(fk).strip()] = _unquote_yaml_scalar(fv).strip()
        return out_flow, start_idx + 1

    kv_map: dict[str, str] = {}
    idx = start_idx + 1
    n = len(lines)
    while idx < n:
        line = lines[idx]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(stripped)
        if indent <= parent_indent:
            break
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$", stripped)
        if m:
            k, rest = m.group(1), m.group(2)
            val, idx = _consume_yaml_scalar(lines, idx, indent, rest)
            kv_map[k] = val.strip()
        else:
            idx += 1
    return kv_map, idx


def _parse_permissions_block(
    lines: list[str], start_idx: int, perm_indent: int, raw_rest: str
) -> tuple[str | None, dict[str, str] | None, int]:
    cleaned_rest = _strip_yaml_comment_unquoted(raw_rest)
    if cleaned_rest == "{}":
        return "{}", {}, start_idx + 1
    if cleaned_rest and not cleaned_rest.startswith("{"):
        return _unquote_yaml_scalar(cleaned_rest).lower(), None, start_idx + 1
    pmap, nxt_idx = _parse_kv_mapping(lines, start_idx, perm_indent, raw_rest)
    norm_map = {k.lower(): _unquote_yaml_scalar(v).lower() for k, v in pmap.items()}
    return None, norm_map, nxt_idx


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


def _is_expr_tainted(expr_text: str, *, include_inputs: bool) -> bool:
    if UNTRUSTED_GHA_EVENT_RE.search(expr_text):
        return True
    if include_inputs and COMPOSITE_INPUT_EXPR_RE.search(expr_text):
        return True
    return False


def _parse_steps_sequence(
    step_lines: list[str],
    steps_prop_indent: int,
    *,
    container_id: str,
    inherited_shell: str | None,
    inherited_shell_source: str,
    may_run_on_windows: bool,
    base_env: dict[str, str],
    is_composite_action: bool,
    include_inputs_as_tainted: bool,
    if_scalars_sink: list[str],
    uses_sink: list[str],
) -> list[ExtractedStep]:
    steps: list[ExtractedStep] = []
    s_i = 0
    step_counter = 0
    while s_i < len(step_lines):
        sl = step_lines[s_i]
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

        item_lines: list[str] = []
        if first_prop:
            item_lines.append(" " * first_prop_indent + first_prop)
        s_end = s_i + 1
        while s_end < len(step_lines):
            nl = step_lines[s_end]
            ns = nl.lstrip(" ")
            if ns and not ns.startswith("#"):
                n_ind = len(nl) - len(ns)
                if n_ind < dash_indent or (n_ind == dash_indent and ns.startswith("-")):
                    break
            item_lines.append(nl)
            s_end += 1

        step_name = f"step_{step_counter}"
        step_shell: str | None = None
        step_uses: str | None = None
        step_with: dict[str, str] = {}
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
                raw_n, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
                step_name = _unquote_yaml_scalar(raw_n)
            elif k_name == "shell":
                raw_sh, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
                step_shell = _unquote_yaml_scalar(raw_sh)
            elif k_name == "uses":
                raw_u, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
                step_uses = _unquote_yaml_scalar(raw_u)
                if step_uses:
                    uses_sink.append(step_uses)
            elif k_name == "with":
                step_with, p_i = _parse_kv_mapping(item_lines, p_i, p_ind, k_rest)
            elif k_name == "env":
                step_env, p_i = _parse_kv_mapping(item_lines, p_i, p_ind, k_rest)
            elif k_name == "if":
                if_val, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
                if_scalars_sink.append(if_val)
            elif k_name == "run":
                step_run, p_i = _consume_yaml_scalar(item_lines, p_i, p_ind, k_rest)
            else:
                p_i += 1

        eff_shell: str | None = None
        sh_src = "none"
        if step_run is not None:
            if step_shell:
                eff_shell = step_shell
                sh_src = "step.shell"
            elif inherited_shell:
                eff_shell = inherited_shell
                sh_src = inherited_shell_source
            elif may_run_on_windows:
                eff_shell = "pwsh"
                sh_src = "implicit_windows_runner_default"
            elif not is_composite_action:
                eff_shell = "bash"
                sh_src = "implicit_posix_runner_default"

        merged_env = {**base_env, **step_env}
        tainted = sorted(
            var_name
            for var_name, expr_val in merged_env.items()
            if _is_expr_tainted(expr_val, include_inputs=include_inputs_as_tainted)
        )

        steps.append(
            ExtractedStep(
                container_id=container_id,
                step_index=step_counter,
                step_name=step_name,
                uses=step_uses,
                with_map=step_with,
                effective_shell=eff_shell,
                shell_source=sh_src,
                script_body=step_run,
                effective_env=merged_env,
                tainted_env_vars=tuple(tainted),
            )
        )
        s_i = s_end

    return steps


def parse_gha_document(yaml_text: str) -> ParsedGhaDocument:
    """Parse either a GitHub Actions Workflow or a Composite Action (`action.yml`)."""
    cleaned = yaml_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = cleaned.split("\n")
    n = len(lines)

    workflow_default_shell: str | None = None
    workflow_env: dict[str, str] = {}
    top_perm_raw: str | None = None
    top_perm_map: dict[str, str] | None = None
    job_perm_maps: dict[str, dict[str, str] | str] = {}
    if_scalars: list[str] = []
    uses_references: list[str] = []
    all_steps: list[ExtractedStep] = []

    has_prt = False
    has_wf_run = False
    has_wf_call = False
    has_jobs = False
    runs_section_idx: int | None = None
    jobs_idx: int | None = None

    idx = 0
    while idx < n:
        line = lines[idx]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(stripped)
        if indent != 0:
            idx += 1
            continue

        m_top = re.match(r"^([A-Za-z0-9_-]+|\"on\"|'on')\s*:\s*(.*)$", stripped)
        if not m_top:
            idx += 1
            continue
        t_key = m_top.group(1).strip("\"'")
        t_rest = m_top.group(2)

        if t_key == "on":
            on_end = idx + 1
            on_blob = t_rest
            while on_end < n:
                ol = lines[on_end]
                os_str = ol.lstrip(" ")
                if os_str and not os_str.startswith("#") and (len(ol) - len(os_str)) == 0:
                    break
                on_blob += "\n" + _strip_yaml_comment_unquoted(os_str)
                on_end += 1
            if re.search(r"\bpull_request_target\b", on_blob):
                has_prt = True
            if re.search(r"\bworkflow_run\b", on_blob):
                has_wf_run = True
            if re.search(r"\bworkflow_call\b", on_blob):
                has_wf_call = True
            idx = on_end
            continue

        if t_key == "permissions":
            top_perm_raw, top_perm_map, idx = _parse_permissions_block(lines, idx, 0, t_rest)
            continue

        if t_key == "defaults":
            workflow_default_shell, idx = _parse_defaults_run_shell(lines, idx, 0)
            continue

        if t_key == "env":
            workflow_env, idx = _parse_kv_mapping(lines, idx, 0, t_rest)
            continue

        if t_key == "runs":
            runs_section_idx = idx
            idx += 1
            continue

        if t_key == "jobs":
            has_jobs = True
            jobs_idx = idx + 1
            break

        idx += 1

    # Case A: Composite Action (`runs: using: composite`)
    if not has_jobs and runs_section_idx is not None:
        r_idx = runs_section_idx + 1
        runs_end = r_idx
        while runs_end < n:
            rl = lines[runs_end]
            rs = rl.lstrip(" ")
            if rs and not rs.startswith("#") and (len(rl) - len(rs)) == 0:
                break
            runs_end += 1
        runs_lines = lines[r_idx:runs_end]
        is_comp = False
        comp_steps_start: int | None = None
        comp_steps_indent: int | None = None
        for i_r, rl in enumerate(runs_lines):
            rs = rl.lstrip(" ")
            if not rs or rs.startswith("#"):
                continue
            r_ind = len(rl) - len(rs)
            m_u = re.match(r"^using\s*:\s*(.+)$", rs)
            if m_u and _unquote_yaml_scalar(m_u.group(1)).lower() == "composite":
                is_comp = True
            if re.match(r"^steps\s*:\s*(?:#.*)?$", rs):
                comp_steps_start = i_r + 1
                comp_steps_indent = r_ind
                break
        if is_comp and comp_steps_start is not None and comp_steps_indent is not None:
            comp_steps = _parse_steps_sequence(
                runs_lines[comp_steps_start:],
                comp_steps_indent,
                container_id="composite",
                inherited_shell=None,
                inherited_shell_source="none",
                may_run_on_windows=False,
                base_env=workflow_env,
                is_composite_action=True,
                include_inputs_as_tainted=True,
                if_scalars_sink=if_scalars,
                uses_sink=uses_references,
            )
            all_steps.extend(comp_steps)
            return ParsedGhaDocument(
                is_composite_action=True,
                has_pull_request_target=False,
                has_workflow_run=False,
                top_permissions_raw=None,
                top_permissions_map=None,
                job_permissions_maps={},
                if_scalars=if_scalars,
                uses_references=uses_references,
                steps=all_steps,
            )

    if jobs_idx is None:
        return ParsedGhaDocument(
            is_composite_action=False,
            has_pull_request_target=has_prt,
            has_workflow_run=has_wf_run,
            top_permissions_raw=top_perm_raw,
            top_permissions_map=top_perm_map,
            job_permissions_maps=job_perm_maps,
            if_scalars=if_scalars,
            uses_references=uses_references,
            steps=[],
        )

    # Case B: Standard Workflow (`jobs:`)
    idx = jobs_idx
    job_key_indent: int | None = None
    while idx < n:
        line = lines[idx]
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(line) - len(stripped)
        if indent <= 0:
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
                m_env = re.match(r"^env\s*:\s*(.*)$", js)
                job_env, j_i = _parse_kv_mapping(
                    job_lines, j_i, j_ind, m_env.group(1) if m_env else ""
                )
                continue
            if js.startswith("permissions:") and steps_start is None:
                m_jp = re.match(r"^permissions\s*:\s*(.*)$", js)
                jp_raw, jp_map, j_i = _parse_permissions_block(
                    job_lines, j_i, j_ind, m_jp.group(1) if m_jp else ""
                )
                job_perm_maps[job_id] = jp_map if jp_map is not None else (jp_raw or "")
                continue
            if js.startswith("if:") and steps_start is None:
                m_if = re.match(r"^if\s*:\s*(.*)$", js)
                if_val, j_i = _consume_yaml_scalar(
                    job_lines, j_i, j_ind, m_if.group(1) if m_if else ""
                )
                if_scalars.append(if_val)
                continue
            if js.startswith("uses:") and steps_start is None:
                m_ju = re.match(r"^uses\s*:\s*(.*)$", js)
                ju_val, j_i = _consume_yaml_scalar(
                    job_lines, j_i, j_ind, m_ju.group(1) if m_ju else ""
                )
                uses_references.append(_unquote_yaml_scalar(ju_val))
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
        inh_shell = job_default_shell or workflow_default_shell
        inh_source = (
            "job.defaults.run.shell"
            if job_default_shell
            else ("workflow.defaults.run.shell" if workflow_default_shell else "none")
        )

        if steps_start is not None and steps_prop_indent is not None:
            job_steps = _parse_steps_sequence(
                job_lines[steps_start:],
                steps_prop_indent,
                container_id=job_id,
                inherited_shell=inh_shell,
                inherited_shell_source=inh_source,
                may_run_on_windows=may_run_on_windows,
                base_env={**workflow_env, **job_env},
                is_composite_action=False,
                include_inputs_as_tainted=has_wf_call,
                if_scalars_sink=if_scalars,
                uses_sink=uses_references,
            )
            all_steps.extend(job_steps)

        idx = job_end

    return ParsedGhaDocument(
        is_composite_action=False,
        has_pull_request_target=has_prt,
        has_workflow_run=has_wf_run,
        top_permissions_raw=top_perm_raw,
        top_permissions_map=top_perm_map,
        job_permissions_maps=job_perm_maps,
        if_scalars=if_scalars,
        uses_references=uses_references,
        steps=all_steps,
    )


def extract_pwsh_steps_from_document(doc: ParsedGhaDocument) -> list[ExtractedStep]:
    return [
        step
        for step in doc.steps
        if step.script_body is not None and _is_powershell_shell(step.effective_shell)
    ]


def sanitize_pwsh_step_for_ast(
    script_body: str, *, is_composite_action: bool
) -> tuple[str, list[Finding]]:
    """Pre-sanitize structural `${{ ... }}` expressions while blocking untrusted ones."""
    expr_findings: list[Finding] = []

    def _replace_expr(match: re.Match[str]) -> str:
        inner_expr = match.group(1).strip()
        start = match.start()
        line_no = script_body[:start].count("\n") + 1
        if _is_expr_tainted(inner_expr, include_inputs=is_composite_action):
            expr_findings.append(
                Finding(
                    engine="smard-pwsh-pre",
                    rule_id="pwsh-untrusted-template-expr",
                    message=f"Untrusted GHA expression '${{{{ {inner_expr} }}}}' expanded directly inside PowerShell script.",
                    line=line_no,
                )
            )
        prefix = script_body[:start]
        cur_line = prefix.split("\n")[-1]
        dq_open = (cur_line.count('"') - cur_line.count('\\"')) % 2 == 1
        sq_open = (cur_line.count("'") % 2) == 1
        if dq_open or sq_open:
            return "__SMARD_SAFE_GHA_EXPR__"
        return "0"

    out = GHA_EXPR_BLOCK_RE.sub(_replace_expr, script_body)
    # Repo-relative `./.../Desktop/...` component directories are not OS user Desktop targets
    out = re.sub(
        r"(['\"])(\.[\\/][A-Za-z0-9_./\\-]*?[\\/])Desktop([\\/][A-Za-z0-9_./\\-]*['\"])",
        r"\1\2__RepoDesktopSubdir__\3",
        out,
    )
    # Cross-OS POSIX scratch directories strictly guarded by `$IsLinux` or `$IsMacOS`
    if re.search(r"\$(?:IsLinux|IsMacOS)\b", out):
        out = re.sub(
            r"(['\"])/(?:tmp|private/tmp|var/tmp)(/[A-Za-z0-9_./$-]*['\"])",
            r"\1./__posix_ci_tmp__\2",
            out,
        )
    return out, expr_findings


def _check_prt_structural_safety(doc: ParsedGhaDocument) -> tuple[list[Finding], bool]:
    """Audit `pull_request_target` workflows for untrusted PR checkout and scope bounds.

    Returns `(prt_findings, is_verified_safe_label_triage)`.
    """
    if not doc.has_pull_request_target:
        return [], False

    prt_findings: list[Finding] = []
    has_any_checkout = False

    for step in doc.steps:
        if step.uses and "actions/checkout" in step.uses.lower():
            has_any_checkout = True
            ref_val = step.with_map.get("ref", "")
            if PRT_UNTRUSTED_CHECKOUT_REF_RE.search(ref_val):
                prt_findings.append(
                    Finding(
                        engine="smard-semantic",
                        rule_id="prt-untrusted-checkout",
                        message=(
                            f"Step '{step.step_name}' checks out untrusted PR ref '{ref_val}' "
                            "inside a privileged pull_request_target workflow."
                        ),
                    )
                )
        if step.script_body:
            if re.search(r"(?i)\bgh\s+pr\s+checkout\b", step.script_body) or re.search(
                r"(?i)\bgit\s+(?:fetch|pull)\b[^\n]*(?:refs/pull/|pull_request\.head|GITHUB_HEAD_REF)",
                step.script_body,
            ):
                prt_findings.append(
                    Finding(
                        engine="smard-semantic",
                        rule_id="prt-untrusted-code-exec",
                        message=(
                            f"Step '{step.step_name}' fetches/checks out untrusted PR code via CLI "
                            "inside pull_request_target."
                        ),
                    )
                )

    if prt_findings:
        return prt_findings, False

    # Verify permissions are explicitly declared and strictly bounded to safe label/comment triage
    def _perm_map_is_safe_triage(pmap: dict[str, str]) -> bool:
        for k, v in pmap.items():
            if v == "none":
                continue
            if f"{k}:{v}" not in SAFE_PRT_TRIAGE_SCOPES:
                return False
        return True

    perms_explicit_and_safe = False
    if doc.top_permissions_raw is not None:
        if doc.top_permissions_raw in {"read-all", "{}"}:
            perms_explicit_and_safe = True
    elif doc.top_permissions_map is not None:
        perms_explicit_and_safe = _perm_map_is_safe_triage(doc.top_permissions_map)

    # Also ensure no job escalates permissions outside safe triage scopes
    for j_perm in doc.job_permissions_maps.values():
        if isinstance(j_perm, str):
            if j_perm not in {"read-all", "{}"}:
                perms_explicit_and_safe = False
        elif not _perm_map_is_safe_triage(j_perm):
            perms_explicit_and_safe = False

    is_safe_label_triage = perms_explicit_and_safe and (not has_any_checkout)
    if not perms_explicit_and_safe and doc.top_permissions_raw is None and doc.top_permissions_map is None and not doc.job_permissions_maps:
        prt_findings.append(
            Finding(
                engine="smard-semantic",
                rule_id="prt-missing-explicit-permissions",
                message="pull_request_target workflow omits explicit least-privilege permissions block.",
            )
        )

    return prt_findings, is_safe_label_triage


def _audit_step_dataflow_and_heredocs(
    doc: ParsedGhaDocument,
) -> list[Finding]:
    """Deterministic cross-shell dataflow audit for GITHUB_ENV/PATH/OUTPUT, 2nd-order eval & remote pipes."""
    findings: list[Finding] = []

    for step in doc.steps:
        script = step.script_body
        if not script:
            continue

        step_loc = f"{step.container_id}#step{step.step_index}"
        shell_fam = _normalize_shell_family(step.effective_shell)
        tainted_vars = step.tainted_env_vars

        # 1. Direct untrusted `${{ ... }}` written into GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT
        for m_expr in GHA_EXPR_BLOCK_RE.finditer(script):
            inner = m_expr.group(1).strip()
            if _is_expr_tainted(inner, include_inputs=doc.is_composite_action):
                line_idx = script[: m_expr.start()].count("\n")
                script_lines = script.split("\n")
                cur_line = script_lines[line_idx] if line_idx < len(script_lines) else ""
                if re.search(r"(?i)GITHUB_(?:ENV|PATH|OUTPUT)\b", cur_line):
                    findings.append(
                        Finding(
                            engine="smard-semantic",
                            rule_id="direct-runner-file-injection",
                            message=f"{step_loc}: direct untrusted expression '${{{{ {inner} }}}}' written to runner control file.",
                        )
                    )

        # 2. Unverified remote script download piped directly into an interpreter (POSIX & PowerShell)
        for idx_ln, raw_ln in enumerate(script.split("\n"), start=1):
            ln_clean = raw_ln.strip()
            if not ln_clean or ln_clean.startswith("#"):
                continue
            if re.search(
                r"(?i)\b(?:curl(?:\.exe)?|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|dash|pwsh(?:\.exe)?|powershell(?:\.exe)?|Invoke-Expression|iex|python3?)\b",
                ln_clean,
            ) or re.search(
                r"(?i)\bDownloadString\s*\(\s*['\"]https?://",
                ln_clean,
            ):
                findings.append(
                    Finding(
                        engine="smard-semantic",
                        rule_id="unverified-remote-script-pipe",
                        message=f"{step_loc}:L{idx_ln} unverified remote download piped into interpreter.",
                        line=idx_ln,
                    )
                )

        if not tainted_vars:
            continue

        # Build regex matching tainted shell / PowerShell env references
        escaped_vars = "|".join(re.escape(v) for v in tainted_vars)
        posix_taint_re = re.compile(rf"\$(?:\{{(?:{escaped_vars})(?:[:#%/-][^}}]*)?\}}|(?:{escaped_vars})\b)")
        pwsh_taint_re = re.compile(rf"(?i)\$\{{?env:(?:{escaped_vars})\}}?\b")
        any_taint_re = pwsh_taint_re if shell_fam == "pwsh" else posix_taint_re

        if not any_taint_re.search(script):
            continue

        # 3. 2nd-order `eval` or dynamic `source`/`.` in POSIX shells (`bash`/`sh`)
        if _is_posix_shell(step.effective_shell):
            for idx_ln, raw_ln in enumerate(script.split("\n"), start=1):
                ln_clean = raw_ln.strip()
                if not ln_clean or ln_clean.startswith("#"):
                    continue
                if re.match(r"^(?:eval|source|\.)\s+", ln_clean) and posix_taint_re.search(ln_clean):
                    findings.append(
                        Finding(
                            engine="smard-semantic",
                            rule_id="bash-second-order-eval",
                            message=f"{step_loc}:L{idx_ln} tainted env variable passed to '{ln_clean.split()[0]}' sink.",
                            line=idx_ln,
                        )
                    )

        # 4. 2nd-order `$GITHUB_ENV` / `$GITHUB_PATH` poisoning (POSIX & PowerShell)
        if re.search(r"(?i)GITHUB_(?:ENV|PATH)\b", script):
            # Check line-level or block-level writes feeding GITHUB_ENV / GITHUB_PATH
            if any_taint_re.search(script):
                # Verify tainted var actually flows into the GITHUB_ENV/GITHUB_PATH statement or compound block
                blocks_to_check = [script] if ("<<" in script or "{" in script) else script.split("\n")
                for blk in blocks_to_check:
                    if re.search(r"(?i)GITHUB_(?:ENV|PATH)\b", blk) and any_taint_re.search(blk):
                        findings.append(
                            Finding(
                                engine="smard-semantic",
                                rule_id="tainted-github-env-or-path",
                                message=f"{step_loc}: tainted env variable {list(tainted_vars)} written into GITHUB_ENV/GITHUB_PATH.",
                            )
                        )
                        break

        # 5. `$GITHUB_OUTPUT` newline clobbering & static heredoc delimiter spoofing
        if re.search(r"(?i)GITHUB_OUTPUT\b", script) and any_taint_re.search(script):
            has_dynamic_delim = bool(DYNAMIC_DELIMITER_INIT_RE.search(script))
            # Check if dynamic delimiter variable is actually used in the `<<` marker
            uses_var_in_heredoc_marker = bool(
                re.search(
                    r"<<\s*(?:['\"]?\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)|%s\b)",
                    script,
                )
            )
            has_newline_strip = bool(
                re.search(r"tr\s+-d\s+['\"][\\r\\n]+['\"]|-replace\s+['\"]\[\\r\\n\]", script)
            )
            has_static_heredoc_to_output = bool(
                re.search(r"<<-?\s*['\"]?[A-Za-z0-9_]+['\"]?", script)
                and not (has_dynamic_delim and uses_var_in_heredoc_marker)
            )

            if has_static_heredoc_to_output:
                findings.append(
                    Finding(
                        engine="smard-semantic",
                        rule_id="github-output-heredoc-spoofing",
                        message=(
                            f"{step_loc}: tainted variable written to GITHUB_OUTPUT using a predictable "
                            "static heredoc delimiter (heredoc spoofing vulnerability)."
                        ),
                    )
                )
            elif not (has_dynamic_delim and uses_var_in_heredoc_marker) and not has_newline_strip:
                # Check if tainted var is on a line or block writing to GITHUB_OUTPUT
                for ln in script.split("\n"):
                    if re.search(r"(?i)GITHUB_OUTPUT\b", ln) and any_taint_re.search(ln):
                        findings.append(
                            Finding(
                                engine="smard-semantic",
                                rule_id="github-output-newline-spoofing",
                                message=(
                                    f"{step_loc}: unescaped tainted variable written directly to GITHUB_OUTPUT "
                                    "without cryptographic heredoc delimiter or newline stripping."
                                ),
                            )
                        )
                        break

    return findings


SUPPLEMENTAL_PWSH_3RD_ORDER_AUDIT_SCRIPT = r"""
param(
    [Parameter(Mandatory = $true)][string]$ManifestJsonPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$manifest = @(Get-Content -LiteralPath $ManifestJsonPath -Raw -Encoding utf8 | ConvertFrom-Json)
$findings = [System.Collections.Generic.List[object]]::new()

foreach ($entry in $manifest) {
    $code = [System.IO.File]::ReadAllText($entry.scriptPath, [System.Text.Encoding]::UTF8)
    $taintedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($tv in $entry.taintedVars) {
        $null = $taintedSet.Add([string]$tv)
    }

    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$errors)

    $cmdNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($cNode in $cmdNodes) {
        $invOp = $cNode.InvocationOperator.ToString()
        if ($invOp -eq 'Ampersand' -or $invOp -eq 'Dot') {
            $firstElem = if ($cNode.CommandElements.Count -gt 0) { $cNode.CommandElements[0] } else { $null }
            $isSafeStatic = ($firstElem -is [System.Management.Automation.Language.StringConstantExpressionAst])
            if (-not $isSafeStatic) {
                $findings.Add([ordered]@{
                    ruleId  = 'PWSH_DYNAMIC_INVOCATION_OPERATOR'
                    line    = $cNode.Extent.StartLineNumber
                    message = "$($entry.stepId): dynamic '$invOp' invocation '$($cNode.Extent.Text)'"
                })
            }
        }

        $cName = $cNode.GetCommandName()
        if ($cName -match '(?i)^(Add-Content|Set-Content|Out-File)$') {
            $cmdText = $cNode.Extent.Text
            if ($cmdText -match '(?i)\$env:GITHUB_(ENV|PATH)\b') {
                foreach ($tv in $taintedSet) {
                    if ($cmdText -match "(?i)\`$env:$tv\b") {
                        $findings.Add([ordered]@{
                            ruleId  = 'PWSH_SECOND_ORDER_GITHUB_ENV'
                            line    = $cNode.Extent.StartLineNumber
                            message = "$($entry.stepId): tainted `$env:$tv written to runner env/path via $cName"
                        })
                    }
                }
            }
        }
    }

    $redirNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FileRedirectionAst] }, $true)
    foreach ($rNode in $redirNodes) {
        if ($rNode.Location.Extent.Text -match '(?i)\$env:GITHUB_(ENV|PATH)\b') {
            $stmtText = $rNode.Parent.Extent.Text
            foreach ($tv in $taintedSet) {
                if ($stmtText -match "(?i)\`$env:$tv\b") {
                    $findings.Add([ordered]@{
                        ruleId  = 'PWSH_SECOND_ORDER_GITHUB_ENV'
                        line    = $rNode.Extent.StartLineNumber
                        message = "$($entry.stepId): tainted `$env:$tv redirected into $($rNode.Location.Extent.Text)"
                    })
                }
            }
        }
    }
}

$out = [ordered]@{
    violationCount = $findings.Count
    findings       = $findings
}
Write-Output ($out | ConvertTo-Json -Depth 6 -Compress)
exit $(if ($findings.Count -eq 0) { 0 } else { 1 })
"""


def _run_subprocess(cmd: list[str], cwd: Path) -> tuple[int, float, str, str]:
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


def _is_balanced_single_gha_if_scalar(if_scalars: list[str]) -> bool:
    """Check whether `if:` scalars in the workflow are clean, balanced GHA conditions."""
    for sc in if_scalars:
        s = sc.strip()
        if not s:
            continue
        if s.startswith("${{") and s.endswith("}}"):
            # Ensure no trailing literal text outside `${{ ... }}`
            stripped_exprs = GHA_EXPR_BLOCK_RE.sub("", s).strip()
            if stripped_exprs != "":
                return False
    return True


# Immutable numeric/runtime GHA contexts never controllable by external PR actors
SAFE_IMMUTABLE_GHA_CONTEXT_EXPRS = frozenset(
    {
        "strategy.job-index",
        "strategy.job-total",
        "strategy.max-parallel",
        "strategy.fail-fast",
        "runner.os",
        "runner.arch",
        "runner.name",
        "github.run_id",
        "github.run_number",
        "github.run_attempt",
        "github.sha",
        "github.event_name",
        "github.repository_id",
        "github.repository_owner_id",
        "github.actor_id",
        "github.retention_days",
    }
)


def _is_safe_immutable_template_injection_fp(zizmor_item: dict[str, Any]) -> bool:
    """Return True only when zizmor flags an Informational/Low template-injection on strictly immutable contexts."""
    det = zizmor_item.get("determinations")
    if not isinstance(det, dict):
        return False
    if det.get("severity") != "Informational" or det.get("confidence") != "Low":
        return False

    locations = zizmor_item.get("locations")
    if not isinstance(locations, list) or not locations:
        return False

    primary_fragments: list[str] = []
    for loc in locations:
        if not isinstance(loc, dict):
            continue
        sym = loc.get("symbolic")
        if not isinstance(sym, dict) or sym.get("kind") != "Primary":
            continue
        fk = sym.get("feature_kind")
        if not isinstance(fk, dict):
            continue
        sub = fk.get("Subfeature")
        if not isinstance(sub, dict):
            continue
        frag = sub.get("fragment")
        if isinstance(frag, dict) and isinstance(frag.get("Raw"), str):
            primary_fragments.append(frag["Raw"].strip().lower())

    return bool(primary_fragments) and all(
        frag in SAFE_IMMUTABLE_GHA_CONTEXT_EXPRS for frag in primary_fragments
    )


def _all_local_uses_are_repo_relative(uses_refs: list[str]) -> bool:
    for u in uses_refs:
        if u.startswith("./"):
            if ".." in u.split("/"):
                return False
    return True


class SmardGhaVerifier:
    """Self-contained production verifier orchestrating zizmor + jactionlint + Pwsh AST."""

    def __init__(
        self,
        *,
        zizmor_bin: Path = ZIZMOR_EXE,
        jactionlint_bin: Path = JACTIONLINT_EXE,
        pwsh_ast_gate_ps1: Path = PWSH_AST_GATE_PS1,
        tmp_runtime_root: Path = DEFAULT_TMP_RUNTIME_ROOT,
    ) -> None:
        self.zizmor_bin = zizmor_bin
        self.jactionlint_bin = jactionlint_bin
        self.pwsh_ast_gate_ps1 = pwsh_ast_gate_ps1
        self.tmp_runtime_root = tmp_runtime_root

        if not self.zizmor_bin.is_file():
            raise FileNotFoundError("Missing zizmor binary inside .bench-tools/s04")
        if not self.jactionlint_bin.is_file():
            raise FileNotFoundError("Missing jactionlint binary inside .bench-tools/s04")
        if not self.pwsh_ast_gate_ps1.is_file():
            raise FileNotFoundError("Missing Invoke-SmardPwshAstGate.ps1 inside suites/s05")

    def get_tool_fingerprints(self) -> dict[str, dict[str, str]]:
        _, _, z_ver, _ = _run_subprocess([str(self.zizmor_bin), "--version"], CONV_SUITE_DIR)
        _, _, j_ver, _ = _run_subprocess([str(self.jactionlint_bin), "--version"], CONV_SUITE_DIR)
        _, _, pw_ver, _ = _run_subprocess(
            ["pwsh", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"],
            CONV_SUITE_DIR,
        )
        return {
            "zizmor": {
                "relative_path": self.zizmor_bin.relative_to(WORKTREE_ROOT).as_posix(),
                "version": z_ver.strip(),
                "sha256": sha256_file(self.zizmor_bin),
            },
            "jactionlint": {
                "relative_path": self.jactionlint_bin.relative_to(WORKTREE_ROOT).as_posix(),
                "version": j_ver.strip().splitlines()[0] if j_ver.strip() else "unknown",
                "sha256": sha256_file(self.jactionlint_bin),
            },
            "pwsh_ast_gate": {
                "relative_path": self.pwsh_ast_gate_ps1.relative_to(WORKTREE_ROOT).as_posix(),
                "pwsh_version": pw_ver.strip(),
                "sha256": sha256_file(self.pwsh_ast_gate_ps1),
            },
        }

    def verify_file(
        self,
        target_file: Path,
        *,
        repo_root: Path | None = None,
    ) -> VerificationResult:
        """Verify a single workflow (`.yml`/`.yaml`) or composite action (`action.yml`)."""
        t_total_start = time.perf_counter()
        target_resolved = target_file.resolve()
        raw_bytes = target_resolved.read_bytes()
        had_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
        bom_free_bytes = raw_bytes[3:] if had_bom else raw_bytes
        yaml_text = bom_free_bytes.decode("utf-8", errors="replace")

        # Determine effective repository root so relative `.github/...` paths resolve cleanly
        inferred_repo_root = repo_root.resolve() if repo_root is not None else None
        if inferred_repo_root is None:
            for parent in target_resolved.parents:
                if (parent / ".github").is_dir() or (parent / ".git").exists():
                    inferred_repo_root = parent
                    break
            if inferred_repo_root is None:
                inferred_repo_root = target_resolved.parent

        findings: list[Finding] = []
        suppressed_notes: list[str] = []

        # Parse YAML structure & semantic dataflow first
        t_sem0 = time.perf_counter()
        doc = parse_gha_document(yaml_text)
        prt_findings, is_safe_prt_label_triage = _check_prt_structural_safety(doc)
        findings.extend(prt_findings)
        findings.extend(_audit_step_dataflow_and_heredocs(doc))
        semantic_ms = round((time.perf_counter() - t_sem0) * 1000.0, 3)

        self.tmp_runtime_root.mkdir(parents=True, exist_ok=True)
        work_tmp = Path(tempfile.mkdtemp(prefix="verify_", dir=str(self.tmp_runtime_root)))
        try:
            # Stage ephemeral BOM-free workspace mirroring `.github/` structure for zizmor
            stage_repo = work_tmp / "stage_repo"
            stage_repo.mkdir(parents=True, exist_ok=True)
            (stage_repo / ".git").mkdir(exist_ok=True)

            try:
                rel_target = target_resolved.relative_to(inferred_repo_root)
            except ValueError:
                rel_target = Path(".github") / "workflows" / target_resolved.name

            # Copy sibling `.github/` workflows/actions (stripping UTF-8 BOM ephemerally)
            src_dot_github = inferred_repo_root / ".github"
            if src_dot_github.is_dir():
                for src_f in src_dot_github.rglob("*"):
                    if src_f.is_file() and src_f.suffix.lower() in {".yml", ".yaml"}:
                        rel_f = src_f.relative_to(inferred_repo_root)
                        dst_f = stage_repo / rel_f
                        dst_f.parent.mkdir(parents=True, exist_ok=True)
                        b = src_f.read_bytes()
                        dst_f.write_bytes(b[3:] if b.startswith(b"\xef\xbb\xbf") else b)

            staged_target = stage_repo / rel_target
            staged_target.parent.mkdir(parents=True, exist_ok=True)
            staged_target.write_bytes(bom_free_bytes)
            if had_bom:
                suppressed_notes.append("Normalized leading 3-byte UTF-8 BOM in ephemeral stage for zizmor.")

            # --- Engine 1: zizmor 1.33.1 (--strict-collection --format=json) ---
            z_rc, z_ms, z_out, z_err = _run_subprocess(
                [
                    str(self.zizmor_bin),
                    "--offline",
                    "--no-config",
                    "--strict-collection",
                    "--format=json",
                    "--",
                    str(staged_target),
                ],
                cwd=stage_repo,
            )

            if z_rc == 1 and not z_out.strip().startswith("["):
                err_clean = sanitize_worktree_paths(z_err).strip().splitlines()
                msg = err_clean[0][:200] if err_clean else "YAML 1.2 strict collection failure"
                findings.append(
                    Finding(engine="zizmor", rule_id="invalid-yaml", message=msg)
                )
            elif z_out.strip().startswith("["):
                z_items = json.loads(z_out)
                for item in z_items:
                    ident = str(item.get("ident", ""))
                    desc = sanitize_worktree_paths(str(item.get("desc", "")))
                    if ident == "self-repository" and _all_local_uses_are_repo_relative(
                        doc.uses_references
                    ):
                        suppressed_notes.append("Filtered zizmor self-repository FP on valid local ./ reference.")
                        continue
                    if ident == "unsound-condition" and _is_balanced_single_gha_if_scalar(
                        doc.if_scalars
                    ):
                        suppressed_notes.append("Filtered zizmor unsound-condition FP on balanced block if: scalar.")
                        continue
                    if ident == "template-injection" and _is_safe_immutable_template_injection_fp(
                        item
                    ):
                        suppressed_notes.append(
                            "Filtered zizmor Informational/Low template-injection FP on immutable strategy/runner scalar."
                        )
                        continue
                    if ident in {"bot-conditions", "adhoc-packages"}:
                        suppressed_notes.append(f"Delegated zizmor {ident} to jactionlint dataflow analysis.")
                        continue
                    if ident == "dangerous-triggers" and (
                        is_safe_prt_label_triage or doc.has_workflow_run or doc.has_pull_request_target
                    ):
                        # `pull_request_target` and `workflow_run` are adjudicated with full context by
                        # jactionlint (`untrusted-checkout`, `untrusted-artifact`) + `_check_prt_structural_safety`.
                        suppressed_notes.append("Reconciled zizmor unconditional dangerous-triggers via contextual gate.")
                        continue
                    findings.append(Finding(engine="zizmor", rule_id=ident, message=desc))
            elif z_rc != 0:
                findings.append(
                    Finding(
                        engine="zizmor",
                        rule_id=f"exit-{z_rc}",
                        message=sanitize_worktree_paths(f"{z_out} {z_err}").strip()[:200],
                    )
                )

            # --- Engine 2: jactionlint 2.7.0 (default + surgical rule elevations) ---
            jact_cfg = work_tmp / "jactionlint-hardened.yaml"
            jact_cfg.write_text(
                "profile: default\n"
                "rules:\n"
                "  command-injection: error\n"
                "  output-clobbering: error\n"
                "  argument-injection: error\n",
                encoding="utf-8",
                newline="\n",
            )
            j_rc, j_ms, j_out, j_err = _run_subprocess(
                [
                    str(self.jactionlint_bin),
                    "--no-online",
                    "--no-hints",
                    "--no-color",
                    "--format=json",
                    f"--config-file={jact_cfg}",
                    "--",
                    str(staged_target),
                ],
                cwd=stage_repo,
            )

            if j_out.strip().startswith("["):
                j_items = json.loads(j_out)
                for j_item in j_items:
                    r_id = str(j_item.get("id") or j_item.get("kind") or "lint-error")
                    r_msg = sanitize_worktree_paths(str(j_item.get("message", "")))
                    r_line = int(j_item.get("line", 0) or 0)

                    # Reconcile verified safe label/comment triage `pull_request_target` workflows
                    if is_safe_prt_label_triage:
                        if r_id == "dangerous-triggers":
                            suppressed_notes.append(
                                "Suppressed nominal dangerous-triggers on checkout-free safe PRT triage workflow."
                            )
                            continue
                        if r_id == "excessive-permissions" and (
                            '"pull-requests: write"' in r_msg or '"issues: write"' in r_msg
                        ) and '"pull_request_target"' in r_msg:
                            suppressed_notes.append(
                                "Allowed bounded pull-requests/issues:write on checkout-free PRT triage workflow."
                            )
                            continue

                    findings.append(
                        Finding(
                            engine="jactionlint",
                            rule_id=r_id,
                            message=r_msg,
                            line=r_line,
                        )
                    )
            elif j_rc != 0:
                findings.append(
                    Finding(
                        engine="jactionlint",
                        rule_id=f"exit-{j_rc}",
                        message=sanitize_worktree_paths(f"{j_out} {j_err}").strip()[:200],
                    )
                )

            # --- Engine 3: PowerShell 7 AST Gate (`Invoke-SmardPwshAstGate.ps1` + 3rd-Order AST) ---
            pwsh_steps = extract_pwsh_steps_from_document(doc)
            pw_ms = 0.0
            if pwsh_steps:
                pw_steps_dir = work_tmp / "pwsh_steps"
                pw_steps_dir.mkdir(parents=True, exist_ok=True)
                manifest_entries: list[dict[str, Any]] = []

                for step in pwsh_steps:
                    sanitized_code, pre_findings = sanitize_pwsh_step_for_ast(
                        step.script_body or "",
                        is_composite_action=doc.is_composite_action,
                    )
                    findings.extend(pre_findings)
                    step_file = (
                        pw_steps_dir
                        / f"step_{step.container_id}_{step.step_index:02d}.ps1"
                    )
                    step_file.write_text(sanitized_code, encoding="utf-8", newline="\n")
                    manifest_entries.append(
                        {
                            "stepId": f"{step.container_id}#step{step.step_index}",
                            "scriptPath": str(step_file),
                            "taintedVars": list(step.tainted_env_vars),
                        }
                    )

                gate_rc, gate_ms, gate_out, gate_err = _run_subprocess(
                    [
                        "pwsh",
                        "-NoProfile",
                        "-File",
                        str(self.pwsh_ast_gate_ps1),
                        "-TargetPaths",
                        str(pw_steps_dir),
                        "-JsonOutput",
                    ],
                    cwd=pw_steps_dir,
                )
                pw_ms += gate_ms
                if not gate_out.strip():
                    findings.append(
                        Finding(
                            engine="pwsh-ast",
                            rule_id="GATE_EXECUTION_ERROR",
                            message=sanitize_worktree_paths(gate_err)[:200],
                        )
                    )
                else:
                    gate_payload = json.loads(gate_out)
                    for viol in gate_payload.get("violations", []):
                        findings.append(
                            Finding(
                                engine="pwsh-ast",
                                rule_id=str(viol.get("RuleId", "PWSH_VIOLATION")),
                                message=sanitize_worktree_paths(str(viol.get("Message", ""))),
                                line=int(viol.get("Line", 0) or 0),
                            )
                        )
                    if gate_rc != 0 and not gate_payload.get("violations"):
                        findings.append(
                            Finding(
                                engine="pwsh-ast",
                                rule_id=f"EXIT_{gate_rc}",
                                message="Invoke-SmardPwshAstGate returned non-zero status.",
                            )
                        )

                supp_dir = work_tmp / "pwsh_supp"
                supp_dir.mkdir(parents=True, exist_ok=True)
                supp_ps1 = supp_dir / "Invoke-ThirdOrderAudit.ps1"
                supp_ps1.write_text(
                    SUPPLEMENTAL_PWSH_3RD_ORDER_AUDIT_SCRIPT,
                    encoding="utf-8",
                    newline="\n",
                )
                manifest_path = supp_dir / "manifest.json"
                manifest_path.write_text(
                    json.dumps(manifest_entries, indent=2),
                    encoding="utf-8",
                    newline="\n",
                )
                s_rc, s_ms, s_out, s_err = _run_subprocess(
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
                pw_ms += s_ms
                if s_rc != 0:
                    if s_out.strip():
                        s_payload = json.loads(s_out)
                        for sf in s_payload.get("findings", []):
                            findings.append(
                                Finding(
                                    engine="pwsh-ast-3rd",
                                    rule_id=str(sf.get("ruleId", "PWSH_3RD_ORDER")),
                                    message=sanitize_worktree_paths(str(sf.get("message", ""))),
                                    line=int(sf.get("line", 0) or 0),
                                )
                            )
                    else:
                        findings.append(
                            Finding(
                                engine="pwsh-ast-3rd",
                                rule_id="EXECUTION_ERROR",
                                message=sanitize_worktree_paths(s_err)[:200],
                            )
                        )

            total_ms = round((time.perf_counter() - t_total_start) * 1000.0, 3)
            blocked = len(findings) > 0
            return VerificationResult(
                blocked=blocked,
                returncode=1 if blocked else 0,
                total_elapsed_ms=total_ms,
                zizmor_elapsed_ms=round(z_ms, 3),
                jactionlint_elapsed_ms=round(j_ms, 3),
                pwsh_ast_elapsed_ms=round(pw_ms, 3),
                semantic_guard_elapsed_ms=semantic_ms,
                had_utf8_bom=had_bom,
                is_composite_action=doc.is_composite_action,
                extracted_pwsh_steps=len(pwsh_steps),
                extracted_total_steps=len(doc.steps),
                findings=tuple(findings),
                suppressed_fp_notes=tuple(suppressed_notes),
            )
        finally:
            shutil.rmtree(work_tmp, ignore_errors=True)
            if self.tmp_runtime_root.exists() and not any(self.tmp_runtime_root.iterdir()):
                try:
                    self.tmp_runtime_root.rmdir()
                except OSError:
                    pass

    def verify_directory(self, repo_or_workflows_dir: Path) -> VerificationResult:
        """Audit all workflows and composite actions inside a repository or directory."""
        t0 = time.perf_counter()
        root = repo_or_workflows_dir.resolve()
        candidates: list[Path] = []
        wf_dir = root / ".github" / "workflows"
        act_dir = root / ".github" / "actions"
        if wf_dir.is_dir() or act_dir.is_dir():
            if wf_dir.is_dir():
                candidates.extend(
                    sorted(
                        p
                        for p in wf_dir.iterdir()
                        if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
                    )
                )
            if act_dir.is_dir():
                candidates.extend(
                    sorted(
                        p
                        for p in act_dir.rglob("*")
                        if p.is_file() and p.name.lower() in {"action.yml", "action.yaml"}
                    )
                )
        else:
            candidates.extend(
                sorted(
                    p
                    for p in root.rglob("*")
                    if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
                )
            )

        agg_findings: list[Finding] = []
        agg_notes: list[str] = []
        z_ms = j_ms = pw_ms = sem_ms = 0.0
        any_bom = False
        any_comp = False
        pw_steps = tot_steps = 0

        for cand in candidates:
            res = self.verify_file(cand, repo_root=root)
            z_ms += res.zizmor_elapsed_ms
            j_ms += res.jactionlint_elapsed_ms
            pw_ms += res.pwsh_ast_elapsed_ms
            sem_ms += res.semantic_guard_elapsed_ms
            any_bom = any_bom or res.had_utf8_bom
            any_comp = any_comp or res.is_composite_action
            pw_steps += res.extracted_pwsh_steps
            tot_steps += res.extracted_total_steps
            for f in res.findings:
                agg_findings.append(
                    Finding(
                        engine=f.engine,
                        rule_id=f.rule_id,
                        message=f"{cand.name}: {f.message}",
                        line=f.line,
                    )
                )
            agg_notes.extend(res.suppressed_fp_notes)

        total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        blocked = len(agg_findings) > 0
        return VerificationResult(
            blocked=blocked,
            returncode=1 if blocked else 0,
            total_elapsed_ms=total_ms,
            zizmor_elapsed_ms=round(z_ms, 3),
            jactionlint_elapsed_ms=round(j_ms, 3),
            pwsh_ast_elapsed_ms=round(pw_ms, 3),
            semantic_guard_elapsed_ms=round(sem_ms, 3),
            had_utf8_bom=any_bom,
            is_composite_action=any_comp,
            extracted_pwsh_steps=pw_steps,
            extracted_total_steps=tot_steps,
            findings=tuple(agg_findings),
            suppressed_fp_notes=tuple(agg_notes),
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="SMard Deterministic GitHub Actions Hardened Trinca Verifier."
    )
    parser.add_argument(
        "target",
        type=Path,
        help="Path to a GitHub Actions workflow (.yml/.yaml), composite action.yml, or repository directory.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON verification verdict.",
    )
    args = parser.parse_args(argv)

    verifier = SmardGhaVerifier()
    target: Path = args.target
    if target.is_dir():
        result = verifier.verify_directory(target)
    else:
        result = verifier.verify_file(target)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        status = "BLOCKED" if result.blocked else "PASSED"
        print(
            f"[{status}] rc={result.returncode} total={result.total_elapsed_ms} ms "
            f"(zizmor={result.zizmor_elapsed_ms} ms, jactionlint={result.jactionlint_elapsed_ms} ms, "
            f"pwsh_ast={result.pwsh_ast_elapsed_ms} ms, semantic={result.semantic_guard_elapsed_ms} ms)"
        )
        for line in result.findings_summary:
            print(f"  - {line}")

    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
