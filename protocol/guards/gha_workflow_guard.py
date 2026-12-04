"""
Strict PyYAML GitHub Actions Workflow Guard (protocol/guards/gha_workflow_guard.py).

Fixes all C06 findings:
1. Replaces the hand-rolled regex pre-parser with `_StrictGhaYamlLoader(yaml.SafeLoader)`:
   - Strips YAML 1.1 boolean implicit resolvers (`on`, `off`, `yes`, `no`, `y`, `n`) so unquoted `on:`
     and quoted `"on":` / `'on':` resolve identically to `"on"`.
   - Rejects duplicate mapping keys at every nesting depth (fail-closed).
   - Safely coerces scalar `env:` / `with:` values (`int`, `float`, `bool`, `None`) to `str`.
2. Extracts `on`, `permissions`, `defaults`, `env`, `jobs`, `runs`, and `steps` directly from the
   parsed AST regardless of YAML key ordering (`on` after `jobs`, `runs-on` after `steps`), quoting
   (`"jobs":`, `"build":`), flow sequences, or block scalars.
3. Executes `Invoke-SmardPwshAstGate.ps1 -SkipPSScriptAnalyzer` on every PowerShell step (`shell: pwsh`,
   inherited `defaults.run.shell: pwsh`, or implicit `runs-on: windows-*` without explicit non-pwsh shell),
   and never suppresses `dangerous-triggers` findings on `pull_request_target` / `workflow_run`.
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import tempfile
from typing import Any

import yaml


class StrictYamlError(ValueError):
    """Raised on duplicate keys, non-UTF-8/BOM violations, or invalid YAML structure."""


class _StrictGhaYamlLoader(yaml.SafeLoader):
    """YAML 1.2 boolean-safe, duplicate-key-rejecting SafeLoader."""


# Strip YAML 1.1 boolean implicit resolver so unquoted `on:` parses as string `"on"`
for _ch, _resolvers in list(_StrictGhaYamlLoader.yaml_implicit_resolvers.items()):
    _StrictGhaYamlLoader.yaml_implicit_resolvers[_ch] = [
        (tag, regexp) for tag, regexp in _resolvers if tag != "tag:yaml.org,2002:bool"
    ]
_StrictGhaYamlLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"),
)


def _construct_strict_mapping(loader: _StrictGhaYamlLoader, node: yaml.MappingNode, deep: bool = False) -> dict[str, Any]:
    loader.flatten_mapping(node)
    mapping: dict[str, Any] = {}
    for key_node, value_node in node.value:
        key_obj = loader.construct_object(key_node, deep=deep)
        key_str = str(key_obj)
        if key_str in mapping:
            line = key_node.start_mark.line + 1 if key_node.start_mark else 1
            raise StrictYamlError(f"Duplicate YAML key '{key_str}' at line {line}")
        mapping[key_str] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictGhaYamlLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_strict_mapping,
)

_PINNED_USES_SHA40_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion|commits|head_commit|pages)\."
    r"(?:title|body|message|head\.ref|head\.label|user\.login|author\.name)"
)
_GITHUB_ENV_PATH_SINK_RE = re.compile(r"(?:\$GITHUB_ENV|\$env:GITHUB_ENV|\$GITHUB_PATH|\$env:GITHUB_PATH)")


def _coerce_scalar_map(raw_obj: Any) -> dict[str, str]:
    if not isinstance(raw_obj, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw_obj.items():
        out[str(k)] = "" if v is None else str(v)
    return out


def parse_workflow_strict(raw_bytes: bytes, source_name: str = "<workflow>") -> dict[str, Any]:
    if raw_bytes.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        raise StrictYamlError(f"{source_name}: BOM/UTF-16/UTF-32 forbidden in GitHub Actions YAML")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictYamlError(f"{source_name}: Invalid UTF-8 ({exc})") from exc

    try:
        doc = yaml.load(text, Loader=_StrictGhaYamlLoader)
    except Exception as exc:
        raise StrictYamlError(f"{source_name}: YAML parse failure ({exc})") from exc

    if not isinstance(doc, dict):
        raise StrictYamlError(f"{source_name}: Workflow root must be a YAML mapping")
    return doc


def _extract_triggers(on_spec: Any) -> set[str]:
    if isinstance(on_spec, str):
        return {on_spec.strip()}
    if isinstance(on_spec, list):
        return {str(x).strip() for x in on_spec if str(x).strip()}
    if isinstance(on_spec, dict):
        return {str(k).strip() for k in on_spec.keys() if str(k).strip()}
    return set()


def _effective_step_shell(step: dict[str, Any], job_default_shell: str | None, root_default_shell: str | None, runs_on: Any) -> str:
    if isinstance(step.get("shell"), str) and step["shell"].strip():
        return step["shell"].strip().lower()
    if job_default_shell:
        return job_default_shell.lower()
    if root_default_shell:
        return root_default_shell.lower()
    runs_str = str(runs_on).lower()
    if "windows" in runs_str:
        return "pwsh"
    return "bash"


def audit_workflow_yaml_bytes(
    raw_bytes: bytes,
    *,
    source_name: str = ".github/workflows/ci.yml",
    trusted_root: pathlib.Path | None = None,
    run_zizmor: bool = False,
) -> list[str]:
    """
    Deterministically parse and audit a GitHub Actions workflow or composite action.
    Returns a sorted list of non-empty canonical violation strings (`[]` if clean).
    """
    try:
        doc = parse_workflow_strict(raw_bytes, source_name=source_name)
    except StrictYamlError as exc:
        return [f"smard-yaml:invalid-or-duplicate-yaml:{exc}"]

    findings: list[str] = []
    triggers = _extract_triggers(doc.get("on"))
    has_prt = "pull_request_target" in triggers
    has_workflow_run = "workflow_run" in triggers

    root_perms = doc.get("permissions")
    root_defaults = doc.get("defaults") if isinstance(doc.get("defaults"), dict) else {}
    root_run_def = root_defaults.get("run") if isinstance(root_defaults.get("run"), dict) else {}
    root_default_shell = str(root_run_def.get("shell")).strip() if root_run_def.get("shell") else None
    root_env = _coerce_scalar_map(doc.get("env"))

    if root_perms is None:
        findings.append(f"{source_name}:missing-explicit-permissions")
    elif has_prt and root_perms == "write-all":
        findings.append(f"{source_name}:prt-write-all-permissions")

    pwsh_snippets: list[tuple[str, str]] = []

    # Composite action (`runs: using: composite`) or standard workflow (`jobs:`)
    jobs_map = doc.get("jobs")
    runs_map = doc.get("runs")

    if isinstance(jobs_map, dict):
        for job_id, job_body in jobs_map.items():
            if not isinstance(job_body, dict):
                findings.append(f"{source_name}:job:{job_id}:malformed-job-mapping")
                continue
            runs_on = job_body.get("runs-on", "")
            job_def = job_body.get("defaults") if isinstance(job_body.get("defaults"), dict) else {}
            job_run_def = job_def.get("run") if isinstance(job_def.get("run"), dict) else {}
            job_default_shell = str(job_run_def.get("shell")).strip() if job_run_def.get("shell") else None
            job_env = {**root_env, **_coerce_scalar_map(job_body.get("env"))}

            steps = job_body.get("steps")
            if not isinstance(steps, list):
                continue

            for idx, step in enumerate(steps):
                if not isinstance(step, dict):
                    findings.append(f"{source_name}:job:{job_id}:step[{idx}]:malformed-step")
                    continue
                step_env = {**job_env, **_coerce_scalar_map(step.get("env"))}
                with_map = _coerce_scalar_map(step.get("with"))

                uses_val = step.get("uses")
                if isinstance(uses_val, str) and uses_val.strip():
                    u_str = uses_val.strip()
                    if not u_str.startswith("./") and not _PINNED_USES_SHA40_RE.match(u_str):
                        findings.append(f"{source_name}:job:{job_id}:step[{idx}]:unpinned-action-uses:{u_str}")
                    if "actions/checkout@" in u_str:
                        if with_map.get("persist-credentials", "").lower() != "false":
                            findings.append(f"{source_name}:job:{job_id}:step[{idx}]:checkout-persist-credentials-not-false")
                        if (has_prt or has_workflow_run) and "pull_request.head" in with_map.get("ref", ""):
                            findings.append(f"{source_name}:job:{job_id}:step[{idx}]:prt-untrusted-code-exec")

                run_val = step.get("run")
                if isinstance(run_val, str):
                    if _UNTRUSTED_EXPR_RE.search(run_val):
                        findings.append(f"{source_name}:job:{job_id}:step[{idx}]:template-injection-untrusted-expr")
                    if _GITHUB_ENV_PATH_SINK_RE.search(run_val) and (
                        _UNTRUSTED_EXPR_RE.search(run_val)
                        or any(_UNTRUSTED_EXPR_RE.search(v) for v in step_env.values())
                    ):
                        findings.append(f"{source_name}:job:{job_id}:step[{idx}]:tainted-github-env-or-path")

                    eff_shell = _effective_step_shell(step, job_default_shell, root_default_shell, runs_on)
                    if eff_shell in {"pwsh", "powershell"}:
                        pwsh_snippets.append((f"{job_id}_step_{idx}.ps1", run_val))

    elif isinstance(runs_map, dict) and str(runs_map.get("using", "")).strip() == "composite":
        steps = runs_map.get("steps")
        if isinstance(steps, list):
            for idx, step in enumerate(steps):
                if isinstance(step, dict) and isinstance(step.get("run"), str):
                    eff_shell = _effective_step_shell(step, None, None, "")
                    if eff_shell in {"pwsh", "powershell"}:
                        pwsh_snippets.append((f"composite_step_{idx}.ps1", step["run"]))
    else:
        findings.append(f"{source_name}:missing-jobs-or-composite-runs")

    # Execute remediated Invoke-SmardPwshAstGate.ps1 on all extracted PowerShell steps
    if pwsh_snippets:
        root_dir = trusted_root or pathlib.Path(__file__).resolve().parent.parent.parent
        pwsh_gate = root_dir / "protocol/Invoke-SmardPwshAstGate.ps1"
        pwsh_bin = shutil.which("pwsh")
        if not pwsh_gate.is_file() or pwsh_bin is None:
            findings.append(f"{source_name}:pwsh-ast-engine-unavailable")
        else:
            with tempfile.TemporaryDirectory(prefix="smard_gha_pwsh_") as td:
                td_p = pathlib.Path(td)
                for fname, script_txt in pwsh_snippets:
                    # Replace GitHub Actions `${{ ... }}` expressions with safe string literal placeholder for AST parsing
                    sanitized_ps = re.sub(r"\$\{\{[^}]*\}\}", "'__GHA_EXPR__'", script_txt)
                    (td_p / fname).write_text(sanitized_ps + "\n", encoding="utf-8")
                proc = subprocess.run(
                    [pwsh_bin, "-NoProfile", "-File", str(pwsh_gate), "-SkipPSScriptAnalyzer", "-TargetPaths", str(td_p)],
                    capture_output=True, text=True, encoding="utf-8", check=False,
                )
                if proc.returncode != 0:
                    findings.append(f"{source_name}:pwsh-ast:UNSAFE_DYNAMIC_SINK_OR_PARSE_ERROR")

    if run_zizmor:
        zizmor_bin = shutil.which("zizmor") or shutil.which("zizmor.exe")
        if zizmor_bin is None:
            findings.append(f"{source_name}:zizmor-binary-unavailable")
        else:
            with tempfile.TemporaryDirectory(prefix="smard_zizmor_") as td:
                wf_file = pathlib.Path(td) / ".github/workflows/target.yml"
                wf_file.parent.mkdir(parents=True, exist_ok=True)
                wf_file.write_bytes(raw_bytes)
                pz = subprocess.run(
                    [zizmor_bin, "--strict-collection", "--format", "plain", str(wf_file)],
                    capture_output=True, text=True, encoding="utf-8", check=False,
                )
                if pz.returncode != 0:
                    findings.append(f"{source_name}:zizmor:rc={pz.returncode}")

    return sorted(set(findings))
