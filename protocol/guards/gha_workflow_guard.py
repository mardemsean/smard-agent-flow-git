"""
Strict YAML 1.2 Core Schema & Complete GitHub Actions Workflow / Composite Action Guard
(protocol/guards/gha_workflow_guard.py).

Remediates all C06 and Blocker A5 findings:
1. Pure YAML 1.2.2 Core Schema loader (`_StrictGhaYamlLoader`):
   - Isolates `yaml_implicit_resolvers` and `yaml_constructors` on `_StrictGhaYamlLoader` without
     mutating global `yaml.SafeLoader` state.
   - Resolves `on`/`off`/`yes`/`no`/`y`/`n` as `str`, `012` as decimal `12` (YAML 1.2 Core Schema;
     octal requires `0o12`), `10:20` as `str` (no YAML 1.1 sexagesimal), and ISO dates as `str`.
   - Rejects duplicate keys at every mapping depth, YAML 1.1 `<<` merge keys, non-scalar/null keys,
     multi-document streams, NUL bytes, UTF-8/16/32 BOMs, and YAML alias-expansion bombs
     (`MAX_YAML_NODES`, `MAX_YAML_DEPTH`).
2. Structural schema validation for both Workflows (`jobs:`) and Action Metadata (`runs:`):
   - Validates `on`, `permissions` (root and job), `defaults`, `env`, `job_id` syntax & casefold
     uniqueness, job `steps` XOR `uses`, `runs-on` presence/shape, and composite/docker/node action
     contracts.
   - Does not falsely require workflow-only root `permissions:` on `action.yml` metadata files.
3. Complete shell & matrix resolution + explicit incomplete-analysis fail-closed findings:
   - Parses custom shell templates (`pwsh -NoProfile -File {0}`, `powershell -Command "... {0}"`,
     POSIX/Windows backslash paths `C:\\Program Files\\PowerShell\\7\\pwsh.exe -File {0}`, `.exe`/`.cmd`
     suffixes, `env pwsh ...`) instead of naive string equality.
   - Expands static `strategy.matrix` dimensions, `matrix.include`, and static `matrix.exclude`
     (supporting both `matrix.os` and `matrix['os']` subscript syntax) across `runs-on` and `shell`.
   - Emits explicit `:incomplete-analysis:...` findings whenever dynamic `${{ ... }}` expressions
     in `runs-on`, `shell`, or `strategy.matrix` cannot be statically resolved, or when a step omits
     `shell` on an OS-ambiguous runner (`self-hosted` / runner `group` without OS label).
4. Job-level reusable workflows (`jobs.<id>.uses`) & Composite actions (`runs.using == "composite"`):
   - Enforces 40-hex commit SHA pinning on external reusable workflows, actions, and `docker://`
     SHA-256 digests; forbids `${{ ... }}` and `..` traversal in `uses:`; flags `secrets: inherit`
     on external reusable workflows; applies identical step security checks (`uses` pinning,
     `actions/checkout` `persist-credentials: false`, untrusted template injection including bracket
     indexing `github.event['issue']['title']` and `commits[0].message`, tainted `GITHUB_ENV`/
     `GITHUB_PATH`, and PowerShell AST gate) to composite actions; and transitively audits local
     `./.github/workflows/...` and `./...` composite actions when `repo_root` or `blob_loader` is supplied.
5. Safe verifier-generated temporary filenames, writable `pwsh` XDG cache isolation, & context-aware
   PowerShell `${{ ... }}` sanitization:
   - Never interpolates `job_id` or untrusted YAML strings into filesystem paths (`gha_snippet_NNNN.ps1`).
   - Replaces `${{ ... }}` expressions respecting nested `'...'` literals and surrounding PowerShell
     quote state (`$__GHA_EXPR__` unquoted/double-quoted vs `__GHA_EXPR__` single-quoted) so benign
     quoted expressions parse cleanly while dynamic call sinks (`& ${{ inputs.cmd }}`) are caught
     as `UNSAFE_DYNAMIC_SINK`.
"""
from __future__ import annotations

import itertools
import json
import os
import pathlib
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from typing import Any

import yaml

MAX_YAML_NODES: int = 10_000
MAX_YAML_DEPTH: int = 64
MAX_MATRIX_COMBINATIONS: int = 256


class StrictYamlError(ValueError):
    """Raised on duplicate keys, non-UTF-8/BOM violations, alias bombs, or invalid YAML structure."""


class _StrictGhaYamlLoader(yaml.SafeLoader):
    """Isolated YAML 1.2.2 Core Schema loader with duplicate-key and alias-bomb protection."""

    yaml_implicit_resolvers: dict[str | None, list[tuple[str, re.Pattern[str]]]] = {}
    yaml_constructors: dict[Any, Any] = dict(yaml.SafeLoader.yaml_constructors)

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._constructed_node_count: int = 0

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        self._constructed_node_count += 1
        if self._constructed_node_count > MAX_YAML_NODES:
            raise StrictYamlError(f"YAML node limit ({MAX_YAML_NODES}) exceeded (possible alias bomb)")
        return super().construct_object(node, deep=deep)


def _register_yaml12_core_resolvers() -> None:
    _StrictGhaYamlLoader.add_implicit_resolver(
        "tag:yaml.org,2002:null",
        re.compile(r"^(?:~|null|Null|NULL|)$"),
        ["~", "n", "N", ""],
    )
    _StrictGhaYamlLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool",
        re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"),
    )
    _StrictGhaYamlLoader.add_implicit_resolver(
        "tag:yaml.org,2002:int",
        re.compile(r"^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$"),
        list("-+0123456789"),
    )
    _StrictGhaYamlLoader.add_implicit_resolver(
        "tag:yaml.org,2002:float",
        re.compile(
            r"^(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
        ),
        list("-+.0123456789"),
    )


_register_yaml12_core_resolvers()


def _construct_yaml12_int(loader: _StrictGhaYamlLoader, node: yaml.ScalarNode) -> int:
    val = loader.construct_scalar(node)
    if val.startswith(("0o", "0O")):
        return int(val[2:], 8)
    if val.startswith(("0x", "0X")):
        return int(val[2:], 16)
    return int(val, 10)


def _construct_yaml12_float(loader: _StrictGhaYamlLoader, node: yaml.ScalarNode) -> float:
    val = loader.construct_scalar(node).lower()
    if val in {".inf", "+.inf"}:
        return float("inf")
    if val == "-.inf":
        return float("-inf")
    if val == ".nan":
        return float("nan")
    return float(val)


def _construct_strict_mapping(
    loader: _StrictGhaYamlLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for key_node, value_node in node.value:
        if not isinstance(key_node, yaml.ScalarNode):
            line = key_node.start_mark.line + 1 if key_node.start_mark else 1
            raise StrictYamlError(f"Non-scalar YAML mapping key forbidden at line {line}")
        if key_node.tag == "tag:yaml.org,2002:merge" or (key_node.style is None and key_node.value == "<<"):
            line = key_node.start_mark.line + 1 if key_node.start_mark else 1
            raise StrictYamlError(f"YAML 1.1 merge key '<<' forbidden in GitHub Actions YAML at line {line}")
        key_obj = loader.construct_object(key_node, deep=True)
        if key_obj is None:
            line = key_node.start_mark.line + 1 if key_node.start_mark else 1
            raise StrictYamlError(f"Null/empty YAML mapping key forbidden at line {line}")
        key_str = str(key_obj)
        if key_str in mapping:
            line = key_node.start_mark.line + 1 if key_node.start_mark else 1
            raise StrictYamlError(f"Duplicate YAML key '{key_str}' at line {line}")
        mapping[key_str] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictGhaYamlLoader.add_constructor("tag:yaml.org,2002:int", _construct_yaml12_int)
_StrictGhaYamlLoader.add_constructor("tag:yaml.org,2002:float", _construct_yaml12_float)
_StrictGhaYamlLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_strict_mapping,
)

# ---------------------------------------------------------------------------
# Security & Schema Patterns
# ---------------------------------------------------------------------------

_VALID_JOB_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_PINNED_ACTION_SHA40_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$"
)
_PINNED_REUSABLE_WF_SHA40_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_./-]+\.(?:yml|yaml)@[0-9a-f]{40}$"
)
_LOCAL_REUSABLE_WF_RE = re.compile(r"^\./\.github/workflows/[A-Za-z0-9_./-]+\.(?:yml|yaml)$")
_PINNED_DOCKER_DIGEST_RE = re.compile(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}$")

_NORMALIZED_UNTRUSTED_GHA_PATH_RE = re.compile(
    r"\b(?:"
    r"github\.head_ref"
    r"|github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|commits|head_commit|pages|workflow_run)\."
    r"(?:title|body|message|display_title|head_branch|head\.ref|head\.label|user\.login|author\.name|author\.email|milestone\.title)"
    r")\b",
    re.IGNORECASE,
)
_NORMALIZED_COMPOSITE_INPUT_RE = re.compile(r"\binputs\.[a-z0-9_-]+\b", re.IGNORECASE)
_BRACKET_PROP_RE = re.compile(r"\[\s*(?:'([^']*)'|\"([^\"]*)\")\s*\]")
_ARRAY_INDEX_RE = re.compile(r"\[\s*(?:[0-9]+|\*)\s*\]")

_GITHUB_ENV_PATH_SINK_RE = re.compile(
    r"(?:\$GITHUB_ENV|\$\{GITHUB_ENV\}|\$env:GITHUB_ENV|\$GITHUB_PATH|\$\{GITHUB_PATH\}|\$env:GITHUB_PATH)"
)
_CHECKOUT_USES_RE = re.compile(r"(?i)^actions/checkout(?:@|/)")
_UNTRUSTED_PRT_CHECKOUT_REF_RE = re.compile(
    r"(?i)(?:pull_request\.head|github\.head_ref|workflow_run\.head_(?:sha|branch)|inputs\.)"
)

_WORKFLOW_ROOT_KEYS: frozenset[str] = frozenset({
    "name", "run-name", "on", "permissions", "env", "defaults", "concurrency", "jobs",
})
_ACTION_ROOT_KEYS: frozenset[str] = frozenset({
    "name", "author", "description", "inputs", "outputs", "runs", "branding", "permissions",
})
_ALLOWED_JOB_KEYS: frozenset[str] = frozenset({
    "name", "permissions", "needs", "if", "runs-on", "environment", "concurrency",
    "outputs", "env", "defaults", "steps", "timeout-minutes", "strategy",
    "continue-on-error", "container", "services", "uses", "with", "secrets", "snapshot",
})
_ALLOWED_STEP_KEYS: frozenset[str] = frozenset({
    "id", "if", "name", "uses", "run", "working-directory", "shell", "with", "env", "continue-on-error", "timeout-minutes",
})
_VALID_PERMISSION_LEVELS: frozenset[str] = frozenset({"read", "write", "none"})
_BUILTIN_SHELLS: frozenset[str] = frozenset({"bash", "pwsh", "python", "sh", "cmd", "powershell"})
_KNOWN_NON_PWSH_SHELLS: frozenset[str] = frozenset({"bash", "sh", "python", "python3", "cmd"})
_PWSH_SHELL_NAMES: frozenset[str] = frozenset({"pwsh", "powershell", "powershell_ise"})


def _build_writable_pwsh_env(scratch_dir: pathlib.Path) -> dict[str, str]:
    xdg_root = scratch_dir / "pwsh_xdg"
    (xdg_root / "cache").mkdir(parents=True, exist_ok=True)
    (xdg_root / "config").mkdir(parents=True, exist_ok=True)
    (xdg_root / "data").mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["XDG_CACHE_HOME"] = str(xdg_root / "cache")
    env["XDG_CONFIG_HOME"] = str(xdg_root / "config")
    env["XDG_DATA_HOME"] = str(xdg_root / "data")
    env["PSModuleAnalysisCachePath"] = str(xdg_root / "cache/ModuleAnalysisCache")
    env["POWERSHELL_TELEMETRY_OPTOUT"] = "1"
    env["POWERSHELL_UPDATECHECK"] = "Off"
    return env


def _check_depth(obj: Any, depth: int = 0) -> None:
    if depth > MAX_YAML_DEPTH:
        raise StrictYamlError(f"YAML nesting depth exceeds maximum ({MAX_YAML_DEPTH})")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth(item, depth + 1)


def parse_workflow_strict(raw_bytes: bytes, source_name: str = "<workflow>") -> dict[str, Any]:
    if raw_bytes.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        raise StrictYamlError(f"{source_name}: BOM/UTF-16/UTF-32 forbidden in GitHub Actions YAML")
    if b"\x00" in raw_bytes:
        raise StrictYamlError(f"{source_name}: NUL byte forbidden in GitHub Actions YAML")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictYamlError(f"{source_name}: Invalid UTF-8 ({exc})") from exc

    try:
        doc = yaml.load(text, Loader=_StrictGhaYamlLoader)  # noqa: S506
    except StrictYamlError as exc:
        raise StrictYamlError(f"{source_name}: YAML parse failure ({exc})") from exc
    except Exception as exc:
        raise StrictYamlError(f"{source_name}: YAML parse failure ({exc})") from exc

    if not isinstance(doc, dict):
        raise StrictYamlError(f"{source_name}: Workflow root must be a YAML mapping")
    _check_depth(doc)
    return doc


def _sanitize_label(raw: str) -> str:
    """Sanitize untrusted identifiers strictly for diagnostic messages (never used for paths)."""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", raw)
    return cleaned[:64] or "unnamed"


def _is_scalar(val: Any) -> bool:
    return val is None or isinstance(val, (str, int, float, bool))


def _coerce_scalar_map(
    raw_obj: Any,
    *,
    findings: list[str],
    ctx_prefix: str,
    field_name: str,
) -> dict[str, str]:
    if raw_obj is None:
        return {}
    if isinstance(raw_obj, str):
        if "${{" in raw_obj:
            findings.append(f"{ctx_prefix}:incomplete-analysis:dynamic-{field_name}-expression")
        else:
            findings.append(f"{ctx_prefix}:schema:invalid-{field_name}-mapping")
        return {}
    if not isinstance(raw_obj, dict):
        findings.append(f"{ctx_prefix}:schema:invalid-{field_name}-mapping")
        return {}
    out: dict[str, str] = {}
    for k, v in raw_obj.items():
        if not _is_scalar(v):
            findings.append(f"{ctx_prefix}:schema:non-scalar-{field_name}-value:{_sanitize_label(str(k))}")
            continue
        out[str(k)] = "" if v is None else str(v)
    return out


def _validate_permissions(
    perms: Any,
    *,
    findings: list[str],
    ctx_prefix: str,
    is_root: bool,
    has_prt: bool,
    has_workflow_run: bool,
) -> None:
    if perms is None:
        if is_root:
            findings.append(f"{ctx_prefix}:missing-explicit-permissions")
        return
    if isinstance(perms, str):
        if perms not in {"read-all", "write-all"}:
            findings.append(f"{ctx_prefix}:schema:invalid-permissions")
            return
        if perms == "write-all":
            if has_prt:
                findings.append(f"{ctx_prefix}:prt-write-all-permissions")
            elif has_workflow_run:
                findings.append(f"{ctx_prefix}:workflow-run-write-all-permissions")
        return
    if isinstance(perms, dict):
        for scope, level in perms.items():
            if not isinstance(scope, str) or not isinstance(level, str) or level not in _VALID_PERMISSION_LEVELS:
                findings.append(f"{ctx_prefix}:schema:invalid-permissions")
                return
        return
    findings.append(f"{ctx_prefix}:schema:invalid-permissions")


def _extract_and_validate_triggers(on_spec: Any, *, findings: list[str], source_name: str) -> set[str]:
    if isinstance(on_spec, str):
        s = on_spec.strip()
        if not s or "${{" in s:
            findings.append(f"{source_name}:schema:missing-or-invalid-on-trigger")
            return set()
        return {s}
    if isinstance(on_spec, list):
        if not on_spec:
            findings.append(f"{source_name}:schema:missing-or-invalid-on-trigger")
            return set()
        out: set[str] = set()
        for item in on_spec:
            if not isinstance(item, str) or not item.strip() or "${{" in item:
                findings.append(f"{source_name}:schema:missing-or-invalid-on-trigger")
            else:
                out.add(item.strip())
        return out
    if isinstance(on_spec, dict):
        if not on_spec:
            findings.append(f"{source_name}:schema:missing-or-invalid-on-trigger")
            return set()
        out_d: set[str] = set()
        for k, v in on_spec.items():
            ks = str(k).strip()
            if not ks or "${{" in ks or not (v is None or isinstance(v, dict)):
                findings.append(f"{source_name}:schema:missing-or-invalid-on-trigger")
            else:
                out_d.add(ks)
        return out_d
    findings.append(f"{source_name}:schema:missing-or-invalid-on-trigger")
    return set()


def _extract_defaults_shell(defaults_obj: Any, *, findings: list[str], ctx_prefix: str) -> str | None:
    if defaults_obj is None:
        return None
    if not isinstance(defaults_obj, dict):
        findings.append(f"{ctx_prefix}:schema:invalid-defaults")
        return None
    for k in defaults_obj:
        if k != "run":
            findings.append(f"{ctx_prefix}:schema:invalid-defaults")
    run_def = defaults_obj.get("run")
    if run_def is None:
        return None
    if not isinstance(run_def, dict):
        findings.append(f"{ctx_prefix}:schema:invalid-defaults")
        return None
    for rk in run_def:
        if rk not in {"shell", "working-directory"}:
            findings.append(f"{ctx_prefix}:schema:invalid-defaults")
    sh = run_def.get("shell")
    if sh is None:
        return None
    if not isinstance(sh, str) or not sh.strip():
        findings.append(f"{ctx_prefix}:schema:invalid-defaults-shell")
        return None
    return sh.strip()


# ---------------------------------------------------------------------------
# GHA `${{ ... }}` Scanner, Untrusted Context Normalizer, Matrix & Shell Resolution
# ---------------------------------------------------------------------------

def _iter_gha_expressions(text: str) -> tuple[list[tuple[int, int, str]], bool]:
    """
    Scan `${{ ... }}` spans respecting single-quoted string literals `'...'` (with `''` escapes).
    Returns `(spans, has_unclosed_expr)` where each span is `(start, end, inner_expr)`.
    """
    spans: list[tuple[int, int, str]] = []
    idx = 0
    n = len(text)
    while idx < n:
        pos = text.find("${{", idx)
        if pos == -1:
            break
        cur = pos + 3
        in_sq = False
        closed = False
        while cur < n:
            ch = text[cur]
            if in_sq:
                if ch == "'":
                    if cur + 1 < n and text[cur + 1] == "'":
                        cur += 2
                        continue
                    in_sq = False
                cur += 1
                continue
            if ch == "'":
                in_sq = True
                cur += 1
                continue
            if ch == "}" and cur + 1 < n and text[cur + 1] == "}":
                spans.append((pos, cur + 2, text[pos + 3 : cur].strip()))
                idx = cur + 2
                closed = True
                break
            cur += 1
        if not closed:
            return spans, True
    return spans, False


def _normalize_gha_expr_accessors(inner_expr: str) -> str:
    """Normalize `github['event']["issue"]['title']` and `commits[0].message` to dotted form."""
    step1 = _BRACKET_PROP_RE.sub(lambda m: "." + (m.group(1) if m.group(1) is not None else m.group(2)), inner_expr)
    step2 = _ARRAY_INDEX_RE.sub("", step1)
    return re.sub(r"\s*\.\s*", ".", step2).strip()


def _has_untrusted_gha_expr(text: str, *, is_composite: bool = False) -> bool:
    spans, unclosed = _iter_gha_expressions(text)
    if unclosed:
        return True
    for _s, _e, inner in spans:
        norm = _normalize_gha_expr_accessors(inner)
        if _NORMALIZED_UNTRUSTED_GHA_PATH_RE.search(norm):
            return True
        if is_composite and _NORMALIZED_COMPOSITE_INPUT_RE.search(norm):
            return True
    return False


_MATRIX_PATH_EXPR_RE = re.compile(r"^matrix\.([A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*)$")


def _lookup_matrix_path(combo: dict[str, Any], dotted_key: str) -> tuple[bool, str]:
    cur: Any = combo
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, ""
    if not _is_scalar(cur) or cur is None:
        return False, ""
    s = str(cur)
    if "${{" in s:
        return False, ""
    return True, s


def _substitute_matrix_vars(template: str, combo: dict[str, Any]) -> str:
    spans, unclosed = _iter_gha_expressions(template)
    if unclosed or not spans:
        return template
    parts: list[str] = []
    last = 0
    for start, end, expr in spans:
        parts.append(template[last:start])
        norm_expr = _normalize_gha_expr_accessors(expr)
        m = _MATRIX_PATH_EXPR_RE.match(norm_expr)
        if m:
            ok, val = _lookup_matrix_path(combo, m.group(1))
            parts.append(val if ok else template[start:end])
        else:
            parts.append(template[start:end])
        last = end
    parts.append(template[last:])
    return "".join(parts)


def _expand_job_matrix(strategy_obj: Any, *, findings: list[str], job_prefix: str) -> tuple[list[dict[str, Any]], bool]:
    """
    Expand static `strategy.matrix` combinations, `include`, and static `exclude`.
    Returns `(combinations, has_dynamic_matrix)`. When no `matrix` is present, returns `([{}], False)`.
    """
    if strategy_obj is None:
        return [{}], False
    if not isinstance(strategy_obj, dict):
        findings.append(f"{job_prefix}:schema:invalid-strategy")
        return [{}], False

    matrix_obj = strategy_obj.get("matrix")
    if matrix_obj is None:
        return [{}], False
    if isinstance(matrix_obj, str):
        if "${{" in matrix_obj:
            findings.append(f"{job_prefix}:incomplete-analysis:dynamic-strategy-matrix")
            return [{}], True
        findings.append(f"{job_prefix}:schema:invalid-strategy-matrix")
        return [{}], False
    if not isinstance(matrix_obj, dict):
        findings.append(f"{job_prefix}:schema:invalid-strategy-matrix")
        return [{}], False

    has_dynamic = False
    dim_keys: list[str] = []
    dim_values: list[list[Any]] = []
    for k, v in matrix_obj.items():
        if k in {"include", "exclude"}:
            continue
        if isinstance(v, str) and "${{" in v:
            findings.append(f"{job_prefix}:incomplete-analysis:dynamic-matrix-dimension:{_sanitize_label(k)}")
            has_dynamic = True
            continue
        if not isinstance(v, list) or len(v) == 0:
            findings.append(f"{job_prefix}:schema:invalid-matrix-dimension:{_sanitize_label(k)}")
            continue
        dim_keys.append(k)
        dim_values.append(v)

    combos: list[dict[str, Any]] = []
    if dim_keys:
        total = 1
        for vals in dim_values:
            total *= len(vals)
            if total > MAX_MATRIX_COMBINATIONS:
                findings.append(f"{job_prefix}:incomplete-analysis:matrix-combination-cap-exceeded")
                return [{}], True
        for prod in itertools.product(*dim_values):
            combos.append(dict(zip(dim_keys, prod)))

    exclude_obj = matrix_obj.get("exclude")
    if exclude_obj is not None:
        if isinstance(exclude_obj, str) and "${{" in exclude_obj:
            has_dynamic = True
        elif not isinstance(exclude_obj, list) or not all(isinstance(x, dict) for x in exclude_obj):
            findings.append(f"{job_prefix}:schema:invalid-matrix-exclude")
        elif combos:
            kept: list[dict[str, Any]] = []
            for c in combos:
                excluded = False
                for ex in exclude_obj:
                    if any(isinstance(ev, str) and "${{" in ev for ev in ex.values()):
                        continue
                    if ex and all(k in c and c[k] == ev for k, ev in ex.items()):
                        excluded = True
                        break
                if not excluded:
                    kept.append(c)
            combos = kept

    include_obj = matrix_obj.get("include")
    if include_obj is not None:
        if isinstance(include_obj, str) and "${{" in include_obj:
            findings.append(f"{job_prefix}:incomplete-analysis:dynamic-matrix-include")
            has_dynamic = True
        elif not isinstance(include_obj, list) or not all(isinstance(x, dict) for x in include_obj):
            findings.append(f"{job_prefix}:schema:invalid-matrix-include")
        else:
            for inc in include_obj:
                if any(isinstance(iv, str) and "${{" in iv for iv in inc.values()):
                    has_dynamic = True
                matched_any = False
                if dim_keys and combos:
                    shared_keys = [k for k in inc if k in dim_keys]
                    if shared_keys:
                        for c in combos:
                            if all(c.get(sk) == inc[sk] for sk in shared_keys):
                                c.update(inc)
                                matched_any = True
                if not matched_any:
                    combos.append(dict(inc))

    if not combos:
        combos = [{}]
    return combos, has_dynamic


def _classify_runner_labels(labels: list[str]) -> str:
    if not labels:
        return "ambiguous"
    lowered = [lbl.strip().lower() for lbl in labels if lbl.strip()]
    if not lowered:
        return "ambiguous"
    if any("${{" in lbl for lbl in lowered):
        return "unresolvable"
    for lbl in lowered:
        if lbl == "windows" or lbl.startswith(("windows-", "win-", "win32", "win10", "win11", "win20")):
            return "windows"
    for lbl in lowered:
        if lbl in {"linux", "macos", "osx"} or lbl.startswith(
            ("ubuntu", "linux-", "debian", "rhel", "centos", "fedora", "alpine", "macos-", "osx-")
        ):
            return "non_windows"
    return "ambiguous"


def _resolve_runs_on_os_classes(
    runs_on: Any,
    matrix_combos: list[dict[str, Any]],
    *,
    findings: list[str],
    job_prefix: str,
) -> set[str]:
    raw_label_templates: list[str] = []
    group_only = False

    if isinstance(runs_on, str):
        if not runs_on.strip():
            findings.append(f"{job_prefix}:schema:missing-or-invalid-runs-on")
            return {"unresolvable"}
        raw_label_templates = [runs_on.strip()]
    elif isinstance(runs_on, list):
        if not runs_on or not all(isinstance(x, str) and x.strip() for x in runs_on):
            findings.append(f"{job_prefix}:schema:missing-or-invalid-runs-on")
            return {"unresolvable"}
        raw_label_templates = [x.strip() for x in runs_on]
    elif isinstance(runs_on, dict):
        if not runs_on or any(k not in {"group", "labels"} for k in runs_on):
            findings.append(f"{job_prefix}:schema:missing-or-invalid-runs-on")
            return {"unresolvable"}
        lbls = runs_on.get("labels")
        grp = runs_on.get("group")
        if grp is not None and (not isinstance(grp, str) or not grp.strip()):
            findings.append(f"{job_prefix}:schema:missing-or-invalid-runs-on")
            return {"unresolvable"}
        if isinstance(grp, str) and "${{" in grp:
            if not all("${{" not in _substitute_matrix_vars(grp, c) for c in matrix_combos):
                findings.append(f"{job_prefix}:incomplete-analysis:unresolvable-runs-on-group")
        if lbls is None:
            group_only = True
        elif isinstance(lbls, str) and lbls.strip():
            raw_label_templates = [lbls.strip()]
        elif isinstance(lbls, list) and lbls and all(isinstance(x, str) and x.strip() for x in lbls):
            raw_label_templates = [x.strip() for x in lbls]
        else:
            findings.append(f"{job_prefix}:schema:missing-or-invalid-runs-on")
            return {"unresolvable"}
    else:
        findings.append(f"{job_prefix}:schema:missing-or-invalid-runs-on")
        return {"unresolvable"}

    if group_only:
        return {"ambiguous"}

    classes: set[str] = set()
    for combo in matrix_combos:
        resolved_labels = [_substitute_matrix_vars(t, combo) for t in raw_label_templates]
        cls = _classify_runner_labels(resolved_labels)
        classes.add(cls)

    if "unresolvable" in classes:
        findings.append(f"{job_prefix}:incomplete-analysis:unresolvable-runs-on-expression")
    return classes


def _split_shell_command_preserving_backslashes(cmd: str) -> list[str]:
    tokens: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
            i += 1
        else:
            if ch in {"'", '"'}:
                quote = ch
                i += 1
            elif ch.isspace():
                if cur:
                    tokens.append("".join(cur))
                    cur = []
                i += 1
            else:
                cur.append(ch)
                i += 1
    if cur:
        tokens.append("".join(cur))
    return tokens


def _extract_executable_stem(token: str) -> str:
    norm = re.sub(r"^[A-Za-z]:", "", token.strip("\"'").replace("\\", "/"))
    base = norm.rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base


def _classify_concrete_shell_string(shell_str: str, *, findings: list[str], step_prefix: str) -> str:
    s = shell_str.strip()
    if not s:
        findings.append(f"{step_prefix}:schema:empty-shell-spec")
        return "unresolvable"
    _, unclosed = _iter_gha_expressions(s)
    if unclosed or "${{" in s:
        findings.append(f"{step_prefix}:incomplete-analysis:unresolvable-shell-expression")
        return "unresolvable"

    low = s.lower()
    if low in _BUILTIN_SHELLS:
        return "pwsh" if low in _PWSH_SHELL_NAMES else "non_pwsh"

    if "{0}" not in s:
        findings.append(f"{step_prefix}:schema:custom-shell-missing-placeholder:{_sanitize_label(s)}")

    tokens = _split_shell_command_preserving_backslashes(s)
    if not tokens:
        findings.append(f"{step_prefix}:schema:empty-shell-spec")
        return "unresolvable"

    base = _extract_executable_stem(tokens[0])
    if base == "env":
        base = ""
        for arg in tokens[1:]:
            if arg.startswith("-") or "=" in arg:
                continue
            base = _extract_executable_stem(arg)
            break

    if base in _PWSH_SHELL_NAMES:
        return "pwsh"
    if base in _KNOWN_NON_PWSH_SHELLS:
        return "non_pwsh"

    findings.append(f"{step_prefix}:incomplete-analysis:unsupported-custom-shell:{_sanitize_label(base or s)}")
    return "unresolvable"


# ---------------------------------------------------------------------------
# Context-Aware PowerShell `${{ ... }}` Sanitizer for AST Gate
# ---------------------------------------------------------------------------

def _sanitize_gha_expressions_for_pwsh_ast(script_txt: str) -> tuple[str, bool]:
    spans, unclosed = _iter_gha_expressions(script_txt)
    if unclosed:
        return script_txt, True
    if not spans:
        return script_txt, False

    out: list[str] = []
    state = "NONE"
    pos = 0
    span_idx = 0
    n = len(script_txt)

    while pos < n:
        if span_idx < len(spans) and pos == spans[span_idx][0]:
            _s, end, _expr = spans[span_idx]
            if state in {"SQ", "HERE_SQ", "COMMENT"}:
                out.append("__GHA_EXPR__")
            else:
                out.append("$__GHA_EXPR__")
            pos = end
            span_idx += 1
            continue

        ch = script_txt[pos]
        if state == "COMMENT":
            out.append(ch)
            if ch == "\n":
                state = "NONE"
            pos += 1
        elif state == "HERE_SQ":
            if ch == "\n" and pos + 2 < n and script_txt[pos + 1 : pos + 3] == "'@":
                out.append("\n'@")
                pos += 3
                state = "NONE"
            else:
                out.append(ch)
                pos += 1
        elif state == "HERE_DQ":
            if ch == "\n" and pos + 2 < n and script_txt[pos + 1 : pos + 3] == '"@':
                out.append('\n"@')
                pos += 3
                state = "NONE"
            else:
                out.append(ch)
                pos += 1
        elif state == "SQ":
            if ch == "'":
                if pos + 1 < n and script_txt[pos + 1] == "'":
                    out.append("''")
                    pos += 2
                else:
                    out.append("'")
                    pos += 1
                    state = "NONE"
            else:
                out.append(ch)
                pos += 1
        elif state == "DQ":
            if ch == "`" and pos + 1 < n:
                out.append(script_txt[pos : pos + 2])
                pos += 2
            elif ch == '"':
                if pos + 1 < n and script_txt[pos + 1] == '"':
                    out.append('""')
                    pos += 2
                else:
                    out.append('"')
                    pos += 1
                    state = "NONE"
            else:
                out.append(ch)
                pos += 1
        else:
            if ch == "#":
                out.append(ch)
                state = "COMMENT"
                pos += 1
            elif ch == "@" and pos + 2 < n and script_txt[pos + 1] == "'" and script_txt[pos + 2] in {"\r", "\n"}:
                out.append("@'")
                pos += 2
                state = "HERE_SQ"
            elif ch == "@" and pos + 2 < n and script_txt[pos + 1] == '"' and script_txt[pos + 2] in {"\r", "\n"}:
                out.append('@"')
                pos += 2
                state = "HERE_DQ"
            elif ch == "'":
                out.append("'")
                pos += 1
                state = "SQ"
            elif ch == '"':
                out.append('"')
                pos += 1
                state = "DQ"
            else:
                out.append(ch)
                pos += 1

    return "".join(out), False


# ---------------------------------------------------------------------------
# Local Path Validation & Step / Job / Composite Action Auditing
# ---------------------------------------------------------------------------

def _normalize_safe_local_uses(u_str: str) -> str | None:
    if not u_str.startswith("./") or len(u_str) <= 2:
        return None
    if "\\" in u_str or "@" in u_str or ":" in u_str or "${{" in u_str:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 for ch in u_str):
        return None
    rel = u_str[2:]
    if rel.startswith("/") or "//" in rel:
        return None
    segs = rel.split("/")
    if any(seg in {"", ".", ".."} for seg in segs):
        return None
    norm = posixpath.normpath(rel)
    if norm in {"", "."} or norm.startswith("../") or "/../" in norm:
        return None
    return norm


def _default_disk_blob_loader(repo_root: pathlib.Path) -> Callable[[str], bytes | None]:
    root_resolved = repo_root.resolve()

    def _load(rel_posix: str) -> bytes | None:
        cand = (root_resolved / rel_posix).resolve()
        try:
            cand.relative_to(root_resolved)
        except ValueError:
            return None
        if cand.is_file() and not cand.is_symlink():
            return cand.read_bytes()
        return None

    return _load


def _audit_step_dict(
    step: Any,
    *,
    step_prefix: str,
    inherited_env: dict[str, str],
    inherited_shell: str | None,
    matrix_combos: list[dict[str, Any]],
    has_dynamic_matrix: bool,
    runner_os_classes: set[str],
    is_composite: bool,
    has_prt: bool,
    has_workflow_run: bool,
    findings: list[str],
    pwsh_snippets: list[tuple[str, str]],
    local_refs_to_audit: list[tuple[str, str]],
) -> None:
    if not isinstance(step, dict):
        findings.append(f"{step_prefix}:malformed-step")
        return

    for sk in step:
        if sk not in _ALLOWED_STEP_KEYS:
            findings.append(f"{step_prefix}:schema:unknown-step-key:{_sanitize_label(str(sk))}")

    has_uses = "uses" in step and step.get("uses") is not None
    has_run = "run" in step and step.get("run") is not None
    if has_uses and has_run:
        findings.append(f"{step_prefix}:schema:step-cannot-have-both-uses-and-run")
    elif not has_uses and not has_run:
        findings.append(f"{step_prefix}:schema:step-missing-uses-or-run")

    step_env = {
        **inherited_env,
        **_coerce_scalar_map(step.get("env"), findings=findings, ctx_prefix=step_prefix, field_name="env"),
    }
    with_map = _coerce_scalar_map(step.get("with"), findings=findings, ctx_prefix=step_prefix, field_name="with")

    if has_uses:
        uses_val = step.get("uses")
        if not isinstance(uses_val, str) or not uses_val.strip():
            findings.append(f"{step_prefix}:schema:invalid-step-uses")
        else:
            u_str = uses_val.strip()
            if "${{" in u_str:
                findings.append(f"{step_prefix}:unpinned-action-uses:{u_str}")
            elif u_str.startswith("./"):
                safe_local = _normalize_safe_local_uses(u_str)
                if safe_local is None:
                    findings.append(f"{step_prefix}:invalid-local-action-uses:{u_str}")
                else:
                    local_refs_to_audit.append(("action", safe_local))
            elif u_str.startswith("docker://"):
                if not _PINNED_DOCKER_DIGEST_RE.match(u_str):
                    findings.append(f"{step_prefix}:unpinned-action-uses:{u_str}")
            else:
                segs = u_str.split("@", 1)[0].split("/")
                if ".." in segs or "." in segs or not _PINNED_ACTION_SHA40_RE.match(u_str):
                    findings.append(f"{step_prefix}:unpinned-action-uses:{u_str}")

            if _CHECKOUT_USES_RE.match(u_str):
                if with_map.get("persist-credentials", "").strip().lower() != "false":
                    findings.append(f"{step_prefix}:checkout-persist-credentials-not-false")
                if (has_prt or has_workflow_run) and _UNTRUSTED_PRT_CHECKOUT_REF_RE.search(with_map.get("ref", "")):
                    findings.append(f"{step_prefix}:prt-untrusted-code-exec")

    if has_run:
        run_val = step.get("run")
        if not isinstance(run_val, str):
            findings.append(f"{step_prefix}:schema:invalid-step-run")
            return

        run_is_tainted = _has_untrusted_gha_expr(run_val, is_composite=is_composite)
        if run_is_tainted:
            findings.append(f"{step_prefix}:template-injection-untrusted-expr")

        tainted_env_val = any(_has_untrusted_gha_expr(v, is_composite=is_composite) for v in step_env.values())
        if _GITHUB_ENV_PATH_SINK_RE.search(run_val) and (run_is_tainted or tainted_env_val):
            findings.append(f"{step_prefix}:tainted-github-env-or-path")

        raw_step_shell = step.get("shell")
        if raw_step_shell is not None and (not isinstance(raw_step_shell, str) or not raw_step_shell.strip()):
            findings.append(f"{step_prefix}:schema:invalid-step-shell")
            return

        explicit_shell_template = raw_step_shell.strip() if isinstance(raw_step_shell, str) else inherited_shell

        if is_composite and explicit_shell_template is None:
            findings.append(f"{step_prefix}:schema:composite-run-missing-shell")
            return

        may_execute_pwsh = False
        if explicit_shell_template is not None:
            if "${{" in explicit_shell_template and has_dynamic_matrix:
                findings.append(f"{step_prefix}:incomplete-analysis:unresolvable-shell-expression")
            for combo in matrix_combos:
                concrete_sh = _substitute_matrix_vars(explicit_shell_template, combo)
                sh_cls = _classify_concrete_shell_string(concrete_sh, findings=findings, step_prefix=step_prefix)
                if sh_cls == "pwsh":
                    may_execute_pwsh = True
        else:
            if "unresolvable" in runner_os_classes or has_dynamic_matrix:
                findings.append(f"{step_prefix}:incomplete-analysis:unresolvable-default-shell-from-runs-on")
            if "ambiguous" in runner_os_classes:
                findings.append(f"{step_prefix}:incomplete-analysis:ambiguous-runner-os-missing-explicit-shell")
            if "windows" in runner_os_classes:
                may_execute_pwsh = True

        if may_execute_pwsh:
            sanitized_ps, unclosed_expr = _sanitize_gha_expressions_for_pwsh_ast(run_val)
            if unclosed_expr:
                findings.append(f"{step_prefix}:malformed-gha-expression")
            pwsh_snippets.append((step_prefix, sanitized_ps))


def _resolve_zizmor_binary() -> pathlib.Path | None:
    venv_dir = pathlib.Path(sys.executable).resolve().parent
    for name in ("zizmor.exe", "zizmor"):
        cand = venv_dir / name
        if cand.is_file():
            return cand
        found = shutil.which(name)
        if found:
            return pathlib.Path(found)
    return None


def _audit_yaml_internal(
    raw_bytes: bytes,
    *,
    source_name: str,
    trusted_root: pathlib.Path | None,
    blob_loader: Callable[[str], bytes | None] | None,
    run_zizmor: bool,
    visited: set[str],
) -> list[str]:
    try:
        doc = parse_workflow_strict(raw_bytes, source_name=source_name)
    except StrictYamlError as exc:
        return [f"smard-yaml:invalid-or-duplicate-yaml:{exc}"]

    findings: list[str] = []
    pwsh_snippets: list[tuple[str, str]] = []
    local_refs_to_audit: list[tuple[str, str]] = []

    norm_src = source_name.replace("\\", "/").lstrip("/")
    src_basename = posixpath.basename(norm_src).lower()
    in_workflows_dir = norm_src.startswith(".github/workflows/")
    in_actions_dir = norm_src.startswith(".github/actions/") or src_basename in {"action.yml", "action.yaml"}

    has_jobs_key = "jobs" in doc
    has_runs_key = "runs" in doc

    if has_jobs_key and has_runs_key:
        findings.append(f"{source_name}:schema:ambiguous-workflow-and-action-root")
        return sorted(set(findings))

    is_action_doc = (has_runs_key and not in_workflows_dir) or (in_actions_dir and not has_jobs_key)

    if not is_action_doc:
        for rk in doc:
            if rk not in _WORKFLOW_ROOT_KEYS:
                findings.append(f"{source_name}:schema:unknown-workflow-root-key:{_sanitize_label(str(rk))}")

        triggers = _extract_and_validate_triggers(doc.get("on"), findings=findings, source_name=source_name)
        has_prt = "pull_request_target" in triggers
        has_workflow_run = "workflow_run" in triggers

        _validate_permissions(
            doc.get("permissions"),
            findings=findings,
            ctx_prefix=source_name,
            is_root=True,
            has_prt=has_prt,
            has_workflow_run=has_workflow_run,
        )
        root_default_shell = _extract_defaults_shell(doc.get("defaults"), findings=findings, ctx_prefix=source_name)
        root_env = _coerce_scalar_map(doc.get("env"), findings=findings, ctx_prefix=source_name, field_name="env")

        jobs_map = doc.get("jobs")
        if not isinstance(jobs_map, dict) or not jobs_map:
            findings.append(f"{source_name}:missing-jobs-or-composite-runs")
        else:
            seen_job_ids_cf: dict[str, str] = {}
            for raw_job_id, job_body in jobs_map.items():
                job_id_str = str(raw_job_id)
                safe_job_id = _sanitize_label(job_id_str)
                job_prefix = f"{source_name}:job:{safe_job_id}"

                if not _VALID_JOB_ID_RE.match(job_id_str):
                    findings.append(f"{job_prefix}:schema:invalid-job-id")
                j_cf = job_id_str.casefold()
                if j_cf in seen_job_ids_cf:
                    findings.append(f"{job_prefix}:schema:case-colliding-job-id")
                else:
                    seen_job_ids_cf[j_cf] = job_id_str

                if not isinstance(job_body, dict):
                    findings.append(f"{job_prefix}:malformed-job-mapping")
                    continue

                for jk in job_body:
                    if jk not in _ALLOWED_JOB_KEYS:
                        findings.append(f"{job_prefix}:schema:unknown-job-key:{_sanitize_label(str(jk))}")

                if "permissions" in job_body:
                    _validate_permissions(
                        job_body.get("permissions"),
                        findings=findings,
                        ctx_prefix=job_prefix,
                        is_root=False,
                        has_prt=has_prt,
                        has_workflow_run=has_workflow_run,
                    )

                has_job_uses = "uses" in job_body and job_body.get("uses") is not None
                has_job_steps = "steps" in job_body and job_body.get("steps") is not None

                if has_job_uses and has_job_steps:
                    findings.append(f"{job_prefix}:schema:job-cannot-have-both-uses-and-steps")
                elif not has_job_uses and not has_job_steps:
                    findings.append(f"{job_prefix}:schema:job-missing-steps-or-uses")
                    continue

                if has_job_uses:
                    j_uses = job_body.get("uses")
                    if not isinstance(j_uses, str) or not j_uses.strip():
                        findings.append(f"{job_prefix}:schema:invalid-job-uses")
                    else:
                        ju_str = j_uses.strip()
                        if "${{" in ju_str:
                            findings.append(f"{job_prefix}:unpinned-action-uses:{ju_str}")
                        elif ju_str.startswith("./"):
                            safe_wf = _normalize_safe_local_uses(ju_str)
                            if safe_wf is None or not _LOCAL_REUSABLE_WF_RE.match(ju_str):
                                findings.append(f"{job_prefix}:invalid-local-reusable-workflow-uses:{ju_str}")
                            else:
                                local_refs_to_audit.append(("workflow", safe_wf))
                        else:
                            segs = ju_str.split("@", 1)[0].split("/")
                            if ".." in segs or "." in segs or not _PINNED_REUSABLE_WF_SHA40_RE.match(ju_str):
                                findings.append(f"{job_prefix}:unpinned-action-uses:{ju_str}")
                            if job_body.get("secrets") == "inherit":
                                findings.append(f"{job_prefix}:external-reusable-workflow-secrets-inherit")

                    j_with = _coerce_scalar_map(
                        job_body.get("with"), findings=findings, ctx_prefix=job_prefix, field_name="with"
                    )
                    if (has_prt or has_workflow_run) and any(_has_untrusted_gha_expr(v) for v in j_with.values()):
                        findings.append(f"{job_prefix}:prt-untrusted-reusable-workflow-input")

                if has_job_steps:
                    matrix_combos, has_dynamic_matrix = _expand_job_matrix(
                        job_body.get("strategy"), findings=findings, job_prefix=job_prefix
                    )
                    runner_os_classes = _resolve_runs_on_os_classes(
                        job_body.get("runs-on"), matrix_combos, findings=findings, job_prefix=job_prefix
                    )
                    job_default_shell = _extract_defaults_shell(
                        job_body.get("defaults"), findings=findings, ctx_prefix=job_prefix
                    )
                    inherited_shell = job_default_shell if job_default_shell is not None else root_default_shell
                    job_env = {
                        **root_env,
                        **_coerce_scalar_map(
                            job_body.get("env"), findings=findings, ctx_prefix=job_prefix, field_name="env"
                        ),
                    }

                    steps = job_body.get("steps")
                    if not isinstance(steps, list) or not steps:
                        findings.append(f"{job_prefix}:schema:missing-or-empty-steps")
                    else:
                        for idx, step in enumerate(steps):
                            _audit_step_dict(
                                step,
                                step_prefix=f"{job_prefix}:step[{idx}]",
                                inherited_env=job_env,
                                inherited_shell=inherited_shell,
                                matrix_combos=matrix_combos,
                                has_dynamic_matrix=has_dynamic_matrix,
                                runner_os_classes=runner_os_classes,
                                is_composite=False,
                                has_prt=has_prt,
                                has_workflow_run=has_workflow_run,
                                findings=findings,
                                pwsh_snippets=pwsh_snippets,
                                local_refs_to_audit=local_refs_to_audit,
                            )
    else:
        for rk in doc:
            if rk not in _ACTION_ROOT_KEYS:
                findings.append(f"{source_name}:schema:unknown-action-root-key:{_sanitize_label(str(rk))}")

        if not isinstance(doc.get("name"), str) or not str(doc.get("name")).strip():
            findings.append(f"{source_name}:schema:action-missing-name")
        if not isinstance(doc.get("description"), str):
            findings.append(f"{source_name}:schema:action-missing-description")
        if "permissions" in doc and doc.get("permissions") is not None:
            _validate_permissions(
                doc.get("permissions"),
                findings=findings,
                ctx_prefix=source_name,
                is_root=False,
                has_prt=False,
                has_workflow_run=False,
            )

        runs_map = doc.get("runs")
        if not isinstance(runs_map, dict):
            findings.append(f"{source_name}:missing-jobs-or-composite-runs")
        else:
            using_val = str(runs_map.get("using", "")).strip()
            if using_val == "composite":
                steps = runs_map.get("steps")
                if not isinstance(steps, list) or not steps:
                    findings.append(f"{source_name}:schema:composite-missing-or-empty-steps")
                else:
                    for idx, step in enumerate(steps):
                        _audit_step_dict(
                            step,
                            step_prefix=f"{source_name}:composite:step[{idx}]",
                            inherited_env={},
                            inherited_shell=None,
                            matrix_combos=[{}],
                            has_dynamic_matrix=False,
                            runner_os_classes=set(),
                            is_composite=True,
                            has_prt=False,
                            has_workflow_run=False,
                            findings=findings,
                            pwsh_snippets=pwsh_snippets,
                            local_refs_to_audit=local_refs_to_audit,
                        )
            elif using_val == "docker":
                img = runs_map.get("image")
                if not isinstance(img, str) or not img.strip():
                    findings.append(f"{source_name}:schema:docker-action-missing-image")
                else:
                    img_s = img.strip()
                    if img_s.startswith("docker://"):
                        if not _PINNED_DOCKER_DIGEST_RE.match(img_s):
                            findings.append(f"{source_name}:docker-action:unpinned-action-uses:{img_s}")
                    else:
                        rel_df = img_s if img_s.startswith("./") else ("./" + img_s.lstrip("/"))
                        clean_df = _normalize_safe_local_uses(rel_df)
                        if clean_df is None:
                            findings.append(f"{source_name}:docker-action:invalid-dockerfile-path:{img_s}")
            elif re.match(r"^node[0-9]+$", using_val):
                main_ep = runs_map.get("main")
                rel_main = (main_ep if main_ep.startswith("./") else ("./" + main_ep.lstrip("/"))) if isinstance(main_ep, str) else ""
                if not isinstance(main_ep, str) or _normalize_safe_local_uses(rel_main) is None:
                    findings.append(f"{source_name}:schema:node-action-invalid-main")
            else:
                findings.append(f"{source_name}:schema:unsupported-action-using:{_sanitize_label(using_val)}")

    # Execute Invoke-SmardPwshAstGate.ps1 using strictly verifier-generated filenames
    if pwsh_snippets:
        root_dir = trusted_root or pathlib.Path(__file__).resolve().parent.parent.parent
        pwsh_gate = root_dir / "protocol/Invoke-SmardPwshAstGate.ps1"
        pwsh_bin = shutil.which("pwsh")
        if not pwsh_gate.is_file() or pwsh_bin is None:
            findings.append(f"{source_name}:incomplete-analysis:pwsh-ast-engine-unavailable")
        else:
            with tempfile.TemporaryDirectory(prefix="smard_gha_pwsh_") as td:
                td_p = pathlib.Path(td).resolve()
                snippets_dir = td_p / "snippets"
                snippets_dir.mkdir(parents=True, exist_ok=True)
                snippet_origin_map: dict[str, str] = {}
                for seq_idx, (origin_prefix, sanitized_ps) in enumerate(pwsh_snippets):
                    safe_fname = f"gha_snippet_{seq_idx:04d}.ps1"
                    out_file = (snippets_dir / safe_fname).resolve()
                    if out_file.parent != snippets_dir:
                        raise RuntimeError("Internal temp path confinement invariant violated")
                    out_file.write_text(sanitized_ps + "\n", encoding="utf-8")
                    snippet_origin_map[safe_fname] = origin_prefix

                proc = subprocess.run(
                    [
                        pwsh_bin,
                        "-NoProfile",
                        "-File",
                        str(pwsh_gate),
                        "-SkipPSScriptAnalyzer",
                        "-TargetPaths",
                        str(snippets_dir),
                        "-BaseDir",
                        str(snippets_dir),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    env=_build_writable_pwsh_env(td_p),
                    check=False,
                )
                parsed_gate: dict[str, Any] | None = None
                try:
                    parsed_gate = json.loads(proc.stdout)
                except Exception:
                    parsed_gate = None

                if parsed_gate is None or int(parsed_gate.get("fileCount", -1)) != len(pwsh_snippets):
                    findings.append(f"{source_name}:incomplete-analysis:pwsh-ast:ENGINE_EXECUTION_OR_COUNT_MISMATCH")
                else:
                    raw_violations = parsed_gate.get("violations", [])
                    step_violations = [
                        v
                        for v in (raw_violations if isinstance(raw_violations, list) else [])
                        if isinstance(v, dict) and v.get("ruleId") != "DUPLICATE_MODULE_FUNCTION_SYMBOL"
                    ]
                    if step_violations:
                        for v in step_violations:
                            vfile = str(v.get("file", ""))
                            rule_id = str(v.get("ruleId", "UNSAFE_DYNAMIC_SINK_OR_PARSE_ERROR"))
                            origin = snippet_origin_map.get(vfile, source_name)
                            findings.append(f"{origin}:pwsh-ast:{rule_id}")
                    elif proc.returncode != 0 and not raw_violations:
                        findings.append(f"{source_name}:pwsh-ast:UNSAFE_DYNAMIC_SINK_OR_PARSE_ERROR")

    # Transitive verification of local reusable workflows & composite actions when blob_loader is available
    if blob_loader is not None and local_refs_to_audit:
        for ref_kind, rel_target in local_refs_to_audit:
            if ref_kind == "workflow":
                if rel_target in visited:
                    continue
                wf_bytes = blob_loader(rel_target)
                if wf_bytes is None:
                    findings.append(f"{source_name}:incomplete-analysis:missing-local-reusable-workflow:{rel_target}")
                else:
                    visited.add(rel_target)
                    findings.extend(
                        _audit_yaml_internal(
                            wf_bytes,
                            source_name=rel_target,
                            trusted_root=trusted_root,
                            blob_loader=blob_loader,
                            run_zizmor=run_zizmor,
                            visited=visited,
                        )
                    )
            elif ref_kind == "action":
                act_candidates = (
                    (rel_target,)
                    if rel_target.endswith((".yml", ".yaml"))
                    else (f"{rel_target}/action.yml", f"{rel_target}/action.yaml")
                )
                found_act: tuple[str, bytes] | None = None
                for ac in act_candidates:
                    b = blob_loader(ac)
                    if b is not None:
                        found_act = (ac, b)
                        break
                if found_act is None:
                    if blob_loader(f"{rel_target}/Dockerfile") is None:
                        findings.append(f"{source_name}:incomplete-analysis:missing-local-action:{rel_target}")
                else:
                    act_path, act_bytes = found_act
                    if act_path not in visited:
                        visited.add(act_path)
                        findings.extend(
                            _audit_yaml_internal(
                                act_bytes,
                                source_name=act_path,
                                trusted_root=trusted_root,
                                blob_loader=blob_loader,
                                run_zizmor=run_zizmor,
                                visited=visited,
                            )
                        )

    if run_zizmor:
        zizmor_bin = _resolve_zizmor_binary()
        if zizmor_bin is None:
            findings.append(f"{source_name}:zizmor-binary-unavailable")
        else:
            with tempfile.TemporaryDirectory(prefix="smard_zizmor_") as td:
                rel_stage = ".github/actions/target/action.yml" if is_action_doc else ".github/workflows/target.yml"
                wf_file = pathlib.Path(td) / rel_stage
                wf_file.parent.mkdir(parents=True, exist_ok=True)
                wf_file.write_bytes(raw_bytes)
                pz = subprocess.run(
                    [str(zizmor_bin), "--strict-collection", "--format", "plain", str(wf_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=False,
                )
                if pz.returncode != 0:
                    findings.append(f"{source_name}:zizmor:rc={pz.returncode}")

    return sorted(set(findings))


def audit_workflow_yaml_bytes(
    raw_bytes: bytes,
    *,
    source_name: str = ".github/workflows/ci.yml",
    trusted_root: pathlib.Path | None = None,
    repo_root: pathlib.Path | None = None,
    blob_loader: Callable[[str], bytes | None] | None = None,
    run_zizmor: bool = False,
) -> list[str]:
    """
    Deterministically parse and audit a GitHub Actions workflow or composite/docker/node action.
    Returns a sorted list of non-empty canonical violation strings (`[]` if clean).
    """
    effective_loader = blob_loader
    if effective_loader is None and repo_root is not None:
        effective_loader = _default_disk_blob_loader(repo_root)
    norm_src = source_name.replace("\\", "/").lstrip("/")
    return _audit_yaml_internal(
        raw_bytes,
        source_name=source_name,
        trusted_root=trusted_root,
        blob_loader=effective_loader,
        run_zizmor=run_zizmor,
        visited={norm_src},
    )
