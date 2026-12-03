#!/usr/bin/env python3
"""Blind Spot 3 verifier: Unified cross-artifact configuration contract auditor.

Prevents the classic '8080 vs 8888' incident where SPEC.md, config.schema.json,
Python AST constants/fallbacks in config.py, docker-compose.yml port/env mappings,
and .env.example silently diverge. Uses 100% Python 3.14 standard library.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import time
from pathlib import Path
from typing import Any

MD_TABLE_ROW_RE = re.compile(
    r"^\|\s*`?([A-Z][A-Z0-9_]+)`?\s*\|\s*`?([^|`]+?)`?\s*\|",
    re.MULTILINE,
)
LOCALHOST_PORT_RE = re.compile(r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0):(\d{2,5})\b")
PROSE_PORT_RE = re.compile(r"(?:canonical\s+HTTP\s+port|default\s+port|porta\s+padr[aã]o)\s+`?(\d{2,5})`?", re.IGNORECASE)
ENV_INTERP_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]*):-([^}]+)\}")
COMPOSE_PORT_PAIR_RE = re.compile(
    r"""^\s*-\s*["']?(?:\$\{([A-Z0-9_]+):-(\d+)\}|(\d+)):(\d+)["']?\s*$"""
)
COMPOSE_ENV_KV_RE = re.compile(
    r"""^\s*([A-Z][A-Z0-9_]*)\s*:\s*["']?(?:\$\{[A-Z0-9_]+:-([^}"']+)\}|([^#"'\s]+))["']?\s*$"""
)


def coerce_typed_value(raw: Any, expected_type: str | None) -> Any:
    if isinstance(raw, (int, float, bool)) and not isinstance(raw, bool):
        if expected_type == "integer" and isinstance(raw, int):
            return raw
    text = str(raw).strip().strip("\"'")
    if expected_type == "integer":
        try:
            return int(text)
        except ValueError:
            return text
    if expected_type == "number":
        try:
            return float(text)
        except ValueError:
            return text
    if expected_type == "boolean":
        if text.lower() in {"true", "1", "yes"}:
            return True
        if text.lower() in {"false", "0", "no"}:
            return False
    return text


def parse_schema_defaults(schema_path: Path) -> tuple[dict[str, Any], dict[str, str], list[dict[str, Any]]]:
    anomalies: list[dict[str, Any]] = []
    raw_bytes = schema_path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        anomalies.append({"source": "config.schema.json", "issue": "utf8_bom_present"})
    data = json.loads(raw_bytes.decode("utf-8-sig"))
    props = data.get("properties", {})
    defaults: dict[str, Any] = {}
    types: dict[str, str] = {}
    for key, spec in props.items():
        if isinstance(spec, dict):
            if "type" in spec:
                types[key] = str(spec["type"])
            if "default" in spec:
                defaults[key] = spec["default"]
    return defaults, types, anomalies


def _extract_ast_scalar(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        if isinstance(node.operand.value, (int, float)):
            return -node.operand.value
    return None


def _extract_env_call_default(node: ast.AST) -> tuple[str | None, Any]:
    """Extract (env_var_name, default_val) from os.getenv('K', 'V') or int(os.getenv('K', 'V'))."""
    if isinstance(node, ast.Call):
        # Unwrap int(...) / float(...) / str(...) wrapper
        if isinstance(node.func, ast.Name) and node.func.id in {"int", "float", "str"} and node.args:
            env_key, inner_val = _extract_env_call_default(node.args[0])
            if env_key is not None and inner_val is not None:
                if node.func.id == "int":
                    try:
                        return env_key, int(str(inner_val))
                    except ValueError:
                        return env_key, inner_val
                if node.func.id == "float":
                    try:
                        return env_key, float(str(inner_val))
                    except ValueError:
                        return env_key, inner_val
            return env_key, inner_val

        # Match os.getenv("KEY", "DEFAULT") or os.environ.get("KEY", "DEFAULT")
        func_qual = ""
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                func_qual = f"{node.func.value.id}.{node.func.attr}"
            elif isinstance(node.func.value, ast.Attribute) and isinstance(node.func.value.value, ast.Name):
                func_qual = f"{node.func.value.value.id}.{node.func.value.attr}.{node.func.attr}"

        if func_qual in {"os.getenv", "os.environ.get", "environ.get"} and len(node.args) >= 1:
            env_key = _extract_ast_scalar(node.args[0])
            default_val = _extract_ast_scalar(node.args[1]) if len(node.args) >= 2 else None
            if isinstance(env_key, str):
                return env_key, default_val
    return None, None


def parse_python_config_ast(config_py_path: Path, types: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw = config_py_path.read_bytes()
    issues: list[dict[str, Any]] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        issues.append({"source": "config.py", "issue": "utf8_bom_present"})
    tree = ast.parse(raw.decode("utf-8-sig"), filename=config_py_path.name)

    extracted: dict[str, Any] = {}
    for stmt in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            value_node = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            target_name = stmt.target.id
            value_node = stmt.value

        if target_name is None or value_node is None:
            continue

        scalar = _extract_ast_scalar(value_node)
        if scalar is not None:
            extracted[target_name] = coerce_typed_value(scalar, types.get(target_name))
            continue

        env_key, env_default = _extract_env_call_default(value_node)
        if env_key is not None:
            if env_key != target_name:
                issues.append(
                    {
                        "source": "config.py",
                        "parameter": target_name,
                        "issue": "mismatched_env_key_lookup",
                        "looked_up_env_key": env_key,
                    }
                )
            if env_default is not None:
                extracted[target_name] = coerce_typed_value(env_default, types.get(target_name))

    return extracted, issues


def parse_dotenv_file(
    dotenv_path: Path,
    types: dict[str, str],
    *,
    reject_utf8_bom: bool = True,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw = dotenv_path.read_bytes()
    issues: list[dict[str, Any]] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        if reject_utf8_bom:
            issues.append(
                {
                    "source": dotenv_path.name,
                    "issue": "utf8_bom_corrupts_first_dotenv_key_in_standard_parsers",
                }
            )
    text = raw.decode("utf-8-sig")
    values: dict[str, Any] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            issues.append({"source": dotenv_path.name, "line": lineno, "issue": "malformed_dotenv_line"})
            continue
        key, val_part = line.split("=", 1)
        key = key.strip()
        # Strip inline unquoted comments
        val_clean = val_part.strip()
        if not (val_clean.startswith('"') or val_clean.startswith("'")) and " #" in val_clean:
            val_clean = val_clean.split(" #", 1)[0].strip()
        val_clean = val_clean.strip("\"'")
        values[key] = coerce_typed_value(val_clean, types.get(key))
    return values, issues


def parse_docker_compose(compose_path: Path, types: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw = compose_path.read_bytes()
    issues: list[dict[str, Any]] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        issues.append({"source": compose_path.name, "issue": "utf8_bom_present"})
    text = raw.decode("utf-8-sig")

    env_defaults: dict[str, Any] = {}
    port_mappings: list[dict[str, Any]] = []

    section: str | None = None
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "ports:":
            section = "ports"
            continue
        if stripped == "environment:":
            section = "environment"
            continue
        if re.match(r"^[a-zA-Z0-9_-]+:\s*$", stripped) and stripped not in {"ports:", "environment:"}:
            section = stripped[:-1]
            continue

        if section == "ports":
            pm = COMPOSE_PORT_PAIR_RE.match(raw_line)
            if pm:
                var_name, host_fallback, literal_host, container_port_str = pm.groups()
                host_port = int(host_fallback if host_fallback is not None else literal_host)
                container_port = int(container_port_str)
                port_mappings.append(
                    {
                        "line": lineno,
                        "var": var_name,
                        "host_port": host_port,
                        "container_port": container_port,
                    }
                )
                if host_port != container_port:
                    issues.append(
                        {
                            "source": compose_path.name,
                            "line": lineno,
                            "parameter": var_name or "PORT_MAPPING",
                            "issue": "host_vs_container_port_split",
                            "host_port": host_port,
                            "container_port": container_port,
                        }
                    )
                if var_name:
                    env_defaults[var_name] = coerce_typed_value(host_port, types.get(var_name))

        elif section == "environment":
            em = COMPOSE_ENV_KV_RE.match(raw_line)
            if em:
                key, interp_default, literal_val = em.groups()
                chosen = interp_default if interp_default is not None else literal_val
                coerced = coerce_typed_value(chosen, types.get(key))
                if key in env_defaults and env_defaults[key] != coerced:
                    issues.append(
                        {
                            "source": compose_path.name,
                            "line": lineno,
                            "parameter": key,
                            "issue": "compose_ports_vs_environment_mismatch",
                            "ports_value": env_defaults[key],
                            "environment_value": coerced,
                        }
                    )
                env_defaults[key] = coerced

    return env_defaults, issues


def parse_spec_markdown(spec_path: Path, types: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw = spec_path.read_bytes()
    issues: list[dict[str, Any]] = []
    text = raw.decode("utf-8-sig")

    table_values: dict[str, Any] = {}
    for match in MD_TABLE_ROW_RE.finditer(text):
        key = match.group(1).strip()
        val = match.group(2).strip()
        if key.upper() == "PARAMETER":
            continue
        table_values[key] = coerce_typed_value(val, types.get(key))

    prose_ports = [int(m.group(1)) for m in PROSE_PORT_RE.finditer(text)]
    url_ports = [int(m.group(1)) for m in LOCALHOST_PORT_RE.finditer(text)]

    if "APP_PORT" in table_values:
        app_port = table_values["APP_PORT"]
        for p in prose_ports:
            if p != app_port:
                issues.append(
                    {
                        "source": spec_path.name,
                        "parameter": "APP_PORT",
                        "issue": "spec_internal_prose_vs_table_port_conflict",
                        "table_port": app_port,
                        "prose_port": p,
                    }
                )
        for u in url_ports:
            if u != app_port:
                issues.append(
                    {
                        "source": spec_path.name,
                        "parameter": "APP_PORT",
                        "issue": "spec_internal_url_vs_table_port_conflict",
                        "table_port": app_port,
                        "url_port": u,
                    }
                )
    elif prose_ports:
        table_values["APP_PORT"] = prose_ports[0]

    return table_values, issues


def verify_config_directory(config_dir: Path, *, reject_dotenv_bom: bool = True) -> dict[str, Any]:
    """Cross-verify SPEC.md, config.schema.json, config.py, docker-compose.yml, and .env.example."""
    t0 = time.perf_counter()
    schema_path = config_dir / "config.schema.json"
    config_py_path = config_dir / "config.py"
    compose_path = config_dir / "docker-compose.yml"
    dotenv_path = config_dir / ".env.example"
    spec_path = config_dir / "SPEC.md"

    schema_defaults, schema_types, schema_issues = parse_schema_defaults(schema_path)
    py_values, py_issues = parse_python_config_ast(config_py_path, schema_types)
    compose_values, compose_issues = parse_docker_compose(compose_path, schema_types)
    dotenv_values, dotenv_issues = parse_dotenv_file(
        dotenv_path, schema_types, reject_utf8_bom=reject_dotenv_bom
    )
    spec_values, spec_issues = parse_spec_markdown(spec_path, schema_types)

    sources = {
        "config.schema.json": schema_defaults,
        "config.py": py_values,
        "docker-compose.yml": compose_values,
        ".env.example": dotenv_values,
        "SPEC.md": spec_values,
    }

    drifts: list[dict[str, Any]] = []
    drifts.extend(schema_issues)
    drifts.extend(py_issues)
    drifts.extend(compose_issues)
    drifts.extend(dotenv_issues)
    drifts.extend(spec_issues)

    for key, canonical_val in schema_defaults.items():
        observed_by_source: dict[str, Any] = {"config.schema.json": canonical_val}
        missing_in: list[str] = []
        for src_name, src_map in sources.items():
            if src_name == "config.schema.json":
                continue
            if key not in src_map:
                missing_in.append(src_name)
            else:
                observed_by_source[src_name] = src_map[key]

        if missing_in:
            drifts.append(
                {
                    "parameter": key,
                    "issue": "missing_parameter_in_sources",
                    "missing_in": missing_in,
                }
            )

        distinct_vals = { repr(v) for v in observed_by_source.values() }
        if len(distinct_vals) > 1:
            drifts.append(
                {
                    "parameter": key,
                    "issue": "cross_artifact_value_drift",
                    "values_by_source": observed_by_source,
                }
            )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "returncode": 1 if drifts else 0,
        "elapsed_ms": elapsed_ms,
        "drift_count": len(drifts),
        "drifts": drifts,
        "extracted_sources": sources,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify multi-file configuration contract consistency.")
    parser.add_argument("config_dir", type=Path, help="Directory containing SPEC.md, config.py, docker-compose.yml, .env.example, config.schema.json")
    args = parser.parse_args(argv)

    result = verify_config_directory(args.config_dir.resolve())
    print(json.dumps(result, indent=2))
    return int(result["returncode"])


if __name__ == "__main__":
    raise SystemExit(main())
