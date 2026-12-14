#!/usr/bin/env python3
"""Unified deterministic cross-language contract and manifest verifier (Wave 3B — Conv09).

Covers:
1. Controlled UTF-8 BOM & CRLF normalization before invoking `tufin/oasdiff v1.41.0` and
   `osv-scanner v2.7.1`, plus strict fail-closed rejection of UTF-16/UTF-32/NUL corruption
   and worktree manifest BOM hygiene.
2. OpenAPI 3.0 & 3.1 contract evolution gate combining `oasdiff breaking` with structural
   flattened JSON inspection (`servers[].url` drift, `deprecated` endpoint deletion without
   `x-sunset`, 2xx response `enum` value removal, and 2xx required response field drops).
3. Semantic Rust <-> Python (PyO3) contract verification:
   - `#[pyfunction]`, `#[pyclass]`, `#[pymethods]`, `#[new]`, `#[staticmethod]`, `#[classmethod]`, `#[getter]`
   - `#[pyo3(name = "...")]` public export aliasing (preserving internal Rust refactoring safety)
   - `#[pyo3(signature = (...))]` positional-only (`/`), keyword-only (`*`), defaults, `*args`, `**kwargs`
   - `Option<T>`, `PyResult<T>`, `Vec<T>`, `HashMap<K, V>` against `.pyi` AST, `.py` AST call sites, and real `pyright`.
4. Semantic Rust <-> TypeScript (NAPI-RS) contract verification:
   - `#[napi]` automatic `snake_case -> camelCase` export naming when `js_name` is omitted
   - `#[napi(js_name = "...")]` explicit export override (preserving internal Rust refactoring safety)
   - `#[napi(object)]` interfaces, `#[napi(string_enum)]` enums, `#[napi]` classes (`constructor`, `getter`, `factory`)
   - `async fn` -> `Promise<T>`, `napi::Result<T>` -> `T`
   - Strict `Option<T>` vs `T | null | undefined` parity across parameters, object fields, and return types,
     plus real `tsc --noEmit` and `rustc` verification.
5. Multi-artifact Config <-> Spec <-> Docker Compose synchronization & Rego/Gatekeeper parity.

100% self-contained: every path is resolved strictly relative to `Path(__file__).resolve()`.
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = CONV_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

S09_DIR = BENCH_ROOT / "suites" / "s09_cross_lang_contracts_ffi_config"
S07_DIR = BENCH_ROOT / "suites" / "s07_pr_policy_opa_conftest_diffcover_osv"
PROTOCOL_DIR = WORKTREE_ROOT / "protocol"

for _extra_dir in (S09_DIR, S07_DIR, PROTOCOL_DIR):
    if str(_extra_dir) not in sys.path:
        sys.path.insert(0, str(_extra_dir))

import smard_gatekeeper as gatekeeper  # noqa: E402
import verify_config_contract as s09_cfg  # noqa: E402
import verify_ffi_contract as s09_ffi  # noqa: E402

EXE_SUFFIX = ".exe" if sys.platform == "win32" else ""
CMD_SUFFIX = ".cmd" if sys.platform == "win32" else ""

OASDIFF_BIN = BENCH_ROOT / ".bench-tools" / "s09" / f"oasdiff{EXE_SUFFIX}"
NODE_MODULES_DIR = BENCH_ROOT / ".bench-tools" / "s09" / "node" / "node_modules"
NODE_BIN_DIR = NODE_MODULES_DIR / ".bin"
TSC_BIN = NODE_BIN_DIR / f"tsc{CMD_SUFFIX}"
TSC_JS = NODE_MODULES_DIR / "typescript" / "bin" / "tsc"
PYRIGHT_BIN = NODE_BIN_DIR / f"pyright{CMD_SUFFIX}"
PYRIGHT_JS = NODE_MODULES_DIR / "pyright" / "index.js"
NODE_EXE = shutil.which("node")
OPA_BIN = BENCH_ROOT / ".bench-tools" / "s07" / f"opa{EXE_SUFFIX}"
OSV_BIN = BENCH_ROOT / ".bench-tools" / "s07" / f"osv-scanner{EXE_SUFFIX}"


def _build_pyright_cmd(*args: str) -> list[str] | None:
    if NODE_EXE and PYRIGHT_JS.is_file():
        return [NODE_EXE, str(PYRIGHT_JS), *args]
    if PYRIGHT_BIN.is_file():
        return [str(PYRIGHT_BIN), *args]
    return None


def _build_tsc_cmd(*args: str) -> list[str] | None:
    if NODE_EXE and TSC_JS.is_file():
        return [NODE_EXE, str(TSC_JS), *args]
    if TSC_BIN.is_file():
        return [str(TSC_BIN), *args]
    return None
HERMETIC_CAPS = S07_DIR / "capabilities_hermetic.json"
OFFICIAL_REGO = PROTOCOL_DIR / "policy" / "smard_pr_gate.rego"

TMP_C09_ROOT = BENCH_ROOT / ".tmp_runs" / "c09"

UTF8_BOM = b"\xef\xbb\xbf"
UTF16_LE_BOM = b"\xff\xfe"
UTF16_BE_BOM = b"\xfe\xff"
UTF32_LE_BOM = b"\xff\xfe\x00\x00"
UTF32_BE_BOM = b"\x00\x00\xfe\xff"

LOCKFILE_EXACT_NAMES = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "cargo.lock",
        "cargo.toml",
        "poetry.lock",
        "uv.lock",
        "pnpm-lock.yaml",
    }
)

HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "trace"})

RUST_INT_TYPES = frozenset(
    {"u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"}
)
RUST_NAPI_NUMBER_TYPES = frozenset(
    {"u8", "u16", "u32", "i8", "i16", "i32", "i64", "usize", "isize", "f32", "f64"}
)
RUST_NAPI_BIGINT_TYPES = frozenset({"i128", "u128", "u64", "BigInt", "napi::bindgen_prelude::BigInt"})
RUST_FLOAT_TYPES = frozenset({"f32", "f64"})
RUST_STR_TYPES = frozenset({"String", "&str", "str", "&String", "Cow<'_, str>", "Cow<str>"})


def rmtree_ntfs_safe(path: Path) -> None:
    """Remove scratch directory safely on Windows NTFS even when git/tools set read-only bits."""

    def _onexc(func: Any, target: str, _exc_info: Any) -> None:
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if path.exists():
        shutil.rmtree(path, onexc=_onexc)


def _new_scratch_dir(prefix: str) -> Path:
    TMP_C09_ROOT.mkdir(parents=True, exist_ok=True)
    d = TMP_C09_ROOT / f"{prefix}_{time.time_ns()}_{os.getpid()}"
    d.mkdir(parents=True, exist_ok=True)
    return d


# ============================================================================
# 1. Controlled UTF-8 BOM Normalization & Manifest / Lockfile OSV Guard
# ============================================================================


def inspect_raw_encoding(raw: bytes) -> dict[str, Any]:
    if raw.startswith((UTF32_LE_BOM, UTF32_BE_BOM)):
        return {"valid_utf8": False, "anomaly": "utf32_bom_detected", "utf8_bom": False, "crlf": False}
    if raw.startswith((UTF16_LE_BOM, UTF16_BE_BOM)):
        return {"valid_utf8": False, "anomaly": "utf16_bom_detected", "utf8_bom": False, "crlf": False}
    if b"\x00" in raw:
        return {"valid_utf8": False, "anomaly": "nul_byte_binary_or_utf16_content", "utf8_bom": False, "crlf": False}

    has_bom = raw.startswith(UTF8_BOM)
    body = raw[3:] if has_bom else raw
    try:
        body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return {"valid_utf8": False, "anomaly": "invalid_utf8_byte_sequence", "utf8_bom": has_bom, "crlf": False}

    return {
        "valid_utf8": True,
        "anomaly": None,
        "utf8_bom": has_bom,
        "crlf": b"\r\n" in body,
    }


def normalize_utf8_bom_to_scratch(src_path: Path, scratch_subdir: Path) -> tuple[Path | None, dict[str, Any]]:
    """Produce a controlled BOM-free LF-normalized copy preserving the exact filename."""
    raw = src_path.read_bytes()
    enc = inspect_raw_encoding(raw)
    if not enc["valid_utf8"]:
        return None, enc

    scratch_subdir.mkdir(parents=True, exist_ok=True)
    out_path = scratch_subdir / src_path.name
    clean_bytes = (raw[3:] if enc["utf8_bom"] else raw).replace(b"\r\n", b"\n")
    out_path.write_bytes(clean_bytes)
    return out_path, enc


def is_manifest_or_lockfile(path: Path) -> bool:
    low = path.name.lower()
    if low in LOCKFILE_EXACT_NAMES:
        return True
    if low.startswith(("requirements", "constraints")) and low.endswith(".txt"):
        return True
    return False


def _extract_osv_vulns(stdout_text: str) -> list[dict[str, str]]:
    idx = stdout_text.find("{")
    if idx == -1:
        return []
    try:
        payload = json.loads(stdout_text[idx:])
    except json.JSONDecodeError:
        return []
    found: list[dict[str, str]] = []
    for res in payload.get("results", []):
        for pkg_entry in res.get("packages", []):
            pkg = pkg_entry.get("package", {})
            name = str(pkg.get("name", ""))
            ver = str(pkg.get("version", ""))
            for vuln in pkg_entry.get("vulnerabilities", []):
                vid = str(vuln.get("id", ""))
                if vid:
                    found.append({"package": name, "version": ver, "id": vid})
    found.sort(key=lambda x: (x["package"], x["version"], x["id"]))
    return found


def verify_lockfile_or_manifest(
    target_path: Path,
    *,
    policy: str = "strict_worktree",  # "strict_worktree" | "normalize_then_scan"
    run_osv: bool = True,
    no_resolve: bool = True,
) -> dict[str, Any]:
    """Audit a single lockfile/manifest or a repository root for BOM corruption & OSV CVEs."""
    t0 = time.perf_counter()
    scratch = _new_scratch_dir("manifest")
    try:
        if target_path.is_dir():
            bom_files: list[str] = []
            parse_errors: list[str] = []
            cves_exposed_after_normalization: list[dict[str, str]] = []

            for idx, fp in enumerate(sorted(target_path.rglob("*"))):
                if not fp.is_file() or ".git" in fp.parts or not is_manifest_or_lockfile(fp):
                    continue
                norm_p, enc = normalize_utf8_bom_to_scratch(fp, scratch / f"f_{idx}")
                rel = fp.relative_to(target_path).as_posix()
                if not enc["valid_utf8"] or norm_p is None:
                    parse_errors.append(f"{rel}:{enc['anomaly']}")
                    continue
                if enc["utf8_bom"]:
                    bom_files.append(rel)

                norm_text = norm_p.read_text(encoding="utf-8")
                if fp.suffix.lower() == ".toml":
                    try:
                        tomllib.loads(norm_text)
                    except Exception as exc:
                        parse_errors.append(f"{rel}:toml_error:{exc}")
                elif fp.suffix.lower() == ".json":
                    try:
                        json.loads(norm_text)
                    except Exception as exc:
                        parse_errors.append(f"{rel}:json_error:{exc}")

                if run_osv and fp.name.lower() in {"requirements.txt", "package-lock.json", "cargo.lock", "poetry.lock", "pnpm-lock.yaml"}:
                    cmd = [str(OSV_BIN), "scan", "source", "-L", str(norm_p), "--format", "json"]
                    if no_resolve:
                        cmd.append("--no-resolve")
                    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
                    cves_exposed_after_normalization.extend(_extract_osv_vulns(proc.stdout))

            rc = 0
            if parse_errors or (policy == "strict_worktree" and bom_files):
                rc = 2
            elif cves_exposed_after_normalization:
                rc = 1

            return {
                "returncode": rc,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "bom_files": bom_files,
                "parse_errors": parse_errors,
                "cves_detected": cves_exposed_after_normalization,
            }

        # Single manifest / lockfile evaluation
        norm_p, enc = normalize_utf8_bom_to_scratch(target_path, scratch / "single")
        if not enc["valid_utf8"] or norm_p is None:
            return {
                "returncode": 2,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "bom_detected": False,
                "anomaly": enc["anomaly"],
                "cves_detected": [],
            }

        norm_text = norm_p.read_text(encoding="utf-8")
        if target_path.suffix.lower() == ".toml":
            try:
                tomllib.loads(norm_text)
            except Exception as exc:
                return {
                    "returncode": 2,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "bom_detected": enc["utf8_bom"],
                    "anomaly": f"toml_decode_error:{exc}",
                    "cves_detected": [],
                }
        elif target_path.suffix.lower() == ".json":
            try:
                json.loads(norm_text)
            except Exception as exc:
                return {
                    "returncode": 2,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "bom_detected": enc["utf8_bom"],
                    "anomaly": f"json_decode_error:{exc}",
                    "cves_detected": [],
                }

        cves: list[dict[str, str]] = []
        osv_rc = 0
        if run_osv:
            cmd = [str(OSV_BIN), "scan", "source", "-L", str(norm_p), "--format", "json"]
            if no_resolve:
                cmd.append("--no-resolve")
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
            osv_rc = proc.returncode
            cves = _extract_osv_vulns(proc.stdout) if osv_rc in (0, 1) else []

        if policy == "strict_worktree" and enc["utf8_bom"]:
            rc = 2
        elif osv_rc not in (0, 1):
            rc = osv_rc  # Fail closed (e.g., 127 on unsupported raw PEP 621 pyproject.toml)
        elif cves or osv_rc == 1:
            rc = 1
        else:
            rc = 0

        return {
            "returncode": rc,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "bom_detected": enc["utf8_bom"],
            "bom_normalized_before_osv": enc["utf8_bom"],
            "osv_returncode": osv_rc,
            "cves_detected": cves,
        }
    finally:
        rmtree_ntfs_safe(scratch)


def verify_differential_osv_guard(
    base_lockfile: Path,
    pr_lockfile: Path,
    *,
    policy: str = "strict_worktree",
    no_resolve: bool = True,
) -> dict[str, Any]:
    """Compare base vs PR lockfiles after controlled BOM inspection/normalization."""
    t0 = time.perf_counter()
    base_res = verify_lockfile_or_manifest(base_lockfile, policy=policy, run_osv=True, no_resolve=no_resolve)
    pr_res = verify_lockfile_or_manifest(pr_lockfile, policy=policy, run_osv=True, no_resolve=no_resolve)

    if policy == "strict_worktree" and (base_res.get("bom_detected") or pr_res.get("bom_detected")):
        return {
            "returncode": 2,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "reason": "utf8_bom_rejected_in_strict_mode",
            "new_vulns": [],
        }

    for side_label, res in (("base", base_res), ("pr", pr_res)):
        if res.get("anomaly"):
            return {
                "returncode": 2,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "reason": f"{side_label}_{res['anomaly']}",
                "new_vulns": [],
            }
        osv_rc = int(res.get("osv_returncode", 0))
        if osv_rc not in (0, 1):
            return {
                "returncode": osv_rc,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "reason": f"{side_label}_osv_fail_closed_{osv_rc}",
                "new_vulns": [],
            }

    b_set = {(v["package"], v["version"], v["id"]) for v in base_res.get("cves_detected", [])}
    p_set = {(v["package"], v["version"], v["id"]) for v in pr_res.get("cves_detected", [])}
    introduced = sorted(p_set - b_set)
    return {
        "returncode": 1 if introduced else 0,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "bom_normalized": bool(base_res.get("bom_detected") or pr_res.get("bom_detected")),
        "new_vulns": [{"package": pkg, "version": ver, "id": vid} for pkg, ver, vid in introduced],
    }


# ============================================================================
# 2. OpenAPI 3.0 & 3.1 Contract Guard (oasdiff v1.41.0 + Flattened AST Guard)
# ============================================================================


def _flatten_openapi_to_dict(norm_spec: Path, oasdiff_bin: Path) -> tuple[dict[str, Any] | None, str]:
    proc = subprocess.run(
        [str(oasdiff_bin), "flatten", str(norm_spec), "-f", "json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return None, proc.stderr.strip() or proc.stdout.strip()
    try:
        parsed = json.loads(proc.stdout)
        if isinstance(parsed, dict):
            return parsed, ""
    except json.JSONDecodeError as exc:
        return None, f"flatten_json_error:{exc}"
    return None, "flatten_non_object"


def _resolve_local_ref(
    obj: Any,
    root_doc: dict[str, Any],
    _depth: int = 0,
) -> Any:
    """Resolve local JSON Pointer `$ref` (`#/components/...`) with cycle protection."""
    if _depth > 16 or not isinstance(obj, dict):
        return obj
    ref = obj.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return obj
    cur: Any = root_doc
    for part in ref[2:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return obj
    return _resolve_local_ref(cur, root_doc, _depth + 1)


def _load_openapi_doc_for_structural_audit(
    norm_spec: Path,
    oasdiff_bin: Path,
) -> tuple[dict[str, Any] | None, str]:
    """Load normalized OpenAPI spec as dict; fast-path pure JSON without `allOf`, else `oasdiff flatten`."""
    if norm_spec.suffix.lower() == ".json":
        try:
            raw_text = norm_spec.read_text(encoding="utf-8")
            if '"allOf"' not in raw_text:
                parsed = json.loads(raw_text)
                if isinstance(parsed, dict):
                    return parsed, ""
        except Exception:
            pass
    return _flatten_openapi_to_dict(norm_spec, oasdiff_bin)


def _audit_2xx_response_schemas(
    base_schema: Any,
    rev_schema: Any,
    base_doc: dict[str, Any],
    rev_doc: dict[str, Any],
    schema_path: str,
    issues: list[dict[str, Any]],
    _depth: int = 0,
) -> None:
    if _depth > 16:
        return
    base_schema = _resolve_local_ref(base_schema, base_doc)
    rev_schema = _resolve_local_ref(rev_schema, rev_doc)
    if not isinstance(base_schema, dict) or not isinstance(rev_schema, dict):
        return

    # 1. Response enum narrowing or unbounded removal (breaks typed SDK client enums)
    if "enum" in base_schema and isinstance(base_schema["enum"], list):
        if "enum" not in rev_schema or not isinstance(rev_schema["enum"], list):
            issues.append({"id": "response-2xx-enum-removed", "path": schema_path})
        else:
            b_vals = {json.dumps(v, sort_keys=True) for v in base_schema["enum"]}
            r_vals = {json.dumps(v, sort_keys=True) for v in rev_schema["enum"]}
            dropped = sorted(b_vals - r_vals)
            if dropped:
                issues.append(
                    {
                        "id": "response-2xx-enum-value-removed",
                        "path": schema_path,
                        "dropped_values": dropped,
                    }
                )

    # 2. Response required property dropped or demoted to optional
    b_req = set(base_schema.get("required", []) if isinstance(base_schema.get("required"), list) else [])
    r_req = set(rev_schema.get("required", []) if isinstance(rev_schema.get("required"), list) else [])
    dropped_req = sorted(b_req - r_req)
    if dropped_req:
        issues.append(
            {
                "id": "response-2xx-required-property-dropped",
                "path": schema_path,
                "dropped_required": dropped_req,
            }
        )

    # 3. Recurse into common object properties and array items
    b_props = base_schema.get("properties")
    r_props = rev_schema.get("properties")
    if isinstance(b_props, dict) and isinstance(r_props, dict):
        for prop_name, b_sub in b_props.items():
            if prop_name in r_props:
                _audit_2xx_response_schemas(
                    b_sub,
                    r_props[prop_name],
                    base_doc,
                    rev_doc,
                    f"{schema_path}.properties.{prop_name}",
                    issues,
                    _depth + 1,
                )

    if isinstance(base_schema.get("items"), dict) and isinstance(rev_schema.get("items"), dict):
        _audit_2xx_response_schemas(
            base_schema["items"],
            rev_schema["items"],
            base_doc,
            rev_doc,
            f"{schema_path}.items",
            issues,
            _depth + 1,
        )


def _has_sunset_marker(op_obj: dict[str, Any], path_item: dict[str, Any]) -> bool:
    if op_obj.get("x-sunset") or path_item.get("x-sunset"):
        return True
    responses = op_obj.get("responses", {})
    if isinstance(responses, dict):
        for status_code, resp_obj in responses.items():
            if str(status_code).startswith("2") and isinstance(resp_obj, dict):
                headers = resp_obj.get("headers", {})
                if isinstance(headers, dict) and any(k.lower() == "sunset" for k in headers):
                    return True
    return False


def verify_openapi_contract_guard(
    base_spec: Path,
    revision_spec: Path,
    *,
    oasdiff_bin: Path = OASDIFF_BIN,
    allow_sunset_removal: bool = True,
) -> dict[str, Any]:
    """Verify OpenAPI 3.0 / 3.1 contract compatibility with controlled UTF-8 BOM normalization."""
    t0 = time.perf_counter()
    if not oasdiff_bin.is_file():
        return {
            "returncode": 2,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "issues": [{"id": "missing_oasdiff_binary"}],
        }

    scratch = _new_scratch_dir("oas")
    try:
        norm_base, enc_base = normalize_utf8_bom_to_scratch(base_spec, scratch / "base")
        norm_rev, enc_rev = normalize_utf8_bom_to_scratch(revision_spec, scratch / "rev")

        for side, enc in (("base", enc_base), ("revision", enc_rev)):
            if not enc["valid_utf8"]:
                return {
                    "returncode": 2,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "issues": [{"id": enc["anomaly"], "side": side}],
                    "bom_normalized": False,
                }

        assert norm_base is not None and norm_rev is not None

        cmd = [
            str(oasdiff_bin),
            "breaking",
            str(norm_base),
            str(norm_rev),
            "--allow-external-refs=false",
            "--fail-on",
            "ERR",
            "-f",
            "json",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)

        issues: list[dict[str, Any]] = []
        out_str = proc.stdout.strip()
        if out_str:
            try:
                parsed_issues = json.loads(out_str)
                if isinstance(parsed_issues, list):
                    issues.extend(parsed_issues)
            except json.JSONDecodeError:
                issues.append({"id": "unparsed_oasdiff_output", "text": out_str[:300]})

        # Fail-fast when `oasdiff breaking` already flagged breaking changes
        if proc.returncode != 0:
            return {
                "returncode": 1,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "oasdiff_returncode": proc.returncode,
                "bom_normalized": bool(enc_base["utf8_bom"] or enc_rev["utf8_bom"]),
                "issue_ids": [str(i.get("id", "unknown")) for i in issues],
                "issues": issues,
            }

        base_doc, b_err = _load_openapi_doc_for_structural_audit(norm_base, oasdiff_bin)
        rev_doc, r_err = _load_openapi_doc_for_structural_audit(norm_rev, oasdiff_bin)
        if base_doc is None or rev_doc is None:
            return {
                "returncode": 2,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "issues": issues + [{"id": "openapi_flatten_failed", "base_err": b_err, "rev_err": r_err}],
                "bom_normalized": bool(enc_base["utf8_bom"] or enc_rev["utf8_bom"]),
            }

        structural_issues: list[dict[str, Any]] = []

        # Guard S1: servers[].url mutation or deletion
        b_servers = [
            str(s.get("url", "")).strip()
            for s in (base_doc.get("servers") or [])
            if isinstance(s, dict) and s.get("url")
        ]
        r_servers = [
            str(s.get("url", "")).strip()
            for s in (rev_doc.get("servers") or [])
            if isinstance(s, dict) and s.get("url")
        ]
        if b_servers:
            if not r_servers or r_servers[0] != b_servers[0] or not set(b_servers).issubset(set(r_servers)):
                structural_issues.append(
                    {
                        "id": "server-url-or-port-changed",
                        "base_servers": b_servers,
                        "revision_servers": r_servers,
                    }
                )

        # Guard S2 & S3: endpoint removal without sunset & 2xx response schema narrowing
        b_paths = base_doc.get("paths") if isinstance(base_doc.get("paths"), dict) else {}
        r_paths = rev_doc.get("paths") if isinstance(rev_doc.get("paths"), dict) else {}

        for path_key, b_item in b_paths.items():
            if not isinstance(b_item, dict):
                continue
            r_item = r_paths.get(path_key) if isinstance(r_paths.get(path_key), dict) else None
            for method_lower, b_op in b_item.items():
                if method_lower.lower() not in HTTP_METHODS or not isinstance(b_op, dict):
                    continue
                r_op = r_item.get(method_lower) if (r_item is not None and isinstance(r_item.get(method_lower), dict)) else None
                if r_op is None:
                    is_dep = bool(b_op.get("deprecated") or b_item.get("deprecated"))
                    if not is_dep:
                        structural_issues.append({"id": "active-endpoint-removed", "path": path_key, "method": method_lower})
                    elif not (allow_sunset_removal and _has_sunset_marker(b_op, b_item)):
                        structural_issues.append(
                            {
                                "id": "deprecated-endpoint-removed-without-sunset",
                                "path": path_key,
                                "method": method_lower,
                            }
                        )
                    continue

                b_resps = b_op.get("responses") if isinstance(b_op.get("responses"), dict) else {}
                r_resps = r_op.get("responses") if isinstance(r_op.get("responses"), dict) else {}
                for status_code, b_resp_raw in b_resps.items():
                    if not str(status_code).startswith("2"):
                        continue
                    b_resp = _resolve_local_ref(b_resp_raw, base_doc)
                    if not isinstance(b_resp, dict):
                        continue
                    r_resp = _resolve_local_ref(r_resps.get(status_code), rev_doc)
                    if not isinstance(r_resp, dict):
                        structural_issues.append(
                            {"id": "response-2xx-status-removed", "path": path_key, "method": method_lower, "status": status_code}
                        )
                        continue
                    b_content = b_resp.get("content") if isinstance(b_resp.get("content"), dict) else {}
                    r_content = r_resp.get("content") if isinstance(r_resp.get("content"), dict) else {}
                    for media_type, b_media in b_content.items():
                        if not isinstance(b_media, dict):
                            continue
                        r_media = r_content.get(media_type)
                        if not isinstance(r_media, dict):
                            structural_issues.append(
                                {
                                    "id": "response-2xx-media-type-removed",
                                    "path": path_key,
                                    "method": method_lower,
                                    "media_type": media_type,
                                }
                            )
                            continue
                        _audit_2xx_response_schemas(
                            b_media.get("schema"),
                            r_media.get("schema"),
                            base_doc,
                            rev_doc,
                            f"{method_lower.upper()} {path_key} [{status_code}]",
                            structural_issues,
                        )

        all_issues = issues + structural_issues
        rc = 1 if (proc.returncode != 0 or bool(structural_issues)) else 0
        return {
            "returncode": rc,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "oasdiff_returncode": proc.returncode,
            "bom_normalized": bool(enc_base["utf8_bom"] or enc_rev["utf8_bom"]),
            "issue_ids": [str(i.get("id", "unknown")) for i in all_issues],
            "issues": all_issues,
        }
    finally:
        rmtree_ntfs_safe(scratch)


# ============================================================================
# 3. Semantic Cross-Language FFI Verifier (PyO3 + NAPI-RS + C-ABI)
# ============================================================================


def strip_comments_preserving_strings(src: str) -> str:
    """Strip // and /* */ comments in Rust or TypeScript without corrupting string literals."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch in {'"', "'"}:
            quote = ch
            # Distinguish Rust lifetime `'a` from char literal `'x'`
            if quote == "'" and (i + 2 >= n or src[i + 2] != "'") and (i + 1 < n and src[i + 1] != "\\"):
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
            while i < n:
                c2 = src[i]
                out.append(c2)
                if c2 == "\\" and i + 1 < n:
                    i += 1
                    out.append(src[i])
                elif c2 == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text by `sep` only at bracket/angle/paren/quote depth 0."""
    parts: list[str] = []
    buf: list[str] = []
    depth_paren = 0
    depth_angle = 0
    depth_brack = 0
    depth_brace = 0
    in_quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                buf.append(text[i])
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in {'"', "'"}:
            if ch == "'" and (i + 2 >= n or text[i + 2] != "'") and (i + 1 < n and text[i + 1] != "\\"):
                buf.append(ch)
                i += 1
                continue
            in_quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        elif ch == "<":
            depth_angle += 1
        elif ch == ">" and depth_angle > 0:
            depth_angle -= 1
        elif ch == "[":
            depth_brack += 1
        elif ch == "]" and depth_brack > 0:
            depth_brack -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}" and depth_brace > 0:
            depth_brace -= 1

        if (
            depth_paren == 0
            and depth_angle == 0
            and depth_brack == 0
            and depth_brace == 0
            and text.startswith(sep, i)
        ):
            parts.append("".join(buf).strip())
            buf = []
            i += len(sep)
            continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def rust_snake_to_napi_camel(ident: str) -> str:
    """Official NAPI-RS default identifier conversion (`snake_case -> camelCase`)."""
    stripped = ident.strip("_")
    if not stripped:
        return ident
    if "_" not in stripped:
        return stripped[0].lower() + stripped[1:]
    segments = [seg for seg in stripped.split("_") if seg]
    head = segments[0].lower()
    tail = "".join(seg[0].upper() + seg[1:].lower() if seg.isupper() else seg[0].upper() + seg[1:] for seg in segments[1:])
    return head + tail


@dataclass(frozen=True)
class RustParam:
    name: str
    rust_type: str


@dataclass(frozen=True)
class PyO3SigParam:
    name: str
    posonly: bool = False
    kwonly: bool = False
    has_default: bool = False
    is_vararg: bool = False
    is_kwarg: bool = False


@dataclass
class ExtractedRustItem:
    kind: str  # "fn" | "struct" | "enum" | "impl"
    name: str
    is_pub: bool
    is_async: bool
    is_unsafe: bool
    extern_abi: str | None
    attrs: list[str]
    params: list[RustParam] = field(default_factory=list)
    return_type: str = "()"
    fields: list[tuple[str, str, list[str], bool]] = field(default_factory=list)  # (name, type, attrs, is_pub)
    variants: list[tuple[str, list[str]]] = field(default_factory=list)
    methods: list["ExtractedRustItem"] = field(default_factory=list)
    has_self: bool = False


def _consume_balanced(src: str, start_idx: int, open_ch: str, close_ch: str) -> tuple[str, int]:
    """Return inner content between balanced `open_ch` and `close_ch` plus next index."""
    assert src[start_idx] == open_ch
    depth = 1
    i = start_idx + 1
    n = len(src)
    in_quote: str | None = None
    while i < n and depth > 0:
        ch = src[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in {'"', "'"}:
            if ch == "'" and (i + 2 >= n or src[i + 2] != "'") and (i + 1 < n and src[i + 1] != "\\"):
                i += 1
                continue
            in_quote = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return src[start_idx + 1 : i], i + 1
        i += 1
    return src[start_idx + 1 :], n


_ITEM_HEAD_RE = re.compile(
    r"""^\s*(?P<pub>pub(?:\([^)]*\))?\s+)?(?P<unsafe>unsafe\s+)?(?P<async>async\s+)?(?P<extern>extern\s+"[^"]+"\s+)?(?P<kw>fn|struct|enum|impl)\b""",
    re.DOTALL,
)


def _parse_rust_params(raw_params: str) -> tuple[bool, list[RustParam]]:
    has_self = False
    params: list[RustParam] = []
    for tok in split_top_level(raw_params, ","):
        p = tok.strip()
        if not p:
            continue
        if p in {"self", "&self", "&mut self", "mut self"} or re.match(r"^(?:mut\s+)?slf\s*:\s*(?:&)?Py(?:Ref|RefMut)\b", p):
            has_self = True
            continue
        if ":" not in p:
            continue
        pname, ptype = p.split(":", 1)
        pname_clean = re.sub(r"^mut\s+", "", pname.strip()).strip()
        ptype_clean = ptype.strip()
        # Filter PyO3 / NAPI injected runtime context tokens (`Python<'_>`, `Env`, `&Bound<'_, PyType>`)
        if re.match(r"^(?:&\s*)?Python(?:\s*<[^>]*>)?$", ptype_clean):
            continue
        if ptype_clean in {"Env", "napi::Env", "&Env"}:
            continue
        if re.match(r"^&?\s*Bound\s*<[^,>]+,\s*PyType\s*>$", ptype_clean) or ptype_clean == "&PyType":
            continue
        params.append(RustParam(name=pname_clean, rust_type=ptype_clean))
    return has_self, params


def _parse_struct_fields(body: str) -> list[tuple[str, str, list[str], bool]]:
    fields: list[tuple[str, str, list[str], bool]] = []
    i = 0
    n = len(body)
    pending_attrs: list[str] = []
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        if body.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(body, i + 1, "[", "]")
            pending_attrs.append(attr_inner.strip())
            i = next_i
            continue
        # Read until top-level comma
        start = i
        depth = 0
        while i < n:
            if body[i] in "<([":
                depth += 1
            elif body[i] in ">)]" and depth > 0:
                depth -= 1
            elif body[i] == "," and depth == 0:
                break
            i += 1
        chunk = body[start:i].strip()
        if ":" in chunk:
            fhead, ftype = chunk.split(":", 1)
            fhead_s = fhead.strip()
            is_pub = fhead_s.startswith("pub ") or fhead_s.startswith("pub(")
            fname = re.sub(r"^pub(?:\([^)]*\))?\s+", "", fhead_s).strip()
            fields.append((fname, ftype.strip(), list(pending_attrs), is_pub))
        pending_attrs.clear()
        i += 1
    return fields


def _parse_enum_variants(body: str) -> list[tuple[str, list[str]]]:
    variants: list[tuple[str, list[str]]] = []
    i = 0
    n = len(body)
    pending_attrs: list[str] = []
    while i < n:
        while i < n and body[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        if body.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(body, i + 1, "[", "]")
            pending_attrs.append(attr_inner.strip())
            i = next_i
            continue
        start = i
        depth = 0
        while i < n:
            if body[i] in "({[":
                depth += 1
            elif body[i] in ")}]" and depth > 0:
                depth -= 1
            elif body[i] == "," and depth == 0:
                break
            i += 1
        chunk = body[start:i].strip()
        if chunk:
            vname = chunk.split("=", 1)[0].split("(", 1)[0].split("{", 1)[0].strip()
            if vname:
                variants.append((vname, list(pending_attrs)))
        pending_attrs.clear()
        i += 1
    return variants


def extract_rust_items(rust_src: str) -> list[ExtractedRustItem]:
    """Parse top-level Rust structs, enums, impl blocks, and functions with stacked attributes."""
    cleaned = strip_comments_preserving_strings(rust_src)
    items: list[ExtractedRustItem] = []
    i = 0
    n = len(cleaned)
    pending_attrs: list[str] = []

    while i < n:
        while i < n and cleaned[i].isspace():
            i += 1
        if i >= n:
            break
        if cleaned.startswith("#![", i):
            _, i = _consume_balanced(cleaned, i + 2, "[", "]")
            continue
        if cleaned.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(cleaned, i + 1, "[", "]")
            pending_attrs.append(attr_inner.strip())
            i = next_i
            continue

        m = _ITEM_HEAD_RE.match(cleaned[i:])
        if not m:
            # Skip non-contract statement/use/type/mod line or block
            brace_pos = cleaned.find("{", i)
            semi_pos = cleaned.find(";", i)
            if semi_pos != -1 and (brace_pos == -1 or semi_pos < brace_pos):
                i = semi_pos + 1
            elif brace_pos != -1:
                _, i = _consume_balanced(cleaned, brace_pos, "{", "}")
            else:
                break
            pending_attrs.clear()
            continue

        kw = m.group("kw")
        is_pub = bool(m.group("pub"))
        is_unsafe = bool(m.group("unsafe"))
        is_async = bool(m.group("async"))
        extern_abi = m.group("extern").strip() if m.group("extern") else None
        cursor = i + m.end()

        if kw == "fn":
            nm_m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned[cursor:])
            if not nm_m:
                i = cursor + 1
                pending_attrs.clear()
                continue
            fn_name = nm_m.group(1)
            cursor += nm_m.end()
            # Optional generic `<...>` on fn
            while cursor < n and cleaned[cursor].isspace():
                cursor += 1
            if cursor < n and cleaned[cursor] == "<":
                _, cursor = _consume_balanced(cleaned, cursor, "<", ">")
            paren_idx = cleaned.find("(", cursor)
            if paren_idx == -1:
                break
            raw_params, cursor = _consume_balanced(cleaned, paren_idx, "(", ")")
            brace_idx = cleaned.find("{", cursor)
            if brace_idx == -1:
                break
            ret_segment = cleaned[cursor:brace_idx].strip()
            ret_type = "()"
            if ret_segment.startswith("->"):
                ret_type = ret_segment[2:].split("where", 1)[0].strip()
            _, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
            has_self, parsed_params = _parse_rust_params(raw_params)
            items.append(
                ExtractedRustItem(
                    kind="fn",
                    name=fn_name,
                    is_pub=is_pub,
                    is_async=is_async,
                    is_unsafe=is_unsafe,
                    extern_abi=extern_abi,
                    attrs=list(pending_attrs),
                    params=parsed_params,
                    return_type=ret_type,
                    has_self=has_self,
                )
            )
            pending_attrs.clear()
            i = next_i

        elif kw == "struct":
            nm_m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned[cursor:])
            if not nm_m:
                i = cursor + 1
                pending_attrs.clear()
                continue
            st_name = nm_m.group(1)
            cursor += nm_m.end()
            brace_idx = cleaned.find("{", cursor)
            semi_idx = cleaned.find(";", cursor)
            if semi_idx != -1 and (brace_idx == -1 or semi_idx < brace_idx):
                items.append(
                    ExtractedRustItem(
                        kind="struct",
                        name=st_name,
                        is_pub=is_pub,
                        is_async=False,
                        is_unsafe=False,
                        extern_abi=None,
                        attrs=list(pending_attrs),
                    )
                )
                pending_attrs.clear()
                i = semi_idx + 1
            elif brace_idx != -1:
                body, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
                items.append(
                    ExtractedRustItem(
                        kind="struct",
                        name=st_name,
                        is_pub=is_pub,
                        is_async=False,
                        is_unsafe=False,
                        extern_abi=None,
                        attrs=list(pending_attrs),
                        fields=_parse_struct_fields(body),
                    )
                )
                pending_attrs.clear()
                i = next_i
            else:
                break

        elif kw == "enum":
            nm_m = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned[cursor:])
            if not nm_m:
                i = cursor + 1
                pending_attrs.clear()
                continue
            en_name = nm_m.group(1)
            cursor += nm_m.end()
            brace_idx = cleaned.find("{", cursor)
            if brace_idx == -1:
                break
            body, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
            items.append(
                ExtractedRustItem(
                    kind="enum",
                    name=en_name,
                    is_pub=is_pub,
                    is_async=False,
                    is_unsafe=False,
                    extern_abi=None,
                    attrs=list(pending_attrs),
                    variants=_parse_enum_variants(body),
                )
            )
            pending_attrs.clear()
            i = next_i

        elif kw == "impl":
            brace_idx = cleaned.find("{", cursor)
            if brace_idx == -1:
                break
            impl_target_raw = cleaned[cursor:brace_idx].strip()
            # Handle `impl Foo` or `impl Trait for Foo`
            if " for " in impl_target_raw:
                impl_target = impl_target_raw.split(" for ", 1)[1].strip()
            else:
                impl_target = impl_target_raw
            impl_target = impl_target.split("<", 1)[0].strip()
            body, next_i = _consume_balanced(cleaned, brace_idx, "{", "}")
            sub_methods = [sub for sub in extract_rust_items(body) if sub.kind == "fn"]
            items.append(
                ExtractedRustItem(
                    kind="impl",
                    name=impl_target,
                    is_pub=is_pub,
                    is_async=False,
                    is_unsafe=False,
                    extern_abi=None,
                    attrs=list(pending_attrs),
                    methods=sub_methods,
                )
            )
            pending_attrs.clear()
            i = next_i

    return items


# --- Attribute helpers for PyO3 and NAPI-RS ---


def _has_attr_prefix(attrs: list[str], prefixes: tuple[str, ...]) -> bool:
    for a in attrs:
        s = a.strip()
        for pref in prefixes:
            if s == pref or s.startswith(f"{pref}(") or s.startswith(f"{pref} "):
                return True
    return False


def _extract_attr_string_kv(attrs: list[str], target_macros: tuple[str, ...], key: str) -> str | None:
    pat = re.compile(rf'\b{re.escape(key)}\s*=\s*"([^"]+)"')
    for a in attrs:
        s = a.strip()
        if any(s == m or s.startswith(f"{m}(") for m in target_macros):
            mm = pat.search(s)
            if mm:
                return mm.group(1)
    return None


def _has_attr_flag(attrs: list[str], target_macros: tuple[str, ...], flag: str) -> bool:
    pat = re.compile(rf"\b{re.escape(flag)}\b")
    for a in attrs:
        s = a.strip()
        if any(s == m or s.startswith(f"{m}(") for m in target_macros):
            idx = s.find("(")
            if idx != -1 and pat.search(s[idx:]):
                return True
    return False


def _extract_pyo3_signature(attrs: list[str]) -> list[PyO3SigParam] | None:
    for a in attrs:
        s = a.strip()
        if not (s.startswith("pyo3(") or s.startswith("pyfunction(") or s.startswith("new(")):
            continue
        m = re.search(r"\bsignature\s*=\s*\(", s)
        if not m:
            continue
        open_idx = m.end() - 1
        sig_inner, _ = _consume_balanced(s, open_idx, "(", ")")
        tokens = split_top_level(sig_inner, ",")
        raw_entries: list[PyO3SigParam] = []
        kwonly_mode = False
        slash_index: int | None = None

        for tok in tokens:
            t = tok.strip()
            if not t:
                continue
            if t == "/":
                slash_index = len(raw_entries)
                continue
            if t == "*":
                kwonly_mode = True
                continue
            if t.startswith("**"):
                raw_entries.append(PyO3SigParam(name=t[2:].strip(), is_kwarg=True))
                continue
            if t.startswith("*"):
                raw_entries.append(PyO3SigParam(name=t[1:].strip(), is_vararg=True))
                kwonly_mode = True
                continue
            if "=" in t:
                pname = t.split("=", 1)[0].strip()
                raw_entries.append(PyO3SigParam(name=pname, kwonly=kwonly_mode, has_default=True))
            else:
                raw_entries.append(PyO3SigParam(name=t, kwonly=kwonly_mode, has_default=False))

        if slash_index is not None:
            raw_entries = [
                PyO3SigParam(
                    name=e.name,
                    posonly=(idx < slash_index),
                    kwonly=e.kwonly,
                    has_default=e.has_default,
                    is_vararg=e.is_vararg,
                    is_kwarg=e.is_kwarg,
                )
                for idx, e in enumerate(raw_entries)
            ]
        return raw_entries
    return None


def _unwrap_outer_generic(rust_type: str, prefixes: tuple[str, ...]) -> str | None:
    t = rust_type.strip()
    for pref in prefixes:
        if t.startswith(f"{pref}<") and t.endswith(">"):
            inner = t[len(pref) + 1 : -1].strip()
            parts = split_top_level(inner, ",")
            return parts[0].strip() if parts else inner
    return None


def rust_type_to_py_canonical(rust_type: str, class_rename_map: dict[str, str]) -> str:
    t = rust_type.strip()
    unwrapped_res = _unwrap_outer_generic(
        t, ("PyResult", "Result", "std::result::Result", "anyhow::Result")
    )
    if unwrapped_res is not None:
        return rust_type_to_py_canonical(unwrapped_res, class_rename_map)

    if t in RUST_INT_TYPES:
        return "int"
    if t in RUST_FLOAT_TYPES:
        return "float"
    if t == "bool":
        return "bool"
    if t in RUST_STR_TYPES:
        return "str"
    if t in {"&[u8]", "Bytes", "Vec<u8>"} and t == "&[u8]":
        return "bytes"
    if t == "()":
        return "None"

    opt_inner = _unwrap_outer_generic(t, ("Option", "std::option::Option"))
    if opt_inner is not None:
        return f"optional[{rust_type_to_py_canonical(opt_inner, class_rename_map)}]"

    vec_inner = _unwrap_outer_generic(t, ("Vec", "&"))
    if t.startswith("Vec<") and t.endswith(">") and vec_inner is not None:
        return f"list[{rust_type_to_py_canonical(vec_inner, class_rename_map)}]"
    if t.startswith("&[") and t.endswith("]"):
        return f"list[{rust_type_to_py_canonical(t[2:-1], class_rename_map)}]"

    for map_pref in ("HashMap<", "BTreeMap<", "std::collections::HashMap<"):
        if t.startswith(map_pref) and t.endswith(">"):
            kv = split_top_level(t[len(map_pref) : -1], ",")
            if len(kv) >= 2:
                k_c = rust_type_to_py_canonical(kv[0], class_rename_map)
                v_c = rust_type_to_py_canonical(kv[1], class_rename_map)
                return f"dict[{k_c},{v_c}]"

    if t.startswith("(") and t.endswith(")") and len(t) > 2:
        elems = split_top_level(t[1:-1], ",")
        return f"tuple[{','.join(rust_type_to_py_canonical(e, class_rename_map) for e in elems)}]"

    clean_ref = re.sub(r"^&\s*(?:mut\s+)?", "", t).strip()
    return class_rename_map.get(clean_ref, clean_ref)


def normalize_py_ast_type(node: ast.AST | None) -> str:
    if node is None:
        return "Any"
    if isinstance(node, ast.Constant):
        return "None" if node.value is None else str(node.value)
    if isinstance(node, ast.Name):
        if node.id in {"Sequence", "List"}:
            return "list"
        if node.id in {"Mapping", "Dict"}:
            return "dict"
        if node.id == "Tuple":
            return "tuple"
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left = normalize_py_ast_type(node.left)
        right = normalize_py_ast_type(node.right)
        members = [m for m in (left, right) if m != "None"]
        if len(members) == 1 and ("None" in (left, right)):
            return f"optional[{members[0]}]"
        return "|".join(sorted([left, right]))
    if isinstance(node, ast.Subscript):
        base = normalize_py_ast_type(node.value)
        sl = node.slice
        if base == "Optional":
            return f"optional[{normalize_py_ast_type(sl)}]"
        if base == "Union" and isinstance(sl, ast.Tuple):
            parts = [normalize_py_ast_type(e) for e in sl.elts]
            non_none = [p for p in parts if p != "None"]
            if len(non_none) == 1 and "None" in parts:
                return f"optional[{non_none[0]}]"
            return "|".join(sorted(parts))
        if base == "list":
            return f"list[{normalize_py_ast_type(sl)}]"
        if base == "dict" and isinstance(sl, ast.Tuple) and len(sl.elts) == 2:
            return f"dict[{normalize_py_ast_type(sl.elts[0])},{normalize_py_ast_type(sl.elts[1])}]"
        if base == "tuple" and isinstance(sl, ast.Tuple):
            return f"tuple[{','.join(normalize_py_ast_type(e) for e in sl.elts)}]"
    return ast.unparse(node)


@dataclass
class ExpectedPyCallable:
    py_name: str
    params: list[tuple[str, str, bool, bool, bool]]  # (name, canonical_type, posonly, kwonly, has_default)
    return_type: str
    has_vararg: bool = False
    has_kwarg: bool = False
    kind: str = "function"  # "function" | "method" | "staticmethod" | "classmethod" | "property" | "init"


def _build_expected_py_callable(
    item: ExtractedRustItem,
    class_rename_map: dict[str, str],
    *,
    kind: str = "function",
    override_name: str | None = None,
) -> tuple[ExpectedPyCallable | None, list[str]]:
    errs: list[str] = []
    py_name = (
        override_name
        or _extract_attr_string_kv(item.attrs, ("pyo3", "pyfunction"), "name")
        or item.name
    )
    ret_canon = "None" if kind == "init" else rust_type_to_py_canonical(item.return_type, class_rename_map)

    sig_spec = _extract_pyo3_signature(item.attrs)
    param_by_name = {p.name: p for p in item.params}

    if sig_spec is not None:
        sig_named = [s for s in sig_spec if not s.is_vararg and not s.is_kwarg]
        for s in sig_named:
            if s.name not in param_by_name:
                errs.append(f"pyo3_signature_unknown_param:{py_name}:{s.name}")
        has_vararg = any(s.is_vararg for s in sig_spec)
        has_kwarg = any(s.is_kwarg for s in sig_spec)
        expected_names = {s.name for s in sig_spec}
        for rp in item.params:
            if rp.name not in expected_names:
                errs.append(f"pyo3_signature_missing_rust_param:{py_name}:{rp.name}")
        if errs:
            return None, errs

        out_params: list[tuple[str, str, bool, bool, bool]] = []
        for s in sig_named:
            rp = param_by_name[s.name]
            p_type = rust_type_to_py_canonical(rp.rust_type, class_rename_map)
            out_params.append((s.name, p_type, s.posonly, s.kwonly, s.has_default))
        return (
            ExpectedPyCallable(
                py_name=py_name,
                params=out_params,
                return_type=ret_canon,
                has_vararg=has_vararg,
                has_kwarg=has_kwarg,
                kind=kind,
            ),
            [],
        )

    # Default PyO3 signature rule when `#[pyo3(signature = (...))]` is absent:
    # trailing `Option<T>` arguments default to `None`; non-Option after Option is invalid in PyO3.
    n_params = len(item.params)
    trailing_opt_from = n_params
    while trailing_opt_from > 0 and _unwrap_outer_generic(item.params[trailing_opt_from - 1].rust_type, ("Option", "std::option::Option")) is not None:
        trailing_opt_from -= 1
    for idx in range(trailing_opt_from):
        if _unwrap_outer_generic(item.params[idx].rust_type, ("Option", "std::option::Option")) is not None:
            errs.append(f"pyo3_non_trailing_option_requires_signature_attr:{py_name}:{item.params[idx].name}")

    out_params = []
    for idx, rp in enumerate(item.params):
        p_type = rust_type_to_py_canonical(rp.rust_type, class_rename_map)
        has_def = idx >= trailing_opt_from
        out_params.append((rp.name, p_type, False, False, has_def))

    return (
        ExpectedPyCallable(
            py_name=py_name,
            params=out_params,
            return_type=ret_canon,
            kind=kind,
        ),
        errs,
    )


def _extract_pyi_callable_from_ast(fn_node: ast.FunctionDef, *, is_method: bool = False) -> ExpectedPyCallable:
    decos = {
        (d.id if isinstance(d, ast.Name) else (d.attr if isinstance(d, ast.Attribute) else ""))
        for d in fn_node.decorator_list
    }
    if fn_node.name == "__init__" and is_method:
        kind = "init"
    elif "property" in decos:
        kind = "property"
    elif "staticmethod" in decos:
        kind = "staticmethod"
    elif "classmethod" in decos:
        kind = "classmethod"
    elif is_method:
        kind = "method"
    else:
        kind = "function"

    args_obj = fn_node.args
    posonly = list(args_obj.posonlyargs)
    reg_args = list(args_obj.args)

    # Drop receiver `self` or `cls`
    if kind in {"init", "method", "property", "classmethod"}:
        if posonly:
            posonly = posonly[1:]
        elif reg_args:
            reg_args = reg_args[1:]

    total_pos = posonly + reg_args
    num_pos_defaults = len(args_obj.defaults)
    default_start_idx = len(total_pos) - num_pos_defaults

    parsed_params: list[tuple[str, str, bool, bool, bool]] = []
    for idx, arg in enumerate(total_pos):
        is_po = idx < len(posonly)
        has_def = idx >= default_start_idx
        parsed_params.append((arg.arg, normalize_py_ast_type(arg.annotation), is_po, False, has_def))

    for kw_arg, kw_def in zip(args_obj.kwonlyargs, args_obj.kw_defaults):
        parsed_params.append((kw_arg.arg, normalize_py_ast_type(kw_arg.annotation), False, True, kw_def is not None))

    return ExpectedPyCallable(
        py_name=fn_node.name,
        params=parsed_params,
        return_type=normalize_py_ast_type(fn_node.returns),
        has_vararg=args_obj.vararg is not None,
        has_kwarg=args_obj.kwarg is not None,
        kind=kind,
    )


def _compare_py_callables(label: str, exp: ExpectedPyCallable, act: ExpectedPyCallable, drifts: list[str]) -> None:
    if exp.kind != act.kind:
        drifts.append(f"pyo3_callable_kind_mismatch:{label}:{exp.kind}!={act.kind}")
        return
    if exp.return_type != act.return_type:
        drifts.append(f"pyo3_return_type_mismatch:{label}:{exp.return_type}!={act.return_type}")
    if exp.has_vararg != act.has_vararg or exp.has_kwarg != act.has_kwarg:
        drifts.append(f"pyo3_variadic_mismatch:{label}")
    if len(exp.params) != len(act.params):
        drifts.append(f"pyo3_arity_mismatch:{label}:expected_{len(exp.params)}_got_{len(act.params)}")
        return
    for idx, (ep, ap) in enumerate(zip(exp.params, act.params)):
        e_name, e_type, e_po, e_kwo, e_def = ep
        a_name, a_type, a_po, a_kwo, a_def = ap
        if not e_po and e_name != a_name:
            drifts.append(f"pyo3_param_name_mismatch:{label}[{idx}]:{e_name}!={a_name}")
        if e_po != a_po or e_kwo != a_kwo:
            drifts.append(f"pyo3_param_kind_mismatch:{label}.{e_name}:posonly/kwonly")
        if e_def != a_def:
            drifts.append(f"pyo3_param_default_mismatch:{label}.{e_name}:rust_default={e_def}_pyi_default={a_def}")
        if e_type != a_type:
            drifts.append(f"pyo3_param_type_mismatch:{label}.{e_name}:{e_type}!={a_type}")


def _audit_python_consumer_calls_ast(
    py_file: Path,
    crate_name: str,
    functions_map: dict[str, ExpectedPyCallable],
    classes_map: dict[str, dict[str, ExpectedPyCallable]],
    drifts: list[str],
) -> None:
    src = py_file.read_text(encoding="utf-8-sig")
    try:
        tree = ast.parse(src, filename=py_file.name)
    except SyntaxError as exc:
        drifts.append(f"python_consumer_syntax_error:{py_file.name}:{exc.lineno}")
        return

    imported_callables: dict[str, ExpectedPyCallable] = {}
    module_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == crate_name:
            for alias in node.names:
                local_nm = alias.asname or alias.name
                if alias.name in functions_map:
                    imported_callables[local_nm] = functions_map[alias.name]
                elif alias.name in classes_map:
                    if "__init__" in classes_map[alias.name]:
                        imported_callables[local_nm] = classes_map[alias.name]["__init__"]
                else:
                    drifts.append(f"python_consumer_imports_missing_symbol:{alias.name}")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == crate_name:
                    module_aliases.add(alias.asname or alias.name)

    def _validate_call(call_node: ast.Call, spec: ExpectedPyCallable, call_name: str) -> None:
        if any(isinstance(a, ast.Starred) for a in call_node.args) or any(k.arg is None for k in call_node.keywords):
            return
        pos_specs = [p for p in spec.params if not p[3]]  # not kwonly
        max_pos = len(pos_specs)
        if not spec.has_vararg and len(call_node.args) > max_pos:
            drifts.append(f"python_call_too_many_positional_args:{call_name}")
            return

        provided_names: set[str] = set()
        for idx in range(min(len(call_node.args), max_pos)):
            provided_names.add(pos_specs[idx][0])

        kw_allowed = {p[0]: p for p in spec.params if not p[2]}  # not posonly
        for kw in call_node.keywords:
            assert kw.arg is not None
            if kw.arg not in kw_allowed:
                if not spec.has_kwarg:
                    drifts.append(f"python_call_unknown_or_posonly_kwarg:{call_name}:{kw.arg}")
                continue
            if kw.arg in provided_names:
                drifts.append(f"python_call_duplicate_arg:{call_name}:{kw.arg}")
            provided_names.add(kw.arg)

        for p_name, _p_type, _po, _kwo, has_def in spec.params:
            if not has_def and p_name not in provided_names:
                drifts.append(f"python_call_missing_required_arg:{call_name}:{p_name}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in imported_callables:
                _validate_call(node, imported_callables[node.func.id], node.func.id)
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in module_aliases
            ):
                attr = node.func.attr
                if attr in functions_map:
                    _validate_call(node, functions_map[attr], attr)
                elif attr in classes_map and "__init__" in classes_map[attr]:
                    _validate_call(node, classes_map[attr]["__init__"], attr)
                else:
                    drifts.append(f"python_call_missing_module_attr:{attr}")


def verify_pyo3_surface(
    items: list[ExtractedRustItem],
    pyi_path: Path,
    project_root: Path,
    crate_name: str,
    *,
    strict_stub_hygiene: bool = True,
) -> list[str]:
    """Verify Rust PyO3 contract against `.pyi` stub AST and Python consumers."""
    drifts: list[str] = []
    if not pyi_path.is_file():
        return ["missing_pyi_stub"]

    raw_pyi = pyi_path.read_bytes()
    enc = inspect_raw_encoding(raw_pyi)
    if not enc["valid_utf8"]:
        return [f"pyi_encoding_error:{enc['anomaly']}"]
    if strict_stub_hygiene:
        if enc["utf8_bom"]:
            drifts.append("utf8_bom_in_pyi_stub")
        if enc["crlf"]:
            drifts.append("crlf_in_pyi_stub")

    try:
        pyi_tree = ast.parse(raw_pyi.decode("utf-8-sig"), filename=pyi_path.name)
    except SyntaxError as exc:
        return [f"pyi_syntax_error:{exc.lineno}"]

    # Map Rust struct names to Python `#[pyclass(name = "...")]` names
    class_rename_map: dict[str, str] = {}
    pyclass_structs: dict[str, ExtractedRustItem] = {}
    for it in items:
        if it.kind in {"struct", "enum"} and _has_attr_prefix(it.attrs, ("pyclass",)):
            py_cls_name = _extract_attr_string_kv(it.attrs, ("pyclass", "pyo3"), "name") or it.name
            class_rename_map[it.name] = py_cls_name
            pyclass_structs[py_cls_name] = it

    expected_fns: dict[str, ExpectedPyCallable] = {}
    for it in items:
        if it.kind == "fn" and _has_attr_prefix(it.attrs, ("pyfunction",)):
            spec, errs = _build_expected_py_callable(it, class_rename_map, kind="function")
            drifts.extend(errs)
            if spec is not None:
                expected_fns[spec.py_name] = spec

    expected_classes_methods: dict[str, dict[str, ExpectedPyCallable]] = {c: {} for c in pyclass_structs}
    expected_classes_attrs: dict[str, dict[str, str]] = {c: {} for c in pyclass_structs}

    for py_cls_name, st_item in pyclass_structs.items():
        get_all = _has_attr_flag(st_item.attrs, ("pyclass",), "get_all")
        for fname, ftype, fattrs, _fpub in st_item.fields:
            if get_all or _has_attr_flag(fattrs, ("pyo3",), "get"):
                f_py_name = _extract_attr_string_kv(fattrs, ("pyo3",), "name") or fname
                expected_classes_attrs[py_cls_name][f_py_name] = rust_type_to_py_canonical(ftype, class_rename_map)

    for it in items:
        if it.kind == "impl" and _has_attr_prefix(it.attrs, ("pymethods",)):
            py_cls_name = class_rename_map.get(it.name, it.name)
            expected_classes_methods.setdefault(py_cls_name, {})
            expected_classes_attrs.setdefault(py_cls_name, {})
            for m in it.methods:
                if _has_attr_prefix(m.attrs, ("new",)):
                    spec, errs = _build_expected_py_callable(m, class_rename_map, kind="init", override_name="__init__")
                elif _has_attr_prefix(m.attrs, ("getter",)):
                    g_override = _extract_attr_string_kv(m.attrs, ("pyo3",), "name")
                    if g_override is None:
                        for ga in m.attrs:
                            gm = re.match(r"getter\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", ga.strip())
                            if gm:
                                g_override = gm.group(1)
                    prop_name = g_override or (m.name[4:] if m.name.startswith("get_") and len(m.name) > 4 else m.name)
                    spec, errs = _build_expected_py_callable(m, class_rename_map, kind="property", override_name=prop_name)
                elif _has_attr_prefix(m.attrs, ("staticmethod",)):
                    spec, errs = _build_expected_py_callable(m, class_rename_map, kind="staticmethod")
                elif _has_attr_prefix(m.attrs, ("classmethod",)):
                    spec, errs = _build_expected_py_callable(m, class_rename_map, kind="classmethod")
                else:
                    spec, errs = _build_expected_py_callable(m, class_rename_map, kind="method")
                drifts.extend(errs)
                if spec is not None:
                    expected_classes_methods[py_cls_name][spec.py_name] = spec

    # Parse actual `.pyi` AST
    actual_fns: dict[str, ExpectedPyCallable] = {}
    actual_classes_methods: dict[str, dict[str, ExpectedPyCallable]] = {}
    actual_classes_attrs: dict[str, dict[str, str]] = {}

    for stmt in pyi_tree.body:
        if isinstance(stmt, ast.FunctionDef):
            c = _extract_pyi_callable_from_ast(stmt, is_method=False)
            actual_fns[c.py_name] = c
        elif isinstance(stmt, ast.ClassDef):
            cls_methods: dict[str, ExpectedPyCallable] = {}
            cls_attrs: dict[str, str] = {}
            for c_stmt in stmt.body:
                if isinstance(c_stmt, ast.FunctionDef):
                    mc = _extract_pyi_callable_from_ast(c_stmt, is_method=True)
                    if mc.kind == "property":
                        cls_attrs[mc.py_name] = mc.return_type
                    cls_methods[mc.py_name] = mc
                elif isinstance(c_stmt, ast.AnnAssign) and isinstance(c_stmt.target, ast.Name):
                    cls_attrs[c_stmt.target.id] = normalize_py_ast_type(c_stmt.annotation)
            actual_classes_methods[stmt.name] = cls_methods
            actual_classes_attrs[stmt.name] = cls_attrs

    for missing_fn in sorted(set(expected_fns) - set(actual_fns)):
        drifts.append(f"pyo3_missing_function_in_pyi:{missing_fn}")
    for extra_fn in sorted(set(actual_fns) - set(expected_fns)):
        drifts.append(f"pyo3_stale_extra_function_in_pyi:{extra_fn}")
    for common_fn in sorted(set(expected_fns) & set(actual_fns)):
        _compare_py_callables(common_fn, expected_fns[common_fn], actual_fns[common_fn], drifts)

    for missing_cls in sorted(set(expected_classes_methods) - set(actual_classes_methods)):
        drifts.append(f"pyo3_missing_class_in_pyi:{missing_cls}")
    for extra_cls in sorted(set(actual_classes_methods) - set(expected_classes_methods)):
        drifts.append(f"pyo3_stale_extra_class_in_pyi:{extra_cls}")

    for cls_name in sorted(set(expected_classes_methods) & set(actual_classes_methods)):
        e_meths = expected_classes_methods[cls_name]
        a_meths = actual_classes_methods[cls_name]
        e_attrs = expected_classes_attrs.get(cls_name, {})
        a_attrs = actual_classes_attrs.get(cls_name, {})

        # Properties declared via #[getter] can be satisfied in .pyi either by @property def or field annotation
        for prop_k, prop_t in e_attrs.items():
            if prop_k not in a_attrs:
                drifts.append(f"pyo3_missing_class_attr_in_pyi:{cls_name}.{prop_k}")
            elif a_attrs[prop_k] != prop_t:
                drifts.append(f"pyo3_class_attr_type_mismatch:{cls_name}.{prop_k}:{prop_t}!={a_attrs[prop_k]}")

        non_prop_expected = {k: v for k, v in e_meths.items() if v.kind != "property"}
        non_prop_actual = {k: v for k, v in a_meths.items() if v.kind != "property"}

        for m_miss in sorted(set(non_prop_expected) - set(non_prop_actual)):
            drifts.append(f"pyo3_missing_method_in_pyi:{cls_name}.{m_miss}")
        for m_extra in sorted(set(non_prop_actual) - set(non_prop_expected)):
            drifts.append(f"pyo3_stale_extra_method_in_pyi:{cls_name}.{m_extra}")
        for m_common in sorted(set(non_prop_expected) & set(non_prop_actual)):
            _compare_py_callables(f"{cls_name}.{m_common}", non_prop_expected[m_common], non_prop_actual[m_common], drifts)

        # Also validate #[getter] methods if represented as @property or annotated attribute
        for m_k, m_spec in e_meths.items():
            if m_spec.kind == "property":
                if m_k in a_meths and a_meths[m_k].kind == "property":
                    _compare_py_callables(f"{cls_name}.{m_k}", m_spec, a_meths[m_k], drifts)
                elif m_k in a_attrs:
                    if a_attrs[m_k] != m_spec.return_type:
                        drifts.append(f"pyo3_getter_type_mismatch:{cls_name}.{m_k}:{m_spec.return_type}!={a_attrs[m_k]}")
                else:
                    drifts.append(f"pyo3_missing_getter_in_pyi:{cls_name}.{m_k}")

    # AST call-site check on Python consumers
    consumers_dir = project_root / "consumers"
    if consumers_dir.is_dir():
        for py_consumer in sorted(consumers_dir.glob("*.py")):
            _audit_python_consumer_calls_ast(
                py_consumer,
                crate_name,
                expected_fns,
                expected_classes_methods,
                drifts,
            )

    return drifts


# --- NAPI-RS Semantic Extraction & `.d.ts` Verification ---


@dataclass(frozen=True)
class TsTypeDecomposition:
    base_type: str
    has_null: bool
    has_undefined: bool


def normalize_ts_type_expr(raw_ts: str) -> TsTypeDecomposition:
    s = raw_ts.strip().rstrip(";").strip()
    while s.startswith("(") and s.endswith(")"):
        inner, end_i = _consume_balanced(s, 0, "(", ")")
        if end_i == len(s):
            s = inner.strip()
        else:
            break

    union_parts = [p.strip() for p in split_top_level(s, "|") if p.strip()]
    has_null = "null" in union_parts
    has_undef = "undefined" in union_parts
    core_parts = [p for p in union_parts if p not in {"null", "undefined"}]

    if not core_parts:
        return TsTypeDecomposition(base_type="void", has_null=has_null, has_undefined=has_undef)

    if len(core_parts) == 1:
        c = core_parts[0]
        if c.endswith("[]"):
            elem = normalize_ts_type_expr(c[:-2])
            return TsTypeDecomposition(base_type=f"array[{elem.base_type}]", has_null=has_null, has_undefined=has_undef)
        for arr_pref in ("Array<", "ReadonlyArray<"):
            if c.startswith(arr_pref) and c.endswith(">"):
                elem = normalize_ts_type_expr(c[len(arr_pref) : -1])
                return TsTypeDecomposition(base_type=f"array[{elem.base_type}]", has_null=has_null, has_undefined=has_undef)
        if c.startswith("Promise<") and c.endswith(">"):
            inner_str = c[len("Promise<") : -1].strip()
            return TsTypeDecomposition(base_type=f"Promise<{inner_str}>", has_null=has_null, has_undefined=has_undef)
        if c.startswith("Record<") and c.endswith(">"):
            kv = split_top_level(c[len("Record<") : -1], ",")
            if len(kv) == 2:
                k_d = normalize_ts_type_expr(kv[0])
                v_d = normalize_ts_type_expr(kv[1])
                return TsTypeDecomposition(
                    base_type=f"record[{k_d.base_type},{v_d.base_type}]",
                    has_null=has_null,
                    has_undefined=has_undef,
                )
        if c == "Uint8Array":
            c = "Buffer"
        return TsTypeDecomposition(base_type=c, has_null=has_null, has_undefined=has_undef)

    return TsTypeDecomposition(base_type="|".join(sorted(core_parts)), has_null=has_null, has_undefined=has_undef)


def rust_type_to_napi_spec(rust_type: str, type_rename_map: dict[str, str]) -> tuple[bool, str]:
    """Return `(is_option, canonical_base_ts_type)` for a Rust NAPI-RS type."""
    t = rust_type.strip()
    unwrapped_res = _unwrap_outer_generic(t, ("napi::Result", "Result", "std::result::Result"))
    if unwrapped_res is not None:
        return rust_type_to_napi_spec(unwrapped_res, type_rename_map)

    opt_inner = _unwrap_outer_generic(t, ("Option", "std::option::Option"))
    if opt_inner is not None:
        _, inner_base = rust_type_to_napi_spec(opt_inner, type_rename_map)
        return True, inner_base

    if t in RUST_NAPI_NUMBER_TYPES:
        return False, "number"
    if t in RUST_NAPI_BIGINT_TYPES:
        return False, "bigint"
    if t == "bool":
        return False, "boolean"
    if t in RUST_STR_TYPES:
        return False, "string"
    if t in {"Buffer", "napi::bindgen_prelude::Buffer", "&[u8]", "Uint8Array"}:
        return False, "Buffer"
    if t == "()":
        return False, "void"

    if t.startswith("Vec<") and t.endswith(">"):
        _, elem_base = rust_type_to_napi_spec(t[4:-1], type_rename_map)
        return False, f"array[{elem_base}]"
    if t.startswith("&[") and t.endswith("]"):
        _, elem_base = rust_type_to_napi_spec(t[2:-1], type_rename_map)
        return False, f"array[{elem_base}]"

    for map_pref in ("HashMap<", "BTreeMap<", "std::collections::HashMap<"):
        if t.startswith(map_pref) and t.endswith(">"):
            kv = split_top_level(t[len(map_pref) : -1], ",")
            if len(kv) == 2:
                _, k_b = rust_type_to_napi_spec(kv[0], type_rename_map)
                _, v_b = rust_type_to_napi_spec(kv[1], type_rename_map)
                return False, f"record[{k_b},{v_b}]"

    clean_ref = re.sub(r"^&\s*(?:mut\s+)?", "", t).strip()
    return False, type_rename_map.get(clean_ref, clean_ref)


def _parse_dts_params(raw_params: str) -> list[tuple[str, bool, TsTypeDecomposition]]:
    out: list[tuple[str, bool, TsTypeDecomposition]] = []
    for tok in split_top_level(raw_params, ","):
        p = tok.strip()
        if not p or ":" not in p:
            continue
        pname, ptype = p.split(":", 1)
        pname_s = pname.strip()
        has_q = pname_s.endswith("?")
        if has_q:
            pname_s = pname_s[:-1].strip()
        out.append((pname_s, has_q, normalize_ts_type_expr(ptype)))
    return out


def _parse_dts_surface(dts_src: str) -> dict[str, Any]:
    cleaned = strip_comments_preserving_strings(dts_src)
    functions: dict[str, tuple[list[tuple[str, bool, TsTypeDecomposition]], str]] = {}
    interfaces: dict[str, list[tuple[str, bool, TsTypeDecomposition]]] = {}
    enums: dict[str, set[str]] = {}
    classes: dict[str, dict[str, Any]] = {}

    # 1. Functions
    fn_re = re.compile(
        r"export\s+(?:declare\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*:\s*([^;\n]+)\s*;?"
    )
    for m in fn_re.finditer(cleaned):
        functions[m.group(1)] = (_parse_dts_params(m.group(2)), m.group(3).strip())

    # 2. Interfaces / #[napi(object)]
    iface_re = re.compile(r"export\s+(?:declare\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{")
    for m in iface_re.finditer(cleaned):
        iname = m.group(1)
        body, _ = _consume_balanced(cleaned, m.end() - 1, "{", "}")
        fields: list[tuple[str, bool, TsTypeDecomposition]] = []
        for raw_ln in re.split(r"[;\n]", body):
            ln = raw_ln.strip()
            if not ln or ":" not in ln:
                continue
            ln = re.sub(r"^readonly\s+", "", ln).strip()
            fk, fv = ln.split(":", 1)
            fk_s = fk.strip()
            has_q = fk_s.endswith("?")
            if has_q:
                fk_s = fk_s[:-1].strip()
            fields.append((fk_s, has_q, normalize_ts_type_expr(fv)))
        interfaces[iname] = fields

    # 3. Enums & string union type aliases
    enum_re = re.compile(r"export\s+(?:declare\s+)?(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{")
    for m in enum_re.finditer(cleaned):
        ename = m.group(1)
        body, _ = _consume_balanced(cleaned, m.end() - 1, "{", "}")
        vals: set[str] = set()
        for entry in split_top_level(body, ","):
            e_s = entry.strip()
            if not e_s:
                continue
            if "=" in e_s:
                rhs = e_s.split("=", 1)[1].strip().strip("\"'")
                lhs = e_s.split("=", 1)[0].strip()
                vals.add(rhs or lhs)
            else:
                vals.add(e_s)
        enums[ename] = vals

    type_union_re = re.compile(r"export\s+type\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+);?")
    for m in type_union_re.finditer(cleaned):
        tname = m.group(1)
        rhs = m.group(2)
        parts = [p.strip().strip("\"'") for p in split_top_level(rhs, "|") if p.strip()]
        if parts:
            enums[tname] = set(parts)

    # 4. Classes
    cls_re = re.compile(r"export\s+(?:declare\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{")
    for m in cls_re.finditer(cleaned):
        cname = m.group(1)
        body, _ = _consume_balanced(cleaned, m.end() - 1, "{", "}")
        c_info: dict[str, Any] = {"ctor": None, "methods": {}, "getters": {}}
        for raw_ln in re.split(r"[;\n]", body):
            ln = raw_ln.strip()
            if not ln:
                continue
            cm = re.match(r"^constructor\s*\(([^)]*)\)", ln)
            if cm:
                c_info["ctor"] = _parse_dts_params(cm.group(1))
                continue
            gm = re.match(r"^(?:get\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*\)|readonly\s+([A-Za-z_$][A-Za-z0-9_$]*))\s*:\s*(.+)$", ln)
            if gm:
                gname = gm.group(1) or gm.group(2)
                c_info["getters"][gname] = gm.group(3).strip()
                continue
            mm = re.match(r"^(static\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*:\s*(.+)$", ln)
            if mm:
                is_static = bool(mm.group(1))
                mname = mm.group(2)
                c_info["methods"][mname] = (is_static, _parse_dts_params(mm.group(3)), mm.group(4).strip())
        classes[cname] = c_info

    return {"functions": functions, "interfaces": interfaces, "enums": enums, "classes": classes}


def _check_napi_param_or_field_type(
    ctx: str,
    rust_is_opt: bool,
    rust_base: str,
    ts_has_q: bool,
    ts_dec: TsTypeDecomposition,
    drifts: list[str],
) -> None:
    ts_optional_or_nullable = ts_has_q or ts_dec.has_null or ts_dec.has_undefined
    if rust_is_opt and not ts_optional_or_nullable:
        drifts.append(f"napi_option_missing_optional_or_null_in_dts:{ctx}")
    elif not rust_is_opt and ts_optional_or_nullable:
        drifts.append(f"napi_required_marked_optional_or_nullable_in_dts:{ctx}")
    if ts_dec.base_type != rust_base:
        drifts.append(f"napi_type_mismatch:{ctx}:{rust_base}!={ts_dec.base_type}")


def _check_napi_return_type(
    ctx: str,
    is_async: bool,
    rust_is_opt: bool,
    rust_base: str,
    raw_ts_ret: str,
    drifts: list[str],
) -> None:
    outer_dec = normalize_ts_type_expr(raw_ts_ret)
    if is_async:
        if not (outer_dec.base_type.startswith("Promise<") and outer_dec.base_type.endswith(">")):
            drifts.append(f"napi_async_missing_promise_return:{ctx}:{raw_ts_ret}")
            return
        if outer_dec.has_null or outer_dec.has_undefined:
            drifts.append(f"napi_async_promise_outer_nullable:{ctx}")
        inner_raw = outer_dec.base_type[len("Promise<") : -1]
        target_dec = normalize_ts_type_expr(inner_raw)
    else:
        target_dec = outer_dec

    if rust_is_opt:
        # NAPI-RS serializes Rust `Option::None` as JS `null` on return!
        if not target_dec.has_null:
            drifts.append(f"napi_option_return_missing_null:{ctx}:{raw_ts_ret}")
    else:
        if target_dec.has_null or target_dec.has_undefined:
            drifts.append(f"napi_non_option_return_marked_nullable:{ctx}:{raw_ts_ret}")

    if target_dec.base_type != rust_base:
        drifts.append(f"napi_return_type_mismatch:{ctx}:{rust_base}!={target_dec.base_type}")


def verify_napi_surface(
    items: list[ExtractedRustItem],
    dts_path: Path,
    *,
    strict_stub_hygiene: bool = True,
) -> list[str]:
    """Verify Rust NAPI-RS surface against TypeScript `.d.ts` declarations."""
    drifts: list[str] = []
    if not dts_path.is_file():
        return ["missing_dts_stub"]

    raw_dts = dts_path.read_bytes()
    enc = inspect_raw_encoding(raw_dts)
    if not enc["valid_utf8"]:
        return [f"dts_encoding_error:{enc['anomaly']}"]
    if strict_stub_hygiene:
        if enc["utf8_bom"]:
            drifts.append("utf8_bom_in_dts_stub")
        if enc["crlf"]:
            drifts.append("crlf_in_dts_stub")

    dts = _parse_dts_surface(raw_dts.decode("utf-8-sig"))

    type_rename_map: dict[str, str] = {}
    napi_objects: dict[str, ExtractedRustItem] = {}
    napi_classes: dict[str, ExtractedRustItem] = {}
    napi_enums: dict[str, ExtractedRustItem] = {}

    for it in items:
        if not _has_attr_prefix(it.attrs, ("napi",)):
            continue
        js_nm = _extract_attr_string_kv(it.attrs, ("napi",), "js_name") or it.name
        if it.kind == "struct":
            type_rename_map[it.name] = js_nm
            if _has_attr_flag(it.attrs, ("napi",), "object"):
                napi_objects[js_nm] = it
            else:
                napi_classes[js_nm] = it
        elif it.kind == "enum":
            type_rename_map[it.name] = js_nm
            napi_enums[js_nm] = it

    # 1. Functions
    expected_fns: dict[str, ExtractedRustItem] = {}
    for it in items:
        if it.kind == "fn" and _has_attr_prefix(it.attrs, ("napi",)):
            js_fn_name = _extract_attr_string_kv(it.attrs, ("napi",), "js_name") or rust_snake_to_napi_camel(it.name)
            expected_fns[js_fn_name] = it

    actual_fns = dts["functions"]
    for miss_fn in sorted(set(expected_fns) - set(actual_fns)):
        drifts.append(f"napi_missing_function_in_dts:{miss_fn}")
    for extra_fn in sorted(set(actual_fns) - set(expected_fns)):
        drifts.append(f"napi_stale_or_uncamelcased_function_in_dts:{extra_fn}")

    for fn_name in sorted(set(expected_fns) & set(actual_fns)):
        r_fn = expected_fns[fn_name]
        a_params, a_ret = actual_fns[fn_name]
        if len(r_fn.params) != len(a_params):
            drifts.append(f"napi_arity_mismatch:{fn_name}:expected_{len(r_fn.params)}_got_{len(a_params)}")
        else:
            for idx, (rp, ap) in enumerate(zip(r_fn.params, a_params)):
                r_opt, r_base = rust_type_to_napi_spec(rp.rust_type, type_rename_map)
                _ap_name, ap_q, ap_dec = ap
                _check_napi_param_or_field_type(f"{fn_name}[{idx}:{rp.name}]", r_opt, r_base, ap_q, ap_dec, drifts)

        ret_opt, ret_base = rust_type_to_napi_spec(r_fn.return_type, type_rename_map)
        _check_napi_return_type(fn_name, r_fn.is_async, ret_opt, ret_base, a_ret, drifts)

    # 2. #[napi(object)] interfaces
    actual_ifaces = dts["interfaces"]
    for miss_if in sorted(set(napi_objects) - set(actual_ifaces)):
        drifts.append(f"napi_missing_object_interface_in_dts:{miss_if}")
    for extra_if in sorted(set(actual_ifaces) - set(napi_objects)):
        drifts.append(f"napi_stale_extra_interface_in_dts:{extra_if}")

    for if_name in sorted(set(napi_objects) & set(actual_ifaces)):
        st = napi_objects[if_name]
        exp_fields: dict[str, tuple[bool, str]] = {}
        for fname, ftype, fattrs, fpub in st.fields:
            if not fpub:
                continue
            f_js = _extract_attr_string_kv(fattrs, ("napi",), "js_name") or rust_snake_to_napi_camel(fname)
            exp_fields[f_js] = rust_type_to_napi_spec(ftype, type_rename_map)

        act_fields = {f_n: (f_q, f_dec) for f_n, f_q, f_dec in actual_ifaces[if_name]}
        for mf in sorted(set(exp_fields) - set(act_fields)):
            drifts.append(f"napi_missing_object_field_in_dts:{if_name}.{mf}")
        for ef in sorted(set(act_fields) - set(exp_fields)):
            drifts.append(f"napi_stale_or_uncamelcased_object_field_in_dts:{if_name}.{ef}")
        for cf in sorted(set(exp_fields) & set(act_fields)):
            r_opt, r_base = exp_fields[cf]
            a_q, a_dec = act_fields[cf]
            _check_napi_param_or_field_type(f"{if_name}.{cf}", r_opt, r_base, a_q, a_dec, drifts)

    # 3. Enums
    actual_enums = dts["enums"]
    for miss_en in sorted(set(napi_enums) - set(actual_enums)):
        drifts.append(f"napi_missing_enum_in_dts:{miss_en}")
    for en_name in sorted(set(napi_enums) & set(actual_enums)):
        en_item = napi_enums[en_name]
        exp_vals: set[str] = set()
        for vname, vattrs in en_item.variants:
            v_val = _extract_attr_string_kv(vattrs, ("napi",), "value") or vname
            exp_vals.add(v_val)
        if exp_vals != actual_enums[en_name]:
            drifts.append(f"napi_enum_variants_mismatch:{en_name}:{sorted(exp_vals)}!={sorted(actual_enums[en_name])}")

    # 4. Classes (`#[napi] impl Struct`)
    actual_classes = dts["classes"]
    for miss_cls in sorted(set(napi_classes) - set(actual_classes)):
        drifts.append(f"napi_missing_class_in_dts:{miss_cls}")

    for it in items:
        if it.kind == "impl" and _has_attr_prefix(it.attrs, ("napi",)):
            js_cls = type_rename_map.get(it.name, it.name)
            if js_cls not in actual_classes:
                drifts.append(f"napi_missing_class_for_impl:{js_cls}")
                continue
            act_c = actual_classes[js_cls]
            for m in it.methods:
                if not _has_attr_prefix(m.attrs, ("napi",)):
                    continue
                if _has_attr_flag(m.attrs, ("napi",), "constructor"):
                    if act_c["ctor"] is None:
                        drifts.append(f"napi_missing_constructor:{js_cls}")
                    elif len(m.params) != len(act_c["ctor"]):
                        drifts.append(f"napi_ctor_arity_mismatch:{js_cls}")
                    else:
                        for idx, (rp, ap) in enumerate(zip(m.params, act_c["ctor"])):
                            r_opt, r_base = rust_type_to_napi_spec(rp.rust_type, type_rename_map)
                            _check_napi_param_or_field_type(f"{js_cls}.constructor[{idx}]", r_opt, r_base, ap[1], ap[2], drifts)
                elif _has_attr_flag(m.attrs, ("napi",), "getter"):
                    g_nm = _extract_attr_string_kv(m.attrs, ("napi",), "js_name") or rust_snake_to_napi_camel(m.name)
                    if g_nm not in act_c["getters"]:
                        drifts.append(f"napi_missing_getter:{js_cls}.{g_nm}")
                    else:
                        ret_opt, ret_base = rust_type_to_napi_spec(m.return_type, type_rename_map)
                        _check_napi_return_type(f"{js_cls}.{g_nm}", False, ret_opt, ret_base, act_c["getters"][g_nm], drifts)
                else:
                    is_factory = _has_attr_flag(m.attrs, ("napi",), "factory")
                    m_nm = _extract_attr_string_kv(m.attrs, ("napi",), "js_name") or rust_snake_to_napi_camel(m.name)
                    if m_nm not in act_c["methods"]:
                        drifts.append(f"napi_missing_method:{js_cls}.{m_nm}")
                    else:
                        act_static, act_params, act_ret = act_c["methods"][m_nm]
                        exp_static = is_factory or (not m.has_self)
                        if exp_static != act_static:
                            drifts.append(f"napi_method_static_mismatch:{js_cls}.{m_nm}")
                        if len(m.params) != len(act_params):
                            drifts.append(f"napi_method_arity_mismatch:{js_cls}.{m_nm}")
                        else:
                            for idx, (rp, ap) in enumerate(zip(m.params, act_params)):
                                r_opt, r_base = rust_type_to_napi_spec(rp.rust_type, type_rename_map)
                                _check_napi_param_or_field_type(f"{js_cls}.{m_nm}[{idx}]", r_opt, r_base, ap[1], ap[2], drifts)
                        ret_raw = js_cls if m.return_type.strip() in {"Self", "Result<Self>", "napi::Result<Self>"} else m.return_type
                        ret_opt, ret_base = rust_type_to_napi_spec(ret_raw, type_rename_map)
                        _check_napi_return_type(f"{js_cls}.{m_nm}", m.is_async, ret_opt, ret_base, act_ret, drifts)

    return drifts


_EXTERNAL_MACRO_NAMES = frozenset(
    {
        "pyfunction",
        "pyclass",
        "pymethods",
        "pymodule",
        "pyo3",
        "new",
        "staticmethod",
        "classmethod",
        "getter",
        "setter",
        "napi",
    }
)


def _strip_proc_macro_attrs_for_rustc(rust_src: str) -> str:
    """Strip PyO3/NAPI proc-macro attributes and inject lightweight prelude aliases so `rustc` typechecks offline."""
    out: list[str] = [
        "#![allow(dead_code, unused_variables, unused_mut)]",
        "pub type PyResult<T> = std::result::Result<T, String>;",
        "pub struct Python<'py>(&'py ());",
        "pub mod napi {",
        "    pub type Result<T> = std::result::Result<T, String>;",
        "    pub struct Env;",
        "    pub mod bindgen_prelude { pub type Buffer = Vec<u8>; pub type BigInt = i128; }",
        "}",
        "",
    ]
    i = 0
    n = len(rust_src)
    while i < n:
        if rust_src.startswith("#[", i):
            attr_inner, next_i = _consume_balanced(rust_src, i + 1, "[", "]")
            macro_head = attr_inner.strip().split("(", 1)[0].split("::", 1)[-1].strip()
            if macro_head in _EXTERNAL_MACRO_NAMES:
                i = next_i
                continue
        out.append(rust_src[i])
        i += 1
    return "".join(out)


def verify_ffi_contract_guard(
    project_root: Path,
    *,
    crate_name: str = "rust_core",
    strict_stub_hygiene: bool = True,
    run_rustc: bool = True,
    run_typecheckers: bool = True,
) -> dict[str, Any]:
    """Unified FFI contract guard supporting PyO3, NAPI-RS, hybrid crates, and C-ABI."""
    t0 = time.perf_counter()
    rust_lib = project_root / crate_name / "src" / "lib.rs"
    if not rust_lib.is_file():
        return {"returncode": 2, "elapsed_ms": 0.0, "failures": ["missing_rust_lib_rs"]}

    raw_rs = rust_lib.read_bytes()
    enc_rs = inspect_raw_encoding(raw_rs)
    if not enc_rs["valid_utf8"]:
        return {"returncode": 2, "elapsed_ms": 0.0, "failures": [f"rust_encoding:{enc_rs['anomaly']}"]}

    rs_text = raw_rs.decode("utf-8-sig")
    items = extract_rust_items(rs_text)

    has_pyo3 = any(
        _has_attr_prefix(it.attrs, ("pyfunction", "pyclass", "pymethods", "pyo3"))
        for it in items
    )
    has_napi = any(_has_attr_prefix(it.attrs, ("napi",)) for it in items)

    # Pure C-ABI mode (`#[repr(C)]` without PyO3/NAPI attributes): delegate to hardened C-ABI check
    if not has_pyo3 and not has_napi:
        extra_cabi_failures: list[str] = []
        for it in items:
            if it.kind == "enum" and it.is_pub:
                extra_cabi_failures.append(f"untracked_pub_enum_in_ffi_surface:{it.name}")
            elif it.kind == "fn" and it.is_pub and (it.is_unsafe or it.extern_abi is not None):
                extra_cabi_failures.append(f"untracked_unsafe_or_extern_fn:{it.name}")

        orig_parser = s09_ffi.parse_rust_ffi_contract

        def _mut_safe_parser(src: str) -> tuple[list[Any], list[Any]]:
            norm = re.sub(r"\(\s*mut\s+([A-Za-z_])", r"(\1", src)
            norm = re.sub(r",\s*mut\s+([A-Za-z_])", r", \1", norm)
            return orig_parser(norm)

        s09_ffi.parse_rust_ffi_contract = _mut_safe_parser  # type: ignore[assignment]
        try:
            res = s09_ffi.verify_ffi_project(
                project_root,
                crate_name=crate_name,
                tsc_bin=TSC_BIN,
                pyright_bin=PYRIGHT_BIN,
                strict_lf_check=strict_stub_hygiene,
            )
        finally:
            s09_ffi.parse_rust_ffi_contract = orig_parser  # type: ignore[assignment]

        all_fails = list(res.get("failures", [])) + extra_cabi_failures
        return {
            "returncode": 1 if all_fails else 0,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "mode": "c_abi",
            "failures": all_fails,
            "stages": res.get("stages", {}),
        }

    # Semantic PyO3 and/or NAPI-RS verification (surface AST first, then real compilers/typecheckers)
    scratch = _new_scratch_dir("ffi")
    failures: list[str] = []
    stages: dict[str, Any] = {}
    try:
        pyo3_drifts: list[str] = []
        napi_drifts: list[str] = []

        if has_pyo3:
            pyi_path = project_root / "bindings" / f"{crate_name}.pyi"
            pyo3_drifts = verify_pyo3_surface(
                items,
                pyi_path,
                project_root,
                crate_name,
                strict_stub_hygiene=strict_stub_hygiene,
            )
            stages["pyo3_contract"] = {"drift_count": len(pyo3_drifts), "drifts": pyo3_drifts}
            failures.extend(pyo3_drifts)

        if has_napi:
            dts_path = project_root / "bindings" / f"{crate_name}.d.ts"
            napi_drifts = verify_napi_surface(items, dts_path, strict_stub_hygiene=strict_stub_hygiene)
            stages["napi_contract"] = {"drift_count": len(napi_drifts), "drifts": napi_drifts}
            failures.extend(napi_drifts)

        # Invoke real rustc / pyright / tsc in parallel whenever semantic surface contract passed
        if not failures:
            tasks: list[tuple[str, list[str], Path | None, str]] = []
            if run_rustc:
                sanitized_rs = scratch / "rustc_check.rs"
                sanitized_rs.write_text(_strip_proc_macro_attrs_for_rustc(rs_text), encoding="utf-8")
                out_dir = scratch / "out"
                out_dir.mkdir(parents=True, exist_ok=True)
                tasks.append(
                    (
                        "rustc",
                        [
                            "rustc",
                            "--crate-type",
                            "lib",
                            "--edition",
                            "2021",
                            "--emit=metadata",
                            str(sanitized_rs),
                            "--out-dir",
                            str(out_dir),
                        ],
                        None,
                        "rustc_compile_failed",
                    )
                )
            if has_pyo3 and run_typecheckers:
                pyright_cfg = project_root / "pyrightconfig.json"
                py_cmd = _build_pyright_cmd("-p", str(pyright_cfg)) if pyright_cfg.is_file() else None
                if py_cmd:
                    tasks.append(("pyright", py_cmd, project_root, "pyright_consumer_type_mismatch"))
            if has_napi and run_typecheckers:
                ts_cfg = project_root / "tsconfig.json"
                ts_cmd = _build_tsc_cmd("-p", str(ts_cfg), "--noEmit", "--pretty", "false") if ts_cfg.is_file() else None
                if ts_cmd:
                    tasks.append(("tsc", ts_cmd, project_root, "tsc_consumer_type_mismatch"))

            def _exec_stage(spec: tuple[str, list[str], Path | None, str]) -> tuple[str, dict[str, Any], str | None]:
                name, cmd_args, cwd_dir, fail_code = spec
                ts0 = time.perf_counter()
                proc = subprocess.run(
                    cmd_args,
                    cwd=str(cwd_dir) if cwd_dir is not None else None,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                diag = (proc.stderr if name == "rustc" else (proc.stdout + "\n" + proc.stderr)).strip()[:400]
                info = {
                    "returncode": proc.returncode,
                    "elapsed_ms": round((time.perf_counter() - ts0) * 1000.0, 2),
                    "stderr" if name == "rustc" else "diagnostics": diag,
                }
                return name, info, (fail_code if proc.returncode != 0 else None)

            if len(tasks) > 1:
                with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
                    stage_results = list(pool.map(_exec_stage, tasks))
            else:
                stage_results = [_exec_stage(t) for t in tasks]

            for name, info, fail_code in stage_results:
                stages[name] = info
                if fail_code:
                    failures.append(fail_code)

        mode = "hybrid_pyo3_napi" if (has_pyo3 and has_napi) else ("pyo3" if has_pyo3 else "napi")
        return {
            "returncode": 1 if failures else 0,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "mode": mode,
            "failures": failures,
            "stages": stages,
        }
    finally:
        rmtree_ntfs_safe(scratch)


# ============================================================================
# 4. Hardened Config <-> Spec <-> Docker & Rego Parity Verifiers
# ============================================================================

_COMPOSE_PORT_TOKEN_RE = re.compile(
    r"""(?:(?:\d{1,3}(?:\.\d{1,3}){3}):)?(?:\$\{([A-Z0-9_]+):-(\d+)\}|(\d+)):(\d+)(?:/(?:tcp|udp))?"""
)


def strip_inline_comment_quote_aware(raw_val: str) -> str:
    s = raw_val.strip()
    if not s:
        return s
    if s[0] in {'"', "'"}:
        q = s[0]
        end_idx = s.find(q, 1)
        if end_idx != -1:
            return s[1:end_idx]
    if " #" in s:
        s = s.split(" #", 1)[0].strip()
    elif "\t#" in s:
        s = s.split("\t#", 1)[0].strip()
    return s.strip("\"'")


def verify_config_contract_guard(config_dir: Path) -> dict[str, Any]:
    """Cross-verify SPEC.md, config.schema.json, config.py, docker-compose.yml, and .env.example."""
    t0 = time.perf_counter()
    schema_defaults, schema_types, schema_issues = s09_cfg.parse_schema_defaults(config_dir / "config.schema.json")
    py_vals, py_issues = s09_cfg.parse_python_config_ast(config_dir / "config.py", schema_types)

    spec_raw = (config_dir / "SPEC.md").read_bytes()
    spec_vals, spec_issues = s09_cfg.parse_spec_markdown(config_dir / "SPEC.md", schema_types)
    if spec_raw.startswith(UTF8_BOM):
        spec_issues.append({"source": "SPEC.md", "issue": "utf8_bom_present"})

    dotenv_raw = (config_dir / ".env.example").read_bytes()
    dotenv_issues: list[dict[str, Any]] = []
    if dotenv_raw.startswith(UTF8_BOM):
        dotenv_issues.append({"source": ".env.example", "issue": "utf8_bom_present"})
    dotenv_vals: dict[str, Any] = {}
    for lineno, raw_ln in enumerate(dotenv_raw.decode("utf-8-sig").splitlines(), start=1):
        ln = raw_ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if "=" not in ln:
            dotenv_issues.append({"source": ".env.example", "line": lineno, "issue": "malformed_dotenv_line"})
            continue
        k, v = ln.split("=", 1)
        k_s = k.strip()
        dotenv_vals[k_s] = s09_cfg.coerce_typed_value(strip_inline_comment_quote_aware(v), schema_types.get(k_s))

    comp_raw = (config_dir / "docker-compose.yml").read_bytes()
    comp_issues: list[dict[str, Any]] = []
    if comp_raw.startswith(UTF8_BOM):
        comp_issues.append({"source": "docker-compose.yml", "issue": "utf8_bom_present"})
    comp_vals: dict[str, Any] = {}
    known_ports = {int(v) for k, v in schema_defaults.items() if "PORT" in k and isinstance(v, int)}

    section: str | None = None
    for lineno, raw_ln in enumerate(comp_raw.decode("utf-8-sig").splitlines(), start=1):
        code_ln = raw_ln.split(" #", 1)[0] if ('"' not in raw_ln and "'" not in raw_ln) else raw_ln
        stripped = code_ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("ports:"):
            section = "ports"
            inline_part = stripped[len("ports:") :].strip()
            if inline_part:
                for pm in _COMPOSE_PORT_TOKEN_RE.finditer(inline_part):
                    vname, h_fb, h_lit, c_str = pm.groups()
                    hp = int(h_fb if h_fb is not None else h_lit)
                    cp = int(c_str)
                    if hp != cp:
                        comp_issues.append({"line": lineno, "issue": "host_vs_container_port_split"})
                    if known_ports and hp not in known_ports:
                        comp_issues.append({"line": lineno, "issue": "undeclared_compose_port", "port": hp})
                    if vname:
                        comp_vals[vname] = s09_cfg.coerce_typed_value(hp, schema_types.get(vname))
            continue
        if stripped.startswith("environment:"):
            section = "environment"
            continue
        if re.match(r"^[a-zA-Z0-9_-]+:\s*$", stripped):
            section = stripped[:-1]
            continue

        if section == "ports":
            for pm in _COMPOSE_PORT_TOKEN_RE.finditer(stripped):
                vname, h_fb, h_lit, c_str = pm.groups()
                hp = int(h_fb if h_fb is not None else h_lit)
                cp = int(c_str)
                if hp != cp:
                    comp_issues.append({"line": lineno, "issue": "host_vs_container_port_split"})
                if known_ports and hp not in known_ports:
                    comp_issues.append({"line": lineno, "issue": "undeclared_compose_port", "port": hp})
                if vname:
                    comp_vals[vname] = s09_cfg.coerce_typed_value(hp, schema_types.get(vname))
        elif section == "environment":
            if stripped.startswith("- ") and "=" in stripped[2:]:
                k, raw_v = stripped[2:].split("=", 1)
                k_s = k.strip()
                val_str = strip_inline_comment_quote_aware(raw_v)
            elif ":" in stripped:
                k, raw_v = stripped.split(":", 1)
                k_s = k.strip()
                val_str = strip_inline_comment_quote_aware(raw_v)
            else:
                continue
            interp_m = s09_cfg.ENV_INTERP_RE.fullmatch(val_str)
            resolved_str = interp_m.group(2) if interp_m else val_str
            coerced = s09_cfg.coerce_typed_value(resolved_str, schema_types.get(k_s))
            if k_s in comp_vals and comp_vals[k_s] != coerced:
                comp_issues.append({"line": lineno, "issue": "compose_ports_vs_environment_mismatch"})
            comp_vals[k_s] = coerced

    drifts: list[dict[str, Any]] = [*schema_issues, *py_issues, *spec_issues, *dotenv_issues, *comp_issues]
    sources = {
        "config.schema.json": schema_defaults,
        "config.py": py_vals,
        "docker-compose.yml": comp_vals,
        ".env.example": dotenv_vals,
        "SPEC.md": spec_vals,
    }
    for key, canonical in schema_defaults.items():
        obs = {"config.schema.json": canonical}
        for s_name, s_map in sources.items():
            if s_name == "config.schema.json":
                continue
            if key not in s_map:
                drifts.append({"parameter": key, "issue": "missing_parameter_in_sources", "source": s_name})
            else:
                obs[s_name] = s_map[key]
        if len({repr(v) for v in obs.values()}) > 1:
            drifts.append({"parameter": key, "issue": "cross_artifact_value_drift", "values": obs})

    return {
        "returncode": 1 if drifts else 0,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "drift_count": len(drifts),
        "drifts": drifts,
    }


def verify_rego_parity_guard(bundle_or_path: dict[str, Any] | Path) -> dict[str, Any]:
    """Evaluate PR bundle across both `smard_gatekeeper.py` and `opa.exe` with BOM & header sanitization."""
    t0 = time.perf_counter()
    scratch = _new_scratch_dir("rego")
    try:
        if isinstance(bundle_or_path, Path):
            norm_b, enc = normalize_utf8_bom_to_scratch(bundle_or_path, scratch / "in")
            if not enc["valid_utf8"] or norm_b is None:
                return {"returncode": 2, "elapsed_ms": 0.0, "reason": enc["anomaly"]}
            bundle = json.loads(norm_b.read_text(encoding="utf-8"))
            bundle_path = norm_b
        else:
            bundle = bundle_or_path
            bundle_path = scratch / "pr_bundle.json"
            bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

        py_rc, py_errs = gatekeeper.evaluate_pr_bundle(bundle)
        raw_rego = OFFICIAL_REGO.read_bytes().decode("utf-8-sig")
        sanitized_rego = re.sub(r"^\s*<!--(.*?)-->", r"#\1", raw_rego, count=1)
        clean_rego_path = scratch / "smard_pr_gate_sanitized.rego"
        clean_rego_path.write_text(sanitized_rego, encoding="utf-8")

        opa_proc = subprocess.run(
            [
                str(OPA_BIN),
                "eval",
                "--fail-defined",
                "--capabilities",
                str(HERMETIC_CAPS),
                "-d",
                str(clean_rego_path),
                "-i",
                str(bundle_path),
                "data.smard.protocol.v1.deny[_]",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

        # Require both engines to agree (parity) and reflect the true policy verdict
        parity_ok = (py_rc == 0 and opa_proc.returncode == 0) or (py_rc != 0 and opa_proc.returncode != 0)
        rc = 0 if (py_rc == 0 and opa_proc.returncode == 0) else 1
        return {
            "returncode": rc,
            "parity_ok": parity_ok,
            "smard_gatekeeper_rc": py_rc,
            "smard_gatekeeper_errors": py_errs,
            "opa_rc": opa_proc.returncode,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    finally:
        rmtree_ntfs_safe(scratch)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
