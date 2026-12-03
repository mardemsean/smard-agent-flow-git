#!/usr/bin/env python3
"""Blind Spot 2 verifier: Deterministic Rust <-> Python (.pyi) / TypeScript (.d.ts) FFI gate.

Extracts exported structs and functions from Rust source, renders canonical .pyi and .d.ts
stubs, validates zero drift via git diff --no-index --exit-code (plus explicit CRLF/BOM hygiene),
compiles the Rust crate via rustc, and type-checks TypeScript (tsc --noEmit) and Python (pyright)
consumers against those bindings.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
NODE_BIN_DIR = BENCH_ROOT / ".bench-tools" / "s09" / "node" / "node_modules" / ".bin"
TMP_ROOT = BENCH_ROOT / ".tmp_runs" / "s09"

DEFAULT_TSC_BIN = NODE_BIN_DIR / ("tsc.cmd" if sys.platform == "win32" else "tsc")
DEFAULT_PYRIGHT_BIN = NODE_BIN_DIR / ("pyright.cmd" if sys.platform == "win32" else "pyright")

RUST_INT_TYPES = frozenset(
    {"u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"}
)
RUST_FLOAT_TYPES = frozenset({"f32", "f64"})

STRUCT_RE = re.compile(r"pub\s+struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}", re.MULTILINE)
FIELD_RE = re.compile(r"pub\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^,\n]+)")
FN_RE = re.compile(
    r"pub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:->\s*([^\{]+))?\s*\{",
    re.MULTILINE,
)


@dataclass(frozen=True)
class FfiField:
    name: str
    rust_type: str


@dataclass(frozen=True)
class FfiStruct:
    name: str
    fields: tuple[FfiField, ...]


@dataclass(frozen=True)
class FfiFunction:
    name: str
    params: tuple[FfiField, ...]
    return_type: str


def strip_rust_comments(source: str) -> str:
    without_block = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", without_block)


def parse_rust_ffi_contract(rust_source: str) -> tuple[list[FfiStruct], list[FfiFunction]]:
    cleaned = strip_rust_comments(rust_source)
    structs: list[FfiStruct] = []
    for match in STRUCT_RE.finditer(cleaned):
        struct_name = match.group(1)
        body = match.group(2)
        fields: list[FfiField] = []
        for fmatch in FIELD_RE.finditer(body):
            fields.append(FfiField(name=fmatch.group(1).strip(), rust_type=fmatch.group(2).strip()))
        structs.append(FfiStruct(name=struct_name, fields=tuple(fields)))

    functions: list[FfiFunction] = []
    for match in FN_RE.finditer(cleaned):
        fn_name = match.group(1)
        raw_params = match.group(2).strip()
        ret_type = (match.group(3) or "()").strip()
        params: list[FfiField] = []
        if raw_params:
            for item in raw_params.split(","):
                part = item.strip()
                if not part or ":" not in part:
                    continue
                pname, ptype = part.split(":", 1)
                params.append(FfiField(name=pname.strip(), rust_type=ptype.strip()))
        functions.append(FfiFunction(name=fn_name, params=tuple(params), return_type=ret_type))

    return structs, functions


def map_rust_type_to_pyi(rust_type: str, known_structs: set[str]) -> str:
    t = rust_type.strip()
    if t in RUST_INT_TYPES:
        return "int"
    if t in RUST_FLOAT_TYPES:
        return "float"
    if t == "bool":
        return "bool"
    if t in {"String", "&str", "str"}:
        return "str"
    if t == "()":
        return "None"
    if t.startswith("Vec<") and t.endswith(">"):
        inner = map_rust_type_to_pyi(t[4:-1], known_structs)
        return f"list[{inner}]"
    if t.startswith("Option<") and t.endswith(">"):
        inner = map_rust_type_to_pyi(t[7:-1], known_structs)
        return f"{inner} | None"
    if t in known_structs:
        return t
    raise ValueError(f"Unsupported Rust FFI type for Python stub generation: {t!r}")


def map_rust_type_to_dts(rust_type: str, known_structs: set[str]) -> str:
    t = rust_type.strip()
    if t in RUST_INT_TYPES or t in RUST_FLOAT_TYPES:
        return "number"
    if t == "bool":
        return "boolean"
    if t in {"String", "&str", "str"}:
        return "string"
    if t == "()":
        return "void"
    if t.startswith("Vec<") and t.endswith(">"):
        inner = map_rust_type_to_dts(t[4:-1], known_structs)
        return f"ReadonlyArray<{inner}>"
    if t.startswith("Option<") and t.endswith(">"):
        inner = map_rust_type_to_dts(t[7:-1], known_structs)
        return f"{inner} | null"
    if t in known_structs:
        return t
    raise ValueError(f"Unsupported Rust FFI type for TypeScript stub generation: {t!r}")


def canonical_contract_digest(structs: list[FfiStruct], functions: list[FfiFunction]) -> str:
    payload = {
        "structs": [
            {"name": s.name, "fields": [{"name": f.name, "type": f.rust_type} for f in s.fields]}
            for s in structs
        ],
        "functions": [
            {
                "name": fn.name,
                "params": [{"name": p.name, "type": p.rust_type} for p in fn.params],
                "return_type": fn.return_type,
            }
            for fn in functions
        ],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def render_pyi_stub(structs: list[FfiStruct], functions: list[FfiFunction]) -> str:
    known = {s.name for s in structs}
    digest = canonical_contract_digest(structs, functions)
    lines = [
        "# AUTO-GENERATED BY verify_ffi_contract.py -- DO NOT EDIT MANUALLY",
        f"# contract-sha256: {digest}",
        "",
    ]
    for s in structs:
        lines.append(f"class {s.name}:")
        if not s.fields:
            lines.append("    pass")
        else:
            for f in s.fields:
                lines.append(f"    {f.name}: {map_rust_type_to_pyi(f.rust_type, known)}")
            init_args = ", ".join(
                f"{f.name}: {map_rust_type_to_pyi(f.rust_type, known)}" for f in s.fields
            )
            lines.append(f"    def __init__(self, *, {init_args}) -> None: ...")
        lines.append("")

    for fn in functions:
        params = ", ".join(f"{p.name}: {map_rust_type_to_pyi(p.rust_type, known)}" for p in fn.params)
        ret = map_rust_type_to_pyi(fn.return_type, known)
        lines.append(f"def {fn.name}({params}) -> {ret}: ...")

    lines.append("")
    return "\n".join(lines)


def render_dts_stub(structs: list[FfiStruct], functions: list[FfiFunction]) -> str:
    known = {s.name for s in structs}
    digest = canonical_contract_digest(structs, functions)
    lines = [
        "// AUTO-GENERATED BY verify_ffi_contract.py -- DO NOT EDIT MANUALLY",
        f"// contract-sha256: {digest}",
        "",
    ]
    for s in structs:
        lines.append(f"export interface {s.name} {{")
        for f in s.fields:
            lines.append(f"  readonly {f.name}: {map_rust_type_to_dts(f.rust_type, known)};")
        lines.append("}")
        lines.append("")

    for fn in functions:
        params = ", ".join(f"{p.name}: {map_rust_type_to_dts(p.rust_type, known)}" for p in fn.params)
        ret = map_rust_type_to_dts(fn.return_type, known)
        lines.append(f"export declare function {fn.name}({params}): {ret};")

    lines.append("")
    return "\n".join(lines)


def write_lf_utf8(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def generate_bindings(project_root: Path, crate_name: str = "rust_core") -> dict[str, Path]:
    rust_lib = project_root / crate_name / "src" / "lib.rs"
    source = rust_lib.read_text(encoding="utf-8")
    structs, functions = parse_rust_ffi_contract(source)

    pyi_path = project_root / "bindings" / f"{crate_name}.pyi"
    dts_path = project_root / "bindings" / f"{crate_name}.d.ts"
    write_lf_utf8(pyi_path, render_pyi_stub(structs, functions))
    write_lf_utf8(dts_path, render_dts_stub(structs, functions))
    return {"pyi": pyi_path, "dts": dts_path}


def verify_ffi_project(
    project_root: Path,
    *,
    crate_name: str = "rust_core",
    tsc_bin: Path = DEFAULT_TSC_BIN,
    pyright_bin: Path = DEFAULT_PYRIGHT_BIN,
    strict_lf_check: bool = True,
) -> dict[str, Any]:
    """Run all 4 deterministic FFI contract verification stages."""
    t0 = time.perf_counter()
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    scratch = TMP_ROOT / f"ffi_verify_{time.time_ns()}"
    scratch.mkdir(parents=True, exist_ok=True)

    stages: dict[str, Any] = {}
    failures: list[str] = []

    try:
        rust_lib = project_root / crate_name / "src" / "lib.rs"
        pyi_committed = project_root / "bindings" / f"{crate_name}.pyi"
        dts_committed = project_root / "bindings" / f"{crate_name}.d.ts"

        # Stage 1: Compile Rust source via rustc
        t_rs = time.perf_counter()
        rs_out = scratch / "rust_out"
        rs_out.mkdir(parents=True, exist_ok=True)
        proc_rs = subprocess.run(
            ["rustc", "--crate-type", "lib", "--edition", "2021", str(rust_lib), "--out-dir", str(rs_out)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        stages["rustc"] = {
            "returncode": proc_rs.returncode,
            "elapsed_ms": round((time.perf_counter() - t_rs) * 1000.0, 2),
            "stderr": proc_rs.stderr.strip()[:500],
        }
        if proc_rs.returncode != 0:
            failures.append("rustc_compile_failed")

        # Stage 2: Regenerate expected stubs and run git diff --no-index --exit-code + byte hygiene
        t_diff = time.perf_counter()
        source_text = rust_lib.read_text(encoding="utf-8")
        structs, functions = parse_rust_ffi_contract(source_text)
        expected_pyi = scratch / f"{crate_name}.expected.pyi"
        expected_dts = scratch / f"{crate_name}.expected.d.ts"
        write_lf_utf8(expected_pyi, render_pyi_stub(structs, functions))
        write_lf_utf8(expected_dts, render_dts_stub(structs, functions))

        drift_items: list[dict[str, Any]] = []
        for label, expected_file, actual_file in (
            ("pyi", expected_pyi, pyi_committed),
            ("dts", expected_dts, dts_committed),
        ):
            if not actual_file.is_file():
                drift_items.append({"target": label, "reason": "missing_binding_file"})
                continue

            raw_actual = actual_file.read_bytes()
            raw_expected = expected_file.read_bytes()
            if raw_actual.startswith(b"\xef\xbb\xbf"):
                drift_items.append({"target": label, "reason": "utf8_bom_in_generated_binding"})
            if strict_lf_check and b"\r\n" in raw_actual:
                drift_items.append({"target": label, "reason": "crlf_line_endings_in_generated_binding"})

            proc_diff = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.autocrlf=false",
                    "diff",
                    "--no-index",
                    "--exit-code",
                    "--",
                    str(expected_file),
                    str(actual_file),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if proc_diff.returncode != 0 or raw_actual != raw_expected:
                drift_items.append(
                    {
                        "target": label,
                        "reason": "stale_binding_drift",
                        "git_diff_returncode": proc_diff.returncode,
                        "diff_excerpt": proc_diff.stdout.strip()[:600],
                    }
                )

        stages["binding_freshness"] = {
            "returncode": 1 if drift_items else 0,
            "elapsed_ms": round((time.perf_counter() - t_diff) * 1000.0, 2),
            "drift_items": drift_items,
        }
        if drift_items:
            failures.append("ffi_binding_drift_detected")

        # Stage 3: TypeScript consumer type-check via tsc --noEmit
        t_ts = time.perf_counter()
        proc_ts = subprocess.run(
            [str(tsc_bin), "-p", str(project_root / "tsconfig.json"), "--noEmit", "--pretty", "false"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        stages["tsc"] = {
            "returncode": proc_ts.returncode,
            "elapsed_ms": round((time.perf_counter() - t_ts) * 1000.0, 2),
            "diagnostics": (proc_ts.stdout + "\n" + proc_ts.stderr).strip()[:600],
        }
        if proc_ts.returncode != 0:
            failures.append("typescript_consumer_type_mismatch")

        # Stage 4: Python consumer type-check via pyright against .pyi stub
        t_py = time.perf_counter()
        proc_py = subprocess.run(
            [str(pyright_bin), "-p", str(project_root / "pyrightconfig.json")],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        stages["pyright"] = {
            "returncode": proc_py.returncode,
            "elapsed_ms": round((time.perf_counter() - t_py) * 1000.0, 2),
            "diagnostics": (proc_py.stdout + "\n" + proc_py.stderr).strip()[:600],
        }
        if proc_py.returncode != 0:
            failures.append("python_consumer_type_mismatch")

        overall_rc = 1 if failures else 0
        return {
            "returncode": overall_rc,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "failures": failures,
            "stages": stages,
        }
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify cross-language Rust/TS/Python FFI bindings.")
    parser.add_argument("project_root", type=Path, help="Path to FFI project directory")
    parser.add_argument("--generate", action="store_true", help="Regenerate .pyi and .d.ts bindings from Rust source")
    args = parser.parse_args(argv)

    root = args.project_root.resolve()
    if args.generate:
        paths = generate_bindings(root)
        print(json.dumps({"generated": [p.name for p in paths.values()]}, indent=2))
        return 0

    result = verify_ffi_project(root)
    print(json.dumps(result, indent=2))
    return int(result["returncode"])


if __name__ == "__main__":
    raise SystemExit(main())
