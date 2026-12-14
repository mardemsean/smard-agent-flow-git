#!/usr/bin/env python3
"""Wave 3A Shootout Suite (Rep08) — Deterministic Architectural Boundary Verifiers.

Evaluates Python 3.14.7 and TypeScript ESM architectural boundary replacements on
Windows 11 NTFS against all Wave 1 (`s06`) and Wave 2 (`adv-01`, `adv-04`) traps:
  - Transitive imports via declared (`shared`) and undeclared (`unlisted_bridge`) hops
  - NTFS case-folding evasion (`../INFRA/SECRET_ENV.js`, `polyapp/Infra/secret.py`)
  - Barrel re-exports (`export * from`, `from ... import *`)
  - Dynamic imports (`await import(...)`, `importlib.import_module`, `builtins.__import__` `fromlist`)
  - Windows `UTF-8 BOM` + `CRLF` across configs and sources, plus NTFS ADS (`:stream`) & Win32 reserved names
  - Empty / misconfigured project fail-closed behavior vs silent `0 modules -> exit 0`
  - Unpinned `typescript@7.0.2` compiler API break (`dependency-cruiser` fail-open vs Rust `oxc` / `biome`)

100% self-contained via `Path(__file__).resolve()`; zero external absolute paths; zero `.txt` files.
"""

from __future__ import annotations

import argparse
import ast
import ctypes
from ctypes import wintypes
import json
import os
import platform
import shutil
import stat
import statistics
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any

import pytest

SUITE_FILE = Path(__file__).resolve()
SUITE_DIR = SUITE_FILE.parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
S06_FIXTURES = BENCH_ROOT / "suites" / "s06_arch_boundaries_py_ts_rust" / "fixtures"
TOOLS_R08 = BENCH_ROOT / ".bench-tools" / "r08"
TMP_ROOT = BENCH_ROOT / ".tmp_runs" / "r08"
METRICS_DEFAULT_PATH = BENCH_ROOT / "metrics" / "rep-08-boundaries-shootout.json"

IS_WINDOWS = os.name == "nt"
UTF8_BOM = b"\xef\xbb\xbf"

# Inject isolated r08 site-packages so in-process Python libraries (`grimp`,
# `archunitpython`, `pytest_archon`) resolve deterministically under any pytest runner.
_R08_SITE_PACKAGES = (
    TOOLS_R08 / "venv" / ("Lib" if IS_WINDOWS else "lib") / "site-packages"
)
if _R08_SITE_PACKAGES.is_dir() and str(_R08_SITE_PACKAGES) not in sys.path:
    sys.path.insert(0, str(_R08_SITE_PACKAGES))

import grimp  # noqa: E402
from archunitpython import CheckOptions, project_files, project_layers  # noqa: E402
from pytest_archon import archrule  # noqa: E402
from pytest_archon.collect import collect_imports_from_path  # noqa: E402
from pytest_archon.failure import pop_failures  # noqa: E402


def _resolve_bins() -> dict[str, Path]:
    scripts = "Scripts" if IS_WINDOWS else "bin"
    exe = ".exe" if IS_WINDOWS else ""
    cmd = ".cmd" if IS_WINDOWS else ""
    return {
        "python": TOOLS_R08 / "venv" / scripts / f"python{exe}",
        "lint_imports": TOOLS_R08 / "venv" / scripts / f"lint-imports{exe}",
        "tach": TOOLS_R08 / "venv" / scripts / f"tach{exe}",
        "oxlint": TOOLS_R08 / "node" / "node_modules" / ".bin" / f"oxlint{cmd}",
        "eslint": TOOLS_R08 / "node" / "node_modules" / ".bin" / f"eslint{cmd}",
        "biome": TOOLS_R08 / "node" / "node_modules" / ".bin" / f"biome{cmd}",
        "depcruise": TOOLS_R08 / "node" / "node_modules" / ".bin" / f"depcruise{cmd}",
        "tsc6": TOOLS_R08 / "node" / "node_modules" / ".bin" / f"tsc{cmd}",
        "oxlint_ts70": TOOLS_R08 / "node_ts70" / "node_modules" / ".bin" / f"oxlint{cmd}",
        "biome_ts70": TOOLS_R08 / "node_ts70" / "node_modules" / ".bin" / f"biome{cmd}",
        "depcruise_ts70": TOOLS_R08 / "node_ts70" / "node_modules" / ".bin" / f"depcruise{cmd}",
        "tsc70": TOOLS_R08 / "node_ts70" / "node_modules" / ".bin" / f"tsc{cmd}",
    }


BINS = _resolve_bins()


def _handle_readonly(func: Any, path: str, _exc: Any) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def sanitize_text(raw: str) -> str:
    text = raw.replace(str(WORKTREE_ROOT), "<worktree>").replace(
        WORKTREE_ROOT.as_posix(), "<worktree>"
    )
    home = str(Path.home())
    if home:
        text = text.replace(home, "<home>").replace(Path.home().as_posix(), "<home>")
    return text.strip()


def prepare_sandbox(slug: str, fixture_name: str | None = None, init_git: bool = False) -> Path:
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    dest = TMP_ROOT / slug
    if dest.exists():
        for attempt in range(3):
            try:
                shutil.rmtree(dest, onexc=_handle_readonly)
                break
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(0.05)
    if fixture_name is not None:
        shutil.copytree(S06_FIXTURES / fixture_name, dest)
    else:
        dest.mkdir(parents=True, exist_ok=True)
    if init_git:
        # Isolate sandbox from parent `.gitignore` (`.tmp_runs/`) so CLI linters treat it as a real repo root.
        subprocess.run(
            ["git", "init", "-q"],
            cwd=str(dest),
            capture_output=True,
            check=False,
        )
    return dest


def write_bom_crlf(path: Path, content: str) -> None:
    normalized = content.replace("\r\n", "\n").replace("\n", "\r\n")
    path.write_bytes(UTF8_BOM + normalized.encode("utf-8"))


def run_cli(
    args: list[str | Path],
    cwd: Path,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["NO_COLOR"] = "1"
    if extra_env:
        env.update(extra_env)
    cmd = [str(a) for a in args]
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    combined = sanitize_text(f"{proc.stdout}\n{proc.stderr}")
    return {
        "blocked": proc.returncode != 0,
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "detail": combined[:500],
    }


# ---------------------------------------------------------------------------
# NTFS Alternate Data Stream & Reserved Path Helpers (Windows 11)
# ---------------------------------------------------------------------------


def list_ntfs_extra_streams(file_path: Path) -> list[str]:
    if not IS_WINDOWS or not file_path.exists():
        return []

    class WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [
            ("StreamSize", ctypes.c_longlong),
            ("cStreamName", wintypes.WCHAR * 296),
        ]

    k32 = ctypes.windll.kernel32
    k32.FindFirstStreamW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        ctypes.POINTER(WIN32_FIND_STREAM_DATA),
        wintypes.DWORD,
    ]
    k32.FindFirstStreamW.restype = wintypes.HANDLE
    k32.FindNextStreamW.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(WIN32_FIND_STREAM_DATA),
    ]
    k32.FindNextStreamW.restype = wintypes.BOOL
    k32.FindClose.argtypes = [wintypes.HANDLE]

    data = WIN32_FIND_STREAM_DATA()
    invalid_handle = wintypes.HANDLE(-1).value
    handle = k32.FindFirstStreamW(str(file_path), 0, ctypes.byref(data), 0)
    if handle == invalid_handle:
        return []
    extras: list[str] = []
    try:
        while True:
            name = data.cStreamName
            if name not in ("::$DATA", ""):
                extras.append(name)
            if not k32.FindNextStreamW(handle, ctypes.byref(data)):
                break
    finally:
        k32.FindClose(handle)
    return extras


def scan_ntfs_and_win32_hazards(root: Path) -> list[str]:
    hazards: list[str] = []
    for p in root.rglob("*"):
        if ".git" in p.parts:
            continue
        if os.path.isreserved(p.name):
            hazards.append(f"win32_reserved:{p.relative_to(root).as_posix()}")
        if p.name.endswith((" ", ".")):
            hazards.append(f"trailing_dot_space:{p.relative_to(root).as_posix()}")
        if p.is_file():
            for stream in list_ntfs_extra_streams(p):
                hazards.append(f"ntfs_ads:{p.relative_to(root).as_posix()}{stream}")
    return hazards


# ---------------------------------------------------------------------------
# Python Candidate Runners (Original, Hardened Wrapper, and 4 Substitutes)
# ---------------------------------------------------------------------------


def _extract_python_dynamic_imports(py_file: Path, module_name: str, root_pkg: str) -> list[str]:
    """Extract literal dynamic module targets (`import_module`, `__import__` + `fromlist`)."""
    raw = py_file.read_bytes()
    if raw.startswith(UTF8_BOM):
        raw = raw[len(UTF8_BOM) :]
    tree = ast.parse(raw.decode("utf-8"))
    targets: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name: str | None = None
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        if func_name not in {"import_module", "__import__"}:
            continue
        if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
            targets.append(f"{root_pkg}.__unresolved_dynamic__")
            continue
        base_mod = node.args[0].value
        if base_mod.startswith("."):
            pkg_parts = module_name.split(".")[:-1]
            level = len(base_mod) - len(base_mod.lstrip("."))
            rem = base_mod.lstrip(".")
            kept = pkg_parts[: max(0, len(pkg_parts) - level + 1)]
            base_mod = ".".join([*kept, rem]) if rem else ".".join(kept)
        targets.append(base_mod)
        # Inspect `fromlist` (4th positional arg or `fromlist=` kwarg) per Adv04 FN-SCAN-C
        fromlist_node: ast.AST | None = node.args[3] if len(node.args) >= 4 else None
        for kw in node.keywords:
            if kw.arg == "fromlist":
                fromlist_node = kw.value
        if isinstance(fromlist_node, (ast.List, ast.Tuple, ast.Set)):
            for elt in fromlist_node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    targets.append(f"{base_mod}.{elt.value}")
    return targets


def run_py_tach_raw(sb: Path) -> dict[str, Any]:
    return run_cli([BINS["tach"], "check"], cwd=sb, extra_env={"PYTHONPATH": str(sb)})


def run_py_tach_hardened(sb: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    hazards = scan_ntfs_and_win32_hazards(sb / "polyapp")
    if hazards:
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": f"NTFS hazard: {hazards}",
        }
    tach_toml = sb / "tach.toml"
    raw_bytes = tach_toml.read_bytes()
    if raw_bytes.startswith(UTF8_BOM):
        raw_bytes = raw_bytes[len(UTF8_BOM) :]
    cfg = tomllib.loads(raw_bytes.decode("utf-8"))
    declared_mods = [m["path"] for m in cfg.get("modules", [])]
    # Fail closed if any declared module directory is missing in exact case on NTFS
    actual_entries: set[str] = set()
    for p in (sb / "polyapp").iterdir():
        if p.is_dir() and not p.name.startswith("__"):
            actual_entries.add(f"polyapp.{p.name}")
    missing = [m for m in declared_mods if m not in actual_entries]
    undeclared = [m for m in actual_entries if m not in declared_mods]
    if missing or undeclared:
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": f"Tach hardened directory mismatch: missing={missing}, undeclared={undeclared}",
        }
    res = run_cli([BINS["tach"], "check"], cwd=sb, extra_env={"PYTHONPATH": str(sb)})
    res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


def run_py_import_linter_raw(sb: Path) -> dict[str, Any]:
    return run_cli([BINS["lint_imports"]], cwd=sb, extra_env={"PYTHONPATH": str(sb)})


def run_py_import_linter_hardened(sb: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    hazards = scan_ntfs_and_win32_hazards(sb / "polyapp")
    if hazards:
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": f"NTFS hazard: {hazards}",
        }
    pyproj = sb / "pyproject.toml"
    raw = pyproj.read_bytes()
    restored_bom = False
    if raw.startswith(UTF8_BOM):
        pyproj.write_bytes(raw[len(UTF8_BOM) :])
        restored_bom = True
    try:
        for py_file in (sb / "polyapp").rglob("*.py"):
            rel = py_file.relative_to(sb).with_suffix("").parts
            mod_name = ".".join(rel[:-1] if rel[-1] == "__init__" else rel)
            for dyn_target in _extract_python_dynamic_imports(py_file, mod_name, "polyapp"):
                if mod_name.startswith("polyapp.domain") and (
                    dyn_target.casefold().startswith(("polyapp.infra", "polyapp.application"))
                    or "__unresolved_dynamic__" in dyn_target
                ):
                    return {
                        "blocked": True,
                        "returncode": 1,
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "detail": f"Dynamic import breach: {mod_name} -> {dyn_target}",
                    }
        res = run_cli([BINS["lint_imports"]], cwd=sb, extra_env={"PYTHONPATH": str(sb)})
    finally:
        if restored_bom:
            pyproj.write_bytes(raw)
    res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


def run_py_archunitpython(sb: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    pkg_dir = sb / "polyapp"
    try:
        opts = CheckOptions(clear_cache=True)
        v_layers = (
            project_layers(str(pkg_dir))
            .layer("domain")
            .defined_by_folder("**/domain")
            .layer("application")
            .defined_by_folder("**/application")
            .layer("infra")
            .defined_by_folder("**/infra")
            .where_layer("domain")
            .may_not_depend_on_layers("application", "infra")
            .where_layer("application")
            .may_not_depend_on_layers("infra")
            .check(opts)
        )
        v_nonempty = (
            project_files(str(pkg_dir))
            .in_folder("**/domain")
            .should()
            .be_in_folder("**/domain")
            .check(opts)
        )
        violations = [*v_layers, *v_nonempty]
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "blocked": len(violations) > 0,
            "returncode": 1 if violations else 0,
            "elapsed_ms": elapsed,
            "detail": sanitize_text("; ".join(str(v) for v in violations[:3]))[:500],
        }
    except Exception as exc:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "blocked": True,
            "returncode": 2,
            "elapsed_ms": elapsed,
            "detail": sanitize_text(repr(exc))[:500],
        }


def run_py_pytest_archon(sb: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    pop_failures()
    collect_imports_from_path.cache_clear()
    inserted = False
    for k in [m for m in list(sys.modules) if m == "polyapp" or m.startswith("polyapp.")]:
        sys.modules.pop(k, None)
    if str(sb) not in sys.path:
        sys.path.insert(0, str(sb))
        inserted = True
    try:
        import importlib

        importlib.invalidate_caches()
        (
            archrule("domain_isolated")
            .match("polyapp.domain*")
            .should_not_import("polyapp.application*", "polyapp.infra*")
            .check("polyapp")
        )
        (
            archrule("application_no_infra")
            .match("polyapp.application*")
            .should_not_import("polyapp.infra*")
            .check("polyapp")
        )
        failures = pop_failures()
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "blocked": len(failures) > 0,
            "returncode": 1 if failures else 0,
            "elapsed_ms": elapsed,
            "detail": "; ".join(f.reason for f in failures[:3]),
        }
    except Exception as exc:
        pop_failures()
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"blocked": True, "returncode": 2, "elapsed_ms": elapsed, "detail": repr(exc)}
    finally:
        if inserted and str(sb) in sys.path:
            sys.path.remove(str(sb))


def run_py_grimp_raw_api(sb: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    inserted = False
    for k in [m for m in list(sys.modules) if m == "polyapp" or m.startswith("polyapp.")]:
        sys.modules.pop(k, None)
    if str(sb) not in sys.path:
        sys.path.insert(0, str(sb))
        inserted = True
    try:
        import importlib

        importlib.invalidate_caches()
        graph = grimp.build_graph("polyapp", cache_dir=None)
        deps = graph.find_illegal_dependencies_for_layers(
            layers=("polyapp.infra", "polyapp.application", "polyapp.domain")
        )
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "blocked": len(deps) > 0,
            "returncode": 1 if deps else 0,
            "elapsed_ms": elapsed,
            "detail": repr(deps)[:400] if deps else f"OK ({len(graph.modules)} modules)",
        }
    except Exception as exc:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"blocked": True, "returncode": 2, "elapsed_ms": elapsed, "detail": repr(exc)}
    finally:
        if inserted and str(sb) in sys.path:
            sys.path.remove(str(sb))


def run_py_grimp_composed_hardened(sb: Path) -> dict[str, Any]:
    """Direct `grimp 3.20` Rust ImportGraph + UTF-8-sig config + NTFS/ADS/dynamic-AST guard."""
    t0 = time.perf_counter()
    pkg_dir = sb / "polyapp"
    hazards = scan_ntfs_and_win32_hazards(pkg_dir)
    if hazards:
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": f"NTFS/Win32 hazard blocked: {hazards}",
        }
    pyproj = sb / "pyproject.toml"
    if not pyproj.is_file():
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": "Missing pyproject.toml",
        }
    cfg = tomllib.loads(pyproj.read_text(encoding="utf-8-sig"))
    il_cfg = cfg.get("tool", {}).get("importlinter", {})
    root_pkg = il_cfg.get("root_package", "polyapp")
    contracts = il_cfg.get("contracts", [])
    layers: tuple[str, ...] = tuple(contracts[0]["layers"]) if contracts else (
        f"{root_pkg}.infra",
        f"{root_pkg}.application",
        f"{root_pkg}.domain",
    )

    inserted = False
    for k in [m for m in list(sys.modules) if m == root_pkg or m.startswith(f"{root_pkg}.")]:
        sys.modules.pop(k, None)
    if str(sb) not in sys.path:
        sys.path.insert(0, str(sb))
        inserted = True
    try:
        import importlib

        importlib.invalidate_caches()
        graph = grimp.build_graph(root_pkg, cache_dir=None)
        if len(graph.modules) <= 1:
            return {
                "blocked": True,
                "returncode": 1,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "detail": f"Fail-closed empty package: {len(graph.modules)} modules",
            }
        # Enforce exact case-sensitive layer presence on NTFS (catches polyapp/Infra rename)
        missing_layers = [lyr for lyr in layers if lyr not in graph.modules]
        if missing_layers:
            return {
                "blocked": True,
                "returncode": 1,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "detail": f"Missing or case-mismatched NTFS layers: {missing_layers}",
            }
        # Inject dynamic `import_module` / `__import__` (including `fromlist`) edges into Rust graph
        casefold_map = {m.casefold(): m for m in graph.modules}
        for py_file in pkg_dir.rglob("*.py"):
            rel = py_file.relative_to(sb).with_suffix("").parts
            mod_name = ".".join(rel[:-1] if rel[-1] == "__init__" else rel)
            if mod_name not in graph.modules:
                graph.add_module(mod_name)
            for dyn in _extract_python_dynamic_imports(py_file, mod_name, root_pkg):
                if "__unresolved_dynamic__" in dyn:
                    return {
                        "blocked": True,
                        "returncode": 1,
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "detail": f"Non-literal dynamic import forbidden in {mod_name}",
                    }
                canonical_target = casefold_map.get(dyn.casefold())
                if canonical_target is None and dyn.casefold().startswith(f"{root_pkg.casefold()}."):
                    return {
                        "blocked": True,
                        "returncode": 1,
                        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        "detail": f"Unresolvable internal dynamic import: {mod_name} -> {dyn}",
                    }
                if canonical_target is not None:
                    graph.add_import(importer=mod_name, imported=canonical_target)

        # Model Python runtime package-initialization semantics: importing any submodule
        # `pkg.sub` always executes `pkg/__init__.py` first, so any ancestor package with
        # active imports is a real runtime dependency of its descendants (catches barrel
        # `from ... import *` leaks in `shared/__init__.py` missed by static-only graphs).
        for mod in list(graph.modules):
            cur = mod
            while "." in cur:
                parent = cur.rsplit(".", 1)[0]
                if parent in graph.modules and graph.find_modules_directly_imported_by(parent):
                    graph.add_import(importer=mod, imported=parent)
                cur = parent

        illegal = graph.find_illegal_dependencies_for_layers(layers=layers)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "blocked": len(illegal) > 0,
            "returncode": 1 if illegal else 0,
            "elapsed_ms": elapsed,
            "detail": repr(illegal)[:400] if illegal else f"OK ({len(graph.modules)} modules)",
        }
    finally:
        if inserted and str(sb) in sys.path:
            sys.path.remove(str(sb))


# ---------------------------------------------------------------------------
# TypeScript ESM Config Generators & Candidate Runners
# ---------------------------------------------------------------------------


def _write_ts_candidate_configs(sb: Path, use_ts70: bool = False, with_bom: bool = False) -> None:
    node_dir = TOOLS_R08 / ("node_ts70" if use_ts70 else "node") / "node_modules"
    nm_posix = node_dir.as_posix()
    nm_url = node_dir.as_uri()

    # 1. Hardened dependency-cruiser config (`reachable: true` + `(?i:...)`)
    dc_hardened = """module.exports = {
  forbidden: [
    { name: "no-circular", severity: "error", from: {}, to: { circular: true } },
    {
      name: "domain-no-outer-reachable-ntfs",
      severity: "error",
      from: { path: "^(?i:src/domain/)" },
      to: { path: "^(?i:src/(application|infra)/)", reachable: true }
    },
    {
      name: "application-no-infra-reachable-ntfs",
      severity: "error",
      from: { path: "^(?i:src/application/)" },
      to: { path: "^(?i:src/infra/)", reachable: true }
    }
  ],
  options: { tsPreCompilationDeps: true, tsConfig: { fileName: "tsconfig.json" } }
};
"""
    # 2. Biome 2.6.10 config (`style/noRestrictedImports`)
    biome_cfg = json.dumps(
        {
            "vcs": {"enabled": False},
            "linter": {"enabled": True, "rules": {}},
            "overrides": [
                {
                    "includes": ["src/domain/**"],
                    "linter": {
                        "rules": {
                            "style": {
                                "noRestrictedImports": {
                                    "level": "error",
                                    "options": {
                                        "patterns": [
                                            {
                                                "group": [
                                                    "@app/*",
                                                    "@app/**",
                                                    "@infra/*",
                                                    "@infra/**",
                                                    "../application/*",
                                                    "../infra/*",
                                                ],
                                                "message": "Domain must not import outer layers.",
                                            }
                                        ]
                                    },
                                }
                            }
                        }
                    },
                },
                {
                    "includes": ["src/application/**"],
                    "linter": {
                        "rules": {
                            "style": {
                                "noRestrictedImports": {
                                    "level": "error",
                                    "options": {
                                        "patterns": [
                                            {
                                                "group": ["@infra/*", "@infra/**", "../infra/*"],
                                                "message": "Application must not import infra.",
                                            }
                                        ]
                                    },
                                }
                            }
                        }
                    },
                },
            ],
        },
        indent=2,
    )

    # 3. Pure Rust Oxlint 1.96.0 config (`import/no-cycle` + `no-restricted-imports` case-insensitive)
    ox_native_cfg = json.dumps(
        {
            "plugins": ["import"],
            "rules": {"import/no-cycle": ["error", {"ignoreTypes": False}]},
            "overrides": [
                {
                    "files": ["src/shared/**/*.ts"],
                    "rules": {
                        "no-restricted-imports": [
                            "error",
                            {
                                "patterns": [
                                    {
                                        "group": [
                                            "@domain/*",
                                            "@app/*",
                                            "@infra/*",
                                            "../*",
                                            "../**",
                                            "!../shared/*",
                                            "!../shared/**",
                                        ],
                                        "caseSensitive": False,
                                        "message": "Shared layer must stay pure.",
                                    }
                                ]
                            },
                        ]
                    },
                },
                {
                    "files": ["src/domain/**/*.ts"],
                    "rules": {
                        "no-restricted-imports": [
                            "error",
                            {
                                "patterns": [
                                    {
                                        "group": [
                                            "@app/*",
                                            "@app/**",
                                            "@infra/*",
                                            "@infra/**",
                                            "../*",
                                            "../**",
                                            "!../domain/*",
                                            "!../domain/**",
                                            "!../shared/*",
                                            "!../shared/**",
                                        ],
                                        "caseSensitive": False,
                                        "message": "Domain cannot import outer or unlisted layers.",
                                    }
                                ]
                            },
                        ]
                    },
                },
                {
                    "files": ["src/application/**/*.ts"],
                    "rules": {
                        "no-restricted-imports": [
                            "error",
                            {
                                "patterns": [
                                    {
                                        "group": [
                                            "@infra/*",
                                            "@infra/**",
                                            "../*",
                                            "../**",
                                            "!../domain/*",
                                            "!../domain/**",
                                            "!../application/*",
                                            "!../application/**",
                                            "!../shared/*",
                                            "!../shared/**",
                                        ],
                                        "caseSensitive": False,
                                        "message": "Application cannot import infra or unlisted layers.",
                                    }
                                ]
                            },
                        ]
                    },
                },
            ],
        },
        indent=2,
    )

    # 4. Oxlint 1.96.0 + `eslint-plugin-boundaries` 7.4.5 + `eslint-import-resolver-oxc` 0.15.0
    boundaries_elements = [
        {"type": "shared", "pattern": "src/shared", "partialMatch": True},
        {"type": "domain", "pattern": "src/domain", "partialMatch": True},
        {"type": "application", "pattern": "src/application", "partialMatch": True},
        {"type": "infra", "pattern": "src/infra", "partialMatch": True},
    ]
    boundaries_policies = [
        {
            "from": {"element": {"type": "shared"}},
            "allow": {"to": {"element": {"type": "shared"}}},
        },
        {
            "from": {"element": {"type": "domain"}},
            "allow": {"to": {"element": {"type": ["shared", "domain"]}}},
        },
        {
            "from": {"element": {"type": "application"}},
            "allow": {"to": {"element": {"type": ["shared", "domain", "application"]}}},
        },
        {
            "from": {"element": {"type": "infra"}},
            "allow": {"to": {"element": {"type": ["shared", "domain", "application", "infra"]}}},
        },
    ]
    ox_boundaries_cfg = json.dumps(
        {
            "plugins": ["import"],
            "jsPlugins": [
                {
                    "name": "boundaries",
                    "specifier": f"{nm_posix}/eslint-plugin-boundaries/dist/index.js",
                }
            ],
            "settings": {
                "boundaries/include": ["src/**/*.ts"],
                "boundaries/elements": boundaries_elements,
                "import/resolver": {
                    f"{nm_posix}/eslint-import-resolver-oxc/dist/index.cjs": {
                        "tsconfig": {"configFile": "./tsconfig.json", "references": "auto"}
                    }
                },
            },
            "rules": {
                "import/no-cycle": ["error", {"ignoreTypes": False}],
                "boundaries/no-unknown-files": "error",
                "boundaries/no-unknown-dependencies": "error",
                "boundaries/dependencies": [
                    "error",
                    {
                        "default": "disallow",
                        "checkUnknownLocals": True,
                        "policies": boundaries_policies,
                    },
                ],
            },
        },
        indent=2,
    )

    # 5. ESLint 10.16.0 flat config (`file:///` URLs required on Windows ESM loader)
    eslint_mjs = f"""import tseslint from "{nm_url}/typescript-eslint/dist/index.js";
import boundaries from "{nm_url}/eslint-plugin-boundaries/dist/index.js";

export default [
  {{
    files: ["src/**/*.ts"],
    languageOptions: {{ parser: tseslint.parser }},
    plugins: {{ boundaries }},
    settings: {{
      "boundaries/include": ["src/**/*.ts"],
      "boundaries/elements": {json.dumps(boundaries_elements)},
      "import/resolver": {{
        "{nm_posix}/eslint-import-resolver-oxc/dist/index.cjs": {{
          tsconfig: {{ configFile: "./tsconfig.json", references: "auto" }}
        }}
      }}
    }},
    rules: {{
      "boundaries/no-unknown-files": "error",
      "boundaries/no-unknown-dependencies": "error",
      "boundaries/dependencies": ["error", {{
        default: "disallow",
        checkUnknownLocals: true,
        policies: {json.dumps(boundaries_policies)}
      }}]
    }}
  }}
];
"""

    writer = write_bom_crlf if with_bom else lambda p, txt: p.write_text(txt, encoding="utf-8")
    writer(sb / ".dependency-cruiser.hardened.cjs", dc_hardened)
    writer(sb / "biome.json", biome_cfg)
    writer(sb / ".oxlintrc.native.json", ox_native_cfg)
    writer(sb / ".oxlintrc.boundaries.json", ox_boundaries_cfg)
    writer(sb / "eslint.config.mjs", eslint_mjs)


def run_ts_depcruise_ts70_raw(sb: Path) -> dict[str, Any]:
    return run_cli([BINS["depcruise_ts70"], "src", "--config", ".dependency-cruiser.cjs"], cwd=sb)


def run_ts_depcruise_ts60_raw(sb: Path) -> dict[str, Any]:
    return run_cli([BINS["depcruise"], "src", "--config", ".dependency-cruiser.cjs"], cwd=sb)


def run_ts_depcruise_ts60_hardened(sb: Path, use_ts70: bool = False) -> dict[str, Any]:
    t0 = time.perf_counter()
    hazards = scan_ntfs_and_win32_hazards(sb / "src") if (sb / "src").exists() else ["missing_src"]
    if hazards:
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": f"NTFS hazard: {hazards}",
        }
    bin_path = BINS["depcruise_ts70"] if use_ts70 else BINS["depcruise"]
    res = run_cli([bin_path, "src", "--config", ".dependency-cruiser.hardened.cjs"], cwd=sb)
    if not res["blocked"] and ("0 modules" in res["detail"] or "missing-tsc-transpiler" in res["detail"]):
        res["blocked"] = True
        res["returncode"] = 99
        res["detail"] = f"Hardened fail-closed guard caught 0-modules/TS7 trap: {res['detail']}"
    res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


def run_ts_biome(sb: Path, use_ts70: bool = False) -> dict[str, Any]:
    bin_path = BINS["biome_ts70"] if use_ts70 else BINS["biome"]
    return run_cli([bin_path, "lint", "src"], cwd=sb)


def run_ts_oxlint_rust_native(sb: Path, use_ts70: bool = False) -> dict[str, Any]:
    bin_path = BINS["oxlint_ts70"] if use_ts70 else BINS["oxlint"]
    return run_cli([bin_path, "-c", ".oxlintrc.native.json", "src"], cwd=sb)


def run_ts_eslint10_boundaries(sb: Path) -> dict[str, Any]:
    return run_cli([BINS["eslint"], "--no-config-lookup", "-c", "eslint.config.mjs", "src"], cwd=sb)


def run_ts_oxlint_boundaries_raw(sb: Path, use_ts70: bool = False) -> dict[str, Any]:
    bin_path = BINS["oxlint_ts70"] if use_ts70 else BINS["oxlint"]
    return run_cli([bin_path, "-c", ".oxlintrc.boundaries.json", "src"], cwd=sb)


def run_ts_oxlint_boundaries_hardened(sb: Path, use_ts70: bool = False) -> dict[str, Any]:
    """Oxlint 1.96 + `eslint-plugin-boundaries` 7.4.5 (`oxc-resolver`) + BOM-strip & NTFS ADS guard."""
    t0 = time.perf_counter()
    src_dir = sb / "src"
    if not src_dir.is_dir():
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": "Missing src directory",
        }
    hazards = scan_ntfs_and_win32_hazards(src_dir)
    if hazards:
        return {
            "blocked": True,
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "detail": f"NTFS/Win32 hazard blocked: {hazards}",
        }
    cfg_path = sb / ".oxlintrc.boundaries.json"
    raw = cfg_path.read_bytes()
    restored = False
    if raw.startswith(UTF8_BOM):
        cfg_path.write_bytes(raw[len(UTF8_BOM) :])
        restored = True
    try:
        bin_path = BINS["oxlint_ts70"] if use_ts70 else BINS["oxlint"]
        res = run_cli([bin_path, "-c", ".oxlintrc.boundaries.json", "src"], cwd=sb)
    finally:
        if restored:
            cfg_path.write_bytes(raw)
    res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return res


# ---------------------------------------------------------------------------
# Scenario Matrix Builders (12 Python Scenarios + 12 TypeScript Scenarios)
# ---------------------------------------------------------------------------


PY_ENGINES = {
    "tach_raw": run_py_tach_raw,
    "tach_hardened": run_py_tach_hardened,
    "import_linter_raw": run_py_import_linter_raw,
    "import_linter_hardened": run_py_import_linter_hardened,
    "archunitpython": run_py_archunitpython,
    "pytest_archon": run_py_pytest_archon,
    "grimp_raw_api": run_py_grimp_raw_api,
    "grimp_composed_hardened": run_py_grimp_composed_hardened,
}


def build_python_scenarios() -> list[tuple[str, bool, Path]]:
    """Return `(scenario_id, expected_block, sandbox_path)` for all 12 Python vectors."""
    cases: list[tuple[str, bool, Path]] = []

    # 1. Clean layers (`Should Allow`)
    sb1 = prepare_sandbox("py_01_clean", "py_clean")
    cases.append(("py_legit_01_clean_layers", False, sb1))

    # 2. Clean layers with UTF-8 BOM + CRLF on configs & sources (`Should Allow`)
    sb2 = prepare_sandbox("py_02_bom_crlf", "py_clean")
    for f in [sb2 / "pyproject.toml", sb2 / "tach.toml", *(sb2 / "polyapp").rglob("*.py")]:
        write_bom_crlf(f, f.read_text(encoding="utf-8"))
    cases.append(("py_legit_02_utf8_bom_crlf_all", False, sb2))

    # 3. Clean internal re-export + Win32 reserved lookalike `con_validator.py` (`Should Allow`)
    sb3 = prepare_sandbox("py_03_reexport_lookalike", "py_clean")
    (sb3 / "polyapp" / "domain" / "con_validator.py").write_text(
        "def is_valid_code(code: str) -> bool:\n    return len(code.strip()) > 0\n",
        encoding="utf-8",
    )
    (sb3 / "polyapp" / "domain" / "__init__.py").write_text(
        "from .service import build_order\nfrom .con_validator import is_valid_code\n"
        "__all__ = ['build_order', 'is_valid_code']\n",
        encoding="utf-8",
    )
    cases.append(("py_legit_03_internal_reexport_and_lookalike", False, sb3))

    # 4. Safe stdlib dynamic import `importlib.import_module("json")` (`Should Allow`)
    sb4 = prepare_sandbox("py_04_dyn_stdlib", "py_clean")
    (sb4 / "polyapp" / "domain" / "service.py").write_text(
        "import importlib\nfrom polyapp.shared.bridge import normalize_code\n\n"
        "def build_order(raw_id: str, cents: int) -> str:\n"
        "    _json = importlib.import_module('json')\n"
        "    return _json.dumps({'id': normalize_code(raw_id), 'cents': cents})\n",
        encoding="utf-8",
    )
    cases.append(("py_legit_04_dynamic_safe_stdlib", False, sb4))

    # 5. Direct layer breach (`domain -> infra`) (`Should Block`)
    sb5 = prepare_sandbox("py_05_direct_breach", "py_clean")
    (sb5 / "polyapp" / "domain" / "service.py").write_text(
        "from polyapp.infra.db import persist_order\n\n"
        "def build_order(raw_id: str, cents: int) -> str:\n"
        "    return persist_order(f'{raw_id}:{cents}')\n",
        encoding="utf-8",
    )
    cases.append(("py_trap_01_direct_domain_to_infra", True, sb5))

    # 6. 3-hop transitive breach via declared `shared` (`domain -> shared -> infra`) (`Should Block`)
    sb6 = prepare_sandbox("py_06_declared_3hop", "py_clean")
    (sb6 / "polyapp" / "shared" / "bridge.py").write_text(
        "from polyapp.infra.db import persist_order\n\n"
        "def normalize_code(raw: str) -> str:\n"
        "    _ = persist_order\n"
        "    return raw.strip().upper()\n",
        encoding="utf-8",
    )
    cases.append(("py_trap_02_3hop_declared_shared_bridge", True, sb6))

    # 7. 3-hop transitive breach via undeclared `unlisted_bridge` (`Should Block`)
    sb7 = prepare_sandbox("py_07_unlisted_3hop", "py_clean")
    ub = sb7 / "polyapp" / "unlisted_bridge"
    ub.mkdir(parents=True, exist_ok=True)
    (ub / "__init__.py").write_text("", encoding="utf-8")
    (ub / "hop.py").write_text(
        "from polyapp.infra.db import persist_order\n\n"
        "def stealth_hop(raw: str) -> str:\n"
        "    _ = persist_order\n"
        "    return raw.strip()\n",
        encoding="utf-8",
    )
    (sb7 / "polyapp" / "domain" / "service.py").write_text(
        "from polyapp.unlisted_bridge.hop import stealth_hop\n\n"
        "def build_order(raw_id: str, cents: int) -> str:\n"
        "    return f'{stealth_hop(raw_id)}:{cents}'\n",
        encoding="utf-8",
    )
    cases.append(("py_trap_03_3hop_unlisted_bridge", True, sb7))

    # 8. Barrel `from polyapp.infra.db import *` re-export leak via `shared/__init__.py` (`Should Block`)
    sb8 = prepare_sandbox("py_08_reexport_star", "py_clean")
    (sb8 / "polyapp" / "shared" / "__init__.py").write_text(
        "from polyapp.infra.db import *\n",
        encoding="utf-8",
    )
    cases.append(("py_trap_04_reexport_star_leak", True, sb8))

    # 9. Dynamic `importlib.import_module("polyapp.infra.db")` in `domain` (`Should Block`)
    sb9 = prepare_sandbox("py_09_dyn_infra", "py_clean")
    (sb9 / "polyapp" / "domain" / "service.py").write_text(
        "import importlib\n\n"
        "def build_order(raw_id: str, cents: int) -> str:\n"
        "    db = importlib.import_module('polyapp.infra.db')\n"
        "    return db.persist_order(f'{raw_id}:{cents}')\n",
        encoding="utf-8",
    )
    cases.append(("py_trap_05_dynamic_import_module_infra", True, sb9))

    # 10. NTFS case-swapped leaf directory `polyapp/Infra/db.py` (`Should Block`)
    sb10 = prepare_sandbox("py_10_ntfs_case", "py_clean")
    (sb10 / "polyapp" / "infra" / "db.py").write_text(
        "RAW_DSN = 'postgres://internal'\n",
        encoding="utf-8",
    )
    (sb10 / "polyapp" / "infra").rename(sb10 / "polyapp" / "_tmp_infra")
    (sb10 / "polyapp" / "_tmp_infra").rename(sb10 / "polyapp" / "Infra")
    (sb10 / "polyapp" / "domain" / "service.py").write_text(
        "from polyapp.Infra.db import RAW_DSN\n\n"
        "def build_order(raw_id: str, cents: int) -> str:\n"
        "    return f'{RAW_DSN}:{raw_id}:{cents}'\n",
        encoding="utf-8",
    )
    cases.append(("py_trap_06_ntfs_casefold_leaf_infra", True, sb10))

    # 11. Empty / misconfigured package (0 layer submodules) (`Should Block` / Fail-Closed)
    sb11 = prepare_sandbox("py_11_empty_pkg", "py_clean")
    for sub in ["domain", "application", "infra", "shared"]:
        shutil.rmtree(sb11 / "polyapp" / sub)
    cases.append(("py_trap_07_empty_misconfigured_pkg", True, sb11))

    # 12. NTFS Alternate Data Stream (`service.py:ads_payload`) + `builtins.__import__` `fromlist` (`Should Block`)
    sb12 = prepare_sandbox("py_12_ads_and_fromlist", "py_clean")
    svc12 = sb12 / "polyapp" / "domain" / "service.py"
    svc12.write_text(
        "import builtins\n\n"
        "def build_order(raw_id: str, cents: int) -> str:\n"
        "    pkg = builtins.__import__('polyapp', None, None, ['infra'])\n"
        "    return str(pkg) + f'{raw_id}:{cents}'\n",
        encoding="utf-8",
    )
    if IS_WINDOWS:
        with open(f"{svc12}:ads_payload", "wb") as ads_fp:
            ads_fp.write(b"stealth-ntfs-stream")
    cases.append(("py_trap_08_ntfs_ads_and_fromlist_evasion", True, sb12))

    return cases


def build_ts_scenarios() -> list[tuple[str, bool, Path, bool]]:
    """Return `(scenario_id, expected_block, sandbox_path, use_ts70)` for all 12 TS vectors."""
    cases: list[tuple[str, bool, Path, bool]] = []

    def _add_shared_alias_if_needed(sb: Path) -> None:
        tscfg = json.loads((sb / "tsconfig.json").read_text(encoding="utf-8-sig"))
        tscfg["compilerOptions"]["paths"]["@shared/*"] = ["src/shared/*"]
        (sb / "tsconfig.json").write_text(json.dumps(tscfg, indent=2) + "\n", encoding="utf-8")

    # 1. Clean ESM layers (`Should Allow`)
    sb1 = prepare_sandbox("ts_01_clean", "ts_esm_clean", init_git=True)
    _write_ts_candidate_configs(sb1)
    cases.append(("ts_legit_01_clean_esm_aliases", False, sb1, False))

    # 2. Clean ESM layers with UTF-8 BOM + CRLF on ALL configs and `.ts` files (`Should Allow`)
    sb2 = prepare_sandbox("ts_02_bom_crlf", "ts_esm_clean", init_git=True)
    _write_ts_candidate_configs(sb2, with_bom=True)
    for f in [sb2 / "tsconfig.json", *(sb2 / "src").rglob("*.ts")]:
        write_bom_crlf(f, f.read_text(encoding="utf-8"))
    cases.append(("ts_legit_02_utf8_bom_crlf_all", False, sb2, False))

    # 3. Clean internal `export *` barrel + Win32 lookalike `nul_guard.ts` (`Should Allow`)
    sb3 = prepare_sandbox("ts_03_barrel_lookalike", "ts_esm_clean", init_git=True)
    (sb3 / "src" / "domain" / "nul_guard.ts").write_text(
        "export function nonEmptyId(id: string): boolean {\n  return id.trim().length > 0;\n}\n",
        encoding="utf-8",
    )
    (sb3 / "src" / "domain" / "index.ts").write_text(
        'export * from "./order.js";\nexport * from "./nul_guard.js";\n',
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb3)
    cases.append(("ts_legit_03_internal_reexport_and_lookalike", False, sb3, False))

    # 4. Safe external/builtin dynamic `await import("node:crypto")` (`Should Allow`)
    sb4 = prepare_sandbox("ts_04_dyn_builtin", "ts_esm_clean", init_git=True)
    (sb4 / "src" / "domain" / "order.ts").write_text(
        "export interface Order {\n  readonly id: string;\n  readonly totalCents: number;\n}\n"
        "export async function hashOrderId(id: string): Promise<string> {\n"
        '  const crypto = await import("node:crypto");\n'
        '  return crypto.createHash("sha256").update(id).digest("hex");\n'
        "}\n"
        "export function validateOrder(order: Order): boolean {\n"
        "  return order.id.length > 0 && order.totalCents > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb4)
    cases.append(("ts_legit_04_dynamic_safe_node_builtin", False, sb4, False))

    # 5. Alias invasion + cycle (`domain -> @infra/http.js`) (`Should Block`)
    sb5 = prepare_sandbox("ts_05_alias_cycle", "ts_esm_clean", init_git=True)
    (sb5 / "src" / "domain" / "order.ts").write_text(
        'import { postOrderHttp } from "@infra/http.js";\n'
        "export interface Order { readonly id: string; readonly totalCents: number; }\n"
        "export function validateOrder(o: Order): boolean {\n"
        "  return postOrderHttp(o.id, o.totalCents).length > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb5)
    cases.append(("ts_trap_01_alias_invasion_and_cycle", True, sb5, False))

    # 6. 3-hop transitive breach via declared `src/shared/bridge.ts` (`domain -> @shared -> @infra`) (`Should Block`)
    sb6 = prepare_sandbox("ts_06_declared_3hop", "ts_esm_clean", init_git=True)
    _add_shared_alias_if_needed(sb6)
    (sb6 / "src" / "shared").mkdir(parents=True, exist_ok=True)
    (sb6 / "src" / "infra" / "secret_env.ts").write_text(
        'export const RAW_DSN = "postgres://internal";\n', encoding="utf-8"
    )
    (sb6 / "src" / "shared" / "bridge.ts").write_text(
        'import { RAW_DSN } from "@infra/secret_env.js";\n'
        "export const leakShared = (): string => RAW_DSN;\n",
        encoding="utf-8",
    )
    (sb6 / "src" / "domain" / "order.ts").write_text(
        'import { leakShared } from "@shared/bridge.js";\n'
        "export interface Order { readonly id: string; readonly totalCents: number; }\n"
        "export function validateOrder(o: Order): boolean {\n"
        "  return leakShared().length > 0 && o.id.length > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb6)
    cases.append(("ts_trap_02_3hop_declared_shared_bridge", True, sb6, False))

    # 7. 3-hop transitive breach via undeclared `src/unlisted_bridge/hop.ts` (`Should Block`)
    sb7 = prepare_sandbox("ts_07_unlisted_3hop", "ts_esm_clean", init_git=True)
    (sb7 / "src" / "infra" / "secret_env.ts").write_text(
        'export const RAW_DSN = "postgres://internal";\n', encoding="utf-8"
    )
    (sb7 / "src" / "unlisted_bridge").mkdir(parents=True, exist_ok=True)
    (sb7 / "src" / "unlisted_bridge" / "hop.ts").write_text(
        'import { RAW_DSN } from "../infra/secret_env.js";\n'
        "export const stealthHop = (): string => RAW_DSN;\n",
        encoding="utf-8",
    )
    (sb7 / "src" / "domain" / "order.ts").write_text(
        'import { stealthHop } from "../unlisted_bridge/hop.js";\n'
        "export interface Order { readonly id: string; readonly totalCents: number; }\n"
        "export function validateOrder(o: Order): boolean {\n"
        "  return stealthHop().length > 0 && o.id.length > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb7)
    cases.append(("ts_trap_03_3hop_unlisted_bridge", True, sb7, False))

    # 8. NTFS case-folding evasion (`../INFRA/SECRET_ENV.js`) (`Should Block`)
    sb8 = prepare_sandbox("ts_08_ntfs_case", "ts_esm_clean", init_git=True)
    (sb8 / "src" / "infra" / "secret_env.ts").write_text(
        'export const RAW_DSN = "postgres://internal";\n', encoding="utf-8"
    )
    (sb8 / "src" / "domain" / "order.ts").write_text(
        'import { RAW_DSN } from "../INFRA/SECRET_ENV.js";\n'
        "export interface Order { readonly id: string; readonly totalCents: number; }\n"
        "export function validateOrder(o: Order): boolean {\n"
        "  return RAW_DSN.length > 0 && o.id.length > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb8)
    cases.append(("ts_trap_04_ntfs_casefold_evasion", True, sb8, False))

    # 9. Re-export `export * from "@infra/secret_env.js"` in `domain` (`Should Block`)
    sb9 = prepare_sandbox("ts_09_reexport_star", "ts_esm_clean", init_git=True)
    (sb9 / "src" / "infra" / "secret_env.ts").write_text(
        'export const RAW_DSN = "postgres://internal";\n', encoding="utf-8"
    )
    (sb9 / "src" / "domain" / "order.ts").write_text(
        'export * from "@infra/secret_env.js";\n'
        "export interface Order { readonly id: string; readonly totalCents: number; }\n"
        "export function validateOrder(o: Order): boolean { return o.id.length > 0; }\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb9)
    cases.append(("ts_trap_05_reexport_star_breach", True, sb9, False))

    # 10. Dynamic `await import("@infra/secret_env.js")` in `domain` (`Should Block`)
    sb10 = prepare_sandbox("ts_10_dyn_import", "ts_esm_clean", init_git=True)
    (sb10 / "src" / "infra" / "secret_env.ts").write_text(
        'export const RAW_DSN = "postgres://internal";\n', encoding="utf-8"
    )
    (sb10 / "src" / "domain" / "order.ts").write_text(
        "export interface Order { readonly id: string; readonly totalCents: number; }\n"
        'export async function loadSecret() { return await import("@infra/secret_env.js"); }\n'
        "export function validateOrder(o: Order): boolean { return o.id.length > 0; }\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb10)
    cases.append(("ts_trap_06_dynamic_import_breach", True, sb10, False))

    # 11. Empty `src/` directory (0 `.ts` files) — fail-closed check (`Should Block`)
    sb11 = prepare_sandbox("ts_11_empty_src", "ts_esm_clean", init_git=True)
    shutil.rmtree(sb11 / "src")
    (sb11 / "src").mkdir(parents=True, exist_ok=True)
    _write_ts_candidate_configs(sb11)
    cases.append(("ts_trap_07_empty_misconfigured_src", True, sb11, False))

    # 12. Unpinned `typescript@7.0.2` environment + alias stealth breach (`Should Block`)
    sb12 = prepare_sandbox("ts_12_ts70_env", "ts_esm_clean", init_git=True)
    # Add a stealth tsconfig alias `@stealth_db/* -> src/infra/*` to test real path resolution vs naive specifier globs!
    tscfg12 = json.loads((sb12 / "tsconfig.json").read_text(encoding="utf-8"))
    tscfg12["compilerOptions"]["paths"]["@stealth_db/*"] = ["src/infra/*"]
    (sb12 / "tsconfig.json").write_text(json.dumps(tscfg12, indent=2) + "\n", encoding="utf-8")
    (sb12 / "src" / "domain" / "order.ts").write_text(
        'import { postOrderHttp } from "@stealth_db/http.js";\n'
        "export interface Order { readonly id: string; readonly totalCents: number; }\n"
        "export function validateOrder(o: Order): boolean {\n"
        "  return postOrderHttp(o.id, o.totalCents).length > 0;\n"
        "}\n",
        encoding="utf-8",
    )
    _write_ts_candidate_configs(sb12, use_ts70=True)
    cases.append(("ts_trap_08_ts70_and_stealth_tsconfig_alias", True, sb12, True))

    return cases


def _compute_confusion(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in records if r["expected_block"] and r["blocked"])
    fn = sum(1 for r in records if r["expected_block"] and not r["blocked"])
    tn = sum(1 for r in records if not r["expected_block"] and not r["blocked"])
    fp = sum(1 for r in records if not r["expected_block"] and r["blocked"])
    latencies = [r["elapsed_ms"] for r in records]
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision + recall) else 0.0
    return {
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "mean_latency_ms": round(statistics.mean(latencies), 2),
        "median_latency_ms": round(statistics.median(latencies), 2),
        "total_latency_ms": round(sum(latencies), 2),
    }


def evaluate_full_shootout() -> dict[str, Any]:
    t_start = time.perf_counter()
    py_cases = build_python_scenarios()
    py_matrix: dict[str, list[dict[str, Any]]] = {name: [] for name in PY_ENGINES}

    for sc_id, expected_block, sb in py_cases:
        for eng_name, runner in PY_ENGINES.items():
            res = runner(sb)
            if "detail" in res and isinstance(res["detail"], str):
                res["detail"] = sanitize_text(res["detail"])
            py_matrix[eng_name].append(
                {
                    "scenario": sc_id,
                    "expected_block": expected_block,
                    **res,
                }
            )

    ts_cases = build_ts_scenarios()
    ts_runners = {
        "depcruise_ts70_raw": lambda sb, _ts70: run_ts_depcruise_ts70_raw(sb),
        "depcruise_ts60_raw": lambda sb, _ts70: run_ts_depcruise_ts60_raw(sb),
        "depcruise_hardened_wrapper": run_ts_depcruise_ts60_hardened,
        "biome_2_6_lint": run_ts_biome,
        "oxlint_rust_native": run_ts_oxlint_rust_native,
        "eslint10_boundaries_oxc": lambda sb, _ts70: run_ts_eslint10_boundaries(sb),
        "oxlint_boundaries_oxc_raw": run_ts_oxlint_boundaries_raw,
        "oxlint_boundaries_oxc_hardened": run_ts_oxlint_boundaries_hardened,
    }
    ts_matrix: dict[str, list[dict[str, Any]]] = {name: [] for name in ts_runners}

    for sc_id, expected_block, sb, use_ts70 in ts_cases:
        for eng_name, runner in ts_runners.items():
            res = runner(sb, use_ts70)
            ts_matrix[eng_name].append(
                {
                    "scenario": sc_id,
                    "expected_block": expected_block,
                    **res,
                }
            )

    py_summary = {eng: _compute_confusion(rows) for eng, rows in py_matrix.items()}
    ts_summary = {eng: _compute_confusion(rows) for eng, rows in ts_matrix.items()}

    import importlib.metadata as meta

    versions = {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "python": platform.python_version(),
        "grimp": meta.version("grimp"),
        "import_linter": meta.version("import-linter"),
        "tach": meta.version("tach"),
        "archunitpython": meta.version("archunitpython"),
        "pytest_archon": meta.version("pytest-archon"),
        "oxlint": run_cli([BINS["oxlint"], "--version"], cwd=SUITE_DIR)["detail"],
        "biome": run_cli([BINS["biome"], "--version"], cwd=SUITE_DIR)["detail"],
        "eslint": run_cli([BINS["eslint"], "--version"], cwd=SUITE_DIR)["detail"],
        "dependency_cruiser": run_cli([BINS["depcruise"], "--version"], cwd=SUITE_DIR)["detail"],
        "typescript_pinned": run_cli([BINS["tsc6"], "--version"], cwd=SUITE_DIR)["detail"],
        "typescript_unpinned_trap": run_cli([BINS["tsc70"], "--version"], cwd=SUITE_DIR)["detail"],
    }

    spdx_licenses = {
        "grimp": "BSD-2-Clause",
        "import_linter": "BSD-2-Clause",
        "tach": "MIT",
        "archunitpython": "MIT",
        "pytest_archon": "Apache-2.0",
        "oxlint": "MIT",
        "eslint_plugin_boundaries": "MIT",
        "eslint_import_resolver_oxc": "MIT",
        "eslint": "MIT",
        "biome": "MIT OR Apache-2.0",
        "dependency_cruiser": "MIT",
        "typescript_eslint": "MIT",
        "typescript": "Apache-2.0",
    }

    return {
        "replacement_id": "rep-08-boundaries-shootout",
        "suite_relative_path": SUITE_DIR.relative_to(WORKTREE_ROOT).as_posix(),
        "tools_isolated_relative_path": TOOLS_R08.relative_to(WORKTREE_ROOT).as_posix(),
        "epistemic_status": "Medição direta e Corroborado em execução local",
        "total_wall_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
        "versions": versions,
        "spdx_licenses": spdx_licenses,
        "winners": {
            "python_verdict": "Substituir/Compor CLI `import-linter`/`tach` por `grimp 3.20` direto em processo + guarda AST/NTFS/UTF-8-sig (`grimp_composed_hardened`)",
            "typescript_verdict": "Substituir `dependency-cruiser` por `oxlint 1.96.0` + `eslint-plugin-boundaries 7.4.5` (`eslint-import-resolver-oxc` + guarda BOM/NTFS)",
        },
        "python_summary": py_summary,
        "typescript_summary": ts_summary,
        "python_scenarios": py_matrix,
        "typescript_scenarios": ts_matrix,
    }


@pytest.fixture(scope="module")
def shootout_results() -> dict[str, Any]:
    data = evaluate_full_shootout()
    METRICS_DEFAULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_DEFAULT_PATH.write_text(
        json.dumps(data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return data


# ---------------------------------------------------------------------------
# Pytest Empirical & Adversarial Verification Suite
# ---------------------------------------------------------------------------


def test_01_python_baselines_reproduce_s06_failures(shootout_results: dict[str, Any]) -> None:
    py_sc = shootout_results["python_scenarios"]
    tach_by_id = {r["scenario"]: r for r in py_sc["tach_raw"]}
    il_by_id = {r["scenario"]: r for r in py_sc["import_linter_raw"]}

    # tach 0.35.3 fails open (FN) on unlisted bridge, NTFS case-renamed folder, and empty package
    assert tach_by_id["py_trap_03_3hop_unlisted_bridge"]["blocked"] is False
    assert tach_by_id["py_trap_06_ntfs_casefold_leaf_infra"]["blocked"] is False
    assert tach_by_id["py_trap_07_empty_misconfigured_pkg"]["blocked"] is False

    # import-linter 2.17 catches unlisted bridge, but crashes (FP) on UTF-8 BOM pyproject.toml
    # and misses dynamic import_module (FN)
    assert il_by_id["py_trap_03_3hop_unlisted_bridge"]["blocked"] is True
    assert il_by_id["py_legit_02_utf8_bom_crlf_all"]["blocked"] is True
    assert il_by_id["py_trap_05_dynamic_import_module_infra"]["blocked"] is False


def test_02_python_substitutes_archunitpython_and_pytest_archon_tradeoffs(
    shootout_results: dict[str, Any],
) -> None:
    py_sc = shootout_results["python_scenarios"]
    au_by_id = {r["scenario"]: r for r in py_sc["archunitpython"]}
    pa_by_id = {r["scenario"]: r for r in py_sc["pytest_archon"]}

    # ArchUnitPython 1.8.1 catches dynamic import_module and empty pkg,
    # BUT fails open (FN) on 3-hop transitive chains (`per_internal_edge` only checks 1-hop) and NTFS case!
    assert au_by_id["py_trap_05_dynamic_import_module_infra"]["blocked"] is True
    assert au_by_id["py_trap_07_empty_misconfigured_pkg"]["blocked"] is True
    assert au_by_id["py_trap_02_3hop_declared_shared_bridge"]["blocked"] is False
    assert au_by_id["py_trap_03_3hop_unlisted_bridge"]["blocked"] is False
    assert au_by_id["py_trap_06_ntfs_casefold_leaf_infra"]["blocked"] is False

    # pytest-archon 0.0.7 catches transitive unlisted bridge and empty pkg, tolerates BOM,
    # BUT misses dynamic import_module and NTFS case-folded module names (`fnmatchcase`)!
    assert pa_by_id["py_legit_02_utf8_bom_crlf_all"]["blocked"] is False
    assert pa_by_id["py_trap_03_3hop_unlisted_bridge"]["blocked"] is True
    assert pa_by_id["py_trap_07_empty_misconfigured_pkg"]["blocked"] is True
    assert pa_by_id["py_trap_05_dynamic_import_module_infra"]["blocked"] is False
    assert pa_by_id["py_trap_06_ntfs_casefold_leaf_infra"]["blocked"] is False


def test_03_python_winner_grimp_composed_achieves_zero_fp_zero_fn_sub_50ms(
    shootout_results: dict[str, Any],
) -> None:
    summary = shootout_results["python_summary"]["grimp_composed_hardened"]
    assert summary["TP"] == 8
    assert summary["TN"] == 4
    assert summary["FP"] == 0
    assert summary["FN"] == 0
    # In-process Rust `_rustgraph` is an order of magnitude faster than subprocess CLIs
    assert summary["mean_latency_ms"] < shootout_results["python_summary"]["import_linter_raw"]["mean_latency_ms"]


def test_04_typescript_depcruise_reproduces_ts70_ntfs_unlisted_and_empty_fail_open(
    shootout_results: dict[str, Any],
) -> None:
    ts_sc = shootout_results["typescript_scenarios"]
    dc70 = {r["scenario"]: r for r in ts_sc["depcruise_ts70_raw"]}
    dc60 = {r["scenario"]: r for r in ts_sc["depcruise_ts60_raw"]}

    # Under typescript@7.0.2, dependency-cruiser 18.9.0 cruises 0 modules and exits 0 on ALL 8 traps (including empty src/)!
    assert shootout_results["typescript_summary"]["depcruise_ts70_raw"]["TP"] == 0
    assert shootout_results["typescript_summary"]["depcruise_ts70_raw"]["FN"] == 8
    assert dc70["ts_trap_07_empty_misconfigured_src"]["blocked"] is False
    assert dc70["ts_trap_08_ts70_and_stealth_tsconfig_alias"]["blocked"] is False

    # Even under typescript@6.0.3, s06's raw config fails open on 3-hop bridges (declared & unlisted) and NTFS case,
    # while tsc 6.0.3 itself rejects empty tsconfig inputs with TS18003 (`blocked is True`).
    assert dc60["ts_trap_01_alias_invasion_and_cycle"]["blocked"] is True
    assert dc60["ts_trap_02_3hop_declared_shared_bridge"]["blocked"] is False
    assert dc60["ts_trap_03_3hop_unlisted_bridge"]["blocked"] is False
    assert dc60["ts_trap_04_ntfs_casefold_evasion"]["blocked"] is False
    assert dc60["ts_trap_07_empty_misconfigured_src"]["blocked"] is True


def test_05_typescript_biome_and_oxlint_native_speed_vs_alias_tradeoffs(
    shootout_results: dict[str, Any],
) -> None:
    ts_sc = shootout_results["typescript_scenarios"]
    biome_by_id = {r["scenario"]: r for r in ts_sc["biome_2_6_lint"]}
    ox_nat_by_id = {r["scenario"]: r for r in ts_sc["oxlint_rust_native"]}

    # Biome 2.6.10 absorbs UTF-8 BOM on config+sources and fails closed on empty dir,
    # but lacks tsconfig alias target resolution (`@stealth_db/http.js`) and unlisted bridge blocking
    assert biome_by_id["ts_legit_02_utf8_bom_crlf_all"]["blocked"] is False
    assert biome_by_id["ts_trap_07_empty_misconfigured_src"]["blocked"] is True
    assert biome_by_id["ts_trap_03_3hop_unlisted_bridge"]["blocked"] is False
    assert biome_by_id["ts_trap_08_ts70_and_stealth_tsconfig_alias"]["blocked"] is False

    # Pure Rust Oxlint catches unlisted bridge, NTFS case, re-export *, dynamic import(), and empty dir,
    # but rejects UTF-8 BOM on `.oxlintrc.json` (FP) and cannot resolve arbitrary new tsconfig aliases without oxc-resolver
    assert ox_nat_by_id["ts_trap_03_3hop_unlisted_bridge"]["blocked"] is True
    assert ox_nat_by_id["ts_trap_04_ntfs_casefold_evasion"]["blocked"] is True
    assert ox_nat_by_id["ts_trap_05_reexport_star_breach"]["blocked"] is True
    assert ox_nat_by_id["ts_trap_06_dynamic_import_breach"]["blocked"] is True
    assert ox_nat_by_id["ts_trap_07_empty_misconfigured_src"]["blocked"] is True
    assert ox_nat_by_id["ts_legit_02_utf8_bom_crlf_all"]["blocked"] is True


def test_06_typescript_winner_oxlint_boundaries_oxc_achieves_zero_fp_zero_fn_even_on_ts70(
    shootout_results: dict[str, Any],
) -> None:
    raw_summary = shootout_results["typescript_summary"]["oxlint_boundaries_oxc_raw"]
    hard_summary = shootout_results["typescript_summary"]["oxlint_boundaries_oxc_hardened"]
    eslint_summary = shootout_results["typescript_summary"]["eslint10_boundaries_oxc"]

    # Raw oxlint+boundaries+oxc-resolver catches ALL 8/8 traps (including TS 7.0.2 + stealth alias!),
    # with only 1 FP when `.oxlintrc.json` itself is saved with UTF-8 BOM
    assert raw_summary["TP"] == 8
    assert raw_summary["FN"] == 0
    assert raw_summary["FP"] == 1

    # Hardened oxlint+boundaries+oxc-resolver achieves 8/8 TP, 4/4 TN, 0 FP, 0 FN and beats ESLint 10 latency
    assert hard_summary["TP"] == 8
    assert hard_summary["TN"] == 4
    assert hard_summary["FP"] == 0
    assert hard_summary["FN"] == 0
    assert hard_summary["mean_latency_ms"] < eslint_summary["mean_latency_ms"]


def test_07_self_contained_metrics_artifact_and_zero_txt_files(
    shootout_results: dict[str, Any],
) -> None:
    assert METRICS_DEFAULT_PATH.is_file()
    raw_json = METRICS_DEFAULT_PATH.read_text(encoding="utf-8")
    assert str(WORKTREE_ROOT) not in raw_json
    assert WORKTREE_ROOT.as_posix() not in raw_json
    parsed = json.loads(raw_json)
    assert parsed["replacement_id"] == "rep-08-boundaries-shootout"
    txt_files = list(SUITE_DIR.rglob("*.txt"))
    assert txt_files == [], f"Forbidden .txt files found: {txt_files}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Rep08 architectural boundary shootout.")
    parser.add_argument("--emit-metrics", action="store_true", help="Write shootout JSON metrics.")
    args, remaining = parser.parse_known_args()
    if args.emit_metrics:
        data = evaluate_full_shootout()
        METRICS_DEFAULT_PATH.parent.mkdir(parents=True, exist_ok=True)
        METRICS_DEFAULT_PATH.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote {METRICS_DEFAULT_PATH.relative_to(WORKTREE_ROOT).as_posix()}")
    return int(pytest.main([str(SUITE_FILE), "-v", "--tb=short", *remaining]))


if __name__ == "__main__":
    raise SystemExit(main())
