#!/usr/bin/env python3
"""Blind Spot 4 verifier: Static AST auditor + Python 3.14 runtime sys.addaudithook runner.

1. Static AST pass scans Python sources for non-literal importlib.import_module(),
   __import__(), getattr(), and any eval()/exec() outside allowlist.json.
2. Runtime pass executes pytest in an isolated subprocess with runtime_audit_hook
   registered via -p runtime_audit_hook, capturing all runtime dynamic imports and
   blocking any module not in allowlist['allowed_runtime_modules'].
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
TMP_ROOT = BENCH_ROOT / ".tmp_runs" / "s09"


def resolve_python_bin() -> Path:
    venv_win = BENCH_ROOT / ".venv" / "Scripts" / "python.exe"
    venv_posix = BENCH_ROOT / ".venv" / "bin" / "python"
    if venv_win.is_file():
        return venv_win
    if venv_posix.is_file():
        return venv_posix
    return Path(sys.executable).resolve()


def _is_literal_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


class DynamicDispatchAstVisitor(ast.NodeVisitor):
    def __init__(self, rel_file: str, allowed_sites: set[tuple[str, str, str]]) -> None:
        self.rel_file = rel_file
        self.allowed_sites = allowed_sites
        self.scope_stack: list[str] = []
        self.findings: list[dict[str, Any]] = []
        self.violations: list[dict[str, Any]] = []

    @property
    def current_qualname(self) -> str:
        return ".".join(self.scope_stack) if self.scope_stack else "<module>"

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._call_name(node.func)
        qual = self.current_qualname

        if call_name in {"importlib.import_module", "import_module", "__import__"}:
            arg0 = node.args[0] if node.args else None
            is_literal = arg0 is not None and _is_literal_str(arg0)
            site_key = (self.rel_file, qual, "import_module")
            allowlisted = site_key in self.allowed_sites
            record = {
                "file": self.rel_file,
                "line": node.lineno,
                "qualname": qual,
                "kind": "import_module",
                "call": call_name,
                "literal_target": arg0.value if is_literal and isinstance(arg0, ast.Constant) else None,
                "is_literal": is_literal,
                "allowlisted": allowlisted,
            }
            self.findings.append(record)
            if not is_literal and not allowlisted:
                self.violations.append(
                    {
                        **record,
                        "reason": "unallowlisted_non_literal_import_module",
                    }
                )

        elif call_name == "getattr":
            attr_arg = node.args[1] if len(node.args) >= 2 else None
            is_literal = attr_arg is not None and _is_literal_str(attr_arg)
            site_key = (self.rel_file, qual, "getattr")
            allowlisted = site_key in self.allowed_sites
            record = {
                "file": self.rel_file,
                "line": node.lineno,
                "qualname": qual,
                "kind": "getattr",
                "call": "getattr",
                "literal_target": attr_arg.value if is_literal and isinstance(attr_arg, ast.Constant) else None,
                "is_literal": is_literal,
                "allowlisted": allowlisted,
            }
            self.findings.append(record)
            if not is_literal and not allowlisted:
                self.violations.append(
                    {
                        **record,
                        "reason": "unallowlisted_non_literal_getattr",
                    }
                )

        elif call_name in {"eval", "exec"}:
            rec = {
                "file": self.rel_file,
                "line": node.lineno,
                "qualname": qual,
                "kind": call_name,
                "reason": "forbidden_dynamic_code_execution",
            }
            self.findings.append(rec)
            self.violations.append(rec)

        self.generic_visit(node)

    @staticmethod
    def _call_name(func: ast.AST) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name):
                return f"{func.value.id}.{func.attr}"
            if isinstance(func.value, ast.Attribute) and isinstance(func.value.value, ast.Name):
                return f"{func.value.value.id}.{func.value.attr}.{func.attr}"
        return ""


def audit_ast_directory(project_root: Path, allowlist_path: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    cfg = json.loads(allowlist_path.read_text(encoding="utf-8-sig"))
    allowed_sites = {
        (item["file"], item["qualname"], item["kind"])
        for item in cfg.get("allowed_ast_callsites", [])
    }

    findings: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    for py_file in sorted(project_root.rglob("*.py")):
        if "__pycache__" in py_file.parts or ".pytest_cache" in py_file.parts:
            continue
        rel = py_file.resolve().relative_to(project_root.resolve()).as_posix()
        source = py_file.read_text(encoding="utf-8-sig")
        tree = ast.parse(source, filename=rel)
        visitor = DynamicDispatchAstVisitor(rel, allowed_sites)
        visitor.visit(tree)
        findings.extend(visitor.findings)
        violations.extend(visitor.violations)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "returncode": 1 if violations else 0,
        "elapsed_ms": elapsed_ms,
        "finding_count": len(findings),
        "violation_count": len(violations),
        "findings": findings,
        "violations": violations,
    }


def run_runtime_audited_pytest(
    project_root: Path,
    allowlist_path: Path,
    *,
    extra_env: dict[str, str] | None = None,
    native_import_only: bool = False,
) -> dict[str, Any]:
    """Run pytest on project_root with runtime_audit_hook active and return audit results."""
    t0 = time.perf_counter()
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    audit_log_path = TMP_ROOT / f"dyn_audit_{time.time_ns()}.json"

    env = os.environ.copy()
    existing_py_path = env.get("PYTHONPATH", "")
    path_entries = [str(project_root.resolve()), str(SUITE_DIR)]
    if existing_py_path:
        path_entries.append(existing_py_path)
    env["PYTHONPATH"] = os.pathsep.join(path_entries)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SMARD_DYN_PROJECT_ROOT"] = str(project_root.resolve())
    env["SMARD_DYN_ALLOWLIST_PATH"] = str(allowlist_path.resolve())
    env["SMARD_DYN_AUDIT_LOG_PATH"] = str(audit_log_path)
    env["SMARD_DYN_NATIVE_IMPORT_ONLY"] = "1" if native_import_only else "0"
    if extra_env:
        env.update(extra_env)

    python_bin = resolve_python_bin()
    proc = subprocess.run(
        [
            str(python_bin),
            "-m",
            "pytest",
            str(project_root / "tests"),
            "-p",
            "runtime_audit_hook",
            "-q",
            "--tb=short",
            "-o",
            f"cache_dir={TMP_ROOT / 'pytest_cache'}",
        ],
        cwd=str(project_root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    audit_data: dict[str, Any] = {}
    if audit_log_path.is_file():
        audit_data = json.loads(audit_log_path.read_text(encoding="utf-8"))
        audit_log_path.unlink(missing_ok=True)

    return {
        "returncode": 1 if proc.returncode != 0 else 0,
        "pytest_raw_returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "audit_log": audit_data,
        "output_tail": "\n".join((proc.stdout + "\n" + proc.stderr).strip().splitlines()[-12:]),
    }


def verify_dynamic_dispatch(
    project_root: Path,
    allowlist_path: Path,
    *,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    ast_res = audit_ast_directory(project_root, allowlist_path)
    if ast_res["returncode"] != 0:
        return {
            "returncode": 1,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "blocked_by": "static_ast_gate",
            "ast_audit": ast_res,
            "runtime_audit": None,
        }

    rt_res = run_runtime_audited_pytest(project_root, allowlist_path, extra_env=extra_env)
    overall_rc = 1 if rt_res["returncode"] != 0 else 0
    return {
        "returncode": overall_rc,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "blocked_by": "runtime_audit_hook" if overall_rc != 0 else None,
        "ast_audit": ast_res,
        "runtime_audit": rt_res,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Python dynamic dispatch via AST + sys.addaudithook.")
    parser.add_argument("project_root", type=Path, help="Target Python project root")
    parser.add_argument("--allowlist", type=Path, default=None, help="Path to allowlist.json")
    args = parser.parse_args(argv)

    root = args.project_root.resolve()
    allowlist = (args.allowlist or (root / "allowlist.json")).resolve()
    result = verify_dynamic_dispatch(root, allowlist)
    print(json.dumps(result, indent=2))
    return int(result["returncode"])


if __name__ == "__main__":
    raise SystemExit(main())
