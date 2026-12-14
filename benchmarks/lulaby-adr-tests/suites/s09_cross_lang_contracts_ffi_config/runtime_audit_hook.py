"""Pytest runtime plugin + Python 3.14 sys.addaudithook dynamic import enforcer.

Closes two empirical CPython 3.14 PEP 578 gaps:
1. Uncached leaf modules loaded via importlib.import_module() invoke _gcd_import()
   without emitting event == 'import' (only open/compile/exec fire).
2. Already-cached modules in sys.modules (e.g., 'subprocess' or 'os' imported by pytest)
   emit zero built-in PEP 578 events on importlib.import_module() or __import__().

By pairing a project-scoped importlib.import_module audit emitter ('smard.import_module')
with a PEP 578 sys.addaudithook listener inspecting both 'smard.import_module' and 'exec'
(including NTFS case-spoofing detection via os.listdir), every dynamic import is logged
and unauthorized modules fail deterministically with exit code 1.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT_RAW = os.environ.get("SMARD_DYN_PROJECT_ROOT", "")
ALLOWLIST_PATH_RAW = os.environ.get("SMARD_DYN_ALLOWLIST_PATH", "")
AUDIT_LOG_PATH_RAW = os.environ.get("SMARD_DYN_AUDIT_LOG_PATH", "")
NATIVE_IMPORT_ONLY = os.environ.get("SMARD_DYN_NATIVE_IMPORT_ONLY", "0") == "1"

PROJECT_ROOT = Path(PROJECT_ROOT_RAW).resolve() if PROJECT_ROOT_RAW else None

ALLOWED_RUNTIME_MODULES: set[str] = set()
if ALLOWLIST_PATH_RAW and Path(ALLOWLIST_PATH_RAW).is_file():
    _cfg = json.loads(Path(ALLOWLIST_PATH_RAW).read_text(encoding="utf-8-sig"))
    ALLOWED_RUNTIME_MODULES = set(_cfg.get("allowed_runtime_modules", []))

RECORDED_IMPORTS: list[dict[str, Any]] = []
BLOCKED_IMPORTS: list[dict[str, Any]] = []
_HOOK_INSTALLED = False
_ORIG_IMPORT_MODULE = importlib.import_module


def _rel_if_inside_project(raw_filename: str) -> str | None:
    if PROJECT_ROOT is None or not raw_filename or raw_filename.startswith("<"):
        return None
    try:
        resolved = Path(raw_filename).resolve()
        rel = resolved.relative_to(PROJECT_ROOT)
        return rel.as_posix()
    except (OSError, ValueError):
        return None


def _audited_import_module(name: str, package: str | None = None):
    caller = sys._getframe(1)
    rel_caller = _rel_if_inside_project(caller.f_code.co_filename)
    resolved_name = importlib.util.resolve_name(name, package) if name.startswith(".") and package else name
    if rel_caller is not None:
        sys.audit(
            "smard.import_module",
            resolved_name,
            rel_caller,
            caller.f_lineno,
            caller.f_code.co_name,
        )
    return _ORIG_IMPORT_MODULE(name, package)


def _pep578_audit_listener(event: str, args: tuple[Any, ...]) -> None:
    if NATIVE_IMPORT_ONLY:
        # Adversarial control mode: rely solely on built-in CPython 'import' event
        if event == "import" and args:
            mod_name = str(args[0])
            if mod_name.startswith("app.plugins.") or mod_name == "subprocess":
                allowed = mod_name in ALLOWED_RUNTIME_MODULES
                entry = {
                    "channel": "pep578.import",
                    "module": mod_name,
                    "allowed": allowed,
                }
                RECORDED_IMPORTS.append(entry)
                if not allowed:
                    BLOCKED_IMPORTS.append(entry)
                    raise PermissionError(f"Blocked by native PEP 578 import event: {mod_name}")
        return

    if event == "smard.import_module":
        mod_name, rel_caller, lineno, func_name = args
        allowed = mod_name in ALLOWED_RUNTIME_MODULES
        entry = {
            "channel": "smard.import_module",
            "module": mod_name,
            "caller_file": rel_caller,
            "caller_line": lineno,
            "caller_func": func_name,
            "allowed": allowed,
        }
        RECORDED_IMPORTS.append(entry)
        if not allowed:
            BLOCKED_IMPORTS.append(entry)
            raise PermissionError(
                f"Unauthorized dynamic import {mod_name!r} at {rel_caller}:{lineno} ({func_name})"
            )

    elif event == "exec" and PROJECT_ROOT is not None and args:
        code_obj = args[0]
        co_filename = getattr(code_obj, "co_filename", "")
        if not co_filename or co_filename.startswith("<"):
            return
        raw_path = Path(co_filename)
        rel_plugin = _rel_if_inside_project(co_filename)
        if rel_plugin is None or not rel_plugin.startswith("app/plugins/"):
            return
        if raw_path.name == "__init__.py":
            return

        # Detect Windows NTFS case-insensitive filename spoofing (e.g. TAX_BR.py vs tax_br.py)
        case_spoofed = False
        try:
            parent_entries = os.listdir(raw_path.parent)
            if raw_path.name not in parent_entries:
                case_spoofed = True
        except OSError:
            pass

        canonical_mod = rel_plugin[:-3].replace("/", ".") if rel_plugin.endswith(".py") else rel_plugin
        allowed = (canonical_mod in ALLOWED_RUNTIME_MODULES) and (not case_spoofed)
        entry = {
            "channel": "pep578.exec",
            "module": canonical_mod,
            "requested_name": raw_path.name,
            "ntfs_case_spoofed": case_spoofed,
            "allowed": allowed,
        }
        RECORDED_IMPORTS.append(entry)
        if not allowed:
            BLOCKED_IMPORTS.append(entry)
            reason = "ntfs_case_spoofing" if case_spoofed else "unallowlisted_plugin_exec"
            raise PermissionError(f"Blocked plugin execution ({reason}): {canonical_mod!r} ({raw_path.name})")


def install_runtime_audit() -> None:
    global _HOOK_INSTALLED
    if _HOOK_INSTALLED:
        return
    _HOOK_INSTALLED = True
    if not NATIVE_IMPORT_ONLY:
        importlib.import_module = _audited_import_module  # type: ignore[assignment]
    sys.addaudithook(_pep578_audit_listener)


def pytest_configure(config: Any) -> None:
    install_runtime_audit()


def pytest_sessionfinish(session: Any, exitstatus: int) -> None:
    if BLOCKED_IMPORTS:
        session.exitstatus = 1
    if AUDIT_LOG_PATH_RAW:
        out_path = Path(AUDIT_LOG_PATH_RAW)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "python_version": sys.version.split()[0],
            "native_import_only": NATIVE_IMPORT_ONLY,
            "recorded_count": len(RECORDED_IMPORTS),
            "blocked_count": len(BLOCKED_IMPORTS),
            "recorded_imports": RECORDED_IMPORTS,
            "blocked_imports": BLOCKED_IMPORTS,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
