"""
Pluggable Python CLI dispatcher for SMard-Agent-Flow v0.9.0 specs commands.

Purpose:
  Provide one isolated-mode-safe CLI entrypoint routing quarantine-check now and
  exposing the seven Wave 3 specs-* command slots with deterministic exit codes.

Architectural Boundary:
  Thin stdlib CLI adapter loading sibling specs_quarantine.py without following
  symlinks. Uses zero mutable globals and emits explicit UTF-8 JSON bytes.

Invariants:
  - Every module-level binding is immutable (Final, tuple, or loaded module).
  - Every function stays within 50 effective executable AST lines.
  - Exit 0 on pass, 1 on failed check/error, 2 on unlinked Wave 3 command slot.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final


def _load_quarantine() -> Any:
    """Load sibling specs_quarantine.py safely without following symlinks."""
    cached = sys.modules.get("spec_governor.specs_quarantine")
    if cached is not None:
        return cached
    target = Path(__file__).resolve().parent / "specs_quarantine.py"
    if os.path.islink(target) or not target.is_file():
        raise RuntimeError(f"Missing or symlinked module: {str(target)}")
    spec = importlib.util.spec_from_file_location("spec_governor.specs_quarantine", target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot build module spec for {str(target)}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spec_governor.specs_quarantine"] = mod
    spec.loader.exec_module(mod)
    return mod


_Q: Final[Any] = _load_quarantine()
WAVE3_COMMANDS: Final[tuple[str, ...]] = (
    "specs-help", "specs-guides", "specs-grill", "specs-explain", "specs-size", "specs-doctor", "specs-promote",
)
ALL_COMMANDS: Final[tuple[str, ...]] = ("quarantine-check", *WAVE3_COMMANDS)


def _write_json(payload: dict[str, Any]) -> None:
    """Write UTF-8 JSON directly to stdout buffer for python -I safety."""
    data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(data.decode("utf-8"))


def dispatch_command(
    command: str,
    repo_root: Path,
    *,
    handlers: Mapping[str, Callable[[Path, list[str]], dict[str, Any]]] | None = None,
    extra_args: list[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Route command to quarantine-check or a pluggable Wave 3 handler."""
    args = list(extra_args or ())
    if handlers and command in handlers:
        res = handlers[command](repo_root, args)
        return (0 if res.get("ok", False) else 1), res
    if command == "quarantine-check":
        res = _Q.check_quarantine_wall(repo_root, args if args else None)
        return (0 if res["ok"] else 1), res
    if command in WAVE3_COMMANDS:
        msg = f"Command '{command}' is reserved for Wave 3 integration."
        return 2, {"ok": False, "code": "WAVE3_PENDING", "command": command, "message": msg}
    return 1, {"ok": False, "code": "UNKNOWN_COMMAND", "command": command}


def _split_repo_root(raw_argv: list[str], default_root: str) -> tuple[str, list[str]]:
    """Extract --repo-root from before or after the subcommand without swallowing args."""
    root, rest, i = default_root, [], 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok == "--repo-root":
            if i + 1 >= len(raw_argv):
                raise ValueError("--repo-root requires a directory path.")
            root = raw_argv[i + 1]
            i += 2
            continue
        if tok.startswith("--repo-root="):
            root = tok.split("=", 1)[1]
            i += 1
            continue
        rest.append(tok)
        i += 1
    return root, rest


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, invoke dispatch_command, and emit UTF-8 JSON."""
    raw = list(sys.argv[1:] if argv is None else argv)
    default_root = str(Path(__file__).resolve().parent.parent)
    try:
        root_str, rest = _split_repo_root(raw, default_root)
        if not rest or rest[0] in ("-h", "--help"):
            _write_json({"ok": True, "commands": list(ALL_COMMANDS)})
            return 0
        cmd, extra = rest[0], [a for a in rest[1:] if a != "--"]
        if cmd not in ALL_COMMANDS:
            raise ValueError(f"Unknown command: {cmd}")
        code, payload = dispatch_command(cmd, Path(root_str).resolve(), extra_args=extra)
    except (ValueError, OSError) as exc:
        code, payload = 2, {"ok": False, "code": "CLI_INPUT_ERROR", "message": str(exc)}
    _write_json(payload)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
