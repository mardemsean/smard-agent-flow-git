"""
Unified CLI dispatcher for SMard-Agent-Flow v0.9.0 antepilot deterministic guards.

Purpose:
  Expose all thirteen F1..F7-c programmatic validators plus TTS normalization and
  session-tag compaction through one Python 3.12+ standard library command entrypoint.

Architectural Boundary:
  Thin CLI adapter delegating all checks to sibling guards_doc_ui.py and
  guards_code_runtime.py via non-symlink dynamic loading so isolated execution works.

Invariants:
  - Every module-level binding is immutable (Final, tuple, or loaded module reference).
  - Every function stays within 50 effective executable AST lines (excluding docstrings).
  - Exit status is strictly 0 on ok=True and 1 on any failed invariant.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any, Final


def _load_sibling(module_name: str, filename: str) -> Any:
    """Safely load a sibling validator module without following symlinks."""
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached
    target = Path(__file__).resolve().parent / filename
    if os.path.islink(target) or not target.is_file():
        raise RuntimeError(f"Missing or symlinked validator module: {target}")
    spec = importlib.util.spec_from_file_location(module_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to build spec for {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


_DOC_UI: Final[Any] = _load_sibling("spec_governor.guards_doc_ui", "guards_doc_ui.py")
_CODE_RT: Final[Any] = _load_sibling("spec_governor.guards_code_runtime", "guards_code_runtime.py")

GuardVerdict: Final[type[Any]] = _DOC_UI.GuardVerdict
validate_f1_intent_certification: Final[Any] = _DOC_UI.validate_f1_intent_certification
validate_f2_seven_options_clarification: Final[Any] = _DOC_UI.validate_f2_seven_options_clarification
validate_f3a_audience_palette: Final[Any] = _DOC_UI.validate_f3a_audience_palette
validate_f3b_cell_prose_ceiling: Final[Any] = _DOC_UI.validate_f3b_cell_prose_ceiling
validate_f3c_sticky_font_bar: Final[Any] = _DOC_UI.validate_f3c_sticky_font_bar
validate_f4_operator_reply_and_tts: Final[Any] = _DOC_UI.validate_f4_operator_reply_and_tts
normalize_for_tts: Final[Any] = _DOC_UI.normalize_for_tts
compact_session_tag: Final[Any] = _DOC_UI.compact_session_tag
validate_f5_session_tag: Final[Any] = _DOC_UI.validate_f5_session_tag
validate_f5_miner_classifier_contract: Final[Any] = _DOC_UI.validate_f5_miner_classifier_contract
validate_f6a_sota_human_comments: Final[Any] = _CODE_RT.validate_f6a_sota_human_comments
validate_f6b_function_loc_ast: Final[Any] = _CODE_RT.validate_f6b_function_loc_ast
validate_f6c_no_mutable_globals: Final[Any] = _CODE_RT.validate_f6c_no_mutable_globals
validate_f7a_hook_banner_sanitization: Final[Any] = _CODE_RT.validate_f7a_hook_banner_sanitization
validate_f7b_busd_preflight_order: Final[Any] = _CODE_RT.validate_f7b_busd_preflight_order
validate_f7c_carbon_sovereignty: Final[Any] = _CODE_RT.validate_f7c_carbon_sovereignty

_CHECKS: Final[tuple[str, ...]] = (
    "f1",
    "f2",
    "f3-a",
    "f3-b",
    "f3-c",
    "f4",
    "f5-tag",
    "f5-contract",
    "f6-a",
    "f6-b",
    "f6-c",
    "f7-a",
    "f7-b",
    "f7-c",
)


def _read_text(path_arg: str) -> str:
    """Read UTF-8 text from a file path or raw UTF-8 stdin bytes when '-' is passed."""
    if path_arg == "-":
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            return buf.read().decode("utf-8", errors="strict").lstrip("\ufeff")
        return sys.stdin.read()
    return Path(path_arg).read_text(encoding="utf-8-sig")


def _write_utf8_json_stdout(payload: dict[str, Any]) -> None:
    """Emit UTF-8 JSON bytes directly so python -I never fails under cp1252."""
    encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    out_buf = getattr(sys.stdout, "buffer", None)
    if out_buf is not None:
        out_buf.write(encoded)
        out_buf.flush()
    else:
        sys.stdout.write(encoded.decode("utf-8"))


def _dispatch_check(args: argparse.Namespace) -> Any:
    """Route a parsed CLI namespace to the matching validator function."""
    text = _read_text(args.input) if args.input else ""
    check = args.check
    if check == "f1":
        return validate_f1_intent_certification(text)
    if check == "f2":
        return validate_f2_seven_options_clarification(text)
    if check == "f3-a":
        return validate_f3a_audience_palette(text)
    if check == "f3-b":
        return validate_f3b_cell_prose_ceiling(text, max_words=args.max_words, max_chars=args.max_chars)
    if check == "f3-c":
        return validate_f3c_sticky_font_bar(text)
    if check == "f4":
        return validate_f4_operator_reply_and_tts(text)
    if check == "f5-tag":
        return validate_f5_session_tag(text)
    if check == "f5-contract":
        return validate_f5_miner_classifier_contract(json.loads(text))
    if check == "f6-a":
        return validate_f6a_sota_human_comments(
            text, lang=args.lang, is_crate_root=args.is_crate_root, filename=args.filename
        )
    if check == "f6-b":
        return validate_f6b_function_loc_ast(text, lang=args.lang, max_effective_lines=args.max_lines)
    if check == "f6-c":
        return validate_f6c_no_mutable_globals(text, lang=args.lang)
    if check == "f7-a":
        return validate_f7a_hook_banner_sanitization(text, is_continuity_artifact=args.is_continuity_artifact)
    if check == "f7-b":
        state = json.loads(Path(args.bus_state).read_text(encoding="utf-8-sig")) if args.bus_state else {}
        return validate_f7b_busd_preflight_order(text, state, session_id=args.session_id)
    return validate_f7c_carbon_sovereignty(
        args.active_model,
        args.operator_prompt,
        requested_subagent_model=args.requested_subagent_model,
        is_subagent=args.is_subagent,
    )


def _build_parser() -> argparse.ArgumentParser:
    """Build argument parser for all v0.9.0 guard CLI checks."""
    parser = argparse.ArgumentParser(description="Run SMard-Agent-Flow v0.9.0 deterministic guards.")
    parser.add_argument("check", choices=_CHECKS, help="Validator identifier to execute.")
    parser.add_argument("--input", default="", help="Input file path, or '-' to read stdin.")
    parser.add_argument("--lang", default="python", help="Language for F6 checks.")
    parser.add_argument("--filename", default="", help="Optional source filename for F6-a crate detection.")
    parser.add_argument("--is-crate-root", action="store_true", help="Treat Rust file as crate root.")
    parser.add_argument("--max-words", type=int, default=28, help="Max words per HTML cell (F3-b).")
    parser.add_argument("--max-chars", type=int, default=200, help="Max chars per HTML cell (F3-b).")
    parser.add_argument("--max-lines", type=int, default=50, help="Max effective LOC per function (F6-b).")
    parser.add_argument("--is-continuity-artifact", action="store_true", help="Allow handoff term (F7-a).")
    parser.add_argument("--bus-state", default="", help="JSON file holding BUS-D state (F7-b).")
    parser.add_argument("--session-id", default="", help="Optional session ID filter (F7-b).")
    parser.add_argument("--active-model", default="", help="Active model identifier (F7-c).")
    parser.add_argument("--operator-prompt", default="", help="Latest operator command text (F7-c).")
    parser.add_argument("--requested-subagent-model", default="", help="Requested subagent model (F7-c).")
    parser.add_argument("--is-subagent", action="store_true", help="Flag batch subagent context (F7-c).")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute one guard check, print JSON verdict, and return exit code 0 or 1.

    Args:
      argv: Optional argument list overriding sys.argv[1:].

    Returns:
      Process exit code (0 for pass, 1 for violation or invalid payload).
    """
    args = _build_parser().parse_args(argv)
    try:
        verdict = _dispatch_check(args)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        verdict = GuardVerdict(ok=False, code="CLI_INPUT_ERROR", errors=(str(exc),))
    payload = {"ok": verdict.ok, "code": verdict.code, "errors": list(verdict.errors)}
    _write_utf8_json_stdout(payload)
    return 0 if verdict.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
