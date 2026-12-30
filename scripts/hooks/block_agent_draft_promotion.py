#!/usr/bin/env python3
"""PreToolUse firewall blocking agentic promotion of quarantined spec drafts.

Purpose:
  Fail-closed gate stopping agent tool calls from promoting quarantined
  drafts, invoking specs-promote machinery, or reading sensitive files.

Architectural Boundary:
  Pure Python 3.12+ stdlib hook reading tool JSON from stdin or CLI flags;
  importable via evaluate_tool_call; zero writes, zero network access.

Invariants:
  - Every module-level binding is immutable (Final tuple or Pattern).
  - Every function stays within 50 effective executable AST lines.
  - Exit status is strictly 0 on allow and 2 on any blocked tool call.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping
from typing import Any, Final

_AGENT_ENV_EXACT: Final[tuple[str, ...]] = (
    "AGENT_SESSION",
    "SMARD_AGENT",
    "SMARD_HOOK_CHAIN_ACTIVE",
    "CODEX_SANDBOX",
    "CLAUDE_CODE",
    "ANTIGRAVITY",
    "CI",
)
_AGENT_ENV_SUBSTR: Final[tuple[str, ...]] = (
    "AGENT",
    "CODEX",
    "CLAUDE",
    "ANTIGRAVITY",
    "GEMINI",
    "COPILOT",
    "CURSOR",
)
_PROMOTE_RE: Final[re.Pattern[str]] = re.compile(
    r"specs[-_\s]+promote|\bpython\s+-m\s+specs[-_]+promote|\bpromote\b.{0,40}\bspec\b|\bspec\b.{0,40}\bpromot",
    re.IGNORECASE,
)
_DRAFT_SRC_RE: Final[re.Pattern[str]] = re.compile(
    r"specs/drafts/[^\s\"']*-DRAFT\.[A-Za-z0-9]+"
)
_ZONE2_DEST_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:specs/(?!drafts/)[^\s\"']+|docs/specs/(?!drafts/)[^\s\"']+)"
)
_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"promoter_verifier\.json|(?:^|[\s\"'/])\.env(?:\b|$)",
    re.IGNORECASE,
)
_WRITE_VERB_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:write|copy|move|rename|create|cp|mv|edit)\b",
    re.IGNORECASE,
)


def _collect_agent_markers(env: Mapping[str, str]) -> tuple[str, ...]:
    """List operator-visible markers proving the caller runs in an agent session."""
    hits: list[str] = []
    for key in env:
        up = str(key).upper()
        if up in _AGENT_ENV_EXACT or any(s in up for s in _AGENT_ENV_SUBSTR):
            hits.append(str(key))
    return tuple(hits)


def _lacks_human_tty() -> bool:
    """Return True when no real interactive human terminal backs stdin/stdout."""
    for stream_no in (0, 1):
        try:
            if os.isatty(stream_no):
                return False
        except OSError:
            continue
    return True


def _is_agent_session(env: Mapping[str, str]) -> bool:
    """Detect agentic execution via session markers or missing human TTY."""
    return bool(_collect_agent_markers(env)) or _lacks_human_tty()


def _agent_evidence(env: Mapping[str, str]) -> str:
    """Summarize agent-session evidence using markers or missing human TTY."""
    markers = _collect_agent_markers(env)
    if markers:
        return f"markers={sorted(markers)}"
    return "no-human-tty" if _is_agent_session(env) else "pretooluse-hook"


def evaluate_tool_call(
    tool: str,
    payload: Any,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Decide whether a PreToolUse agent call must be blocked fail-closed.

    Args:
      tool: Tool name or command string (for example Bash or Write).
      payload: Raw tool payload (dict, list, or free text).
      env: Environment mapping inspected to record agent-session evidence.

    Returns:
      Tuple of (blocked, reason); reason is empty when allowed.
    """
    active_env = os.environ if env is None else env
    raw_text = f"{tool or ''}\n{payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, default=str)}"
    text = raw_text.replace("\\", "/")
    if _SECRET_RE.search(text):
        return True, "BLOCKED: reading promoter verifier or dotenv content is forbidden (anti-exfiltration)."
    if _PROMOTE_RE.search(text):
        return True, f"BLOCKED: agent invocation of specs-promote is forbidden ({_agent_evidence(active_env)}); promotion needs operator 3A local ratification."
    draft_hit = _DRAFT_SRC_RE.search(text)
    if draft_hit is not None:
        if _ZONE2_DEST_RE.search(text[draft_hit.end():]) is not None:
            return True, "BLOCKED: moving specs/drafts/*-DRAFT.* outside quarantine into zone_2 is forbidden."
        if _ZONE2_DEST_RE.search(text[:draft_hit.start()]) is not None:
            return False, ""
    if _ZONE2_DEST_RE.search(text) is not None and _WRITE_VERB_RE.search(text) is not None:
        return True, "BLOCKED: direct agent write to zone_2 specs/ or docs/specs/ is forbidden; promote via human specs-promote."
    return False, ""


def _read_stdin_text() -> str:
    """Read piped stdin bytes as UTF-8 text, returning empty text on a TTY."""
    if not _lacks_human_tty():
        return ""
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        return buf.read().decode("utf-8", errors="replace")
    return sys.stdin.read()


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Build the CLI parser for tool name, payload, and agent override flags."""
    parser = argparse.ArgumentParser(description="Fail-closed PreToolUse firewall against agentic draft promotion.")
    parser.add_argument("--tool", default="", help="Tool name or command string.")
    parser.add_argument("--payload", default="", help="Raw tool payload text or JSON.")
    parser.add_argument("--agent", action="store_true", help="Force agent-session treatment.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Evaluate one PreToolUse tool call and exit 0 on allow or 2 on block.

    Args:
      argv: Optional argument list overriding sys.argv[1:].

    Returns:
      Process exit code (0 allowed, 2 blocked).
    """
    args = _parse_args(argv)
    tool = args.tool
    payload_text = args.payload
    if not tool and not payload_text:
        raw = _read_stdin_text()
        if raw.strip():
            try:
                data = json.loads(raw)
            except ValueError:
                data = {"text": raw}
            if isinstance(data, dict):
                tool = str(data.get("tool") or data.get("tool_name") or data.get("command") or "")
                payload_text = str(data.get("payload") or data.get("tool_input") or data.get("input") or raw)
            else:
                payload_text = raw
    env: dict[str, str] = dict(os.environ)
    if args.agent:
        env["AGENT_SESSION"] = "1"
    blocked, reason = evaluate_tool_call(tool, payload_text, env)
    if blocked:
        sys.stderr.write(reason + "\n")
        sys.stderr.flush()
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
