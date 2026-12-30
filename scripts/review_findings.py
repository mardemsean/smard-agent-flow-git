#!/usr/bin/env python3
"""Deterministic registry and validator for post-review findings R-01..R-NN.

Purpose:
  Keep review findings on one strictly increasing R-01..R-NN sequence
  across rounds, rejecting numbering restarts, severity drift outside
  P0..P3, and malformed records before an integrity summary is emitted.

Architectural Boundary:
  Pure Python 3.12+ standard library module with zero I/O except the
  small JSON CLI in main; importable as a library for guardrail tests.

Invariants:
  - Every module-level binding is immutable (Final tuple, frozenset, or Pattern).
  - Every function stays within 50 effective executable AST lines.
  - Exit status is strictly 0 on valid input and 1 on any violation.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Final

_VALID_SEVERITIES: Final[frozenset[str]] = frozenset({"P0", "P1", "P2", "P3"})
_FINDING_ID_RE: Final[re.Pattern[str]] = re.compile(r"^R-(\d{2,})$")
_REQUIRED_FIELDS: Final[tuple[str, ...]] = ("id", "severity", "title")


def finding_number(value: Any) -> int | None:
    """Parse an R-NN identifier into its number, or None when malformed."""
    if not isinstance(value, str):
        return None
    match = _FINDING_ID_RE.fullmatch(value.strip())
    return int(match.group(1)) if match else None


def next_finding_id(existing: list[dict[str, Any]]) -> str:
    """Compute the next R-NN identifier continuing the registry sequence."""
    top = 0
    for entry in existing:
        num = finding_number(entry.get("id")) if isinstance(entry, dict) else None
        top = max(top, num or 0)
    return f"R-{top + 1:02d}"


def validate_findings(
    new_findings: list[dict[str, Any]],
    existing: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Check severity, shape, and strict R-01..R-NN continuity of one round."""
    errors: list[str] = []
    known: set[str] = set()
    top = 0
    for entry in existing or []:
        num = finding_number(entry.get("id")) if isinstance(entry, dict) else None
        if num is None:
            errors.append(f"registry holds malformed finding id {entry!r}")
            continue
        known.add(f"R-{num:02d}")
        top = max(top, num)
    if not isinstance(new_findings, list) or not new_findings:
        return errors + ["round must submit a non-empty list of findings"]
    if any(not isinstance(item, dict) for item in new_findings):
        return errors + ["every finding must be a JSON object"]
    for pos, item in enumerate(new_findings):
        assert isinstance(item, dict)
        for field in _REQUIRED_FIELDS:
            if not isinstance(item.get(field), str) or not item[field].strip():
                errors.append(f"finding #{pos} is missing required field {field!r}")
        num = finding_number(item.get("id"))
        if num is None:
            errors.append(f"finding #{pos} has malformed id {item.get('id')!r}")
            continue
        canon = f"R-{num:02d}"
        if canon in known:
            errors.append(f"finding id {canon} restarts an already registered number")
        known.add(canon)
        if item.get("severity") not in _VALID_SEVERITIES:
            errors.append(f"finding {canon} has invalid severity {item.get('severity')!r}")
        if num != top + pos + 1:
            errors.append(f"finding {canon} breaks continuity: expected R-{top + pos + 1:02d}")
    return errors


def append_round(
    registry: list[dict[str, Any]],
    new_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return a new registry with one validated round appended, fail-closed."""
    errors = validate_findings(new_findings, registry)
    if errors:
        raise ValueError("; ".join(errors))
    return [*registry, *[dict(item) for item in new_findings]]


def summarize(registry: list[dict[str, Any]]) -> dict[str, Any]:
    """Build integrity counts plus a Markdown summary for a registry."""
    by_severity: dict[str, int] = {sev: 0 for sev in ("P0", "P1", "P2", "P3")}
    ids: list[str] = []
    for entry in registry:
        if not isinstance(entry, dict):
            continue
        num = finding_number(entry.get("id"))
        if num is None:
            continue
        ids.append(f"R-{num:02d}")
        if entry.get("severity") in by_severity:
            by_severity[str(entry["severity"])] += 1
    ordered = sorted(ids, key=lambda v: int(v[2:]))
    is_empty = len(ordered) == 0
    continuous = (not is_empty) and ordered == [f"R-{n:02d}" for n in range(1, len(ordered) + 1)]
    lines = ["# Review integrity summary", "", f"Total findings: {len(ordered)}",
        f"Continuity R-01..R-{len(ordered):02d}: {'EMPTY' if is_empty else ('OK' if continuous else 'BROKEN')}", "",
        "| Severity | Count |", "|---|---|"]
    lines.extend(f"| {sev} | {by_severity[sev]} |" for sev in ("P0", "P1", "P2", "P3"))
    lines += ["", f"Registered ids: {', '.join(ordered) if ordered else '(none)'}", ""]
    return {"total": len(ordered), "by_severity": by_severity, "ids": ordered,
        "empty": is_empty, "continuity_ok": continuous, "markdown": "\n".join(lines)}


def _load_json_array(path: str) -> list[dict[str, Any]]:
    """Read a UTF-8 JSON file expected to hold a list of finding objects."""
    raw = Path(path).read_text(encoding="utf-8-sig")
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError(f"{path} must hold a JSON list")
    return data


def main(argv: list[str] | None = None) -> int:
    """Validate one findings round and print the Markdown integrity summary."""
    parser = argparse.ArgumentParser(description="Validate R-01..R-NN findings continuity.")
    parser.add_argument("--registry", default="", help="Existing registry JSON list file.")
    parser.add_argument("--round", default="", help="New round JSON list file.")
    args = parser.parse_args(argv)
    try:
        registry = _load_json_array(args.registry) if args.registry else []
        round_items = _load_json_array(args.round) if args.round else []
        merged = append_round(registry, round_items) if round_items else registry
        report = summarize(merged)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"BLOCKED: {exc}\n")
        return 1
    sys.stdout.write(report["markdown"] + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
