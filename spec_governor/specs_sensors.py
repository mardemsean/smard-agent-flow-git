"""
Five-state sensor evaluator and structural CommonMark claim provenance extractor.

Purpose:
  Parse normative claim blocks (`REQ-*`, `Must`, `Must not`, `Verify`, `pairing:`)
  with provenance (source file, line span, heading chain) and evaluate sensor
  records under the five explicit SPEC-DRIFT states in a fail-closed way.
Architectural Boundary:
  Python 3.12+ stdlib only; pure functions and a read-only `--json` CLI.
Invariants:
  - SENSOR_STATES is an immutable frozenset of exactly five canonical states.
  - Fenced code blocks never yield claims; inline code never fakes a label claim.
  - UNVERIFIED, ERROR, and FAIL never promote to PASS; SKIPPED_EXPLICIT requires
    non-empty justification or is held at UNVERIFIED; functions stay <= 50 lines.
"""

from __future__ import annotations

import argparse, json, re, sys
from pathlib import Path
from typing import Any, Final, Iterable, Mapping

SENSOR_STATES: Final[frozenset[str]] = frozenset(
    ("PASS", "FAIL", "SKIPPED_EXPLICIT", "UNVERIFIED", "ERROR")
)
_NON_PASS_STATES: Final[frozenset[str]] = frozenset(("UNVERIFIED", "ERROR", "FAIL"))
_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_HEADING_RE: Final[re.Pattern[str]] = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$")
_LIST_RE: Final[re.Pattern[str]] = re.compile(r"^( {0,3})(?:[-+*]|\d{1,9}[.)])[ \t]+(.*)$")
_TABLE_SEP_RE: Final[re.Pattern[str]] = re.compile(r"^\|[\s:|-]*\|$")
_LABEL_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:Must not|Must|Verify|Done when|Owns|Can modify|Can read|References|"
    r"Purpose|Exposes|Forbids|Depends on|Scenario|Tasks|Structure):"
)
_CLAIM_LABEL_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:\*\*)?`?(Must not|Must|Verify|Done when)`?(?:\*\*)?(?::|\s)\s*(.*)$", re.IGNORECASE | re.DOTALL
)
_REQ_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\bREQ-[A-Z0-9][A-Z0-9_-]*")
_REQ_TICK_RE: Final[re.Pattern[str]] = re.compile(r"^`(REQ-[A-Z0-9][A-Z0-9_-]*)`\s+\S{3,}", re.IGNORECASE)
_PAIRING_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\bpairing\s*:")
_INLINE_CODE_RE: Final[re.Pattern[str]] = re.compile(r"`+[^`\n]+`+")
_NUM_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"^\d+(?:\.\d+)*[.)]?\s+")

def _is_fence_open(line: str) -> re.Match[str] | None:
    """Return a CommonMark fence opening match, rejecting backticks in backtick info."""
    m = _FENCE_RE.match(line)
    return m if (m and not (m.group(1).startswith("`") and "`" in m.group(2))) else None

def _is_fence_close(line: str, fence: tuple[str, int]) -> bool:
    """Return True when line closes the active fence per CommonMark delimiter rules."""
    s = line.strip()
    return bool(s) and set(s) == {fence[0]} and len(s) >= fence[1] and len(line) - len(line.lstrip(" ")) <= 3

def _clean_heading(raw: str) -> str:
    """Strip emphasis, backticks, and closing hashes from a heading title."""
    return re.sub(r"[ \t]+#+$", "", re.sub(r"[`*_]+", "", raw).strip()).strip()

def _section_kind(headings: tuple[str, ...]) -> str | None:
    """Return canonical label when an enclosing heading names a claim section."""
    for title in reversed(headings):
        clean = _NUM_PREFIX_RE.sub("", title).strip().lower()
        if clean in ("must", "must not", "verify"):
            return "Verify" if clean == "verify" else ("Must not" if clean == "must not" else "Must")
    return None

def _is_block_start(line: str) -> bool:
    """Return True when a line starts a heading, list item, fence, or table row."""
    return bool(_LIST_RE.match(line) or _HEADING_RE.match(line) or _is_fence_open(line) or line.strip().startswith("|"))

def _is_item_continuation(line: str) -> bool:
    """Return True when a non-blank line continues a list item paragraph."""
    return bool(line.strip()) and not (_is_block_start(line) or _LABEL_LINE_RE.match(line))

def _is_para_continuation(line: str) -> bool:
    """Return True when a line continues a paragraph without starting a new block."""
    return bool(line.strip()) and not (_is_block_start(line) or (not line[0].isspace() and _LABEL_LINE_RE.match(line)))

def _collect_blocks(lines: list[str]) -> list[tuple[str, int, int, str, tuple[str, ...]]]:
    """Group non-fenced CommonMark lines into list item, table row, or paragraph blocks."""
    blocks: list[tuple[str, int, int, str, tuple[str, ...]]] = []
    headings: list[tuple[int, str]] = []
    fence: tuple[str, int] | None = None
    i, n = 0, len(lines)
    while i < n:
        raw, s = lines[i], lines[i].strip()
        if fence is not None:
            fence = None if _is_fence_close(raw, fence) else fence
            i += 1
            continue
        open_m = _is_fence_open(raw)
        if open_m:
            fence, i = (open_m.group(1)[0], len(open_m.group(1))), i + 1
            continue
        if not s:
            i += 1
            continue
        hm = _HEADING_RE.match(raw)
        if hm:
            lvl = len(hm.group(1))
            while headings and headings[-1][0] >= lvl:
                headings.pop()
            headings.append((lvl, _clean_heading(hm.group(2))))
            i += 1
            continue
        hp, j = tuple(h for _, h in headings), i + 1
        if s.startswith("|"):
            if not _TABLE_SEP_RE.match(s):
                blocks.append((s, i + 1, i + 1, "table_row", hp))
            i = j
            continue
        lm = _LIST_RE.match(raw)
        parts = [lm.group(2).strip()] if lm else [s]
        node_type, more = "list_item" if lm else "paragraph", (_is_item_continuation if lm else _is_para_continuation)
        while j < n and more(lines[j]):
            parts.append(lines[j].strip())
            j += 1
        blocks.append(("\n".join(parts), i + 1, j, node_type, hp))
        i = j
    return blocks

def _classify_block(body: str, node_type: str, headings: tuple[str, ...]) -> tuple[str, str] | None:
    """Return `(kind, claim_id)` when a structural block carries a normative claim."""
    m_req = _REQ_RE.search(_INLINE_CODE_RE.sub(" ", body).strip())
    cid = m_req.group(0).upper() if m_req else ""
    if not cid:
        m_tick = _REQ_TICK_RE.search(body)
        cid = m_tick.group(1).upper() if m_tick else ""
    if cid:
        return ("REQ", cid)
    pair_target = _INLINE_CODE_RE.sub(" ", body) if node_type == "paragraph" else body
    if _PAIRING_RE.search(pair_target):
        return ("pairing", "")
    m_lab = _CLAIM_LABEL_RE.match(body)
    if m_lab:
        lbl = m_lab.group(1).lower()
        return ("Must not" if lbl == "must not" else ("Must" if lbl == "must" else "Verify"), "")
    sec_kind = _section_kind(headings) if node_type == "list_item" and body.strip() else None
    return (sec_kind, "") if sec_kind else None

def extract_claims(text: str, source_file: str = "") -> list[dict[str, Any]]:
    """Extract claim blocks with CommonMark provenance outside fenced code blocks."""
    src, all_lines = (source_file.replace("\\", "/") if source_file else ""), text.splitlines()
    has_fm = bool(all_lines) and all_lines[0].strip() == "---"
    end_fm = next((k for k in range(1, len(all_lines)) if all_lines[k].strip() == "---"), 0) if has_fm else 0
    body_lines, offset, claims = (all_lines[end_fm + 1:] if end_fm else all_lines), (end_fm + 1 if end_fm else 0), []
    for body, ls, le, node_type, hp in _collect_blocks(body_lines):
        found = _classify_block(body, node_type, hp)
        if found is not None:
            kind, cid = found
            claims.append({"claim_id": cid or f"{src or 'claim'}:{ls + offset}", "kind": kind, "text": body.strip(),
                           "source_file": src, "line_start": ls + offset, "line_end": le + offset,
                           "heading_path": list(hp), "node_type": node_type})
    return claims

parse_claims: Final = extract_claims
extract_assertion_blocks: Final = extract_claims

def _norm_state(value: Any) -> str:
    """Normalize a state token by removing quotes, backticks, and case differences."""
    return str(value or "").strip().strip("`'\"").upper()

def _justification(rec: Mapping[str, Any]) -> str:
    """Return the first non-empty skip rationale string from accepted fields."""
    for key in ("justification", "rationale", "skip_reason", "waiver"):
        val = rec.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""

def _check_pass_flags(rec: Mapping[str, Any]) -> tuple[str, str]:
    """Enforce strict boolean True for explicit passed/verified flags on PASS."""
    for flag in ("passed", "verified"):
        if flag in rec and rec[flag] is False:
            return "FAIL", "Explicit negative verification flag blocks PASS."
    for flag in ("passed", "verified"):
        if flag in rec and rec[flag] is not True:
            return "UNVERIFIED", f"Non-boolean {flag} flag blocks PASS (fail-closed)."
    return "PASS", ""


def _evaluate_one(rec: Mapping[str, Any]) -> dict[str, Any]:
    """Apply fail-closed transition rules to one sensor record copy."""
    out, why = dict(rec), ""
    requested = _norm_state(rec["state"] if "state" in rec else rec.get("result"))
    state = requested
    if state not in SENSOR_STATES:
        state, why = "UNVERIFIED", "Unknown or missing state held UNVERIFIED (fail-closed)."
    elif state == "SKIPPED_EXPLICIT" and (not _justification(rec) or rec.get("operator_approved") is False):
        state, why = "UNVERIFIED", "SKIPPED_EXPLICIT without non-empty justification held UNVERIFIED."
    elif state == "PASS":
        for key in ("prior_state", "previous_state", "original_state", "reported_state"):
            prev = _norm_state(rec.get(key))
            if prev in _NON_PASS_STATES:
                state, why = prev, f"Promotion from {prev} to PASS blocked (fail-closed)."
                break
        if state == "PASS":
            state, why = _check_pass_flags(rec)
    out.update({"state": state, "result": state, "ok": state == "PASS", "fail_closed": state != requested or bool(why)})
    if why:
        out["evaluation_reason"] = why
    return out


def _coerce_malformed(item: Any) -> dict[str, Any]:
    """Convert non-mapping records to fail-closed UNVERIFIED entries so M is never shrunk."""
    return {"state": "UNVERIFIED", "result": "UNVERIFIED", "ok": False, "fail_closed": True,
            "reason": "MALFORMED_RECORD", "raw_type": type(item).__name__,
            "evaluation_reason": "Malformed non-mapping record held UNVERIFIED (fail-closed)."}


def evaluate_sensor_records(sensor_records: Iterable[Any] | Mapping[str, Any]) -> list[dict[str, Any]]:
    """Evaluate sensor records deterministically under five-state fail-closed rules."""
    items = sensor_records.get("records", sensor_records.get("sensors", ())) if isinstance(sensor_records, Mapping) else sensor_records
    return [_evaluate_one(r) if isinstance(r, Mapping) else _coerce_malformed(r) for r in items]

def _emit_json(payload: Any) -> None:
    """Write UTF-8 JSON to stdout without depending on console code page."""
    text, buf = json.dumps(payload, ensure_ascii=False) + "\n", getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(text)

def main(argv: list[str] | None = None) -> int:
    """Run the sensor extraction/evaluation CLI with optional `--json` output."""
    p = argparse.ArgumentParser(description="Extract CommonMark claims and evaluate five-state sensors.")
    p.add_argument("paths", nargs="*", help="Markdown or .sdd files to scan for claim blocks.")
    p.add_argument("--records", default="", help="JSON file with sensor records to evaluate.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    args = p.parse_args(argv)
    try:
        claims = [c for path_str in args.paths for c in extract_claims(Path(path_str).read_text(encoding="utf-8-sig"), path_str)]
        sensors = evaluate_sensor_records(json.loads(Path(args.records).read_text(encoding="utf-8-sig"))) if args.records else None
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        _emit_json({"ok": False, "error": str(exc)}) if args.json else sys.stdout.write(f"ERROR: {exc}\n")
        return 1
    failing = any(s["state"] in ("FAIL", "ERROR") for s in (sensors or ()))
    result = {"ok": not failing, "claims": claims, "claim_count": len(claims), "sensors": sensors}
    if args.json:
        _emit_json(result)
    else:
        for c in claims:
            sys.stdout.write(f"{c['source_file']}:{c['line_start']}-{c['line_end']} [{c['kind']}] {c['heading_path']}\n")
        if sensors is not None:
            sys.stdout.write("states=" + json.dumps([s["state"] for s in sensors]) + "\n")
    return 1 if failing else 0

if __name__ == "__main__":
    raise SystemExit(main())
