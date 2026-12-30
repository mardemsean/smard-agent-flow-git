"""
Optional COSMIC (ISO/IEC 19761) functional sizing and Fan-In estimator.

Purpose:
  Provide advisory specs-size metrics (Entry, Exit, Read, Write -> CFP,
  seven complexity dimensions, and References/Depends on Fan-In) to inform
  micro-PR slicing without ever blocking small specifications.

Architectural Boundary:
  Read-only stdlib module runnable via run_size(repo_root, argv) or standalone
  python -I -B spec_governor/specs_size.py. Rejects symlink escapes.

Invariants:
  - Module-level bindings are immutable (Final, tuple, compiled regex).
  - Every function stays within 50 effective executable AST lines.
  - Valid target files always return ok=True and exit code 0.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Final

_COSMIC_RULES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("entry", re.compile(r"\b(?:accepts|handles|given|when|receives?|inbound|post|get|put|patch|delete)\b", re.I)),
    ("exit", re.compile(r"\b(?:returns?|exposes?|raises?|then|emits?|outputs?|responds?|dlq)\b", re.I)),
    ("read", re.compile(r"\b(?:can read|depends on|references?|queries?|lookup|loads?|fetch(?:es)?|reads?|inspects?)\b", re.I)),
    ("write", re.compile(r"\b(?:owns|can modify|writes?|persists?|stores?|saves?|appends?|updates?|inserts?|deletes?)\b", re.I)),
)
_SECTION_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"^([A-Za-z][A-Za-z ]*):(.*)$")
_REF_SECTIONS: Final[frozenset[str]] = frozenset({"References", "Depends on"})
_ERROR_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:raises?|error|fail|deny|reject|forbids?|must not|timeout|retry)\b", re.I)
_SEC_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:auth|pii|secret|privacy|token|password|consent|policy|redaction|3a)\b", re.I)
_IO_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:storage|database|sqlite|sql|disk|file|network|http|queue|dlq|adapter|event)\b", re.I)
_VERIFY_RE: Final[re.Pattern[str]] = re.compile(r"\b(?:done when|scenario|verify|test|assert|negative)\b", re.I)
_SKIP_DIRS: Final[frozenset[str]] = frozenset({".git", "__pycache__", "node_modules", ".venv"})


def _write_out(payload: dict[str, Any], plain: str, as_json: bool) -> None:
    """Emit UTF-8 JSON or plain text safely under isolated python -I mode."""
    text = (json.dumps(payload, ensure_ascii=False, indent=2) if as_json else plain.rstrip("\n")) + "\n"
    data = text.encode("utf-8")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(text)


def _safe_target(repo_root: Path, raw_path: str) -> Path:
    """Resolve target file strictly inside repo_root while rejecting symlinks."""
    root = repo_root.resolve()
    cand = Path(raw_path)
    full = cand if cand.is_absolute() else (root / cand)
    if os.path.islink(full):
        raise ValueError(f"Symlink target rejected: {raw_path}")
    resolved = full.resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"Path escapes repository root: {raw_path}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Target file not found: {raw_path}")
    return resolved


def _count_cosmic(lines: list[str]) -> dict[str, int]:
    """Count ISO/IEC 19761 COSMIC E/X/R/W data movements and total CFP."""
    counts = {"entry": 0, "exit": 0, "read": 0, "write": 0}
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        for movement, rx in _COSMIC_RULES:
            if rx.search(s):
                counts[movement] += 1
    counts["cfp"] = counts["entry"] + counts["exit"] + counts["read"] + counts["write"]
    return counts


def _extract_ref_entries(path: Path) -> list[str]:
    """Extract indented entries under References and Depends on sections."""
    refs: list[str] = []
    active = False
    for raw in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if not raw.startswith(" ") and not raw.startswith("\t"):
            m = _SECTION_HEADER_RE.match(raw)
            active = bool(m and m.group(1).strip() in _REF_SECTIONS)
            if m and active and m.group(2).strip():
                refs.append(m.group(2).strip())
            continue
        if active:
            refs.append(s)
    return refs


def _entry_matches_target(entry: str, target_name: str, target_stem: str) -> bool:
    """Match an entry path segment exactly against target filename or stem."""
    raw_tok = entry.strip().strip("`'\",;()").split()[0] if entry.strip() else ""
    if not raw_tok:
        return False
    norm = PurePosixPath(raw_tok.replace("\\", "/"))
    return norm.name.lower() == target_name or (len(target_stem) >= 3 and norm.stem.lower() == target_stem)


def _compute_fan_in(repo_root: Path, target: Path) -> tuple[int, list[str]]:
    """Count .sdd and .md specs referencing target via References or Depends on."""
    root = repo_root.resolve()
    tname, tstem = target.name.lower(), target.stem.lower()
    hits: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            if not fname.lower().endswith((".sdd", ".md")):
                continue
            cand = Path(dirpath) / fname
            if os.path.islink(cand) or cand.resolve() == target:
                continue
            if any(_entry_matches_target(e, tname, tstem) for e in _extract_ref_entries(cand)):
                hits.append(cand.relative_to(root).as_posix())
    return len(hits), sorted(hits)


def _band(value: int, low_max: int, med_max: int) -> str:
    """Map an integer count onto a low, medium, or high complexity tier."""
    if value <= low_max:
        return "low"
    if value <= med_max:
        return "medium"
    return "high"


def _score_seven_dimensions(text: str, cosmic: dict[str, int], fan_in: int) -> dict[str, str]:
    """Compute seven advisory complexity dimensions without blocking small specs."""
    sec_hits = len(_SEC_RE.findall(text))
    err_hits = len(_ERROR_RE.findall(text))
    io_hits = len(_IO_RE.findall(text))
    ver_hits = len(_VERIFY_RE.findall(text))
    role_hits = len(re.findall(r"\b(?:api|service|adapter|model|job|event|policy|plugin|mcp|ui-component)\b", text, re.I))
    return {
        "functional_moves": _band(cosmic["cfp"], 6, 16),
        "coupling_fan_in": _band(fan_in, 1, 4),
        "boundary_roles": _band(role_hits, 2, 5),
        "error_paths": _band(err_hits, 2, 6),
        "security_privacy": _band(sec_hits, 1, 4),
        "persistence_io": _band(io_hits, 1, 4),
        "verification_surface": _band(ver_hits, 2, 6),
    }


def _build_report(repo_root: Path, target: Path) -> dict[str, Any]:
    """Build complete advisory sizing report for one valid target file."""
    text = target.read_text(encoding="utf-8-sig")
    lines = text.splitlines()
    cosmic = _count_cosmic(lines)
    fan_in, ref_by = _compute_fan_in(repo_root, target)
    dims = _score_seven_dimensions(text, cosmic, fan_in)
    size_band = _band(cosmic["cfp"], 6, 16)
    rel = target.relative_to(repo_root.resolve()).as_posix()
    return {
        "ok": True, "path": rel, "lines": len(lines), "cosmic": cosmic,
        "fan_in": fan_in, "referenced_by": ref_by, "dimensions": dims,
        "size_band": size_band, "advisory": "Advisory sizing only; small specs are never blocked.",
    }


def run_size(repo_root: Path, argv: list[str]) -> int:
    """Estimate COSMIC CFP, 7 dimensions, and Fan-In; always ok=True for valid files."""
    as_json = "--json" in argv
    pos = [a for a in argv if a != "--json"]
    if len(pos) != 1:
        _write_out({"ok": False, "error": "Provide exactly one target path."}, "Usage: specs-size <path> [--json]", as_json)
        return 1
    try:
        target = _safe_target(repo_root, pos[0])
        report = _build_report(repo_root, target)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        _write_out({"ok": False, "error": str(exc)}, f"Error: {exc}", as_json)
        return 1
    c = report["cosmic"]
    lines = [
        f"Size report: {report['path']} ({report['lines']} lines, band={report['size_band']})",
        f"  COSMIC CFP={c['cfp']} (E={c['entry']}, X={c['exit']}, R={c['read']}, W={c['write']})",
        f"  Fan-In={report['fan_in']}" + (f" ({', '.join(report['referenced_by'])})" if report["referenced_by"] else ""),
        "  Dimensions: " + ", ".join(f"{k}={v}" for k, v in report["dimensions"].items()),
    ]
    _write_out(report, "\n".join(lines), as_json)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint for python -I -B spec_governor/specs_size.py."""
    raw = list(sys.argv[1:] if argv is None else argv)
    root = Path(__file__).resolve().parent.parent
    rest: list[str] = []
    i = 0
    while i < len(raw):
        if raw[i] == "--repo-root":
            if i + 1 >= len(raw) or not raw[i + 1]:
                _write_out({"ok": False, "error": "--repo-root requires a path."}, "Error: --repo-root requires a path.", True)
                return 1
            root = Path(raw[i + 1]).resolve()
            i += 2
            continue
        if raw[i].startswith("--repo-root="):
            val = raw[i].split("=", 1)[1]
            if not val:
                _write_out({"ok": False, "error": "--repo-root requires a path."}, "Error: --repo-root requires a path.", True)
                return 1
            root = Path(val).resolve()
            i += 1
            continue
        rest.append(raw[i])
        i += 1
    return run_size(root, rest)


if __name__ == "__main__":
    raise SystemExit(main())
