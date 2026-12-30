"""
Offline CLI documentation, guide lookup, and contract explainer for SMAF v0.9.0.

Purpose:
  Provide specs-help, specs-guides, and specs-explain commands using only the
  Python 3.12+ standard library, keeping HELPER.md parity verifiable offline.

Architectural Boundary:
  Read-only helper module plugged into smaf_specs.py or executed standalone
  under python -I -B. Rejects symlink escapes outside repo_root.

Invariants:
  - Module-level bindings are immutable (Final, tuple, frozenset, compiled regex).
  - Every function stays within 50 effective executable AST lines.
  - Functions run_help, run_guides, and run_explain accept (repo_root, argv).
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Final

_COMMANDS: Final[tuple[tuple[str, str, str], ...]] = (
    ("specs-help", "Print offline command catalog and HELPER.md parity", "specs-help --json"),
    ("specs-guides", "List, search, or show 10 how-to guides and 16 roles", "specs-guides --search event"),
    ("specs-grill", "Ontological interview (Seven-Option Minimum Repertoire)", "specs-grill --role api"),
    ("specs-explain", "Explain .sdd, dossier, or ADR clauses with line spans", "specs-explain <path>"),
    ("specs-size", "Estimate COSMIC CFP, 7 dimensions, and Fan-In (ok=True)", "specs-size <path>"),
    ("specs-doctor", "Run local readiness diagnostics across mirrors and guards", "specs-doctor --json"),
    ("specs-promote", "Promote -DRAFT via Mechanism 3A password and SHA-256", "specs-promote <draft>"),
)
_ORDER: Final[tuple[str, ...]] = tuple(row[0] for row in _COMMANDS)
_HELPER_REL: Final[str] = "docs/production-workflow/spec-ontology/HELPER.md"
_ONTOLOGY_REL: Final[str] = "docs/production-workflow/spec-ontology"
_CMD_TABLE_RE: Final[re.Pattern[str]] = re.compile(r"^\|\s*`(specs-[a-z-]+)`\s*\|", re.MULTILINE)
_SDD_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"^([A-Za-z][A-Za-z ]*):(.*)$")
_MD_HEADER_RE: Final[re.Pattern[str]] = re.compile(r"^(#{1,4})\s+(.*)$")
_EXPLAIN_KEYS: Final[frozenset[str]] = frozenset(
    {
        "Spec", "Purpose", "Must", "Must not", "Owns", "Can modify", "Can read",
        "Forbids", "Supersedes", "Status", "Decision", "Applies To", "Domain", "Verify",
    }
)


def _write_bytes(text: str) -> None:
    """Write UTF-8 bytes directly to stdout so python -I avoids cp1252 failures."""
    data = text.encode("utf-8")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(text)


def _emit(payload: dict[str, Any], plain: str, as_json: bool) -> None:
    """Render payload as UTF-8 JSON or plain text with trailing newline."""
    if as_json:
        _write_bytes(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        _write_bytes(plain.rstrip("\n") + "\n")


def _safe_inside(repo_root: Path, raw_path: str) -> Path:
    """Resolve raw_path within repo_root and reject symlinks or root escapes."""
    root = repo_root.resolve()
    cand = Path(raw_path)
    full = (cand if cand.is_absolute() else (root / cand))
    if os.path.islink(full):
        raise ValueError(f"Symlink target rejected: {raw_path}")
    resolved = full.resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"Path escapes repository root: {raw_path}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Target file not found: {raw_path}")
    return resolved


def _helper_parity(repo_root: Path) -> dict[str, Any]:
    """Compare the 7-command catalog against Section 1 of HELPER.md."""
    catalog = list(_ORDER)
    try:
        helper_path = _safe_inside(repo_root, _HELPER_REL)
        text = helper_path.read_text(encoding="utf-8-sig")
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc), "helper_commands": [], "catalog_commands": catalog}
    found = _CMD_TABLE_RE.findall(text)
    missing_in_helper = [c for c in catalog if c not in found]
    extra_in_helper = [c for c in found if c not in catalog]
    ok = not missing_in_helper and not extra_in_helper and len(found) == len(catalog)
    return {
        "ok": ok,
        "helper_commands": found,
        "catalog_commands": catalog,
        "missing_in_helper": missing_in_helper,
        "extra_in_helper": extra_in_helper,
    }


def _parse_flag_value(argv: list[str], flag: str) -> tuple[str | None, list[str]]:
    """Extract one optional --flag VALUE or --flag=VALUE pair from argv."""
    val: str | None = None
    rest: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == flag:
            if i + 1 >= len(argv):
                raise ValueError(f"{flag} requires a value.")
            val = argv[i + 1]
            i += 2
            continue
        if tok.startswith(f"{flag}="):
            val = tok.split("=", 1)[1]
            i += 1
            continue
        rest.append(tok)
        i += 1
    return val, rest


def run_help(repo_root: Path, argv: list[str]) -> int:
    """Display the 7-command catalog, examples, order, and HELPER.md parity."""
    as_json = "--json" in argv
    unknown = [a for a in argv if a != "--json"]
    if unknown:
        _emit({"ok": False, "error": f"Unknown options: {unknown}"}, f"Error: unknown options {unknown}", as_json)
        return 1
    parity = _helper_parity(repo_root)
    commands = [{"name": n, "summary": s, "example": e} for n, s, e in _COMMANDS]
    payload = {"ok": parity["ok"], "commands": commands, "recommended_order": list(_ORDER), "parity": parity}
    lines = ["SMard Agent Flow v0.9.0 CLI Catalog:"]
    lines.extend(f"  {n:<15} {s}  (e.g. {e})" for n, s, e in _COMMANDS)
    lines.append(f"Recommended order: {' -> '.join(_ORDER)}")
    lines.append(f"HELPER.md parity: {'OK' if parity['ok'] else 'DRIFT'}")
    _emit(payload, "\n".join(lines), as_json)
    return 0 if parity["ok"] else 1


def _first_heading(path: Path) -> str:
    """Return the first H1 heading text from a Markdown guide, or its stem."""
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return path.stem


def _collect_guides(repo_root: Path) -> list[dict[str, str]]:
    """Collect the 10 how-to guides and 16 ontological role specs safely."""
    base = repo_root.resolve() / _ONTOLOGY_REL
    if not base.is_dir():
        return []
    entries: list[dict[str, str]] = []
    howto_dir = base / "how-to"
    if howto_dir.is_dir():
        for p in sorted(howto_dir.glob("*.md")):
            if os.path.islink(p) or not p.is_file():
                continue
            num = p.stem.split("-", 1)[0] if p.stem[:2].isdigit() else ""
            entries.append({"kind": "how-to", "number": num, "slug": p.stem, "title": _first_heading(p), "path": f"{_ONTOLOGY_REL}/how-to/{p.name}"})
    for p in sorted(base.glob("specs-*.md")):
        if os.path.islink(p) or not p.is_file():
            continue
        entries.append({"kind": "role", "number": "", "slug": p.stem, "title": _first_heading(p), "path": f"{_ONTOLOGY_REL}/{p.name}"})
    return entries


def _match_show(entries: list[dict[str, str]], ref: str) -> dict[str, str] | None:
    """Find one guide by 2-digit number, exact slug, role suffix, or filename."""
    norm = ref.strip().lower().removesuffix(".md")
    if not norm:
        return None
    padded = norm.zfill(2) if norm.isdigit() else norm
    for item in entries:
        if item["number"] and item["number"] == padded:
            return item
        if item["slug"].lower() in (norm, f"specs-{norm}"):
            return item
    return next((e for e in entries if norm in e["slug"].lower()), None)


def run_guides(repo_root: Path, argv: list[str]) -> int:
    """List, search (--search), or display (--show) the 10 guides and 16 roles."""
    as_json = "--json" in argv
    cleaned = [a for a in argv if a != "--json"]
    try:
        search_term, cleaned = _parse_flag_value(cleaned, "--search")
        show_ref, cleaned = _parse_flag_value(cleaned, "--show")
    except ValueError as exc:
        _emit({"ok": False, "error": str(exc)}, f"Error: {exc}", as_json)
        return 1
    if cleaned:
        _emit({"ok": False, "error": f"Unexpected args: {cleaned}"}, f"Error: unexpected args {cleaned}", as_json)
        return 1
    entries = _collect_guides(repo_root)
    if show_ref is not None:
        hit = _match_show(entries, show_ref)
        if hit is None:
            _emit({"ok": False, "error": f"Guide not found: {show_ref}"}, f"Guide not found: {show_ref}", as_json)
            return 1
        content = _safe_inside(repo_root, hit["path"]).read_text(encoding="utf-8-sig")
        _emit({"ok": True, "guide": hit, "content": content}, content, as_json)
        return 0
    if search_term:
        q = search_term.lower()
        entries = [e for e in entries if q in e["slug"].lower() or q in e["title"].lower() or q in e["kind"]]
    counts = {"how_to": sum(1 for e in entries if e["kind"] == "how-to"), "roles": sum(1 for e in entries if e["kind"] == "role")}
    plain = "\n".join(f"[{e['kind']}] {e['slug']}: {e['title']} ({e['path']})" for e in entries) or "No matching guides."
    _emit({"ok": True, "counts": counts, "guides": entries}, plain, as_json)
    return 0


def _extract_sdd_clauses(lines: list[str]) -> list[dict[str, Any]]:
    """Parse .sdd sections with exact 1-based start/end line spans."""
    clauses: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw.startswith(" ") and not raw.startswith("\t"):
            m = _SDD_HEADER_RE.match(raw)
            if m:
                key, rest = m.group(1).strip(), m.group(2).strip()
                cur = {"section": key, "start_line": idx, "end_line": idx, "items": [rest] if rest else []}
                clauses.append(cur)
                continue
        if cur is not None:
            cur["items"].append(stripped)
            cur["end_line"] = idx
    return clauses


def _extract_md_clauses(lines: list[str]) -> list[dict[str, Any]]:
    """Extract relevant Markdown dossier or ADR clauses with 1-based line spans."""
    clauses: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        m_key = re.match(r"^(Status|Supersedes|Spec|Purpose|Owner|Date):\s*(.+)$", s)
        if m_key:
            clauses.append({"section": m_key.group(1), "start_line": idx, "end_line": idx, "items": [m_key.group(2).strip()]})
            cur = None
            continue
        m_hdr = _MD_HEADER_RE.match(raw)
        if m_hdr:
            title = m_hdr.group(2).strip()
            keep = title in _EXPLAIN_KEYS or m_hdr.group(1) == "#"
            cur = {"section": title, "start_line": idx, "end_line": idx, "items": []} if keep else None
            if cur is not None:
                clauses.append(cur)
            continue
        if cur is not None and s:
            cur["items"].append(s)
            cur["end_line"] = idx
    return clauses


def run_explain(repo_root: Path, argv: list[str]) -> int:
    """Explain what an .sdd, Markdown dossier, or ADR requires with line spans."""
    as_json = "--json" in argv
    pos = [a for a in argv if a != "--json"]
    if len(pos) != 1:
        _emit({"ok": False, "error": "Provide exactly one target path."}, "Usage: specs-explain <path> [--json]", as_json)
        return 1
    try:
        target = _safe_inside(repo_root, pos[0])
        lines = target.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        _emit({"ok": False, "error": str(exc)}, f"Error: {exc}", as_json)
        return 1
    rel = target.relative_to(repo_root.resolve()).as_posix()
    kind = "sdd" if target.suffix.lower() == ".sdd" else ("adr" if "ADR-" in target.name.upper() else "markdown")
    all_clauses = _extract_sdd_clauses(lines) if kind == "sdd" else _extract_md_clauses(lines)
    focused = [c for c in all_clauses if c["section"] in _EXPLAIN_KEYS or c["section"].startswith("ADR-")]
    clauses = focused or all_clauses[:8]
    summary_lines = [f"Explain {rel} ({kind}):"]
    for c in clauses:
        body = "; ".join(c["items"][:4]) or "(empty)"
        summary_lines.append(f"  {c['section']} ({rel}:{c['start_line']}-{c['end_line']}): {body}")
    _emit({"ok": True, "path": rel, "kind": kind, "clauses": clauses}, "\n".join(summary_lines), as_json)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint supporting help, guides, and explain."""
    raw = list(sys.argv[1:] if argv is None else argv)
    default_root = str(Path(__file__).resolve().parent.parent)
    try:
        root_val, rest = _parse_flag_value(raw, "--repo-root")
    except ValueError as exc:
        _emit({"ok": False, "error": str(exc)}, f"Error: {exc}", True)
        return 1
    root = Path(root_val or default_root).resolve()
    cmd = rest[0] if rest else "help"
    sub = rest[1:] if rest else []
    if cmd in ("help", "specs-help", "-h", "--help"):
        return run_help(root, sub)
    if cmd in ("guides", "specs-guides"):
        return run_guides(root, sub)
    if cmd in ("explain", "specs-explain"):
        return run_explain(root, sub)
    _emit({"ok": False, "error": f"Unknown command: {cmd}"}, f"Unknown command: {cmd}", True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
