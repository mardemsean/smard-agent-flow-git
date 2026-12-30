"""
Traceability manifest, SPEC-DRIFT coverage score, and glossary/UID audits.
Purpose: Compute exact `P / (M - X)` coverage from fail-closed sensors, build
  module `traceability.json` linking `REQUIREMENT.md`, promoted specs, `Reached
  through` surfaces and evidence, and audit `Avoid` terms and `uid`/`alias` refs.
Architectural Boundary: Python 3.12+ stdlib only; pure read-only functions.
Invariants: Zero mutable module state; functions <= 50 effective lines (F6-b/c).
  `M - X <= 0` gives `score=0.0` and `undefined_denominator=True`. GLOSSARY.md
  itself and fenced code blocks are excluded from glossary Avoid lint.
"""
from __future__ import annotations

import argparse, importlib.util, json, re, sys
from pathlib import Path
from typing import Any, Final, Iterable, Mapping
def _load_sibling(name: str, filename: str) -> Any:
    """Load sibling module by path without changing global import search paths."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load sibling module: {filename}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

_SENS: Final[Any] = _load_sibling("spec_governor.specs_sensors", "specs_sensors.py")
_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_HEADING_RE: Final[re.Pattern[str]] = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_AVOID_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:[-*+]\s*)?\*{0,2}avoid\s*\*{0,2}\s*:\s*\*{0,2}\s*(.+)$", re.I)
_AVOID_SEC_RE: Final[re.Pattern[str]] = re.compile(r"^#{1,6}\s+avoid\s*$", re.I)
_BULLET_RE: Final[re.Pattern[str]] = re.compile(r"^\s*[-*+]\s+(.+)$")
_UID_CITE_RE: Final[re.Pattern[str]] = re.compile(r"\b(uid|alias)\s*:\s*[\"'`]?([A-Za-z0-9_.:/-]+)")
_SPEC_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_./-]+\.(?:sdd|md)")
_INLINE_CODE_RE: Final[re.Pattern[str]] = re.compile(r"`+[^`\n]*`+")
_IGNORE_NAMES: Final[frozenset[str]] = frozenset({"REQUIREMENT.md", "SPEC-DRIFT.md", "GLOSSARY.md"})
def _clean_cell(value: str) -> str:
    """Strip whitespace and paired wrapper quotes/backticks from a token or cell."""
    s = value.strip()
    return s[1:-1].strip() if len(s) >= 2 and s[0] == s[-1] and s[0] in "`'\"" else s
def _frontmatter_entries(text: str) -> tuple[list[tuple[str, str, int]], int]:
    """Parse flat/list YAML frontmatter into `(key, val, line)` rows and body start."""
    lines = text.splitlines()
    end = next((k for k in range(1, len(lines)) if lines[k].strip() == "---"), 0) if lines and lines[0].strip() == "---" else 0
    out: list[tuple[str, str, int]] = []
    i = 1
    while i < end:
        raw, s = lines[i], lines[i].strip()
        m = re.match(r"^([A-Za-z_][\w-]*):(?:\s+(.*))?$", s) if raw and not raw[0].isspace() else None
        key, rest = (m.group(1), (m.group(2) or "").strip()) if m else ("", "")
        if m and rest.startswith("[") and rest.endswith("]"):
            out += [(key, v, i + 1) for x in rest[1:-1].split(",") if (v := _clean_cell(x))]
        elif m and rest:
            out.append((key, _clean_cell(rest), i + 1))
        elif m:
            while i + 1 < end and lines[i + 1].strip().startswith("-"):
                i += 1
                if (v := _clean_cell(lines[i].strip()[1:])):
                    out.append((key, v, i + 1))
        i += 1
    return out, (end + 1 if end else 0)
def _unfenced_lines(text: str) -> Iterable[tuple[int, str]]:
    """Yield `(1-based line number, raw line)` outside CommonMark fenced blocks."""
    fence: tuple[str, int] | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        m, s = _FENCE_RE.match(raw), raw.strip()
        if fence and s and set(s) == {fence[0]} and len(s) >= fence[1] and len(raw) - len(raw.lstrip(" ")) <= 3:
            fence = None
        elif not fence and m:
            fence = (m.group(1)[0], len(m.group(1)))
        elif not fence:
            yield lineno, raw
def _rel(path: Path, root: Path) -> str:
    """Return POSIX path relative to root when possible, else absolute POSIX path."""
    rp, rr = path.resolve(), root.resolve()
    return rp.relative_to(rr).as_posix() if rp.is_relative_to(rr) else rp.as_posix()

def compute_drift_score(sensor_records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute exact `P / (M - X)` score, `undefined_denominator`, and state counts."""
    evaluated = _SENS.evaluate_sensor_records(sensor_records)
    counts = {state: 0 for state in sorted(_SENS.SENSOR_STATES)}
    for rec in evaluated:
        counts[rec["state"]] = counts.get(rec["state"], 0) + 1
    p, m, x = counts["PASS"], len(evaluated), counts["SKIPPED_EXPLICIT"]
    undefined = (m - x) <= 0
    return {"P": p, "M": m, "X": x, "score": 0.0 if undefined else p / (m - x),
            "undefined_denominator": undefined, "counts": counts, "by_state": dict(counts), "total": m}
def _parse_distance_b(req_text: str) -> list[dict[str, str]]:
    """Extract Distance B rows (`clause`, `reached_through`, `oracle`) from REQUIREMENT.md."""
    rows: list[dict[str, str]] = []
    idx_rt = -1
    for _, raw in _unfenced_lines(req_text):
        if not raw.strip().startswith("|"):
            idx_rt = -1
            continue
        cells = [_clean_cell(p) for p in raw.strip().strip("|").split("|")]
        rt_hits = [i for i, c in enumerate(cells) if "reached through" in c.lower()]
        if rt_hits:
            idx_rt = rt_hits[0]
        elif idx_rt >= 0 and len(cells) > idx_rt and not all(c and set(c) <= set("-: ") for c in cells):
            o_idx = next((i for i, c in enumerate(cells) if "oracle" in c.lower()), min(idx_rt + 1, len(cells) - 1))
            rows.append({"clause": cells[0], "reached_through": cells[idx_rt], "oracle": cells[o_idx] if 0 <= o_idx < len(cells) else ""})
    return rows
def _parse_drift_sensors(drift_text: str, source_file: str) -> list[dict[str, Any]]:
    """Extract explicit sensor rows from the SPEC-DRIFT.md sensor table."""
    out = []
    for _, raw in _unfenced_lines(drift_text):
        cells = [_clean_cell(p) for p in raw.strip().strip("|").split("|")] if raw.strip().startswith("|") else []
        st_idx = next((i for i, c in enumerate(cells) if c.upper() in _SENS.SENSOR_STATES), -1)
        if st_idx >= 0:
            out.append({"id": cells[0], "sensor_id": cells[0], "kind": cells[1] if len(cells) > 1 else "",
                        "state": cells[st_idx].upper(), "evidence": cells[-1] if st_idx != len(cells) - 1 else "", "source_file": source_file})
    return out
def _is_promoted_file(p: Path) -> bool:
    """Return True when path is a promoted spec outside draft quarantine."""
    return p.is_file() and "drafts" not in {s.lower() for s in p.parts} and "-draft." not in p.name.lower() and ".receipt." not in p.name.lower()
def _collect_promoted_paths(root: Path, mod: Path, req_text: str, owning: list[str]) -> list[Path]:
    """Resolve spec references from REQUIREMENT.md plus local non-draft `.sdd` files."""
    refs = list(owning) + [m.group(0) for m in _SPEC_TOKEN_RE.finditer(_INLINE_CODE_RE.sub(" ", req_text))]
    found: set[Path] = set()
    for clean in [_clean_cell(r) for r in refs]:
        if clean and Path(clean).name not in _IGNORE_NAMES and not clean.startswith(("http://", "https://")):
            hit = next((c.resolve() for c in (mod / clean, root / clean.lstrip("/")) if _is_promoted_file(c)), None)
            if hit is not None:
                found.add(hit)
    found.update(p.resolve() for p in mod.glob("*.sdd") if _is_promoted_file(p))
    return sorted(found, key=lambda p: _rel(p, root))

def build_traceability_manifest(repo_root: str | Path, module_dir: str | Path) -> dict[str, Any]:
    """Build the `traceability.json` object linking requirement, specs, and sensors."""
    root, m_arg = Path(repo_root).resolve(), Path(module_dir)
    mod = (m_arg if m_arg.is_absolute() else root / m_arg).resolve()
    req_path, drift_path = mod / "REQUIREMENT.md", mod / "SPEC-DRIFT.md"
    req_text = req_path.read_text(encoding="utf-8-sig") if req_path.is_file() else ""
    owning = [v for k, v, _ in _frontmatter_entries(req_text)[0] if k == "owning_specs"]
    reached, promoted = _parse_distance_b(req_text), []
    for sp in _collect_promoted_paths(root, mod, req_text, owning):
        entries, _ = _frontmatter_entries(txt := sp.read_text(encoding="utf-8-sig"))
        rel_sp = _rel(sp, root); claims = _SENS.extract_claims(txt, rel_sp)
        uid, aliases = next((v for k, v, _ in entries if k == "uid"), ""), [v for k, v, _ in entries if k == "aliases"]
        promoted.append({"path": rel_sp, "uid": uid, "aliases": aliases, "claim_count": len(claims), "claims": claims})
    raw_sensors = _parse_drift_sensors(drift_path.read_text(encoding="utf-8-sig"), _rel(drift_path, root)) if drift_path.is_file() else []
    if not raw_sensors:
        raw_sensors = [{"id": c["claim_id"], "state": "UNVERIFIED", "evidence": "", "source_file": p["path"]} for p in promoted for c in p["claims"]]
    sensors = _SENS.evaluate_sensor_records(raw_sensors)
    drift = compute_drift_score(sensors)
    reached_texts = [r["reached_through"] for r in reached if r["reached_through"]]
    evidences = [e for e in dict.fromkeys([s.get("evidence", "") for s in sensors] + [r["oracle"] for r in reached]) if e]
    req_rel = _rel(req_path, root) if req_path.is_file() else None
    links = [{"requirement": req_rel, "spec": p["path"], "uid": p["uid"], "reached_through": reached_texts, "claim_count": p["claim_count"]} for p in promoted]
    return {"schema_version": "0.9.0", "module_scope": _rel(mod, root), "module_dir": _rel(mod, root), "reached_through": reached_texts,
            "requirement": {"path": req_rel, "exists": req_path.is_file(), "owning_specs": owning, "reached_through": reached},
            "specs": [p["path"] for p in promoted], "promoted_specs": promoted, "links": links, "evidence": evidences,
            "sensors": sensors, "sensor_records": sensors, "drift": drift, "spec_drift": drift, "score": drift["score"],
            "P": drift["P"], "M": drift["M"], "X": drift["X"], "undefined_denominator": drift["undefined_denominator"]}
def _split_avoid_terms(raw: str) -> list[str]:
    """Split Avoid list text on commas/semicolons into clean non-placeholder terms."""
    ts = [_clean_cell(p).rstrip() for p in re.split(r"[,;]", raw)]
    ts = [t[:-1].rstrip() if len(t) > 1 and t.endswith(".") else t for t in ts]
    return [t for t in ts if t and "{{" not in t and "}}" not in t]
def _glossary_avoid_terms(glossary_text: str) -> list[tuple[str, str]]:
    """Extract `(avoid_term, canonical_term)` pairs from Avoid labels and sections."""
    pairs: list[tuple[str, str]] = []
    canon, avoid_lvl = "", 0
    for _, raw in _unfenced_lines(glossary_text):
        s, hm = raw.strip(), _HEADING_RE.match(raw.strip())
        if hm:
            lvl, is_av_sec = len(hm.group(1)), bool(_AVOID_SEC_RE.match(s))
            avoid_lvl = lvl if is_av_sec else (0 if (avoid_lvl and lvl <= avoid_lvl) else avoid_lvl)
            if not is_av_sec and lvl <= 3:
                canon = hm.group(2).strip("` ")
            continue
        m_av, bm = _AVOID_LINE_RE.match(raw), _BULLET_RE.match(raw)
        if m_av:
            pairs.extend((t, canon) for t in _split_avoid_terms(m_av.group(1)))
        elif avoid_lvl and bm:
            pairs.extend((t, canon) for t in _split_avoid_terms(bm.group(1)))
    return sorted(set(pairs), key=lambda pair: pair[0].lower())
def _target_files(target_paths: str | Path | Iterable[str | Path], glossary_path: Path) -> list[Path]:
    """Collect unique target files excluding the glossary itself."""
    items, files = ([target_paths] if isinstance(target_paths, (str, Path)) else target_paths), set()
    for item in items:
        p = Path(item)
        cands = sorted(list(p.rglob("*.md")) + list(p.rglob("*.sdd"))) if p.is_dir() else [p]
        files.update(c.resolve() for c in cands if c.is_file() and c.resolve() != glossary_path.resolve() and c.name != "GLOSSARY.md")
    return sorted(files, key=str)
def audit_glossary_avoid_terms(glossary_path: str | Path, target_paths: str | Path | Iterable[str | Path]) -> list[dict[str, Any]]:
    """Find banned glossary `Avoid` terms in non-fenced targets (excluding GLOSSARY.md)."""
    g_path = Path(glossary_path)
    if not g_path.is_file():
        return []
    pairs = _glossary_avoid_terms(g_path.read_text(encoding="utf-8-sig"))
    rules = [(t, c, re.compile(r"(?<!\w)" + r"\s+".join(re.escape(w) for w in t.split()) + r"(?!\w)", re.I)) for t, c in pairs]
    findings: list[dict[str, Any]] = []
    for path in _target_files(target_paths, g_path):
        for lineno, raw in _unfenced_lines(path.read_text(encoding="utf-8-sig")):
            for term, canon, rx in rules:
                if rx.search(raw):
                    findings.append({"code": "GLOSSARY_AVOID_TERM", "term": term, "avoid_term": term, "canonical": canon,
                                     "path": str(path), "source_file": path.as_posix(), "line": lineno, "line_number": lineno})
    return findings
def audit_uid_alias_references(specs_dir: str | Path) -> list[dict[str, Any]]:
    """Detect broken `uid`, `alias`, and frontmatter `references` UID citations."""
    root = Path(specs_dir).resolve()
    files = sorted(root.rglob("*.md")) if root.is_dir() else ([root] if root.is_file() else [])
    docs = [(f, (txt := f.read_text(encoding="utf-8-sig")), _frontmatter_entries(txt)) for f in files]
    known = {v for _, _, (ent, _) in docs for k, v, _ in ent if k in ("uid", "aliases") and v}
    findings: list[dict[str, Any]] = []
    for f, txt, (entries, body_start) in docs:
        bad = [("reference", v, ln) for k, v, ln in entries if k == "references" and v and v not in known
               and not v.startswith(("./", "../", "/")) and not v.lower().endswith((".md", ".sdd", ".json"))]
        for lineno, raw in _unfenced_lines(txt):
            if lineno > body_start:
                bad += [(m.group(1), m.group(2), lineno) for m in _UID_CITE_RE.finditer(raw) if m.group(2) not in known]
        findings += [{"code": "UID_ALIAS_BROKEN_REF", "kind": kind, "ref": tok, "target": tok, "path": str(f),
                      "source_file": f.as_posix(), "line": ln, "line_number": ln} for kind, tok, ln in sorted(bad, key=lambda x: x[2])]
    return findings
def main(argv: list[str] | None = None) -> int:
    """Run manifest, drift score, glossary, or UID audit CLI with `--json` support."""
    p = argparse.ArgumentParser(description="SMAF traceability manifest, SPEC-DRIFT score, and audits.")
    p.add_argument("module", nargs="?", default=""); p.add_argument("--repo-root", default=".")
    p.add_argument("--records", default=""); p.add_argument("--glossary", default="")
    p.add_argument("--targets", nargs="*", default=[]); p.add_argument("--specs-dir", default="")
    p.add_argument("--json", action="store_true")
    ns, ok = p.parse_args(argv), True
    try:
        if ns.records:
            payload = compute_drift_score(json.loads(Path(ns.records).read_text(encoding="utf-8-sig")))
        elif ns.glossary or ns.specs_dir:
            found = audit_glossary_avoid_terms(ns.glossary, ns.targets or [ns.module or "."]) if ns.glossary else audit_uid_alias_references(ns.specs_dir)
            payload, ok = {"ok": not found, "count": len(found), "findings": found}, not found
        else:
            payload = build_traceability_manifest(ns.repo_root, ns.module or ".")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        payload, ok = {"ok": False, "error": str(exc)}, False
    text, buf = json.dumps(payload, ensure_ascii=False, indent=None if ns.json else 2) + "\n", getattr(sys.stdout, "buffer", None)
    if buf is not None and ns.json:
        buf.write(text.encode("utf-8")); buf.flush()
    else:
        sys.stdout.write(text)
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())
