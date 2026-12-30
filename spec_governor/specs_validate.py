"""
Pure declarative `.sdd` contract validator and promotion authority comparator.

Purpose:
  Execute SDD-001..SDD-024 from specs_sdd_rules.py, detect post-signature Tasks
  mutation and draft-to-promoted widening, and run a JSON CLI.
Architectural Boundary:
  Standard-library Python 3.12+ pure validators with zero I/O outside CLI helpers.
Invariants:
  - Module bindings are immutable; functions stay within 50 effective lines (F6-b).
  - Validators return frozen GuardVerdict objects and never raise on bad text.
"""

from __future__ import annotations

import argparse, json, posixpath, re, sys
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Final

try:
    from spec_governor import specs_sdd_rules as _R
    from spec_governor.guards_doc_ui import GuardVerdict
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import specs_sdd_rules as _R
    from guards_doc_ui import GuardVerdict

_parse, _ent, _all = _R.parse_sdd, _R.section_entries, _R.collect_entries
_CheckFn = Callable[[Any, Any, str], tuple[str, ...]]

def _target(doc: Any, scope: str) -> tuple[str, ...]:
    if scope == "raw":
        return (doc.raw,)
    if scope == "lines":
        return tuple(ln for ln in doc.raw.split("\n") if ln.strip() and not ln.strip().startswith("#"))
    if scope == "first":
        first = next((ln for ln in doc.raw.split("\n") if ln.strip() and not ln.strip().startswith("#")), "")
        return (first,)
    return _all(doc, tuple(scope.split(",")))

def _wrap(rule: Any, items: list[str]) -> tuple[str, ...]:
    return tuple(f"{rule.rule_id}: {m}" for m in items)

def _ck_regex(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    rx = re.compile(rule.params[1], re.MULTILINE)
    items = _target(doc, rule.params[0])
    if rule.check == "must_match":
        bad = [it.strip()[:40] for it in items if not rx.search(it)]
        return _wrap(rule, [f"{rule.summary} (found `{b}`)" for b in bad[:4]])
    return _wrap(rule, [rule.summary] if any(rx.search(it) for it in items) else [])

def _ck_required(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    ok = any(_all(doc, (p,)) and not any(re.search(r"\b(?:TBD|TODO)\b", e, re.I) for e in _all(doc, (p,))) for p in rule.params)
    return _wrap(rule, [] if ok else [rule.summary])

def _ck_headers(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    probs = [f"unindented or malformed line `{b[:40]}`" for b in doc.bad]
    seen: set[str] = set()
    for s in doc.sections:
        if s.label not in _R.KNOWN_LABELS:
            probs.append(f"unsupported label `{s.label}:`")
            continue
        if s.label in _R.BODY_ONLY and s.inline: probs.append(f"body-only `{s.label}:` has inline text")
        if (s.label in _R.INLINE_ONLY or s.label in _R.HYBRID_LABELS) and not s.inline: probs.append(f"`{s.label}:` needs inline value")
        if s.label not in _R.HYBRID_LABELS and s.label in seen: probs.append(f"singleton `{s.label}:` repeated")
        seen.add(s.label)
    return _wrap(rule, probs)

def _ck_bodies(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    bad = [s.label for s in doc.sections if (s.label in _R.BODY_ONLY and not _ent(s))
           or (s.label in _R.INLINE_ONLY and _ent(s)) or (s.label in _R.HYBRID_LABELS and not _ent(s))]
    return _wrap(rule, [f"section body cardinality invalid for `{lbl}:`" for lbl in bad])

def _ck_scenarios(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    scen = tuple(s for s in doc.sections if s.label == "Scenario")
    titles = [s.inline for s in scen]
    probs = [f"duplicate Scenario title `{t}`" for t in sorted(set(titles)) if titles.count(t) > 1]
    for s in scen:
        if any(not re.match(r"^(Given|When|Then|And|But)\b", e) for e in _ent(s)):
            probs.append(f"Scenario `{s.inline}` has invalid step keyword")
        if not any(re.match(r"^Then\b", e) for e in _ent(s)):
            probs.append(f"Scenario `{s.inline}` lacks `Then`")
    return _wrap(rule, probs)

def _ck_paths(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    bad_re = re.search(r"(?<![A-Za-z0-9_])(?:[A-Za-z]:[\\/]\S*|~[\\/])", doc.raw)
    probs = [rule.summary] if bad_re else []
    bad = [e[:40] for e in _all(doc, _R.PATH_SECTIONS + ("Forbids",)) if "\\" in e or e.startswith("//")]
    return _wrap(rule, probs + [f"backslash/UNC in `{b}`" for b in bad[:3]])

def _ck_prefix(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    base = posixpath.dirname(posixpath.normpath(rel.replace("\\", "/")))
    raw_toks = [(e.split(":", 1)[0] if s.label == "Structure" else e.split()[0]).strip("`'\"").rstrip(",")
                for s in doc.sections if s.label in _R.PATH_SECTIONS for e in _ent(s)]
    toks = [t for t in raw_toks if t and not t.startswith("@") and "/" in t]
    pairs = [(t, posixpath.normpath(posixpath.join(base, t))) for t in toks]
    bad = [f"path `{t}` needs `./`, `../`, or `/`" for t, _ in pairs if not t.startswith(("./", "../", "/"))]
    bad += [f"path `{t}` escapes repo root" for t, n in pairs if not t.startswith("/") and (n == ".." or n.startswith("../"))]
    return _wrap(rule, bad[:5])

def _ck_forbids(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    f_entries = _all(doc, ("Forbids",))
    toks = (t.strip("`.,;") for e in f_entries for t in e.split())
    fset = {e.strip("`") for e in f_entries} | {t for t in toks if len(t) >= 4 and ("." in t or "/" in t or t.startswith("@"))}
    bad = [d[:40] for d in _all(doc, ("Depends on",)) if d.strip("`") in fset or any(t.strip("`.,;") in fset for t in d.split())]
    return _wrap(rule, [f"Depends on reintroduces forbidden `{b}`" for b in bad])

def _ck_task_ids(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    rests = [re.sub(r"^(?:-\s+)?\[[^\]]*\]\s*", "", e) for e in _all(doc, ("Tasks",))]
    keys = [r.split()[0] if r.split() and r.split()[0].startswith("#") else r for r in rests]
    return _wrap(rule, [f"duplicate task identifier `{k}`" for k in sorted({k for k in keys if keys.count(k) > 1})])

def _ck_quarantine(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    norm = posixpath.normpath(rel.replace("\\", "/"))
    if norm.startswith("specs/drafts/") or "/specs/drafts/" in norm or "-DRAFT" in posixpath.basename(norm):
        return ()
    return _wrap(rule, [f"quarantine link `{e[:40]}`" for e in _all(doc, ("References",)) if "specs/drafts/" in e or "-DRAFT" in e])

def _ck_design(doc: Any, rule: Any, rel: str) -> tuple[str, ...]:
    if rule.check == "boundary_clarity":
        ok = bool(_all(doc, ("Can modify",)) or _all(doc, ("Owns",)))
    elif rule.check == "negative_tests":
        text = " ".join(_all(doc, ("Done when", "Scenario")))
        neg = re.search(r"(?:\breject\w*|\bdeny\b|\bdenied\b|\bzero\b|\bforbid\w*|\binvalid\b|\bwithout\b|\bnever\b|\bfail\w*|`?\b0\b`?)", text, re.I)
        ok = bool(_all(doc, ("Must not",))) and bool(neg)
    elif rule.check == "idempotency":
        text = " ".join(_all(doc, ("Must", "Must not", "Done when", "Scenario")))
        ok = not re.search(r"\b(?:retries|retry|replay\w*)\b", text, re.I) or bool(re.search(r"(?:idempot|dedup|requestId)", text, re.I))
    else:
        auds = re.findall(r"data-smaf-audience=[\"']([^\"']+)[\"']", doc.raw)
        valid = ("commercial-product", "personal-operator-report", "headless-cli")
        ok = all(a in valid for a in auds) and not ("commercial-product" in auds and ("#020e31" in doc.raw or re.search(r"\bneon\b", doc.raw, re.I)))
    return _wrap(rule, [] if ok else [rule.summary])


_CHECKERS: Final[MappingProxyType[str, _CheckFn]] = MappingProxyType({
    "must_match": _ck_regex, "must_not_match": _ck_regex, "section_required": _ck_required,
    "section_headers": _ck_headers, "section_bodies": _ck_bodies, "scenarios": _ck_scenarios,
    "path_hygiene": _ck_paths, "path_prefix": _ck_prefix, "forbids_precedence": _ck_forbids,
    "task_ids_unique": _ck_task_ids, "quarantine_refs": _ck_quarantine,
    **{k: _ck_design for k in ("boundary_clarity", "commercial_ui_neutral", "negative_tests", "idempotency")},
})

def validate_sdd_text(text: str, rel_path: str = "contract.sdd", *, include_design: bool = False) -> GuardVerdict:
    """Validate `.sdd` text against SDD-001..SDD-024 plus optional design checks.

    Args:
      text: Raw `.sdd` text (keep BOM). rel_path: Repo-relative path. include_design: opt-in SDD-DES.
    Returns:
      GuardVerdict `ok=True`/`code='OK'` or `ok=False` with first rule ID and errors.
    """
    doc = _parse(text)
    rules = _R.CONTRACT_RULES + _R.DESIGN_RULES if include_design else _R.CONTRACT_RULES
    hits = [(r.rule_id, _CHECKERS[r.check](doc, r, rel_path)) for r in rules if r.check and r.check in _CHECKERS]
    bad = [(rid, errs) for rid, errs in hits if errs]
    errors = tuple(m for _, errs in bad for m in errs)
    return GuardVerdict(ok=not errors, code="OK" if not errors else bad[0][0], errors=errors)

def _norm_scope(tok: str) -> str:
    if tok.startswith("@"):
        return tok
    raw = tok.replace("\\", "/")
    is_dir = raw.endswith("/")
    norm = posixpath.normpath(raw.lstrip("/")) if raw.startswith("/") else posixpath.normpath(raw)
    if norm == ".." or norm.startswith("../"):
        return f"__ESCAPE__:{raw}"
    return (f"{norm}/" if norm != "." else "./") if is_dir else norm

def _scope_keys(doc: Any) -> tuple[str, ...]:
    # Per how-to 01, non-empty Can modify overrides Owns as the effective write set.
    chosen = _all(doc, ("Can modify",)) or _all(doc, ("Owns",))
    keys = [_norm_scope(e.split()[0].strip("`'\"").rstrip(",")) if e[0] in "@./" or "*" in e.split()[0] or "/" in e.split()[0] else e.strip() for e in chosen]
    return tuple(dict.fromkeys(keys))

def _covered(draft_keys: tuple[str, ...], key: str) -> bool:
    if key.startswith("__ESCAPE__:"):
        return False
    return key in draft_keys or any((k.endswith("/") and key.startswith(k)) or (any(c in k for c in "*?[") and _R.glob_posix_match(key, k)) for k in draft_keys)

def detect_authority_widening(draft_text: str, promoted_text: str) -> GuardVerdict:
    """Block write-authority widening (`Owns`/`Can modify`) from draft to promotion.

    Args:
      draft_text: Approved draft `.sdd`. promoted_text: Candidate promoted `.sdd`.
    Returns:
      GuardVerdict `code='AUTHORITY_WIDENING'` when promoted effective write set exceeds draft's.
    """
    d_keys = _scope_keys(_parse(draft_text))
    added = [k for k in _scope_keys(_parse(promoted_text)) if not _covered(d_keys, k)]
    errs = tuple(f"SDD-020: AUTHORITY_WIDENING adds `{k}` beyond draft write scope" for k in added)
    return GuardVerdict(ok=not errs, code="OK" if not errs else "AUTHORITY_WIDENING", errors=errs)

def detect_post_signature_task_mutation(signed_text: str, current_text: str) -> GuardVerdict:
    """Detect additions, removals, edits, or reorder of Tasks after signature freeze.

    Args:
      signed_text: Signed baseline `.sdd`. current_text: Current `.sdd` to compare.
    Returns:
      GuardVerdict `ok=True` when Tasks match, else `ok=False` with SDD-019 TASK_MUTATION.
    """
    before, after = _all(_parse(signed_text), ("Tasks",)), _all(_parse(current_text), ("Tasks",))
    if before == after: return GuardVerdict(ok=True, code="OK")
    diff = [f"removed `{t[:30]}`" for t in before if t not in after] + [f"added `{t[:30]}`" for t in after if t not in before]
    return GuardVerdict(ok=False, code="SDD-019", errors=(f"SDD-019 TASK_MUTATION: {'; '.join(diff) if diff else 'task order changed'}",))


detect_task_mutation: Final = detect_post_signature_task_mutation

def _read_cli(path_arg: str) -> str:
    if path_arg == "-":
        buf = getattr(sys.stdin, "buffer", None)
        return buf.read().decode("utf-8") if buf is not None else sys.stdin.read()
    return Path(path_arg).read_bytes().decode("utf-8")

def main(argv: list[str] | None = None) -> int:
    """Run the `.sdd` validator CLI and print one UTF-8 JSON verdict.

    Args:
      argv: Optional argument list overriding `sys.argv[1:]` (`--baseline`, `--draft`).
    Returns:
      Exit status `0` when every requested check passes, otherwise `1`.
    """
    args = list(argv) if argv is not None else sys.argv[1:]
    if args and args[0] in ("validate", "sdd-validate"):
        args = args[1:]
    p = argparse.ArgumentParser(description="Validate `.sdd` contracts and promotion authority.")
    p.add_argument("paths", nargs="*", help="`.sdd` file paths, or `-` for stdin.")
    p.add_argument("--baseline", default="", help="Signed baseline `.sdd` for task freeze.")
    p.add_argument("--draft", default="", help="Draft `.sdd` for AUTHORITY_WIDENING.")
    p.add_argument("--design", action="store_true", help="Include automated design checks.")
    ns = p.parse_args(args)
    verdicts: list[GuardVerdict] = []
    try:
        base = _read_cli(ns.baseline) if ns.baseline else ""
        draft = _read_cli(ns.draft) if ns.draft else ""
        for target in ns.paths or ["-"]:
            text = _read_cli(target)
            verdicts.append(validate_sdd_text(text, target, include_design=ns.design))
            if ns.baseline: verdicts.append(detect_post_signature_task_mutation(base, text))
            if ns.draft: verdicts.append(detect_authority_widening(draft, text))
    except (OSError, UnicodeDecodeError) as exc:
        verdicts.append(GuardVerdict(ok=False, code="CLI_INPUT_ERROR", errors=(str(exc),)))
    errs = [e for v in verdicts if not v.ok for e in v.errors]
    code = next((v.code for v in verdicts if not v.ok), "OK")
    sys.stdout.write(json.dumps({"ok": not errs, "code": code, "errors": errs}) + "\n")
    return 0 if not errs else 1


if __name__ == "__main__":
    raise SystemExit(main())
