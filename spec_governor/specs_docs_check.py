"""
Pure `docs-check` validator for specification folders in SMAF v0.9.0.

Purpose:
  Check a specification tree for broken relative Markdown links, overlapping
  `Owns`/`Can modify` scopes, and duplicate `uid` or `aliases` in frontmatter.
Architectural Boundary:
  Standard-library Python 3.12+ pure checks; only CLI `main` writes JSON to stdout.
Invariants:
  - Module bindings are immutable; functions stay within 50 effective lines (F6-b).
  - Check order is deterministic (sorted paths) for reproducible errors.
"""

from __future__ import annotations

import argparse, json, posixpath, re, sys
from pathlib import Path
from typing import Any, Final
from urllib.parse import unquote

try:
    from spec_governor import specs_sdd_rules as _R
    from spec_governor.guards_doc_ui import GuardVerdict
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import specs_sdd_rules as _R
    from guards_doc_ui import GuardVerdict

_LINK_RE: Final[re.Pattern[str]] = re.compile(r"!?\[[^\]]*\]\(\s*(?:<([^>]+)>|([^)\s]+))")
_SCHEME_SKIP: Final[tuple[str, ...]] = ("http://", "https://", "mailto:", "data:", "ftp://", "#")

_INLINE_CODE_RE: Final[re.Pattern[str]] = re.compile(r"``[^`\n]+``|`[^`\n]+`")

def _strip_fences(text: str) -> str:
    out, fence = [], ""
    for ln in text.splitlines():
        s = ln.lstrip()
        if s.startswith(("```", "~~~")):
            fence = "" if fence == s[:3] else (fence or s[:3])
        elif not fence:
            out.append(_INLINE_CODE_RE.sub("", ln))
    return "\n".join(out)

def _link_issues(scan: Path, base_root: Path) -> list[str]:
    errs: list[str] = []
    for md in sorted(scan.rglob("*.md")):
        body = _strip_fences(md.read_text(encoding="utf-8-sig"))
        for m in _LINK_RE.finditer(body):
            target = m.group(1) or m.group(2) or ""
            low = target.lower()
            file_part = unquote(target.split("#")[0].split("?")[0])
            if not file_part or low.startswith(_SCHEME_SKIP):
                continue
            dest = (base_root / file_part.lstrip("/")) if file_part.startswith("/") else (md.parent / file_part)
            if not dest.resolve().exists():
                errs.append(f"DOCS_LINK_BROKEN broken Markdown link in {md.relative_to(scan).as_posix()}: {target}")
    return errs

def _scope_token(entry: str, rel_parent: str) -> tuple[str, str]:
    clean = entry.strip().strip("`")
    tok = clean.split()[0].strip("`'\"").rstrip(",") if clean else ""
    if tok.startswith("@"):
        return ("sym", tok)
    if not tok or ("/" not in tok and not Path(tok).suffix):
        return ("", "")
    norm = posixpath.normpath(tok.lstrip("/")) if tok.startswith("/") else posixpath.normpath(posixpath.join(rel_parent, tok))
    return ("path", norm.rstrip("/") or ".")

def _overlap(ka: str, va: str, kb: str, vb: str) -> bool:
    if ka != kb or not ka:
        return False
    return va == vb if ka == "sym" else (va == vb or va.startswith(vb + "/") or vb.startswith(va + "/") or _R.glob_posix_match(va, vb) or _R.glob_posix_match(vb, va))

def _owns_issues(scan: Path, base_root: Path) -> list[str]:
    items: list[tuple[str, str, str]] = []
    for sdd in sorted(scan.rglob("*.sdd")):
        try:
            parent = sdd.parent.resolve().relative_to(base_root).as_posix()
        except ValueError:
            parent = ""
        doc = _R.parse_sdd(sdd.read_text(encoding="utf-8-sig"))
        entries = _R.collect_entries(doc, ("Can modify",)) or _R.collect_entries(doc, ("Owns",))
        items += [(sdd.relative_to(scan).as_posix(), k, v) for e in entries for k, v in (_scope_token(e, parent),) if k]
    pairs = {tuple(sorted((a[0], b[0]))) for i, a in enumerate(items) for b in items[i + 1:] if a[0] != b[0] and _overlap(a[1], a[2], b[1], b[2])}
    return [f"DOCS_OWNS_COLLISION Owns/write scope collision between {a} and {b}" for a, b in sorted(pairs)]

def _frontmatter(text: str) -> tuple[str, tuple[str, ...]]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return ("", ())
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), len(lines))
    uid, aliases, i = "", [], 1
    while i < end:
        s = lines[i].strip()
        if s.startswith("uid:"):
            uid = s[4:].strip().strip("`'\"").strip()
        if s.startswith("aliases:"):
            rest = s[len("aliases:"):].strip()
            if rest.startswith("[") and rest.endswith("]"):
                aliases = [x.strip().strip("`'\"") for x in rest[1:-1].split(",") if x.strip("`'\"")]
            elif not rest:
                while i + 1 < end and lines[i + 1].strip().startswith("-"):
                    i += 1
                    aliases.append(lines[i].strip()[1:].strip().strip("`'\""))
        i += 1
    return (uid, tuple(a for a in aliases if a))

def _uid_issues(scan: Path) -> list[str]:
    owners: dict[str, str] = {}
    errs: list[str] = []
    for md in sorted(scan.rglob("*.md")):
        uid, aliases = _frontmatter(md.read_text(encoding="utf-8-sig"))
        rel = md.relative_to(scan).as_posix()
        for token in ([uid] if uid else []) + list(aliases):
            if token in owners and owners[token] != rel:
                errs.append(f"DOCS_UID_COLLISION uid/alias collision for `{token}` between {owners[token]} and {rel}")
            else:
                owners[token] = rel
    return errs

def check_docs(specs_dir: str | Path, root: str | Path | None = None) -> GuardVerdict:
    """Run pure `docs-check` link, Owns-collision, and uid/alias checks on a folder.

    Args:
      specs_dir: Folder with `.sdd`/Markdown files. root: Optional content root.
    Returns:
      GuardVerdict with code OK, DOCS_LINK_BROKEN, DOCS_OWNS_COLLISION, or DOCS_UID_COLLISION.
    """
    scan = Path(specs_dir).resolve()
    base_root = Path(root).resolve() if root is not None else scan
    if not scan.is_dir():
        return GuardVerdict(ok=False, code="DOCS_INPUT_ERROR", errors=(f"Not a directory: {specs_dir}",))
    errors = tuple(_link_issues(scan, base_root) + _owns_issues(scan, base_root) + _uid_issues(scan))
    code = errors[0].split(" ", 1)[0] if errors else "OK"
    return GuardVerdict(ok=not errors, code=code, errors=errors)


docs_check: Final = check_docs

def main(argv: list[str] | None = None) -> int:
    """Run `docs-check` CLI and return 0 on pass, 1 on violation or bad input.

    Args:
      argv: Optional argv list; accepts optional leading `docs-check` token.
    """
    args = list(argv) if argv is not None else sys.argv[1:]
    if args and args[0] == "docs-check":
        args = args[1:]
    p = argparse.ArgumentParser(description="Check spec links, Owns overlaps, and uid/alias collisions.")
    p.add_argument("specs_dir", nargs="?", default=".", help="Specifications folder to scan.")
    p.add_argument("--root", default="", help="Optional repository content root.")
    ns = p.parse_args(args)
    verdict = check_docs(ns.specs_dir, ns.root or None)
    sys.stdout.write(json.dumps({"ok": verdict.ok, "code": verdict.code, "errors": list(verdict.errors)}) + "\n")
    return 0 if verdict.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
