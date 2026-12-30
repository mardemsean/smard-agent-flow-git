"""
Axis-by-axis ontological interview planner and commercial-neutral SVG board generator.

Purpose:
  Implement specs-grill for SMard-Agent-Flow v0.9.0: emit an interview plan
  starting with Platform/Language followed by applicable roles among the 16
  ontological specification levels (>= 7 options each, F2), and optionally emit
  a self-validated commercial-neutral SVG board (< 40 KB, font-size >= 20px).

Architectural Boundary:
  Pure Python 3.12+ stdlib module; zero network calls, zero mutable globals.
  Writes to disk only when --out is explicitly supplied.

Invariants:
  - Every module-level binding is immutable (Final, tuple, or MappingProxyType).
  - Every function stays within 50 effective executable AST lines (F6-b).
  - Generated SVG bytes always pass validate_svg_board before output.
"""

from __future__ import annotations

import argparse, html, json, os, re, stat, sys
import xml.etree.ElementTree as ET
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

MAX_SVG_BYTES: Final[int] = 40 * 1024
MIN_SVG_FONT_PX: Final[int] = 20
SVG_NS: Final[str] = "http://www.w3.org/2000/svg"
VALID_AUDIENCES: Final[tuple[str, ...]] = ("commercial-product", "personal-operator-report", "headless-cli")
FORBIDDEN_NEON_TOKENS: Final[tuple[str, ...]] = ("#00f5ff", "#ff2e97", "#29f0ff", "#fcee0a", "#020e31", "glow")
_FONT_SIZE_RE: Final[re.Pattern[str]] = re.compile(
    r"""font-size\s*(?:=\s*["']?\s*([^"'\s/>]+)|:\s*([^;"'\s}]+))""", re.IGNORECASE,
)
_SVG_EVENT_RE: Final[re.Pattern[str]] = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
_SVG_ACTIVE_RE: Final[re.Pattern[str]] = re.compile(
    r"<script|<foreignobject|javascript:|data\s*:\s*text/html", re.IGNORECASE,
)
_EXT_URL_RE: Final[re.Pattern[str]] = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_WIN_REPARSE: Final[int] = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

ONTOLOGICAL_ROLES: Final[tuple[str, ...]] = (
    "specs-root-project", "specs-repository", "specs-package", "specs-library",
    "specs-module", "specs-feature", "specs-service", "specs-api",
    "specs-adapter", "specs-ui-component", "specs-model", "specs-job",
    "specs-event", "specs-policy", "specs-plugin", "specs-mcp",
)
DEFAULT_ROLES: Final[tuple[str, ...]] = (
    "specs-api", "specs-model", "specs-adapter", "specs-ui-component", "specs-policy", "specs-job",
)
_PLATFORM_OPTIONS: Final[tuple[str, ...]] = (
    "Python 3.12+ stdlib CLI or service",
    "Rust workspace binary with deny(missing_docs)",
    "TypeScript / Node.js 22+ strict ESM",
    "Go 1.23+ static single binary",
    "C# / .NET 10 strongly typed service",
    "Kotlin / JVM 21+ structured runtime",
    "Polyglot boundary (core Rust + thin TS UI)",
)
_ROLE_PROMPTS: Final[MappingProxyType[str, str]] = MappingProxyType({
    "specs-api": "Inbound HTTP/RPC/CLI contract, schema bounds, and error envelope",
    "specs-model": "Domain invariants, normalization, serialization, and errors",
    "specs-adapter": "External SDK/OS/storage boundary, retries, rollback, fault mapping",
    "specs-ui-component": "Props/state, keyboard focus, neutral commercial UI, and scaling",
    "specs-policy": "Pure allow/deny authz rules, secret redaction, and digest checks",
    "specs-job": "Idempotency, backoff, timeouts, recovery, and SLOs",
    "specs-event": "Event envelope, ordering, replay safety, and dead-lettering",
    "specs-mcp": "Root-object JSON schemas, byte caps, and read/write separation",
})


def _role_options(role: str) -> tuple[str, ...]:
    """Return seven distinct, viable starting options for one ontological role."""
    return (f"Primary strict contract for {role} (baseline + negative tests)", f"Minimal thin boundary for {role}",
            f"Versioned wrapper for {role} (preserve callers)", f"Read-only facade for {role} (zero side effects)",
            f"Queue/async decoupled variant for {role} (idempotent retries)", f"Swappable plugin adapter seam for {role}",
            f"Defer {role} as PHASE-DEFERRED in REQUIREMENT.md")


def build_grill_plan(title: str, roles: tuple[str, ...], audience: str = "commercial-product") -> dict[str, Any]:
    """Build an axis-by-axis F2-compliant interview plan with zero pre-checked items."""
    axes: list[dict[str, Any]] = [{
        "axis_index": 0, "axis_id": "platform-and-language",
        "question": "Which primary platform and language boundary fits measured constraints?",
        "evidence_separation": "Separate measured benchmarks from estimates before selecting.",
        "options": [{"id": f"P{i + 1}", "label": opt, "checked": False} for i, opt in enumerate(_PLATFORM_OPTIONS)],
    }]
    for idx, role in enumerate(roles, start=1):
        prompt = _ROLE_PROMPTS.get(role, f"Scope, boundaries, and oracle for {role}")
        axes.append({
            "axis_index": idx, "axis_id": role, "question": f"{role}: {prompt}",
            "evidence_separation": "Separate measured evidence from estimates; zero pre-selection.",
            "options": [{"id": f"R{idx}-{j + 1}", "label": opt, "checked": False} for j, opt in enumerate(_role_options(role))],
        })
    return {
        "ok": True, "command": "specs-grill", "title": title, "audience": audience,
        "preselected_count": 0, "min_options_per_axis": 7, "axes": axes,
    }


def validate_svg_board(svg_bytes: bytes) -> tuple[bool, tuple[str, ...]]:
    """Validate SVG bytes (< 40 KB, font-size >= 20, zero script/handlers/foreignObject/CDN/neon)."""
    errs: list[str] = []
    if len(svg_bytes) >= MAX_SVG_BYTES:
        errs.append(f"SVG_TOO_LARGE: {len(svg_bytes)} bytes >= {MAX_SVG_BYTES}")
    text = svg_bytes.decode("utf-8", errors="strict")
    low = text.lower()
    if _SVG_ACTIVE_RE.search(text) or _SVG_EVENT_RE.search(text):
        errs.append("SVG_SCRIPT_FORBIDDEN: active markup, handler, or unsafe URI rejected")
    if 'data-smaf-audience="commercial-product"' not in text:
        errs.append('SVG_AUDIENCE_MISSING: requires data-smaf-audience="commercial-product"')
    errs.extend(f"SVG_NEON_FORBIDDEN: private neon token '{t}' rejected" for t in FORBIDDEN_NEON_TOKENS if t in low)
    errs.extend(f"SVG_EXTERNAL_URL_FORBIDDEN: {u}" for u in _EXT_URL_RE.findall(text) if u.rstrip("/") != SVG_NS)
    for m_fs in _FONT_SIZE_RE.finditer(text):
        raw_fs = m_fs.group(1) or m_fs.group(2) or ""
        num_m = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)", raw_fs)
        if not num_m or float(num_m.group(1)) < MIN_SVG_FONT_PX:
            errs.append(f"SVG_FONT_TOO_SMALL: font-size '{raw_fs}' < {MIN_SVG_FONT_PX}px")
    try:
        ET.fromstring(text)
    except ET.ParseError as exc:
        errs.append(f"SVG_INVALID_XML: {exc}")
    return (not errs), tuple(errs)


def render_visual_svg(plan: dict[str, Any]) -> bytes:
    """Render a sober neutral commercial SVG wireframe board for the interview plan."""
    axes = plan["axes"]
    height = 132 + len(axes) * 96
    safe_title = html.escape(str(plan["title"])[:64], quote=True)
    parts = [
        f'<svg xmlns="{SVG_NS}" width="1120" height="{height}" viewBox="0 0 1120 {height}" role="img" data-smaf-audience="commercial-product">',
        f'<rect x="0" y="0" width="1120" height="{height}" fill="#f8fafc"/>',
        '<rect x="24" y="20" width="1072" height="78" fill="#ffffff" stroke="#cbd5e1" stroke-width="2"/>',
        f'<text x="48" y="68" fill="#0f172a" font-family="sans-serif" font-size="26" font-weight="700">{safe_title}</text>',
        '<text x="800" y="68" fill="#334155" font-family="sans-serif" font-size="20">7 options/axis</text>',
    ]
    for idx, axis in enumerate(axes):
        y = 118 + idx * 96
        label = html.escape(f"{idx}. {axis['axis_id']}", quote=True)
        q_short = html.escape(str(axis["question"])[:62], quote=True)
        parts.extend((
            f'<rect x="24" y="{y}" width="1072" height="78" fill="#ffffff" stroke="#94a3b8" stroke-width="2"/>',
            f'<rect x="24" y="{y}" width="10" height="78" fill="#1d4ed8"/>',
            f'<text x="52" y="{y + 32}" fill="#0f172a" font-family="sans-serif" font-size="22" font-weight="700">{label}</text>',
            f'<text x="52" y="{y + 62}" fill="#334155" font-family="sans-serif" font-size="20">{q_short}</text>',
            f'<text x="900" y="{y + 48}" fill="#1e40af" font-family="sans-serif" font-size="20">[ ] 7 opts</text>',
        ))
    parts.append("</svg>\n")
    return "\n".join(parts).encode("utf-8")


def _write_out(data: bytes) -> None:
    """Write UTF-8 bytes directly to stdout buffer for python -I safety."""
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(data.decode("utf-8"))


def _parse_args(argv: list[str]) -> argparse.Namespace:
    """Parse CLI arguments for specs-grill without mutating global state."""
    p = argparse.ArgumentParser(prog="specs-grill", description="Ontological interview planner and SVG wireframe.")
    p.add_argument("--title", default="SMAF Ontological Interview")
    p.add_argument("--roles", default="")
    p.add_argument("--audience", default="commercial-product", choices=VALID_AUDIENCES)
    p.add_argument("--visual-svg", action="store_true"); p.add_argument("--out", default=""); p.add_argument("--json", action="store_true")
    return p.parse_args(argv)


def _is_reparse(path: Path) -> bool:
    """Return True if path is a symlink or Windows reparse point."""
    try: st = os.lstat(path)
    except OSError: return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE)


def _safe_out_path(repo_root: Path, raw_out: str) -> Path:
    """Resolve --out strictly inside repo_root, rejecting escapes and symlinks."""
    base = repo_root.resolve()
    cand = Path(raw_out)
    target = cand if cand.is_absolute() else (base / cand)
    if not cand.is_absolute() and ".." in cand.parts:
        if not target.resolve(strict=False).is_relative_to(base):
            raise ValueError(f"Output path escapes repo_root: {raw_out}")
    resolved = target.resolve(strict=False)
    try:
        rel = resolved.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"Output path escapes repo_root: {raw_out}") from exc
    cur = base
    for part in rel.parts:
        cur = cur / part
        if _is_reparse(cur):
            raise ValueError(f"Symlink/reparse segment rejected: {raw_out}")
    # Also reject symlink passed directly before resolve() normalized it away.
    raw_abs = Path(os.path.abspath(str(target)))
    if raw_abs.is_relative_to(base):
        raw_cur = base
        for part in raw_abs.relative_to(base).parts:
            raw_cur = raw_cur / part
            if _is_reparse(raw_cur):
                raise ValueError(f"Symlink/reparse segment rejected: {raw_out}")
    return resolved


def run_grill(repo_root: Path, argv: list[str]) -> int:
    """Execute specs-grill interview planning or SVG wireframe generation (exit 0/1)."""
    try: ns = _parse_args(argv)
    except SystemExit as exc: return int(exc.code) if isinstance(exc.code, int) else 1
    roles = ONTOLOGICAL_ROLES if ns.roles.strip().lower() == "all" else (
        tuple(r.strip() for r in ns.roles.split(",") if r.strip()) if ns.roles.strip() else DEFAULT_ROLES
    )
    bad = [r for r in roles if r not in ONTOLOGICAL_ROLES]
    if bad:
        _write_out((json.dumps({"ok": False, "code": "UNKNOWN_ROLE", "errors": bad}) + "\n").encode("utf-8")); return 1
    out_path: Path | None = None
    if ns.out:
        try: out_path = _safe_out_path(repo_root, ns.out)
        except ValueError as exc:
            _write_out((json.dumps({"ok": False, "code": "PATH_ESCAPE", "errors": [str(exc)]}) + "\n").encode("utf-8")); return 1
    plan = build_grill_plan(ns.title, roles, audience=ns.audience)
    if ns.visual_svg:
        svg_bytes = render_visual_svg(plan)
        ok, errs = validate_svg_board(svg_bytes)
        if not ok:
            _write_out((json.dumps({"ok": False, "code": "SVG_INVALID", "errors": list(errs)}) + "\n").encode("utf-8")); return 1
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True); out_path.write_bytes(svg_bytes)
            _write_out((json.dumps({"ok": True, "svg_path": str(out_path), "bytes": len(svg_bytes)}) + "\n").encode("utf-8"))
        else: _write_out(svg_bytes)
        return 0
    payload = (json.dumps(plan, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True); out_path.write_bytes(payload)
    _write_out(payload if ns.json or out_path is None else (json.dumps({"ok": True, "out": str(out_path)}) + "\n").encode("utf-8"))
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint delegating to run_grill with resolved repository root."""
    return run_grill(Path(__file__).resolve().parent.parent, list(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
