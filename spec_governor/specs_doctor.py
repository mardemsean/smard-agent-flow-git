"""
Comprehensive environment, contract, link, quarantine, receipt, and orphan doctor.

Purpose:
  Implement `specs-doctor` for SMard-Agent-Flow v0.9.0 by composing the existing
  `specs_validate`, `specs_docs_check`, and `specs_quarantine` modules alongside
  tool availability, dangerous environment variable hygiene, `docs/specs/` 3A
  receipt integrity, and orphan sidecar detection.

Architectural Boundary:
  Read-only Python 3.12+ standard library diagnostic. Never modifies files,
  never prints values of flagged environment variables, and emits UTF-8 text or
  JSON without inline U+0060 backticks.

Invariants:
  - Every module-level binding is immutable (Final, tuple, or loaded module).
  - Every function stays within 50 effective executable AST lines (F6-b).
  - Exit status is 0 only when every diagnostic check passes.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import sys
from pathlib import Path
from typing import Any, Final


def _load_sibling(module_name: str, filename: str) -> Any:
    """Load a sibling spec_governor module safely without following symlinks."""
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached
    target = Path(__file__).resolve().parent / filename
    if os.path.islink(target) or not target.is_file():
        raise RuntimeError(f"Missing or symlinked module: {target}")
    spec = importlib.util.spec_from_file_location(module_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to build module spec for {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


_VAL: Final[Any] = _load_sibling("spec_governor.specs_validate", "specs_validate.py")
_DOCS: Final[Any] = _load_sibling("spec_governor.specs_docs_check", "specs_docs_check.py")
_QUAR: Final[Any] = _load_sibling("spec_governor.specs_quarantine", "specs_quarantine.py")

_REQUIRED_TOOLS: Final[tuple[str, ...]] = ("python", "git", "node", "gitleaks")
_SKIP_DIRS: Final[frozenset[str]] = frozenset({".git", "__pycache__", "node_modules"})
_DANGEROUS_ENV_PREFIXES: Final[tuple[str, ...]] = ("GIT_CONFIG", "SSH_ASKPASS")
_DANGEROUS_ENV_EXACT: Final[frozenset[str]] = frozenset({"NODE_OPTIONS", "GIT_EXTERNAL_DIFF", "GIT_SSH", "GIT_ASKPASS"})
_WIN_REPARSE: Final[int] = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def _safe_dir_inside_repo(repo_root: Path, raw_dir: str) -> Path:
    """Resolve --specs-dir strictly inside repo_root, rejecting escapes and symlinks."""
    base, cand = repo_root.resolve(), Path(raw_dir)
    target = cand if cand.is_absolute() else (base / cand)
    resolved = target.resolve(strict=False)
    try: rel = resolved.relative_to(base)
    except ValueError as exc: raise ValueError(f"--specs-dir escapes repo_root: {raw_dir}") from exc
    for check_base, parts in ((base, rel.parts), (base, Path(os.path.abspath(str(target))).relative_to(base).parts if Path(os.path.abspath(str(target))).is_relative_to(base) else ())):
        cur = check_base
        for part in parts:
            cur = cur / part
            try: st = os.lstat(cur)
            except OSError: continue
            if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE):
                raise ValueError(f"Symlink/reparse rejected in --specs-dir: {raw_dir}")
    return resolved


def _check_tools() -> dict[str, Any]:
    """Verify availability of python, git, node, and gitleaks on PATH."""
    found: dict[str, str] = {}
    missing: list[str] = []
    for name in _REQUIRED_TOOLS:
        resolved = shutil.which(name) or (sys.executable if name == "python" and sys.executable else None)
        if resolved:
            found[name] = resolved
        else:
            missing.append(name)
    return {"id": "tools", "ok": not missing, "code": "OK" if not missing else "TOOLS_MISSING", "found": found, "errors": [f"Missing tool: {m}" for m in missing]}


def _check_env_hygiene() -> dict[str, Any]:
    """Detect risky Git, SSH askpass, or Node injection env vars (keys only)."""
    flagged = sorted(
        key for key in os.environ
        if key.upper().startswith(_DANGEROUS_ENV_PREFIXES) or key.upper() in _DANGEROUS_ENV_EXACT
    )
    errs = [f"Risky environment variable set: {k}" for k in flagged]
    return {"id": "env_hygiene", "ok": not flagged, "code": "OK" if not flagged else "ENV_HYGIENE_RISK", "flagged_keys": flagged, "errors": errs}


def _iter_files_with_suffix(root: Path, suffix: str) -> list[Path]:
    """Walk root deterministically skipping .git, __pycache__, and node_modules."""
    matched: list[Path] = []
    for cur, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for fname in sorted(files):
            if fname.lower().endswith(suffix):
                matched.append(Path(cur) / fname)
    return matched


def _check_sdd_contracts(repo_root: Path) -> dict[str, Any]:
    """Validate every .sdd contract inside repo_root via specs_validate."""
    sdd_files = _iter_files_with_suffix(repo_root, ".sdd")
    errs: list[str] = []
    for path in sdd_files:
        rel = path.relative_to(repo_root).as_posix()
        try:
            text = path.read_bytes().decode("utf-8-sig", errors="strict")
        except (OSError, UnicodeDecodeError) as exc:
            errs.append(f"{rel}: SDD_READ_ERROR ({exc})")
            continue
        verdict = _VAL.validate_sdd_text(text, rel_path=rel)
        if not verdict.ok:
            errs.append(f"{rel}: {verdict.code} ({'; '.join(verdict.errors)})")
    return {"id": "sdd_validation", "ok": not errs, "code": "OK" if not errs else "SDD_INVALID", "checked": len(sdd_files), "errors": errs}


def _check_docs_tree(repo_root: Path, specs_override: str) -> dict[str, Any]:
    """Run specs_docs_check across specs/ and docs/specs/ (or safe override)."""
    if specs_override:
        try:
            targets = [_safe_dir_inside_repo(repo_root, specs_override)]
        except ValueError as exc:
            return {"id": "docs_check", "ok": False, "code": "PATH_ESCAPE", "scanned_dirs": [], "errors": [str(exc)]}
    else:
        targets = [repo_root / "specs", repo_root / "docs" / "specs"]
    existing = [t for t in targets if t.is_dir()]
    errs: list[str] = []
    first_code = "OK"
    for target in existing:
        verdict = _DOCS.check_docs(target, root=repo_root)
        if not verdict.ok:
            if first_code == "OK":
                first_code = verdict.code
            rel = target.relative_to(repo_root).as_posix()
            errs.extend(f"{rel}: {e}" for e in verdict.errors)
    return {"id": "docs_check", "ok": not errs, "code": first_code, "scanned_dirs": [d.relative_to(repo_root).as_posix() for d in existing], "errors": errs}


def _find_receipt_target(receipt_path: Path) -> Path | None:
    """Locate the promoted sibling file matching <stem>.receipt.json."""
    name = receipt_path.name
    if not name.lower().endswith(".receipt.json"):
        return None
    stem = name[: -len(".receipt.json")]
    for ext in (".md", ".sdd", ".json", ".yaml", ".yml", ".toml"):
        cand = receipt_path.parent / f"{stem}{ext}"
        if cand.is_file() and cand != receipt_path:
            return cand
    return None


def _check_docs_specs_receipts(repo_root: Path) -> list[str]:
    """Require valid 3A sidecar receipts and SHA-256 parity on promoted docs/specs/ files."""
    docs_specs = repo_root / "docs" / "specs"
    if not docs_specs.is_dir(): return []
    errs: list[str] = []
    for cur, dirs, files in os.walk(docs_specs):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and d.lower() != "drafts")
        for fname in sorted(files):
            full = Path(cur) / fname; rel = full.relative_to(repo_root).as_posix()
            if fname.lower() == ".gitkeep":
                continue
            if fname.lower().endswith(".receipt.json"):
                ok, msg = _QUAR.validate_receipt_3a(full.read_bytes())
                if not ok: errs.append(f"{rel}: {msg}")
                continue
            rcpt = full.with_suffix(".receipt.json")
            if not rcpt.is_file():
                errs.append(f"{rel}: promoted contract under docs/specs/ requires sidecar .receipt.json"); continue
            raw = rcpt.read_bytes(); ok, msg = _QUAR.validate_receipt_3a(raw)
            if not ok: errs.append(f"{rcpt.relative_to(repo_root).as_posix()}: {msg}"); continue
            if json.loads(raw.decode("utf-8", errors="strict"))["promoted_sha256"] != hashlib.sha256(full.read_bytes()).hexdigest():
                errs.append(f"{rel}: promoted_sha256 mismatch with {rcpt.relative_to(repo_root).as_posix()}")
    return errs


def _check_global_nonce_uniqueness(repo_root: Path) -> list[str]:
    """Verify every 3A receipt nonce across specs/ and docs/specs/ is globally unique."""
    seen: dict[str, str] = {}; errs: list[str] = []
    for base in (repo_root / "specs", repo_root / "docs" / "specs"):
        if not base.is_dir(): continue
        for rcpt in _iter_files_with_suffix(base, ".receipt.json"):
            rel = rcpt.relative_to(repo_root).as_posix(); raw = rcpt.read_bytes()
            if not _QUAR.validate_receipt_3a(raw)[0]: continue
            nonce = str(json.loads(raw.decode("utf-8", errors="strict"))["nonce"])
            if nonce in seen: errs.append(f"NONCE_REPLAY: duplicate nonce reused across {seen[nonce]} and {rel}")
            else: seen[nonce] = rel
    return errs


def _check_quarantine_and_receipts(repo_root: Path) -> dict[str, Any]:
    """Run specs_quarantine wall check, docs/specs/ sidecar checks, and global nonce uniqueness."""
    res = _QUAR.check_quarantine_wall(repo_root)
    errs = list(res.get("errors") or []) + _check_docs_specs_receipts(repo_root) + _check_global_nonce_uniqueness(repo_root)
    code = "OK" if not errs else "QUARANTINE_OR_RECEIPT_FAIL"
    return {"id": "quarantine_receipts", "ok": not errs, "code": code, "checked": int(res.get("checked") or 0), "errors": errs}


def _check_orphans(repo_root: Path) -> dict[str, Any]:
    """Detect orphaned *.receipt.json sidecars and misplaced draft receipt files."""
    errs: list[str] = []
    roots = [d for d in (repo_root / "specs", repo_root / "docs" / "specs") if d.is_dir()]
    for base in roots:
        for rcpt in _iter_files_with_suffix(base, ".receipt.json"):
            rel = rcpt.relative_to(repo_root).as_posix()
            stem_low = rcpt.name[: -len(".receipt.json")].lower()
            if stem_low.endswith("-draft"):
                errs.append(f"ORPHAN_DRAFT_RECEIPT: {rel} cannot accompany an unpromoted draft")
            elif _find_receipt_target(rcpt) is None:
                errs.append(f"ORPHAN_RECEIPT: {rel} has no matching promoted artifact")
    return {"id": "orphan_files", "ok": not errs, "code": "OK" if not errs else "ORPHAN_DETECTED", "errors": errs}


def diagnose_repo(repo_root: Path, specs_override: str = "") -> dict[str, Any]:
    """Execute all six read-only doctor checks and build a summary dictionary.

    Args:
      repo_root: Repository root directory to inspect.
      specs_override: Optional relative directory overriding docs-check roots.
    Returns:
      Structured report with overall `ok`, `failed_codes`, and `checks`.
    """
    checks = [
        _check_tools(),
        _check_env_hygiene(),
        _check_sdd_contracts(repo_root),
        _check_docs_tree(repo_root, specs_override),
        _check_quarantine_and_receipts(repo_root),
        _check_orphans(repo_root),
    ]
    failed = [c["code"] for c in checks if not c["ok"]]
    return {"ok": not failed, "command": "specs-doctor", "repo_root": str(repo_root), "failed_codes": failed, "checks": checks}


def _format_plain_report(report: dict[str, Any]) -> str:
    """Render a concise plain-text report without inline U+0060 backticks."""
    lines = [f"specs-doctor: {'HEALTHY' if report['ok'] else 'FAILED'} ({report['repo_root']})"]
    for chk in report["checks"]:
        status = "PASS" if chk["ok"] else f"FAIL [{chk['code']}]"
        lines.append(f"- {chk['id']}: {status}")
        for err in chk.get("errors") or []:
            lines.append(f"  * {err.replace(chr(96), '')}")
    return "\n".join(lines) + "\n"


def _write_out(text: str) -> None:
    """Write UTF-8 bytes directly to stdout buffer for python -I safety."""
    data = text.encode("utf-8")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(text)


def run_doctor(repo_root: Path, argv: list[str]) -> int:
    """Execute `specs-doctor` full diagnostic sweep against `repo_root`.

    Args:
      repo_root: Active repository root path.
      argv: Subcommand argument list (`--json`, `--specs-dir`).
    Returns:
      Exit status 0 when all checks pass, 1 when any diagnostic check fails.
    """
    p = argparse.ArgumentParser(prog="specs-doctor", description="Full read-only repository health doctor.")
    p.add_argument("--json", action="store_true", help="Emit JSON report.")
    p.add_argument("--specs-dir", default="", help="Optional relative specs directory for docs-check.")
    try:
        ns = p.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
    report = diagnose_repo(repo_root.resolve(), specs_override=ns.specs_dir)
    _write_out((json.dumps(report, ensure_ascii=False, indent=2) + "\n") if ns.json else _format_plain_report(report))
    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint delegating to `run_doctor` with resolved repository root."""
    args = list(sys.argv[1:] if argv is None else argv)
    return run_doctor(Path(__file__).resolve().parent.parent, args)


if __name__ == "__main__":
    raise SystemExit(main())
