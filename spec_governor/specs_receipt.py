"""Open SHA-256 receipt builder, atomic writer, and disk verifier (Mechanism 3A).

Purpose: Build canonical .receipt.json sidecars matching check_guardrails.py
and specs_quarantine.py, write atomically, and verify promoted bytes on disk.
Boundary: Pure stdlib module loading specs_quarantine.py without symlinks.
Invariants: Immutable module globals, <=50 AST LOC/fn, 64-hex CSPRNG nonces.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final


def _load_quarantine() -> Any:
    """Load sibling specs_quarantine.py safely without following symlinks."""
    cached = sys.modules.get("spec_governor.specs_quarantine")
    if cached is not None:
        return cached
    target = Path(__file__).resolve().parent / "specs_quarantine.py"
    if os.path.islink(target) or not target.is_file():
        raise RuntimeError(f"Missing sibling module: {target}")
    spec = importlib.util.spec_from_file_location("spec_governor.specs_quarantine", target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load sibling module: {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spec_governor.specs_quarantine"] = mod
    spec.loader.exec_module(mod)
    return mod


_Q: Final[Any] = _load_quarantine()
SCHEMA_VERSION: Final[str] = "0.9.0"
MECHANISM_ID: Final[str] = "3A-local-password-sha256-receipt"


def build_receipt_3a(
    draft_rel: str, promoted_rel: str, draft_sha256: str, promoted_sha256: str,
    mode: str, prev_receipt_sha256: str | None = None,
) -> dict[str, Any]:
    """Return a canonical Mechanism 3A receipt dict for validate_receipt_3a."""
    return {
        "schema_version": SCHEMA_VERSION,
        "mechanism": MECHANISM_ID,
        "draft_path": draft_rel.replace("\\", "/"),
        "promoted_path": promoted_rel.replace("\\", "/"),
        "draft_sha256": draft_sha256,
        "promoted_sha256": promoted_sha256,
        "nonce": secrets.token_hex(32),
        "promoted_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "prev_receipt_sha256": prev_receipt_sha256,
    }


def write_receipt_atomic(receipt_path: Path, receipt: dict[str, Any]) -> None:
    """Validate and atomically write a 3A receipt JSON file using LF endings."""
    raw = (json.dumps(receipt, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    ok, msg = _Q.validate_receipt_3a(raw)
    if not ok:
        raise ValueError(f"Invalid 3A receipt payload: {msg}")
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = receipt_path.parent / f".{receipt_path.name}.{secrets.token_hex(6)}.tmp"
    tmp.write_bytes(raw)
    _Q.atomic_replace_win32(tmp, receipt_path)


def verify_receipt_against_disk(repo_root: Path, receipt_path: Path) -> tuple[bool, str]:
    """Verify receipt schema and compare promoted_sha256 against live disk bytes."""
    if not receipt_path.is_file():
        return False, f"Missing receipt file: {receipt_path.name}"
    raw = receipt_path.read_bytes()
    ok, msg = _Q.validate_receipt_3a(raw)
    if not ok:
        return False, msg
    data = json.loads(raw.decode("utf-8", errors="strict"))
    rel = str(data.get("promoted_path") or "").replace("\\", "/")
    root_res = repo_root.resolve()
    promoted = (root_res / rel).resolve() if rel else receipt_path.with_name(receipt_path.name[:-13] + ".md")
    try:
        promoted.relative_to(root_res)
    except ValueError:
        return False, f"Receipt promoted_path escapes repository root: {rel}"
    if not promoted.is_file():
        return False, f"Promoted contract missing on disk: {rel}"
    if hashlib.sha256(promoted.read_bytes()).hexdigest() != data["promoted_sha256"]:
        return False, f"promoted_sha256 mismatch for {rel}"
    return True, ""
