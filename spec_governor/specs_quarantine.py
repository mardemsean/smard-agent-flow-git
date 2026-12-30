"""
Bijective draft quarantine, bounded Win32 atomic replace, and 3A receipt checks.

Purpose:
  Enforce the specs/drafts/ quarantine boundary, map draft paths bijectively to
  promoted contract paths, replace files safely on Windows sharing violations,
  and verify 3A receipt sidecars across repository specs.

Architectural Boundary:
  Pure Python 3.12+ standard library helper with zero network calls and zero
  external path assumptions; reads files strictly inside repo_root.

Invariants:
  - Every module-level binding is immutable (Final, frozenset, or compiled Pattern).
  - Every function stays within 50 effective executable AST lines.
  - Rejects escaping paths ('..'), drive/UNC prefixes, and unreceipted promotions.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Final

_DRAFT_PREFIX: Final[str] = "specs/drafts/"
_SPECS_PREFIX: Final[str] = "specs/"
_RECEIPTS_PREFIX: Final[str] = "specs/receipts/"
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_VALID_MODES: Final[frozenset[str]] = frozenset({"local-window", "interactive-terminal"})
_INLINE_RECEIPT_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?:ratification_receipt_sha256|"receipt_sha256"|receipt_sha256)\s*[:=]\s*["']?[0-9a-f]{64}["']?""",
    re.IGNORECASE,
)


def _norm_rel(raw: str) -> str:
    """Normalize a repository-relative POSIX path and reject traversal or roots."""
    norm = (raw or "").replace("\\", "/").strip()
    if not norm or norm.startswith("/") or ":" in norm.split("/", 1)[0]:
        raise ValueError(f"Expected repository-relative path, got {raw!r}.")
    parts = [seg for seg in norm.split("/") if seg not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError(f"Path traversal or empty path rejected: {raw!r}.")
    return "/".join(parts)


def draft_to_promoted_path(draft_rel: str) -> str:
    """Map specs/drafts/<name>-DRAFT.<ext> bijectively to specs/<name>.<ext>.

    Args:
      draft_rel: Repository-relative draft path inside specs/drafts/.

    Returns:
      Corresponding promoted path directly under specs/.

    Raises:
      ValueError: If draft_rel is outside specs/drafts/ or lacks -DRAFT suffix.
    """
    norm = _norm_rel(draft_rel)
    if not norm.lower().startswith(_DRAFT_PREFIX):
        raise ValueError(f"Draft path must reside under specs/drafts/: {draft_rel!r}.")
    inner = norm[len(_DRAFT_PREFIX) :]
    p = Path(inner)
    stem, suffix = p.stem, p.suffix
    if not suffix or not stem.upper().endswith("-DRAFT") or len(stem) <= 6:
        raise ValueError(f"Draft filename must end with -DRAFT.<ext>: {draft_rel!r}.")
    clean_name = f"{stem[:-6]}{suffix}"
    parent = p.parent.as_posix()
    rel_out = clean_name if parent in ("", ".") else f"{parent}/{clean_name}"
    return f"{_SPECS_PREFIX}{rel_out}"


def promoted_to_draft_path(promoted_rel: str) -> str:
    """Map specs/<name>.<ext> bijectively back to specs/drafts/<name>-DRAFT.<ext>.

    Args:
      promoted_rel: Repository-relative promoted contract path under specs/.

    Returns:
      Corresponding quarantine draft path under specs/drafts/.

    Raises:
      ValueError: If promoted_rel is in quarantine, is a receipt, or lacks extension.
    """
    norm = _norm_rel(promoted_rel)
    low = norm.lower()
    if not low.startswith(_SPECS_PREFIX) or low.startswith((_DRAFT_PREFIX, _RECEIPTS_PREFIX)):
        raise ValueError(f"Expected promoted contract under specs/: {promoted_rel!r}.")
    if low.endswith(".receipt.json"):
        raise ValueError(f"Receipt files cannot map to draft paths: {promoted_rel!r}.")
    inner = norm[len(_SPECS_PREFIX) :]
    p = Path(inner)
    if not p.suffix or p.stem.upper().endswith("-DRAFT"):
        raise ValueError(f"Promoted path must have extension and no -DRAFT suffix: {promoted_rel!r}.")
    draft_name = f"{p.stem}-DRAFT{p.suffix}"
    parent = p.parent.as_posix()
    rel_out = draft_name if parent in ("", ".") else f"{parent}/{draft_name}"
    return f"{_DRAFT_PREFIX}{rel_out}"


def _is_retryable_replace_error(exc: OSError) -> bool:
    """Return True for transient Windows sharing/access locks during os.replace."""
    win_err = getattr(exc, "winerror", None)
    return isinstance(exc, PermissionError) or win_err in (5, 32) or exc.errno in (errno.EACCES, errno.EBUSY)


def atomic_replace_win32(
    src: Path,
    dst: Path,
    *,
    max_attempts: int = 5,
    base_delay: float = 0.02,
) -> None:
    """Atomically replace dst with src using bounded retries for Win32 locks.

    Args:
      src: Regular staged temporary file path.
      dst: Destination file path on the same filesystem.
      max_attempts: Maximum os.replace attempts (>= 1).
      base_delay: Linear/exponential base sleep in seconds between retries.

    Raises:
      ValueError: When max_attempts < 1 or base_delay < 0.
      OSError: Re-raises the final error once retries are exhausted.
    """
    if max_attempts < 1 or base_delay < 0.0:
        raise ValueError("max_attempts must be >= 1 and base_delay must be >= 0.")
    last_exc: OSError | None = None
    for attempt in range(max_attempts):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if not _is_retryable_replace_error(exc) or attempt + 1 >= max_attempts:
                raise
            last_exc = exc
            time.sleep(base_delay * (2**attempt))
    if last_exc is not None:
        raise last_exc


def validate_receipt_3a(raw: bytes) -> tuple[bool, str]:
    """Validate raw bytes of a 3A *.receipt.json file.

    Args:
      raw: Raw UTF-8 bytes of the JSON receipt payload.

    Returns:
      Tuple (ok, message) where message is empty on success.
    """
    try:
        data = json.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, ValueError) as exc:
        return False, f"invalid 3A receipt JSON ({exc})"
    if not isinstance(data, dict):
        return False, "3A receipt payload must be a JSON object"
    for key in ("draft_sha256", "promoted_sha256"):
        val = data.get(key)
        if not isinstance(val, str) or not _HEX64_RE.fullmatch(val):
            return False, f"3A receipt field '{key}' must be lowercase 64-hex"
    for key in ("nonce", "promoted_at_utc"):
        val = data.get(key)
        if not isinstance(val, str) or not val.strip():
            return False, f"3A receipt field '{key}' must be non-empty string"
    if data.get("mode") not in _VALID_MODES:
        return False, f"3A receipt field 'mode' must be in {sorted(_VALID_MODES)}"
    prev = data.get("prev_receipt_sha256")
    if prev is not None and (not isinstance(prev, str) or not _HEX64_RE.fullmatch(prev)):
        return False, "3A receipt field 'prev_receipt_sha256' must be null or lowercase 64-hex"
    return True, ""


def _collect_repo_spec_paths(repo_root: Path) -> list[str]:
    """Walk repo_root for specs/** and any *-DRAFT.* files outside .git."""
    found: list[str] = []
    for cur, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for fname in files:
            rel = (Path(cur) / fname).relative_to(repo_root).as_posix()
            low = rel.lower()
            if low.startswith(_SPECS_PREFIX) or Path(low).stem.endswith("-draft"):
                found.append(rel)
    return sorted(found)


def _verify_contract_receipt(repo_root: Path, rel: str, full: Path) -> str | None:
    """Verify an on-disk <stem>.receipt.json sidecar (and promoted_sha256) or inline 3A hash."""
    sidecar_rel = Path(rel).with_suffix(".receipt.json").as_posix()
    sidecar_full = repo_root / sidecar_rel
    if sidecar_full.is_file():
        raw_rcpt = sidecar_full.read_bytes()
        ok, msg = validate_receipt_3a(raw_rcpt)
        if not ok:
            return f"{sidecar_rel}: {msg}."
        if full.is_file():
            expected_sha = json.loads(raw_rcpt.decode("utf-8", errors="strict"))["promoted_sha256"]
            actual_sha = hashlib.sha256(full.read_bytes()).hexdigest()
            if expected_sha != actual_sha:
                return f"{rel}: promoted_sha256 mismatch with {sidecar_rel}."
        return None
    raw = full.read_bytes() if full.is_file() else b""
    if not _INLINE_RECEIPT_RE.search(raw.decode("utf-8", errors="ignore")):
        return f"{rel}: promoted contract requires a 3A receipt or sidecar."
    return None


def check_quarantine_wall(repo_root: Path, rel_paths: list[str] | None = None) -> dict[str, Any]:
    """Verify quarantine isolation and 3A receipt coverage for spec files."""
    candidates = [_norm_rel(p) for p in rel_paths] if rel_paths is not None else _collect_repo_spec_paths(repo_root)
    errors: list[str] = []
    for rel in candidates:
        low = rel.lower()
        name_low = Path(low).name
        if name_low == ".gitkeep":
            continue
        if Path(name_low).stem.endswith("-draft") and not low.startswith(_DRAFT_PREFIX):
            errors.append(f"{rel}: draft *-DRAFT.* is quarantined to specs/drafts/.")
            continue
        if not low.startswith(_SPECS_PREFIX) or low.startswith((_DRAFT_PREFIX, _RECEIPTS_PREFIX)):
            continue
        full = repo_root / rel
        if name_low.endswith(".receipt.json"):
            if not full.is_file():
                errors.append(f"{rel}: missing receipt file.")
                continue
            ok, msg = validate_receipt_3a(full.read_bytes())
            if not ok:
                errors.append(f"{rel}: {msg}.")
            continue
        err = _verify_contract_receipt(repo_root, rel, full)
        if err is not None:
            errors.append(err)
    return {"ok": len(errors) == 0, "checked": len(candidates), "errors": errors}
