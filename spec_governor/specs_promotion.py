"""Human-only specs-promote workflow orchestrating Mechanism 3A promotions.

Purpose: Enforce agent-free human authorization before promoting drafts from
specs/drafts/ to specs/ or docs/specs/, writing SHA-256 receipts, and unlinking.
Boundary: Pure stdlib orchestrator over specs_quarantine/password_3a/receipt;
emits raw UTF-8 JSON for python -I safety with zero external crypto binaries.
Invariants: Immutable globals, <=50 AST LOC/fn, no writes pre-auth or TOCTOU.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import posixpath
import secrets
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

_ZONE2_PREFIXES: Final[tuple[str, ...]] = ("specs/", "docs/specs/")
_BLOCKED_DEST_PREFIXES: Final[tuple[str, ...]] = ("specs/drafts/", "specs/receipts/", "docs/specs/drafts/", "docs/specs/receipts/")


def _load_sibling(mod_name: str, filename: str) -> Any:
    """Load a sibling module under spec_governor/ without following symlinks."""
    cached = sys.modules.get(mod_name)
    if cached is not None:
        return cached
    target = Path(__file__).resolve().parent / filename
    if os.path.islink(target) or not target.is_file():
        raise RuntimeError(f"Missing sibling module: {target}")
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load sibling module: {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


_Q: Final[Any] = _load_sibling("spec_governor.specs_quarantine", "specs_quarantine.py")
_PW: Final[Any] = _load_sibling("spec_governor.specs_password_3a", "specs_password_3a.py")
_RC: Final[Any] = _load_sibling("spec_governor.specs_receipt", "specs_receipt.py")


def _parse_promote_args(argv: list[str]) -> dict[str, Any]:
    """Parse --init-password, --verifier, --dest, --tty, and draft path."""
    opts: dict[str, Any] = {"init": False, "verifier": "", "dest": "", "tty": False, "draft": ""}
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok in ("--init-password", "--tty"):
            opts["init" if tok == "--init-password" else "tty"] = True
        elif tok in ("--verifier", "--dest"):
            if i + 1 >= len(argv):
                raise ValueError(f"{tok} requires a value.")
            opts[tok[2:]], i = argv[i + 1], i + 1
        elif tok.startswith("--") or opts["draft"]:
            raise ValueError(f"Unexpected specs-promote argument: {tok}")
        else:
            opts["draft"] = tok
        i += 1
    return opts


def _resolve_contained_draft(repo_root: Path, draft_arg: str) -> tuple[str, Path]:
    """Validate draft path strictly inside repo_root/specs/drafts/ with -DRAFT stem."""
    raw = (draft_arg or "").replace("\\", "/").strip()
    if not raw or raw.startswith("/") or ":" in raw.split("/", 1)[0]:
        raise ValueError(f"Draft path must be repository-relative: {draft_arg}")
    norm = posixpath.normpath(raw)
    if ".." in norm.split("/") or not norm.lower().startswith("specs/drafts/"):
        raise ValueError(f"Draft must reside under specs/drafts/: {draft_arg}")
    _Q.draft_to_promoted_path(norm)
    root_res = repo_root.resolve()
    cand = root_res / norm
    if cand.is_symlink():
        raise ValueError(f"Symlinked draft rejected: {norm}")
    resolved = cand.resolve()
    resolved.relative_to((root_res / "specs" / "drafts").resolve())
    return norm, resolved


def _resolve_contained_dest(repo_root: Path, draft_rel: str, dest_arg: str) -> str:
    """Normalize and confine --dest strictly under specs/ or docs/specs/."""
    if not dest_arg:
        return _Q.draft_to_promoted_path(draft_rel)
    raw = dest_arg.replace("\\", "/").strip()
    if not raw or raw.startswith("/") or ":" in raw.split("/", 1)[0]:
        raise ValueError(f"Destination must be repository-relative: {dest_arg}")
    norm = posixpath.normpath(raw)
    low = norm.lower()
    if ".." in raw.split("/") or ".." in norm.split("/") or low.endswith(".receipt.json"):
        raise ValueError(f"Destination traversal or receipt path rejected: {dest_arg}")
    if low.startswith(_BLOCKED_DEST_PREFIXES) or not low.startswith(_ZONE2_PREFIXES) or Path(low).stem.endswith("-draft"):
        raise ValueError(f"Destination must be a non-draft contract under specs/ or docs/specs/: {norm}")
    root_res = repo_root.resolve()
    cand = root_res / norm
    if cand.is_symlink():
        raise ValueError(f"Symlinked destination rejected: {norm}")
    rel_res = cand.resolve().relative_to(root_res).as_posix().lower()
    if not rel_res.startswith(_ZONE2_PREFIXES) or rel_res.startswith(_BLOCKED_DEST_PREFIXES):
        raise ValueError(f"Destination escapes specs perimeter: {norm}")
    return norm


def _verify_existing_amendment(repo_root: Path, dest_rel: str) -> tuple[bool, str | None, str]:
    """Ensure amendments never overwrite tampered contracts or invalid receipts."""
    root_res = repo_root.resolve()
    dest_full, rcpt_full = root_res / dest_rel, root_res / Path(dest_rel).with_suffix(".receipt.json").as_posix()
    if not dest_full.exists() and not rcpt_full.exists():
        return True, None, ""
    if not rcpt_full.is_file():
        return False, None, f"AMENDMENT_MISSING_RECEIPT: {dest_rel} exists without valid receipt"
    ok, msg = _RC.verify_receipt_against_disk(root_res, rcpt_full)
    return (True, hashlib.sha256(rcpt_full.read_bytes()).hexdigest(), "") if ok else (False, None, f"AMENDMENT_INVALID_EXISTING_RECEIPT: {msg}")


def _write_json_stdout(payload: dict[str, Any]) -> None:
    """Write UTF-8 JSON directly to stdout buffer for python -I safety."""
    data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(data.decode("utf-8"))


def _promote_file_pair(
    repo_root: Path, draft_rel: str, dest_rel: str, draft_bytes: bytes, auth_mode: str, prev_sha: str | None,
) -> dict[str, Any]:
    """Write promoted bytes and 3A receipt atomically, then unlink source draft."""
    root_res = repo_root.resolve()
    draft_full, dest_full = root_res / draft_rel, root_res / dest_rel
    rcpt_rel = Path(dest_rel).with_suffix(".receipt.json").as_posix()
    rcpt_full = root_res / rcpt_rel
    dest_full.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest_full.parent / f".{dest_full.name}.{secrets.token_hex(6)}.tmp"
    tmp.write_bytes(draft_bytes)
    _Q.atomic_replace_win32(tmp, dest_full)
    promoted_sha, draft_sha = hashlib.sha256(dest_full.read_bytes()).hexdigest(), hashlib.sha256(draft_bytes).hexdigest()
    receipt = _RC.build_receipt_3a(draft_rel, dest_rel, draft_sha, promoted_sha, auth_mode, prev_sha)
    _RC.write_receipt_atomic(rcpt_full, receipt)
    ok_r, msg_r = _Q.validate_receipt_3a(rcpt_full.read_bytes())
    if not ok_r:
        raise ValueError(f"Post-write receipt validation failed: {msg_r}")
    draft_full.unlink()
    return {"ok": True, "code": "PROMOTED", "promoted_path": dest_rel, "receipt_path": rcpt_rel, "promoted_sha256": promoted_sha, "nonce": receipt["nonce"], "mode": auth_mode, "prev_receipt_sha256": prev_sha}


def promote_payload(
    repo_root: Path, argv: list[str], *,
    password_reader: Callable[..., Any] | None = None, env: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute specs-promote logic and return (exit_code, result_payload)."""
    active_env = os.environ if env is None else env
    markers = _PW.detect_agent_environment(active_env)
    if markers:
        return 2, {"ok": False, "code": "AGENT_PROMOTION_FORBIDDEN", "message": f"Blocked active agent markers: {list(markers)}. Run specs-promote in a standalone terminal outside agent sessions."}
    try:
        opts = _parse_promote_args(argv)
        verifier = Path(opts["verifier"]) if opts["verifier"] else _PW.default_verifier_path()
        mode = "tty" if opts["tty"] else "auto"
        if opts["init"]:
            return 0, {"ok": True, "code": "VERIFIER_INITIALIZED", "verifier_path": str(_PW.init_password_verifier(verifier, mode=mode, password_reader=password_reader, env=active_env))}
        if not opts["draft"]:
            return 1, {"ok": False, "code": "MISSING_DRAFT_PATH", "message": "Provide a draft under specs/drafts/."}
        draft_rel, draft_full = _resolve_contained_draft(repo_root, opts["draft"])
        dest_rel = _resolve_contained_dest(repo_root, draft_rel, opts["dest"])
        if not draft_full.is_file():
            return 1, {"ok": False, "code": "DRAFT_NOT_FOUND", "message": f"Missing draft: {draft_rel}"}
        ok_am, prev_sha, am_err = _verify_existing_amendment(repo_root, dest_rel)
        if not ok_am:
            return 1, {"ok": False, "code": am_err.split(":", 1)[0], "message": am_err}
        expected_sha = hashlib.sha256(draft_full.read_bytes()).hexdigest()
        ok, auth_mode, reason = _PW.verify_human_password(verifier, prompt_context=f"Promote {draft_rel} -> {dest_rel}\nSHA-256: {expected_sha}", mode=mode, password_reader=password_reader, env=active_env)
        if not ok:
            return (2 if "AGENT_PROMOTION_FORBIDDEN" in reason else 1), {"ok": False, "code": reason.split(":", 1)[0], "message": reason}
        live_bytes = draft_full.read_bytes()
        if hashlib.sha256(live_bytes).hexdigest() != expected_sha:
            return 1, {"ok": False, "code": "DRAFT_MODIFIED_CONCURRENTLY", "message": "Draft changed during authentication."}
        return 0, _promote_file_pair(repo_root, draft_rel, dest_rel, live_bytes, auth_mode, prev_sha)
    except PermissionError as exc:
        return 2, {"ok": False, "code": "AGENT_PROMOTION_FORBIDDEN", "message": str(exc)}
    except (ValueError, OSError) as exc:
        return 1, {"ok": False, "code": "PROMOTION_ERROR", "message": str(exc)}


def run_promote(
    repo_root: Path, argv: list[str], *,
    password_reader: Callable[..., Any] | None = None, env: Mapping[str, str] | None = None,
) -> int:
    """Run specs-promote, emit UTF-8 JSON output, and return process exit code."""
    code, payload = promote_payload(repo_root, argv, password_reader=password_reader, env=env)
    _write_json_stdout(payload)
    return code
