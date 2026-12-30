"""Local sovereign password verifier (Mechanism 3A) for human promotions.

Purpose: Provision and verify a human PBKDF2-HMAC-SHA256 verifier outside Git
via masked Tkinter dialog or TTY getpass, blocking agent/CI contexts fail-closed.
Boundary: Pure stdlib module delegating atomic replace to specs_quarantine.py;
never logs secrets, opens sockets, or touches the real verifier unprompted.
Invariants: Immutable module globals, <=50 AST LOC/fn, >=600k PBKDF2 rounds.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import sys
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

_AGENT_PREFIXES: Final[tuple[str, ...]] = ("ANTIGRAVITY_", "CODEX_", "KIMI_", "MUSE_", "CLAUDE_CODE_")
_AGENT_RUNTIME_SUFFIXES: Final[tuple[str, ...]] = (
    "_AGENT", "_SESSION", "_SESSION_ID", "_CONVERSATION_ID", "_THREAD_ID",
    "_TRAJECTORY_ID", "_RUN_ID", "_EXEC_ID", "_SANDBOX", "_SANDBOX_NETWORK_DISABLED",
    "_LS_ADDRESS", "_CSRF_TOKEN", "_ENTRYPOINT", "_SSE_PORT", "_CI",
    "_AGENTAPI_EXE", "_MANAGED_BY_NPM", "_INTERNAL_ORIGINATOR_OVERRIDE",
    "_CREDENTIAL_SCOPE", "_SOURCE_METADATA",
)
_AGENT_EXACT: Final[frozenset[str]] = frozenset({
    "CLAUDECODE", "CLAUDE_CODE", "CURSOR_AGENT", "CI", "GITHUB_ACTIONS",
    "SMARD_AGENT", "AGENT_SESSION", "SMARD_HOOK_CHAIN_ACTIVE",
})
_ITERATIONS: Final[int] = 600_000
_MIN_PASSWORD_LEN: Final[int] = 8
_BG_NAVY: Final[str] = "#030917"
_FG_TEXT: Final[str] = "#eafcff"
_FG_ACCENT: Final[str] = "#fcee0a"
_FG_BTN: Final[str] = "#0a1c3a"
_FG_CYAN: Final[str] = "#00f5ff"
_FG_WARN: Final[str] = "#ff9429"
_BG_WARN: Final[str] = "#2a0e24"
_ENTER_DEBOUNCE_SEC: Final[float] = 0.35


def _load_atomic_replace() -> Callable[..., None]:
    """Load atomic_replace_win32 from sibling specs_quarantine.py safely."""
    cached = sys.modules.get("spec_governor.specs_quarantine")
    if cached is not None and hasattr(cached, "atomic_replace_win32"):
        return cached.atomic_replace_win32
    target = Path(__file__).resolve().parent / "specs_quarantine.py"
    if os.path.islink(target) or not target.is_file():
        raise RuntimeError(f"Missing sibling module: {target}")
    spec = importlib.util.spec_from_file_location("spec_governor.specs_quarantine", target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load sibling module: {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spec_governor.specs_quarantine"] = mod
    spec.loader.exec_module(mod)
    return mod.atomic_replace_win32


def default_verifier_path() -> Path:
    """Return the operator-local verifier path strictly outside any Git repo."""
    return Path.home() / ".smaf" / "promoter_verifier.json"


def _is_agent_runtime_key(key: str) -> bool:
    """Return True only for active agent/CI runtime markers, not static config paths."""
    up = key.upper()
    if up in _AGENT_EXACT:
        return True
    return up.startswith(_AGENT_PREFIXES) and up.endswith(_AGENT_RUNTIME_SUFFIXES)


def detect_agent_environment(env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Return sorted env variable names identifying an active agent or CI runtime."""
    src = os.environ if env is None else env
    return tuple(sorted(
        str(k) for k, v in src.items()
        if str(v).strip() and _is_agent_runtime_key(str(k))
    ))


def _has_display(env: Mapping[str, str]) -> bool:
    """Return True when a local GUI display is likely available."""
    if str(env.get("SMARD_NO_GUI", "")).strip() == "1":
        return False
    return os.name == "nt" or bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))


def _has_human_tty() -> bool:
    """Return True only when stdin and stdout connect to a real TTY."""
    try:
        return os.isatty(0) and os.isatty(1)
    except OSError:
        return False


def _derive_key(password: str, salt: bytes, iterations: int = _ITERATIONS) -> bytes:
    """Derive a SHA-256 key via PBKDF2-HMAC without logging secret bytes."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def _validate_dialog_input(pw: str, cf: str, *, confirm: bool) -> str:
    """Return a Portuguese visual warning when password input is incomplete or invalid."""
    if not pw:
        return "AVISO: digite sua senha antes de confirmar."
    if confirm and len(pw) < _MIN_PASSWORD_LEN:
        return f"AVISO: a senha precisa ter pelo menos {_MIN_PASSWORD_LEN} caracteres (atual: {len(pw)})."
    if confirm and not cf:
        return "AVISO: repita a senha no campo Confirmar senha."
    if confirm and pw != cf:
        return "AVISO: as duas senhas não coincidem. Confira usando Mostrar senha."
    return ""


def _center_tk_window(root: Any, focus_widget: Any) -> None:
    """Center the Tk dialog on screen and bring it to foreground reliably."""
    root.update_idletasks()
    w = max(root.winfo_reqwidth(), 540)
    h = max(root.winfo_reqheight(), 280)
    sw = max(root.winfo_screenwidth(), w)
    sh = max(root.winfo_screenheight(), h)
    root.geometry(f"+{max(20, (sw - w) // 2)}+{max(20, (sh - h) // 2)}")
    root.deiconify()
    root.lift()
    root.attributes("-topmost", True)
    root.grab_set()
    focus_widget.focus_force()


def _build_tk_inputs(root: Any, tk: Any, context: str, title: str, confirm: bool) -> tuple[Any, Any, Any, tuple[Any, ...]]:
    """Build password entries, initial visual guidance banner, and fonts."""
    font = ("Segoe UI", 16) if os.name == "nt" else ("TkDefaultFont", 16)
    hint_font = ("Segoe UI", 14, "bold") if os.name == "nt" else ("TkDefaultFont", 14, "bold")
    tk.Label(root, text=context or title, bg=_BG_NAVY, fg=_FG_ACCENT, font=font, wraplength=540, justify="left").pack(padx=20, pady=(18, 10))
    tk.Label(root, text="Senha:", bg=_BG_NAVY, fg=_FG_TEXT, font=font).pack(anchor="w", padx=20)
    pw_entry = tk.Entry(root, show="*", width=32, font=font, bg=_FG_BTN, fg=_FG_TEXT, insertbackground=_FG_TEXT)
    pw_entry.pack(padx=20, pady=(2, 10))
    cf_entry = tk.Entry(root, show="*", width=32, font=font, bg=_FG_BTN, fg=_FG_TEXT, insertbackground=_FG_TEXT) if confirm else None
    if cf_entry is not None:
        tk.Label(root, text="Confirmar senha:", bg=_BG_NAVY, fg=_FG_TEXT, font=font).pack(anchor="w", padx=20)
        cf_entry.pack(padx=20, pady=(2, 10))
    init_hint = "Mínimo 8 caracteres iguais nos dois campos." if confirm else "Digite sua senha soberana para autorizar."
    alert_lbl = tk.Label(root, text=init_hint, bg=_BG_NAVY, fg=_FG_CYAN, font=hint_font, wraplength=540, justify="left", padx=10, pady=8)
    alert_lbl.pack(fill="x", padx=20, pady=(4, 10))
    return pw_entry, cf_entry, alert_lbl, font


def _open_tk_prompt(title: str, context: str, *, confirm: bool) -> tuple[str, str] | None:
    """Open a modal high-contrast Tkinter dialog with visual warnings and show/hide."""
    import tkinter as tk

    result: list[tuple[str, str] | None] = [None]
    shown: list[bool] = [False]
    opened_at = time.monotonic()
    root = tk.Tk()
    root.title(title)
    root.configure(bg=_BG_NAVY)
    root.resizable(False, False)
    pw_entry, cf_entry, alert_lbl, font = _build_tk_inputs(root, tk, context, title, confirm)

    def _toggle_show() -> None:
        shown[0] = not shown[0]
        mask = "" if shown[0] else "*"
        pw_entry.configure(show=mask)
        if cf_entry is not None:
            cf_entry.configure(show=mask)
        toggle_btn.configure(text=("Ocultar senha" if shown[0] else "Mostrar senha"))

    def _submit(event: Any = None) -> None:
        if event is not None and (time.monotonic() - opened_at) < _ENTER_DEBOUNCE_SEC:
            return
        pw, cf = pw_entry.get(), (cf_entry.get() if cf_entry is not None else pw_entry.get())
        if cf_entry is not None and event is not None and root.focus_get() is pw_entry and pw and not cf:
            cf_entry.focus_set()
            return
        err = _validate_dialog_input(pw, cf, confirm=confirm)
        if err:
            alert_lbl.configure(text=err, bg=_BG_WARN, fg=_FG_WARN)
            (cf_entry if (cf_entry is not None and len(pw) >= _MIN_PASSWORD_LEN) else pw_entry).focus_set()
            return
        result[0] = (pw, cf)
        root.destroy()

    bar = tk.Frame(root, bg=_BG_NAVY)
    bar.pack(pady=(6, 18))
    toggle_btn = tk.Button(bar, text="Mostrar senha", command=_toggle_show, bg=_FG_BTN, fg=_FG_CYAN, font=font, width=14)
    toggle_btn.pack(side="left", padx=6)
    tk.Button(bar, text="Confirmar", command=_submit, bg=_FG_BTN, fg=_FG_ACCENT, font=font, width=12).pack(side="left", padx=6)
    tk.Button(bar, text="Cancelar", command=root.destroy, bg=_FG_BTN, fg=_FG_TEXT, font=font, width=10).pack(side="left", padx=6)
    root.bind("<Return>", _submit)
    root.bind("<KP_Enter>", _submit)
    root.bind("<Escape>", lambda _e: root.destroy())
    _center_tk_window(root, pw_entry)
    root.mainloop()
    return result[0]


def _prompt_secret(
    title: str, context: str, *, confirm: bool, mode: str,
    env: Mapping[str, str], password_reader: Callable[..., Any] | None,
) -> tuple[str, str, str]:
    """Acquire (password, confirm, auth_mode) while blocking agent contexts."""
    markers = detect_agent_environment(env)
    if markers:
        raise PermissionError(f"AGENT_PROMOTION_FORBIDDEN: agent markers={list(markers)}")
    use_gui = mode != "tty" and _has_display(env)
    if password_reader is not None:
        if mode == "tty" and env.get("SMARD_FORCE_NO_TTY") == "1":
            raise PermissionError("AGENT_PROMOTION_FORBIDDEN: interactive human TTY required.")
        raw = password_reader(title, context, confirm)
        if raw is None:
            return "", "", ""
        pw, cf = raw if isinstance(raw, tuple) else (str(raw), str(raw))
        return pw, cf, ("interactive-terminal" if (mode == "tty" or not use_gui) else "local-window")
    if use_gui:
        sys.stderr.write(f"[SMAF 3A] Abrindo janela local: {title}...\n")
        sys.stderr.flush()
        try:
            ans = _open_tk_prompt(title, context, confirm=confirm)
            return (ans[0], ans[1], "local-window") if ans is not None else ("", "", "")
        except Exception as exc:
            sys.stderr.write(f"[SMAF 3A] Janela gráfica falhou ({type(exc).__name__}: {exc}); usando entrada segura no terminal.\n")
            sys.stderr.flush()
    if _has_human_tty():
        pw = getpass.getpass(f"{title}: ")
        return pw, (getpass.getpass("Confirmar senha: ") if confirm else pw), "interactive-terminal"
    raise PermissionError("AGENT_PROMOTION_FORBIDDEN: no local GUI display and no interactive human TTY.")


def init_password_verifier(
    verifier_path: Path | None = None, *, mode: str = "auto",
    password_reader: Callable[..., Any] | None = None, env: Mapping[str, str] | None = None,
) -> Path:
    """Create or replace the operator-local PBKDF2 verifier file atomically."""
    active_env = os.environ if env is None else env
    pw, cf, auth_mode = _prompt_secret("Initialize 3A Verifier", "Set sovereign promotion password (min 8 chars).", confirm=True, mode=mode, env=active_env, password_reader=password_reader)
    if not auth_mode:
        raise ValueError("VERIFIER_INIT_CANCELLED")
    if len(pw) < _MIN_PASSWORD_LEN or pw != cf:
        raise ValueError("Password must be at least 8 characters and match confirmation.")
    target = Path(verifier_path) if verifier_path is not None else default_verifier_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_bytes(32)
    doc = {"schema_version": "1.0", "kdf": "pbkdf2-hmac-sha256", "iterations": _ITERATIONS, "salt_hex": salt.hex(), "derived_hex": _derive_key(pw, salt).hex(), "created_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.tmp"
    tmp.write_bytes((json.dumps(doc, indent=2) + "\n").encode("utf-8"))
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    _load_atomic_replace()(tmp, target)
    return target


def _parse_verifier_doc(target: Path) -> tuple[bytes, str, int] | None:
    """Validate verifier JSON strictly; reject downgrade or corrupt payloads."""
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        iters = data.get("iterations") if isinstance(data, dict) else None
        if not isinstance(data, dict) or data.get("kdf") != "pbkdf2-hmac-sha256":
            return None
        if isinstance(iters, bool) or not isinstance(iters, int) or iters < _ITERATIONS:
            return None
        salt_hex, derived_hex = data.get("salt_hex"), data.get("derived_hex")
        if not (isinstance(salt_hex, str) and isinstance(derived_hex, str)):
            return None
        salt = bytes.fromhex(salt_hex)
        return (salt, derived_hex.lower(), iters) if (len(salt) >= 16 and len(bytes.fromhex(derived_hex)) == 32) else None
    except (OSError, UnicodeDecodeError, ValueError, TypeError):
        return None


def verify_human_password(
    verifier_path: Path | None = None, *, prompt_context: str = "", mode: str = "auto",
    password_reader: Callable[..., Any] | None = None, env: Mapping[str, str] | None = None,
) -> tuple[bool, str, str]:
    """Verify the human password in constant time and return (ok, mode, reason)."""
    active_env = os.environ if env is None else env
    markers = detect_agent_environment(active_env)
    if markers:
        return False, "", f"AGENT_PROMOTION_FORBIDDEN: agent markers={list(markers)}"
    target = Path(verifier_path) if verifier_path is not None else default_verifier_path()
    if not target.is_file():
        return False, "", "VERIFIER_NOT_INITIALIZED"
    parsed = _parse_verifier_doc(target)
    if parsed is None:
        return False, "", "INVALID_VERIFIER"
    try:
        pw, _, auth_mode = _prompt_secret("Authorize 3A Spec Promotion", prompt_context, confirm=False, mode=mode, env=active_env, password_reader=password_reader)
    except PermissionError as exc:
        return False, "", str(exc)
    if not auth_mode:
        return False, "", "AUTH_CANCELLED"
    ok = hmac.compare_digest(_derive_key(pw, parsed[0], parsed[2]).hex(), parsed[1])
    return ok, auth_mode, ("" if ok else "INVALID_PASSWORD")
