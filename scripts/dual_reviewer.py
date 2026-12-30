#!/usr/bin/env python3
r"""
Dual Parallel Headless Reviewers (Code + Security) for Mandatory Pre-Commit and Pre-Push/Pre-Merge Gates.

100% self-contained stdlib implementation:
  - Provider-agnostic runtime (`muse` or `codex`) configured via operator-local environment variables
    (`SMARD_REVIEWER_PROVIDER`, `SMARD_REVIEWER_MODEL`, `SMARD_REVIEWER_EFFORT`), optional local
    `.smard-guardrails.local.json`, or operator-local CLI user settings outside the repository; zero `.cmd`/`.bat`
    invocation and zero hardcoded private model identifiers in repository configuration.
  - Ephemeral `0700` Zero-Tool isolated sandbox inside a profile-neutral external temporary root when available
    (`/tmp`, `/var/tmp`, `<Drive>:\Temp`, `WINDIR\Temp`), avoiding local username disclosure in reviewer CWD.
  - Cryptographic Per-Batch Verdict Cache (`<git-dir>/smard-reviews/batch-cache.json`) keyed by
    `(provider, model, effort, reviewer, block_severities, sha256(patch))` plus fault-isolated incremental batch
    collection so partial `HTTP 429` or timeout failures preserve completed `PASS` cache entries and emit sibling
    `BLOCK` findings immediately without data loss.
  - Unsuppressible Pre-Flight Secret & Personal-Path Shield: forces `--src-prefix=a/` `--dst-prefix=b/`, validates
    non-symlink ancestors and complete `--- `/`+++ `/`@@ ` hunk structure on `--diff-file`, rejects binary-classified
    text blobs (including `.db`/lockfile `.gitattributes` tricks), redacts personal OS paths BEFORE batch slicing,
    and scans all raw blobs/diffs via `gitleaks stdin --redact --no-banner --ignore-gitleaks-allow`.
  - Mandatory Blocking Floor & Closed-Schema Receipt Binding: enforces `{"P0", "P1", "P2"}` as an immutable minimum
    blocking set, uses baseline `generated_mirror_prefixes`, enforces `additionalProperties: false`, and binds receipts
    to `diff_sha256`, `raw_diff_sha256`, and `index_fingerprint`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_MANDATORY_BLOCK_SEVERITIES = frozenset({"P0", "P1", "P2"})
_VERDICT_TOP_KEYS = frozenset({"reviewer", "verdict", "summary", "findings"})
_FINDING_RAW_KEYS = frozenset({"severity", "file", "line", "title", "detail", "suggested_fix"})
_FINDING_RECEIPT_KEYS = _FINDING_RAW_KEYS | frozenset({"reviewer"})


def _local_is_reparse_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            return True
    if os.name == "nt":
        try:
            st = os.lstat(path)
            if getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR:
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True
    return False


def _local_lexists(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _anchor_path_preserving_dotdot(target: Path) -> Path:
    if target.is_absolute():
        return target
    if os.name == "nt":
        s = str(target)
        if target.drive and not target.root:
            tail = s[len(target.drive) :]
            drive_cwd = Path(os.path.abspath(f"{target.drive}."))
            return drive_cwd / tail if tail else drive_cwd
        if target.root and not target.drive:
            tail = s.lstrip("\\/")
            root_anchor = Path(os.path.abspath(os.sep))
            return root_anchor / tail if tail else root_anchor
    return Path(os.path.abspath(".")) / target


def _assert_no_symlink_ancestors(target: Path) -> Path:
    base = _anchor_path_preserving_dotdot(target)
    parts = base.parts
    if parts:
        cur = Path(parts[0])
        for idx, seg in enumerate(parts[1:], 1):
            if seg == ".":
                continue
            if seg == "..":
                if _local_lexists(cur) and _local_is_reparse_or_symlink(cur):
                    raise ValueError(f"SECURITY BLOCKED: symlink traversed before '..': {cur}")
                cur = cur.parent
                continue
            cur = cur / seg
            if idx == 1 and sys.platform == "darwin" and cur.parent == Path("/") and seg in {"var", "tmp", "etc"}:
                try:
                    if os.readlink(cur) in {f"private/{seg}", f"/private/{seg}"}:
                        cur = Path("/private") / seg
                        continue
                except OSError:
                    pass
            if _local_lexists(cur) and _local_is_reparse_or_symlink(cur):
                raise ValueError(f"SECURITY BLOCKED: symlink or junction component rejected: {cur}")
    raw_abs = Path(os.path.abspath(str(target)))
    if (_local_lexists(target) and _local_is_reparse_or_symlink(target)) or (
        _local_lexists(raw_abs) and _local_is_reparse_or_symlink(raw_abs)
    ):
        raise ValueError(f"SECURITY BLOCKED: symlink or junction rejected: {target}")
    return raw_abs


def _check_lexical_no_symlinks(target: Path) -> Path:
    abs_p = Path(os.path.abspath(str(target)))
    parts = abs_p.parts
    cur = Path(parts[0]) if parts else abs_p
    for seg in parts[1:]:
        cand = cur / seg
        if sys.platform == "darwin" and cur == Path("/") and seg in {"var", "tmp", "etc"}:
            try:
                if os.readlink(cand) in {f"private/{seg}", f"/private/{seg}"}:
                    cur = Path("/private") / seg
                    continue
            except OSError:
                pass
        cur = cand
        try:
            os.lstat(cur)
            exists_lex = True
        except FileNotFoundError:
            exists_lex = False
        except OSError:
            exists_lex = True
        if exists_lex and _local_is_reparse_or_symlink(cur):
            raise RuntimeError(f"SECURITY BLOCKED: symlink or junction along module path {cur}")
    return cur.resolve(strict=True)


def _load_guardrails_module():
    self_file = _check_lexical_no_symlinks(Path(__file__))
    here = self_file.parent
    raw_gp = Path(os.path.abspath(str(Path(__file__)))).parent / "check_guardrails.py"
    if _local_is_reparse_or_symlink(raw_gp) or not raw_gp.is_file():
        raise RuntimeError(f"SECURITY BLOCKED: missing or symlinked {raw_gp}")
    gp = _check_lexical_no_symlinks(raw_gp)
    if gp.parent != here or not gp.is_file():
        raise RuntimeError(f"SECURITY BLOCKED: missing or symlinked {gp}")
    if "check_guardrails" in sys.modules:
        mod = sys.modules["check_guardrails"]
        mod_file = getattr(mod, "__file__", "")
        if isinstance(mod_file, str) and mod_file:
            mp = Path(mod_file)
            try:
                if (
                    _local_lexists(mp)
                    and not _local_is_reparse_or_symlink(mp)
                    and mp.is_file()
                    and mp.resolve(strict=True) == gp
                ):
                    return mod
            except OSError:
                pass
    spec = importlib.util.spec_from_file_location("check_guardrails", gp)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load check_guardrails from {gp}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["check_guardrails"] = mod
    spec.loader.exec_module(mod)
    return mod


check_guardrails = _load_guardrails_module()

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PROVIDER = "operator-local-env"
DEFAULT_MUSE_MODEL = ""
DEFAULT_CODEX_MODEL = ""
DEFAULT_KIMI_MODEL = ""
DEFAULT_MODEL = ""
DEFAULT_EFFORT = "max"
MAX_BATCH_CHARS = 55_000
_MAX_BATCH_CACHE_ENTRIES = 2000
_BATCH_CACHE_LOCK = threading.Lock()
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,79}$")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_MUSE_BIN_RE = re.compile(r"^muse-bin-[A-Za-z0-9._-]{1,64}\.exe$", re.IGNORECASE)
_ALLOWED_PROVIDERS = {"muse", "codex", "kimi", "operator-local-env"}
_ALLOWED_EFFORTS = {"low", "medium", "high", "xhigh", "max", "ultra"}
_EFFORT_ORDER = ("none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra")
_ALLOWED_MUSE_EFFORTS = {"none", "minimal", "low", "medium", "high", "xhigh", "max"}
_ALLOWED_KIMI_EFFORTS = {"none", "minimal", "low", "medium", "high", "xhigh", "max"}

VERDICT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "CodexDualReviewVerdict",
    "type": "object",
    "additionalProperties": False,
    "required": ["reviewer", "verdict", "summary", "findings"],
    "properties": {
        "reviewer": {
            "type": "string",
            "enum": ["codex-code-reviewer", "codex-security-reviewer"],
        },
        "verdict": {
            "type": "string",
            "enum": ["PASS", "WARN", "BLOCK"],
        },
        "summary": {"type": "string"},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["severity", "file", "line", "title", "detail", "suggested_fix"],
                "properties": {
                    "severity": {"type": "string", "enum": ["P0", "P1", "P2", "P3"]},
                    "file": {"type": "string"},
                    "line": {"type": ["integer", "null"]},
                    "title": {"type": "string"},
                    "detail": {"type": "string"},
                    "suggested_fix": {"type": "string"},
                },
            },
        },
    },
}

LOCKED_CODEX_CONFIG_TOML = """\
approval_policy = "never"
sandbox_mode = "read-only"
web_search = "disabled"
notify = []
mcp_servers = {}

[features]
hooks = false
plugins = false
remote_plugin = false
plugin_sharing = false
shell_snapshot = false
memories = false
goals = false
daemon_auto_start = false
daemon_updates = false
shell_tool = false
unified_exec = false
apps = false
browser_use = false
browser_use_external = false
computer_use = false
code_mode_host = false
view_image = false
sleep_tool = false
skill_mcp_dependency_install = false
"""

_CODEX_ENV_ALLOWLIST = {
    "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
    "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES",
    "TERM", "LANG", "LC_ALL", "LC_CTYPE", "PYTHONUTF8", "PYTHONIOENCODING",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "OPENAI_API_KEY", "OPENAI_ORG_ID", "OPENAI_PROJECT_ID", "CODEX_API_KEY",
}

_MUSE_ENV_ALLOWLIST = {
    "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
    "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES",
    "TERM", "LANG", "LC_ALL", "LC_CTYPE", "PYTHONUTF8", "PYTHONIOENCODING",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "MUSE_API_KEY", "META_API_KEY",
}

_KIMI_ENV_ALLOWLIST = {
    "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
    "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "COMMONPROGRAMFILES",
    "TERM", "LANG", "LC_ALL", "LC_CTYPE", "PYTHONUTF8", "PYTHONIOENCODING",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "KIMI_API_KEY", "MOONSHOT_API_KEY", "KIMI_SHELL_PATH",
}

_SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf",
    ".sqlite", ".sqlite3", ".db", ".whl", ".tgz", ".gz", ".zip", ".7z",
    ".rar", ".xlsx", ".xls", ".parquet", ".pyc", ".pyo", ".exe", ".dll", ".so",
}
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_GIT_META_LINE_RE = re.compile(
    r"^(?:index [0-9a-f]+\.\.[0-9a-f]+(?: \d+)?|(?:old|new|deleted) (?:file )?mode \d+|(?:dis)?similarity index \d+%|rename (?:from|to) .+|copy (?:from|to) .+|Binary files .+ differ)$"
)
_BINARY_PATCH_LINE_RE = re.compile(r"^(?:(?:literal|delta) \d+|[A-Za-z0-9!#$%&()*+;<=>?@^_`{|}~-]+)$")
_RECEIPT_REQUIRED_KEYS = frozenset(
    {
        "stage",
        "overall_verdict",
        "model",
        "effort",
        "base_sha",
        "head_sha",
        "diff_sha256",
        "raw_diff_sha256",
        "index_fingerprint",
        "reviewed_files",
        "total_batches",
        "blocking_count",
        "findings",
        "timestamp_utc",
    }
)


def _split_lf_lines(raw: str) -> list[str]:
    if not raw:
        return []
    parts = raw.split("\n")
    out = [seg + "\n" for seg in parts[:-1]]
    if parts[-1]:
        out.append(parts[-1])
    return out


_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _sanitize_utf8_text(text: str) -> str:
    if not text:
        return text
    return _LONE_SURROGATE_RE.sub("\ufffd", text)


def _is_trusted_temp_parent(cand: Path) -> bool:
    if os.name == "nt":
        try:
            if not cand.is_dir():
                return False
            with tempfile.TemporaryDirectory(prefix="smard-probe-", dir=str(cand)):
                pass
            return True
        except OSError:
            return False
    try:
        st = os.lstat(cand)
        if not stat.S_ISDIR(st.st_mode):
            return False
        uid = os.getuid()
        if st.st_uid in {0, uid}:
            if (st.st_mode & stat.S_IWOTH) and not (st.st_mode & stat.S_ISVTX):
                return False
            return os.access(cand, os.W_OK)
        return False
    except OSError:
        return False


def _path_exposes_personal_profile(p: Path) -> bool:
    s = str(p)
    return any(pat.search(s) is not None for _, pat in check_guardrails._FORBIDDEN_PATH_PATTERNS)


def _safe_external_temp_root(repo_root: Path) -> Path:
    """
    Prefer profile-neutral external temp directories (`/tmp`, `/var/tmp`, `C:\\Windows\\Temp`, `<Drive>:\\smard-tmp`)
    so Codex `-C <sandbox_dir>` never includes a personal OS profile name when a neutral temp root is writable.
    """
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    neutral_candidates: list[Path] = []
    fallback_candidates: list[Path] = []

    if os.name == "nt":
        sys_drive = os.environ.get("SYSTEMDRIVE", "C:").strip() or "C:"
        win_dir = os.environ.get("WINDIR", rf"{sys_drive}\Windows").strip()
        if win_dir:
            neutral_candidates.append(Path(win_dir) / "Temp")
        prog_data = os.environ.get("PROGRAMDATA", rf"{sys_drive}\ProgramData").strip()
        if prog_data:
            pd_tmp = Path(prog_data) / "smard-codex-tmp"
            try:
                pd_tmp.mkdir(parents=True, exist_ok=True)
                neutral_candidates.append(pd_tmp)
            except OSError:
                pass
    else:
        neutral_candidates.extend([Path("/tmp"), Path("/var/tmp")])

    try:
        amb_tmp = Path(tempfile.gettempdir())
        if _path_exposes_personal_profile(amb_tmp):
            fallback_candidates.append(amb_tmp)
        else:
            neutral_candidates.append(amb_tmp)
    except Exception:
        pass

    for cand in (*neutral_candidates, *fallback_candidates):
        try:
            if not cand.exists() or not cand.is_dir():
                continue
            if cand.parent != cand and check_guardrails.is_reparse_or_symlink(cand):
                continue
            res = cand.resolve(strict=True)
            if check_guardrails._is_inside_any(res, forbidden):
                continue
            if not _is_trusted_temp_parent(res):
                continue
            return res
        except OSError:
            continue
    raise RuntimeError("SECURITY BLOCKED: no trusted temporary directory outside repository worktrees is available.")


def _secure_temp_subdir_check(tmp_dir: Path) -> None:
    if check_guardrails.is_reparse_or_symlink(tmp_dir):
        raise RuntimeError(f"SECURITY BLOCKED: temporary directory is a symlink or junction: {tmp_dir}")
    if os.name != "nt":
        os.chmod(tmp_dir, 0o700)
        st = os.lstat(tmp_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise RuntimeError(f"SECURITY BLOCKED: temporary directory failed owner/0700 verification: {tmp_dir}")


def _validate_model_and_effort(model: str, effort: str, provider: str = "") -> tuple[str, str]:
    m = model.strip()
    e = effort.strip().lower()
    p = provider.strip().lower()
    if p and p not in _ALLOWED_PROVIDERS:
        raise ValueError(f"Unsupported reviewer provider {provider!r}; expected one of {sorted(_ALLOWED_PROVIDERS)}")
    if not _SAFE_MODEL_RE.fullmatch(m) or ".." in m or "//" in m or "\\" in m or m.endswith("/"):
        raise ValueError(f"Unsafe or malformed reviewer model identifier: {model!r}")
    if p == "muse":
        if _is_codex_family_slug(m):
            raise ValueError(f"Provider 'muse' cannot serve Codex-family model identifier: {m!r}")
        if _is_kimi_family_slug(m):
            raise ValueError(f"Provider 'muse' cannot serve Kimi-family model identifier: {m!r}")
        if e == "ultra":
            raise ValueError(
                "Reasoning effort 'ultra' downgrades to 'xhigh' on Muse while ultra_reasoning_effort gate is closed; use 'max'."
            )
        if e not in _ALLOWED_MUSE_EFFORTS:
            raise ValueError(f"Unsupported Muse reasoning effort {effort!r}; expected one of {sorted(_ALLOWED_MUSE_EFFORTS)}")
    elif p == "kimi":
        if _is_codex_family_slug(m):
            raise ValueError(f"Provider 'kimi' cannot serve Codex-family model identifier: {m!r}")
        if m.lower().startswith("muse-"):
            raise ValueError(f"Provider 'kimi' cannot serve Muse-family model identifier: {m!r}")
        if e not in _ALLOWED_KIMI_EFFORTS:
            raise ValueError(f"Unsupported Kimi reasoning effort {effort!r}; expected one of {sorted(_ALLOWED_KIMI_EFFORTS)}")
    else:
        if p == "codex" and m.lower().startswith("muse-"):
            raise ValueError(f"Provider 'codex' cannot serve Muse-family model identifier: {m!r}")
        if p == "codex" and _is_kimi_family_slug(m):
            raise ValueError(f"Provider 'codex' cannot serve Kimi-family model identifier: {m!r}")
        if e not in _ALLOWED_EFFORTS:
            raise ValueError(f"Unsupported Codex reasoning effort {effort!r}; expected one of {sorted(_ALLOWED_EFFORTS)}")
    return m, e


def _effort_rank(effort: str) -> int:
    """Return monotonic numeric rank for a recognized reasoning effort level."""
    norm = (effort or "").strip().lower()
    if norm in _EFFORT_ORDER:
        return _EFFORT_ORDER.index(norm)
    return -1


def _enforce_monotonic_effort_floor(requested: str, floor: str) -> str:
    """Reject any explicit reasoning effort weaker than the configured monotonic floor.

    Args:
      requested: Explicit effort requested by CLI, env, or caller argument.
      floor: Configured baseline effort floor (defaults to DEFAULT_EFFORT).

    Returns:
      The effective validated effort level string.

    Raises:
      ValueError: When requested effort ranks below the configured monotonic floor.
    """
    eff_floor = (floor or DEFAULT_EFFORT).strip().lower()
    eff_req = (requested or "").strip().lower()
    if not eff_req:
        return eff_floor
    req_rank = _effort_rank(eff_req)
    floor_rank = _effort_rank(eff_floor)
    if req_rank >= 0 and floor_rank >= 0 and req_rank < floor_rank:
        raise ValueError(
            f"Monotonic effort floor violation: requested {eff_req!r} is below floor {eff_floor!r}."
        )
    return eff_req


def _is_codex_family_slug(slug: str) -> bool:
    low = slug.strip().lower()
    return low.startswith(("gpt-", "o1", "o3", "o4", "codex"))


def _is_kimi_family_slug(slug: str) -> bool:
    low = slug.strip().lower()
    return low.startswith(("kimi-", "kimi/", "k2", "k3")) or "/kimi-" in low or "/k3" in low or "/k2" in low


def _extract_reviewer_cfg(cfg: dict[str, Any], repo_root: Path | None = None) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for key in ("codex_reviewer", "dual_reviewer", "reviewer_gate"):
        sub = cfg.get(key)
        if isinstance(sub, dict):
            merged.update(sub)
    if repo_root is not None:
        local_override = repo_root / ".smard-guardrails.local.json"
        if local_override.is_file() and not _local_is_reparse_or_symlink(local_override):
            try:
                local_data = check_guardrails.strict_json_loads(local_override.read_text(encoding="utf-8"))
                if isinstance(local_data, dict):
                    for key in ("codex_reviewer", "dual_reviewer", "reviewer_gate"):
                        sub = local_data.get(key)
                        if isinstance(sub, dict):
                            merged.update(sub)
            except (OSError, ValueError):
                pass
    return merged


def _discover_local_operator_reviewer(repo_root: Path = REPO_ROOT, preferred_provider: str = "") -> tuple[str, str]:
    home = Path.home()
    pref = preferred_provider.strip().lower()
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)

    def _safe_cfg_file(path: Path) -> Path | None:
        try:
            if (
                path.is_file()
                and not check_guardrails.is_reparse_or_symlink(path)
                and not check_guardrails.is_reparse_or_symlink(path.parent)
            ):
                res = path.resolve(strict=True)
                if not check_guardrails._is_inside_any(res, forbidden):
                    return res
        except OSError:
            return None
        return None

    if pref in ("", "operator-local-env", "muse"):
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        muse_dirs: list[Path] = []
        if xdg:
            muse_dirs.append(Path(xdg) / "muse")
        muse_dirs.append(home / ".config" / "muse")
        for muse_dir in muse_dirs:
            muse_settings = _safe_cfg_file(muse_dir / "settings.json")
            if muse_settings is not None:
                try:
                    data = check_guardrails.strict_json_loads(muse_settings.read_text(encoding="utf-8"))
                    raw_model_val = data.get("model") if isinstance(data, dict) else None
                    cand_model = raw_model_val.strip() if isinstance(raw_model_val, str) else ""
                    if cand_model and _SAFE_MODEL_RE.fullmatch(cand_model):
                        if pref == "muse":
                            return "muse", cand_model
                        try:
                            resolve_muse_argv_prefix(repo_root=repo_root)
                            return "muse", cand_model
                        except Exception:
                            pass
                except (OSError, ValueError):
                    pass
            # Never fall back to ~/.config/muse/settings.json when auth.json is sourced from XDG_CONFIG_HOME.
            if _safe_cfg_file(muse_dir / "auth.json") is not None:
                break

    if pref in ("", "operator-local-env", "codex"):
        codex_home = os.environ.get("CODEX_HOME", "").strip()
        codex_dirs: list[Path] = []
        if codex_home:
            codex_dirs.append(Path(codex_home))
        codex_dirs.append(home / ".codex")
        for codex_dir in codex_dirs:
            codex_cfg = _safe_cfg_file(codex_dir / "config.toml")
            if codex_cfg is not None:
                try:
                    tdata = tomllib.loads(codex_cfg.read_text(encoding="utf-8"))
                    raw_model_val = tdata.get("model") if isinstance(tdata, dict) else None
                    cand_model = raw_model_val.strip() if isinstance(raw_model_val, str) else ""
                    if cand_model and _SAFE_MODEL_RE.fullmatch(cand_model):
                        if pref == "codex":
                            return "codex", cand_model
                        try:
                            resolve_codex_argv_prefix(repo_root=repo_root)
                            return "codex", cand_model
                        except Exception:
                            pass
                except (OSError, ValueError):
                    pass
            # Never fall back to ~/.codex/config.toml when auth.json is sourced from CODEX_HOME.
            if _safe_cfg_file(codex_dir / "auth.json") is not None:
                break

    if pref in ("", "operator-local-env", "kimi"):
        kimi_cfg = _safe_cfg_file(home / ".kimi-code" / "config.toml")
        if kimi_cfg is not None:
            try:
                tdata = tomllib.loads(kimi_cfg.read_text(encoding="utf-8"))
                raw_m = tdata.get("default_model") if isinstance(tdata, dict) else None
                cand_model = raw_m.strip() if isinstance(raw_m, str) else ""
                if (
                    cand_model
                    and _SAFE_MODEL_RE.fullmatch(cand_model)
                    and ".." not in cand_model
                    and "//" not in cand_model
                    and "\\" not in cand_model
                    and not cand_model.endswith("/")
                ):
                    if pref == "kimi":
                        return "kimi", cand_model
                    try:
                        resolve_kimi_argv_prefix(repo_root=repo_root)
                        return "kimi", cand_model
                    except Exception:
                        pass
            except (OSError, ValueError):
                pass

    return "operator-local-env", ""


def _resolve_provider_model_effort(
    cfg: dict[str, Any],
    provider: str = "",
    model: str = "",
    effort: str = "",
    repo_root: Path = REPO_ROOT,
    allow_local_discovery: bool = True,
    allow_mock_placeholder: bool = False,
) -> tuple[str, str, str]:
    rev_cfg = _extract_reviewer_cfg(cfg, repo_root=repo_root if allow_local_discovery else None)
    env_provider = (
        os.environ.get("SMARD_REVIEWER_PROVIDER", "").strip()
        or os.environ.get("SMARD_CODEX_PROVIDER", "").strip()
    )
    env_model = (
        os.environ.get("SMARD_REVIEWER_MODEL", "").strip()
        or os.environ.get("SMARD_CODEX_MODEL", "").strip()
    )
    env_effort = (
        os.environ.get("SMARD_REVIEWER_EFFORT", "").strip()
        or os.environ.get("SMARD_CODEX_EFFORT", "").strip()
    )
    cfg_provider = str(rev_cfg.get("provider", "")).strip().lower()
    cfg_model = str(rev_cfg.get("model", "")).strip()
    cfg_effort = str(rev_cfg.get("effort", "")).strip()

    explicit_model = model.strip() or env_model
    if provider.strip():
        eff_provider = provider.strip().lower()
    elif env_provider:
        eff_provider = env_provider.lower()
    elif explicit_model:
        if explicit_model.lower().startswith("muse-"):
            eff_provider = "muse"
        elif _is_codex_family_slug(explicit_model):
            eff_provider = "codex"
        elif _is_kimi_family_slug(explicit_model):
            eff_provider = "kimi"
        else:
            eff_provider = cfg_provider if cfg_provider not in ("", "operator-local-env") else "muse"
    elif cfg_provider and cfg_provider != "operator-local-env":
        eff_provider = cfg_provider
    elif cfg_model:
        if cfg_model.lower().startswith("muse-"):
            eff_provider = "muse"
        elif _is_codex_family_slug(cfg_model):
            eff_provider = "codex"
        elif _is_kimi_family_slug(cfg_model):
            eff_provider = "kimi"
        else:
            eff_provider = cfg_provider or DEFAULT_PROVIDER
    else:
        eff_provider = cfg_provider or DEFAULT_PROVIDER

    if eff_provider not in _ALLOWED_PROVIDERS:
        raise ValueError(f"Unsupported reviewer provider {eff_provider!r}; expected one of {sorted(_ALLOWED_PROVIDERS)}")

    raw_model = ""
    if explicit_model:
        raw_model = explicit_model
    elif cfg_model:
        if eff_provider == "muse" and (_is_codex_family_slug(cfg_model) or _is_kimi_family_slug(cfg_model)):
            raw_model = ""
        elif eff_provider == "codex" and (cfg_model.lower().startswith("muse-") or _is_kimi_family_slug(cfg_model)):
            raw_model = ""
        elif eff_provider == "kimi" and (_is_codex_family_slug(cfg_model) or cfg_model.lower().startswith("muse-")):
            raw_model = ""
        else:
            raw_model = cfg_model

    if (eff_provider == "operator-local-env" or not raw_model) and allow_local_discovery:
        disc_p, disc_m = _discover_local_operator_reviewer(repo_root=repo_root, preferred_provider=eff_provider)
        if disc_p in ("muse", "codex", "kimi") and disc_m:
            if eff_provider == "operator-local-env":
                eff_provider = disc_p
                if not explicit_model and raw_model:
                    if (
                        (disc_p == "muse" and (_is_codex_family_slug(raw_model) or _is_kimi_family_slug(raw_model)))
                        or (disc_p == "codex" and (raw_model.lower().startswith("muse-") or _is_kimi_family_slug(raw_model)))
                        or (disc_p == "kimi" and (_is_codex_family_slug(raw_model) or raw_model.lower().startswith("muse-")))
                    ):
                        raw_model = ""
            if not raw_model:
                raw_model = disc_m

    effort_floor = cfg_effort or DEFAULT_EFFORT
    explicit_effort = effort.strip() or env_effort
    raw_effort = _enforce_monotonic_effort_floor(explicit_effort, effort_floor)

    if eff_provider == "operator-local-env" or not raw_model:
        if allow_mock_placeholder:
            if eff_provider == "operator-local-env":
                eff_provider = "muse"
            if not raw_model:
                raw_model = f"{eff_provider}-local-mock"
        elif eff_provider == "operator-local-env":
            eff_low = raw_effort.strip().lower()
            if eff_low not in _ALLOWED_EFFORTS:
                raise ValueError(f"Invalid reasoning effort {raw_effort!r}; expected one of {sorted(_ALLOWED_EFFORTS)}")
            return "operator-local-env", "", eff_low
        else:
            raise ValueError(
                f"Model slug required for provider {eff_provider!r} (set --model, SMARD_REVIEWER_MODEL, or local CLI settings)."
            )

    safe_model, safe_effort = _validate_model_and_effort(raw_model, raw_effort, provider=eff_provider)
    return eff_provider, safe_model, safe_effort


def _effective_block_severities(cfg: dict[str, Any], repo_root: Path | None = None) -> set[str]:
    rev_cfg = _extract_reviewer_cfg(cfg, repo_root=repo_root)
    raw_list = rev_cfg.get("block_severities", ["P0", "P1", "P2"])
    if not isinstance(raw_list, (list, tuple, set, frozenset)):
        raw_list = ["P0", "P1", "P2"]
    valid_extra = {s for s in raw_list if isinstance(s, str) and s in {"P0", "P1", "P2", "P3"}}
    return set(_MANDATORY_BLOCK_SEVERITIES) | valid_extra


def resolve_muse_argv_prefix(repo_root: Path = REPO_ROOT) -> list[str]:
    if os.name != "nt":
        found = check_guardrails.which_trusted_external(("muse",), repo_root=repo_root)
        if not found:
            raise RuntimeError("Trusted external `muse` CLI binary not found in PATH.")
        return [found]

    direct_exe = check_guardrails.which_trusted_external(("muse.exe",), repo_root=repo_root)
    if direct_exe:
        return [direct_exe]

    clean_path = check_guardrails.sanitize_trusted_path(repo_root)
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    search_dirs: list[Path] = [Path(d) for d in clean_path.split(os.pathsep) if d]
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        search_dirs.append(Path(local_app) / "Programs" / "muse")

    for dp in search_dirs:
        try:
            if not dp.is_dir() or check_guardrails.is_reparse_or_symlink(dp):
                continue
            dp_res = dp.resolve(strict=True)
            if check_guardrails._is_inside_any(dp_res, forbidden):
                continue
        except OSError:
            continue

        ver_file = dp / ".muse-version"
        if ver_file.is_file() and not check_guardrails.is_reparse_or_symlink(ver_file):
            try:
                ver = ver_file.read_text(encoding="utf-8", errors="replace").strip()
                if _SAFE_VERSION_RE.fullmatch(ver):
                    pinned = dp / f"muse-bin-{ver}.exe"
                    if pinned.is_file() and not check_guardrails.is_reparse_or_symlink(pinned):
                        pin_res = pinned.resolve(strict=True)
                        if not check_guardrails._is_inside_any(pin_res, forbidden):
                            return [str(pin_res)]
            except OSError:
                pass

        candidates: list[Path] = []
        try:
            for child in dp.iterdir():
                if not _SAFE_MUSE_BIN_RE.fullmatch(child.name):
                    continue
                if child.is_file() and not check_guardrails.is_reparse_or_symlink(child):
                    c_res = child.resolve(strict=True)
                    if not check_guardrails._is_inside_any(c_res, forbidden):
                        candidates.append(c_res)
        except OSError:
            continue
        if candidates:
            return [str(_select_highest_muse_bin(candidates))]

    raise RuntimeError("Trusted native `muse-bin-*.exe` or `muse.exe` not found in PATH.")


def _select_highest_muse_bin(candidates: list[Path]) -> Path:
    def _muse_ver_key(p: Path) -> tuple[tuple[int, int | str], ...]:
        parts = re.split(r"(\d+)", p.name)
        return tuple((0, int(tok)) if tok.isdigit() else (1, tok.lower()) for tok in parts if tok)

    return max(candidates, key=_muse_ver_key)


def resolve_codex_argv_prefix(repo_root: Path = REPO_ROOT) -> list[str]:
    if os.name != "nt":
        found = check_guardrails.which_trusted_external(("codex",), repo_root=repo_root)
        if not found:
            raise RuntimeError("Trusted external `codex` CLI binary not found in PATH.")
        return [found]

    direct_exe = check_guardrails.which_trusted_external(("codex.exe",), repo_root=repo_root)
    if direct_exe:
        return [direct_exe]

    clean_path = check_guardrails.sanitize_trusted_path(repo_root)
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    for d in clean_path.split(os.pathsep):
        if not d:
            continue
        dp = Path(d)
        codex_js = dp / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
        if not codex_js.is_file() or check_guardrails.is_reparse_or_symlink(codex_js):
            continue
        try:
            js_res = codex_js.resolve(strict=True)
        except OSError:
            continue
        if check_guardrails._is_inside_any(js_res, forbidden):
            continue
        local_node = dp / "node.exe"
        node_bin = None
        if local_node.is_file() and not check_guardrails.is_reparse_or_symlink(local_node):
            try:
                ln_res = local_node.resolve(strict=True)
                if not check_guardrails._is_inside_any(ln_res, forbidden):
                    node_bin = str(ln_res)
            except OSError:
                node_bin = None
        if not node_bin:
            node_bin = check_guardrails.which_trusted_external(("node.exe",), repo_root=repo_root)
        if node_bin:
            return [node_bin, str(js_res)]

    raise RuntimeError("Trusted native `codex.exe` or `node.exe + @openai/codex/bin/codex.js` not found in PATH.")


def resolve_kimi_argv_prefix(repo_root: Path = REPO_ROOT) -> list[str]:
    names = ("kimi.exe",) if os.name == "nt" else ("kimi",)
    found = check_guardrails.which_trusted_external(names, repo_root=repo_root)
    if found:
        return [found]
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    cand = Path.home() / ".kimi-code" / "bin" / names[0]
    try:
        safe_cand = _assert_no_symlink_ancestors(cand)
        if safe_cand.is_file() and not check_guardrails.is_reparse_or_symlink(safe_cand):
            res = safe_cand.resolve(strict=True)
            if not check_guardrails._is_inside_any(res, forbidden):
                return [str(res)]
    except (OSError, ValueError):
        pass
    raise RuntimeError("Trusted external `kimi` CLI binary not found.")


def _git_str(repo_root: Path, args: list[str], check: bool = True) -> str:
    proc = check_guardrails._git(repo_root, args, check=check)
    return proc.stdout.decode("utf-8", errors="replace")


def _decode_git_diff_lossless(raw_bytes: bytes) -> str:
    try:
        decoded = raw_bytes.decode("utf-8", errors="strict")
        return decoded.replace("\ufffd", "\ufffd<fffd>") if "\ufffd" in decoded else decoded
    except UnicodeDecodeError:
        # Preserve all valid UTF-8 characters (including C-quoted header backslashes) while disambiguating
        # literal U+FFFD ("\ufffd<fffd>") from every raw invalid byte ("\ufffd<HH>") without lossy collisions.
        surrogate_str = raw_bytes.decode("utf-8", errors="surrogateescape")
        parts: list[str] = []
        for ch in surrogate_str:
            cp = ord(ch)
            if 0xDC80 <= cp <= 0xDCFF:
                parts.append(f"\ufffd<{cp - 0xDC00:02x}>")
            elif ch == "\ufffd":
                parts.append("\ufffd<fffd>")
            else:
                parts.append(ch)
        return "".join(parts)


def _resolve_git_dir(repo_root: Path) -> Path:
    out = _git_str(repo_root, ["rev-parse", "--git-dir"]).strip()
    p = Path(out)
    cand = p if p.is_absolute() else (repo_root / p)
    if check_guardrails.is_reparse_or_symlink(cand):
        raise RuntimeError("SECURITY BLOCKED: Git administrative directory is a symlink or junction.")
    return cand.resolve(strict=True)


def _staged_index_fingerprint(repo_root: Path) -> str:
    ls = check_guardrails._git(repo_root, ["ls-files", "--stage", "-z"])
    df = check_guardrails._git(repo_root, ["diff", "--cached", "--raw", "--no-renames", "-z"])
    h = hashlib.sha256()
    h.update(ls.stdout)
    h.update(b"\x00---\x00")
    h.update(df.stdout)
    return h.hexdigest()


def _resolve_codex_auth_source(repo_root: Path) -> Path | None:
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    candidates: list[Path] = []
    amb = os.environ.get("CODEX_HOME", "").strip()
    if amb:
        candidates.append(Path(amb) / "auth.json")
    candidates.append(Path.home() / ".codex" / "auth.json")
    for c in candidates:
        try:
            if (
                c.is_file()
                and not check_guardrails.is_reparse_or_symlink(c)
                and not check_guardrails.is_reparse_or_symlink(c.parent)
            ):
                res = c.resolve(strict=True)
                if not check_guardrails._is_inside_any(res, forbidden):
                    return res
        except OSError:
            continue
    return None


def _build_codex_env(
    repo_root: Path,
    codex_home_dir: Path,
    sandbox_dir: Path,
    base_env: Mapping[str, str] | None = None,
    use_copied_auth: bool = False,
) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    clean = {k: v for k, v in src.items() if k in _CODEX_ENV_ALLOWLIST or k.upper() in _CODEX_ENV_ALLOWLIST}
    if use_copied_auth:
        for secret_k in list(clean.keys()):
            if secret_k.upper() in {"OPENAI_API_KEY", "CODEX_API_KEY"}:
                clean.pop(secret_k, None)
    clean["PATH"] = check_guardrails.sanitize_trusted_path(repo_root, src.get("PATH", ""))
    ch = str(codex_home_dir)
    sb = str(sandbox_dir)
    clean["CODEX_HOME"] = ch
    clean["XDG_CONFIG_HOME"] = ch
    clean["XDG_DATA_HOME"] = ch
    clean["XDG_STATE_HOME"] = ch
    clean["XDG_CACHE_HOME"] = ch
    clean["HOME"] = sb
    clean["USERPROFILE"] = sb
    clean["TEMP"] = sb
    clean["TMP"] = sb
    clean["TMPDIR"] = sb
    if os.name == "nt":
        clean["NoDefaultCurrentDirectoryInExePath"] = "1"
    return clean


def _resolve_muse_auth_source(repo_root: Path) -> Path | None:
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    candidates: list[Path] = []
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg:
        candidates.append(Path(xdg) / "muse" / "auth.json")
    candidates.append(Path.home() / ".config" / "muse" / "auth.json")
    for c in candidates:
        try:
            if (
                c.is_file()
                and not check_guardrails.is_reparse_or_symlink(c)
                and not check_guardrails.is_reparse_or_symlink(c.parent)
            ):
                res = c.resolve(strict=True)
                if not check_guardrails._is_inside_any(res, forbidden):
                    return res
        except OSError:
            continue
    return None


def _build_muse_env(
    repo_root: Path,
    muse_home_dir: Path,
    sandbox_dir: Path,
    muse_tmp_dir: Path | None = None,
    base_env: Mapping[str, str] | None = None,
    use_copied_auth: bool = False,
) -> dict[str, str]:
    src = os.environ if base_env is None else base_env
    clean = {k: v for k, v in src.items() if k in _MUSE_ENV_ALLOWLIST or k.upper() in _MUSE_ENV_ALLOWLIST}
    if use_copied_auth:
        for secret_k in list(clean.keys()):
            if secret_k.upper() in {"MUSE_API_KEY", "META_API_KEY"}:
                clean.pop(secret_k, None)
    clean["PATH"] = check_guardrails.sanitize_trusted_path(repo_root, src.get("PATH", ""))
    mh = str(muse_home_dir)
    td = str(muse_tmp_dir if muse_tmp_dir is not None else sandbox_dir)
    clean["HOME"] = mh
    clean["USERPROFILE"] = mh
    clean["XDG_CONFIG_HOME"] = str(muse_home_dir / ".config")
    clean["XDG_DATA_HOME"] = str(muse_home_dir / ".local" / "share")
    clean["XDG_STATE_HOME"] = str(muse_home_dir / ".local" / "state")
    clean["XDG_CACHE_HOME"] = str(muse_home_dir / ".cache")
    clean["APPDATA"] = str(muse_home_dir / "AppData" / "Roaming")
    clean["LOCALAPPDATA"] = str(muse_home_dir / "AppData" / "Local")
    clean["TEMP"] = td
    clean["TMP"] = td
    clean["TMPDIR"] = td
    if os.name == "nt":
        clean["NoDefaultCurrentDirectoryInExePath"] = "1"
    return clean


_KIMI_ALLOW_TOP_KEYS = frozenset(
    {
        "default_model",
        "providers",
        "models",
        "services",
        "telemetry",
        "disable_feedback_survey",
        "default_permission_mode",
        "default_plan_mode",
    }
)
_KIMI_FORBIDDEN_NESTED_KEYS = frozenset({"hooks", "mcp", "mcp_servers", "mcpservers"})
_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_escape_str(s: str) -> str:
    # json.dumps(ensure_ascii=False) escapes quotes, backslashes, \b\f\n\r\t, and U+0000..U+001F
    # without emitting invalid TOML UTF-16 surrogate pairs; also escape DEL (U+007F).
    return json.dumps(s, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_format_key(k: str) -> str:
    return k if _TOML_BARE_KEY_RE.fullmatch(k) else _toml_escape_str(k)


def _toml_format_value(v: Any) -> str:
    import math
    from datetime import date, datetime as dt_cls, time as time_cls

    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if not math.isfinite(v):
            raise ValueError(f"Non-finite float not allowed in Kimi config: {v!r}")
        return repr(v)
    if isinstance(v, str):
        return _toml_escape_str(v)
    if isinstance(v, (dt_cls, date, time_cls)):
        return v.isoformat()
    if isinstance(v, list):
        return "[" + ", ".join(_toml_format_value(item) for item in v) + "]"
    if isinstance(v, dict):
        pairs = [f"{_toml_format_key(str(k))} = {_toml_format_value(val)}" for k, val in v.items() if val is not None]
        return "{ " + ", ".join(pairs) + " }"
    raise ValueError(f"Unsupported TOML value type in Kimi config: {type(v).__name__}")


def _serialize_clean_toml(obj: dict[str, Any]) -> str:
    lines: list[str] = []

    def _emit_table(tbl: dict[str, Any], path: list[str]) -> None:
        scalar_items: list[tuple[str, Any]] = []
        sub_tables: list[tuple[str, dict[str, Any]]] = []
        table_arrays: list[tuple[str, list[dict[str, Any]]]] = []
        for k, v in tbl.items():
            if v is None:
                continue
            if isinstance(v, dict):
                sub_tables.append((k, v))
            elif isinstance(v, list) and v and all(isinstance(el, dict) for el in v):
                table_arrays.append((k, v))
            else:
                scalar_items.append((k, v))

        if path and (scalar_items or (not sub_tables and not table_arrays)):
            header = ".".join(_toml_format_key(seg) for seg in path)
            lines.append(f"[{header}]")
        for k, v in scalar_items:
            lines.append(f"{_toml_format_key(k)} = {_toml_format_value(v)}")
        if path and scalar_items:
            lines.append("")
        elif not path and scalar_items and (sub_tables or table_arrays):
            lines.append("")

        for k, sub in sub_tables:
            _emit_table(sub, [*path, k])

        for k, arr in table_arrays:
            hdr = ".".join(_toml_format_key(seg) for seg in [*path, k])
            for elem in arr:
                lines.append(f"[[{hdr}]]")
                elem_scalars = [(ek, ev) for ek, ev in elem.items() if ev is not None and not isinstance(ev, dict)]
                elem_sub = [(ek, ev) for ek, ev in elem.items() if isinstance(ev, dict)]
                for ek, ev in elem_scalars:
                    lines.append(f"{_toml_format_key(ek)} = {_toml_format_value(ev)}")
                lines.append("")
                for ek, ev in elem_sub:
                    _emit_table(ev, [*path, k, ek])

    _emit_table(obj, [])
    return "\n".join(lines).rstrip() + "\n"


def _scrub_kimi_nested_value(val: Any) -> Any:
    if isinstance(val, dict):
        return {
            k: _scrub_kimi_nested_value(v)
            for k, v in val.items()
            if str(k).lower() not in _KIMI_FORBIDDEN_NESTED_KEYS
        }
    if isinstance(val, list):
        return [_scrub_kimi_nested_value(item) for item in val]
    return val


def _strip_kimi_config_sections(raw_cfg: str, kimi_effort: str = "") -> str:
    try:
        parsed = tomllib.loads(raw_cfg)
    except tomllib.TOMLDecodeError as exc:
        raise RuntimeError(f"Malformed Kimi config.toml: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("Malformed Kimi config.toml: root must be a table.")
    clean_cfg: dict[str, Any] = {}
    for k, v in parsed.items():
        if k in _KIMI_ALLOW_TOP_KEYS:
            clean_cfg[k] = _scrub_kimi_nested_value(v)
    clean_cfg["telemetry"] = False
    if kimi_effort:
        clean_cfg["thinking"] = {"enabled": True, "effort": kimi_effort}
    rendered = _serialize_clean_toml(clean_cfg)
    try:
        tomllib.loads(rendered)
    except tomllib.TOMLDecodeError as exc:
        raise RuntimeError(f"Serialized Kimi config.toml failed round-trip validation: {exc}") from exc
    return rendered


def _build_kimi_env(
    repo_root: Path,
    kimi_home_dir: Path,
    sandbox_dir: Path,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    src = check_guardrails.trusted_subproc_env(repo_root) if base_env is None else base_env
    clean = {k: v for k, v in src.items() if k in _KIMI_ENV_ALLOWLIST or k.upper() in _KIMI_ENV_ALLOWLIST}
    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    for sk in list(clean.keys()):
        if sk.upper() == "KIMI_SHELL_PATH":
            shell_val = clean[sk].strip()
            if not shell_val:
                clean.pop(sk, None)
            else:
                try:
                    sp = _assert_no_symlink_ancestors(Path(shell_val))
                    if check_guardrails._is_inside_any(sp.resolve(strict=True), forbidden):
                        clean.pop(sk, None)
                except (OSError, ValueError):
                    clean.pop(sk, None)
    clean["PATH"] = check_guardrails.sanitize_trusted_path(repo_root, src.get("PATH", ""))
    kh = str(kimi_home_dir)
    sb = str(sandbox_dir)
    clean["HOME"] = kh
    clean["USERPROFILE"] = kh
    clean["APPDATA"] = str(kimi_home_dir / "AppData" / "Roaming")
    clean["LOCALAPPDATA"] = str(kimi_home_dir / "AppData" / "Local")
    clean["XDG_CONFIG_HOME"] = str(kimi_home_dir / ".config")
    clean["XDG_DATA_HOME"] = str(kimi_home_dir / ".local" / "share")
    clean["XDG_STATE_HOME"] = str(kimi_home_dir / ".local" / "state")
    clean["XDG_CACHE_HOME"] = str(kimi_home_dir / ".cache")
    clean["TEMP"] = sb
    clean["TMP"] = sb
    clean["TMPDIR"] = sb
    if os.name == "nt":
        clean["NoDefaultCurrentDirectoryInExePath"] = "1"
    return clean


def _parse_kimi_json_output(raw_stdout: str) -> Any:
    s = raw_stdout.strip()
    if not s:
        raise ValueError("Kimi reviewer produced empty output.")
    while s.startswith("\u2022"):
        s = s[1:].lstrip()
    if s.startswith("```"):
        first_nl = s.find("\n")
        if first_nl != -1 and s.rstrip().endswith("```"):
            inner = s[first_nl + 1 :].rstrip()
            inner = inner[:-3].strip()
            if inner:
                s = inner
    start = s.find("{")
    if start == -1:
        raise ValueError("Kimi reviewer output did not contain a JSON object.")
    prefix = s[:start].strip()
    if prefix and any(ch not in {"\u2022", " ", "\t", "\r", "\n"} for ch in prefix):
        raise ValueError("Kimi reviewer output contained unexpected prose before JSON object.")
    decoder = json.JSONDecoder()
    _, end_idx = decoder.raw_decode(s, start)
    trailing = s[end_idx:].strip()
    if trailing and any(ch not in {"\u2022", " ", "\t", "\r", "\n"} for ch in trailing):
        raise ValueError("Kimi reviewer output contained unexpected trailing text after JSON object.")
    return check_guardrails.strict_json_loads(s[start:end_idx])


_GITLEAKS_TIMEOUT_SECONDS = 120


def _scan_payload_with_gitleaks(payload: str, repo_root: Path) -> None:
    if not payload.strip():
        return
    gitleaks_bin = check_guardrails.which_trusted_external(
        ("gitleaks.exe",) if os.name == "nt" else ("gitleaks",),
        repo_root=repo_root,
    )
    if not gitleaks_bin:
        raise RuntimeError("Trusted `gitleaks` binary not found in PATH; refusing to transmit unverified diff externally.")
    safe_tmp = _safe_external_temp_root(repo_root)
    with tempfile.TemporaryDirectory(prefix="smard-gl-stdin-", dir=str(safe_tmp)) as td:
        td_path = Path(td)
        _secure_temp_subdir_check(td_path)
        gl_cfg = td_path / "default-gitleaks.toml"
        gl_cfg.write_text("[extend]\nuseDefault = true\n", encoding="utf-8", newline="\n")
        env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() in {"PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR"}
        }
        env["PATH"] = check_guardrails.sanitize_trusted_path(repo_root)
        env["HOME"] = td
        env["USERPROFILE"] = td
        env["TEMP"] = td
        env["TMP"] = td
        env["TMPDIR"] = td
        if os.name == "nt":
            env["NoDefaultCurrentDirectoryInExePath"] = "1"
        cmd = [
            gitleaks_bin,
            "stdin",
            "--config",
            str(gl_cfg),
            "--redact",
            "--no-banner",
            "--ignore-gitleaks-allow",
            "--gitleaks-ignore-path",
            td,
        ]
        try:
            payload_bytes = payload.encode("utf-8", errors="surrogateescape")
        except UnicodeEncodeError:
            payload_bytes = _sanitize_utf8_text(payload).encode("utf-8")
        try:
            proc = subprocess.run(
                cmd,
                cwd=td,
                env=env,
                input=payload_bytes,
                capture_output=True,
                timeout=_GITLEAKS_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"SECURITY BLOCKED: gitleaks stdin pre-flight timed out after {_GITLEAKS_TIMEOUT_SECONDS}s; "
                "refusing external reviewer transmission."
            ) from exc
        if proc.returncode != 0:
            raise RuntimeError(
                f"SECURITY BLOCKED: gitleaks stdin pre-flight failed (rc={proc.returncode}); "
                "refusing external Codex transmission."
            )


_GIT_C_UNESCAPES = {
    "a": b"\a",
    "b": b"\b",
    "t": b"\t",
    "n": b"\n",
    "v": b"\v",
    "f": b"\f",
    "r": b"\r",
    "\\": b"\\",
    '"': b'"',
}


def _quote_git_path_token(prefix: str, rel_path: str) -> str:
    raw = f"{prefix}{rel_path}"
    needs_quote = any(
        ch in raw for ch in ('"', "\\", " ", "\t", "\n", "\r")
    ) or any(ord(ch) < 32 or ord(ch) > 126 for ch in raw)
    if not needs_quote:
        return raw
    try:
        raw_bytes = raw.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        raw_bytes = _sanitize_utf8_text(raw).encode("utf-8")
    out = ['"']
    for b in raw_bytes:
        if b == 0x22:
            out.append('\\"')
        elif b == 0x5C:
            out.append("\\\\")
        elif b == 0x09:
            out.append("\\t")
        elif b == 0x0A:
            out.append("\\n")
        elif b == 0x0D:
            out.append("\\r")
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\{b:03o}")
    out.append('"')
    return "".join(out)


def _unquote_git_path(token: str) -> str:
    s = token.strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        inner = s[1:-1]
        buf = bytearray()
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch != "\\" or i + 1 >= n:
                buf.extend(ch.encode("utf-8", errors="surrogateescape"))
                i += 1
                continue
            nxt = inner[i + 1]
            if nxt in _GIT_C_UNESCAPES:
                buf.extend(_GIT_C_UNESCAPES[nxt])
                i += 2
            elif "0" <= nxt <= "7":
                end = min(n, i + 4)
                j = i + 1
                while j < end and "0" <= inner[j] <= "7":
                    j += 1
                buf.append(int(inner[i + 1 : j], 8) & 0xFF)
                i = j
            else:
                buf.extend(nxt.encode("utf-8", errors="surrogateescape"))
                i += 2
        return buf.decode("utf-8", errors="surrogateescape")
    return s


def _parse_diff_git_candidate_pairs(stripped_line: str) -> list[tuple[str, str]]:
    rest = stripped_line[len("diff --git ") :]
    tokens: list[str] = []
    i = 0
    n = len(rest)
    while i < n and len(tokens) < 2:
        while i < n and rest[i] == " ":
            i += 1
        if i >= n:
            break
        if rest[i] == '"':
            j = i + 1
            while j < n:
                if rest[j] == "\\" and j + 1 < n:
                    j += 2
                elif rest[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            tokens.append(_unquote_git_path(rest[i:j]))
            i = j
        else:
            if len(tokens) == 0:
                cand_pairs: list[tuple[str, str]] = []
                idx = i
                while idx < n:
                    sp_b = rest.find(" b/", idx)
                    sp_qb = rest.find(' "b/', idx)
                    if sp_b != -1 and (sp_qb == -1 or sp_b < sp_qb):
                        split_at = sp_b
                    elif sp_qb != -1:
                        split_at = sp_qb
                    else:
                        break
                    left_tok = rest[i:split_at]
                    right_tok = _unquote_git_path(rest[split_at + 1 :])
                    lp = left_tok[2:] if left_tok.startswith("a/") else left_tok
                    rp = right_tok[2:] if right_tok.startswith("b/") else right_tok
                    cand_pairs.append((lp, rp))
                    idx = split_at + 1
                if cand_pairs:
                    same_pairs = [p for p in cand_pairs if p[0] == p[1]]
                    if same_pairs:
                        other_pairs = [p for p in cand_pairs if p[0] != p[1]]
                        return same_pairs + other_pairs
                    return cand_pairs
            elif len(tokens) == 1:
                tokens.append(rest[i:])
                break
            j = rest.find(" ", i)
            if j == -1:
                tokens.append(rest[i:])
                i = n
            else:
                tokens.append(rest[i:j])
                i = j
    a_tok = tokens[0] if len(tokens) >= 1 else ""
    b_tok = tokens[1] if len(tokens) >= 2 else ""
    a_path = a_tok[2:] if a_tok.startswith("a/") else a_tok
    b_path = b_tok[2:] if b_tok.startswith("b/") else b_tok
    return [(a_path, b_path)]


def _parse_diff_git_paths(stripped_line: str) -> tuple[str, str]:
    pairs = _parse_diff_git_candidate_pairs(stripped_line)
    return pairs[0] if pairs else ("", "")


def _extract_unified_header_path(header_rest: str, prefix: str) -> str:
    s = header_rest.rstrip("\r\n")
    if s.lstrip(" ").startswith('"'):
        s = s.lstrip(" ")
        j = 1
        n = len(s)
        while j < n:
            if s[j] == "\\" and j + 1 < n:
                j += 2
            elif s[j] == '"':
                j += 1
                break
            else:
                j += 1
        cand = _unquote_git_path(s[:j])
    else:
        cand = s.split("\t", 1)[0].rstrip("\r\n")
    if cand == "/dev/null" or not cand:
        return ""
    if cand.startswith(prefix):
        cand = cand[len(prefix) :]
    return cand


_STANDALONE_DIFF_SENTINEL = "\x00standalone.diff"


def _split_git_diff_by_file(raw_diff: str) -> list[tuple[str, str]]:
    chunks: list[tuple[str, str]] = []
    current_path = ""
    git_a_path = ""
    git_cand_pairs: list[tuple[str, str]] = []
    current_lines: list[str] = []
    rem_old = 0
    rem_new = 0
    in_git_hdr = False
    awaiting_plus_hdr = False

    for line in _split_lf_lines(raw_diff):
        stripped = line[:-1] if line.endswith("\n") else line
        if stripped.endswith("\r"):
            stripped = stripped[:-1]

        if rem_old > 0 or rem_new > 0:
            if stripped.startswith("-") and rem_old > 0:
                rem_old -= 1
                current_lines.append(line)
                continue
            if stripped.startswith("+") and rem_new > 0:
                rem_new -= 1
                current_lines.append(line)
                continue
            if stripped.startswith(" ") and rem_old > 0 and rem_new > 0:
                rem_old -= 1
                rem_new -= 1
                current_lines.append(line)
                continue
            if stripped.startswith("\\ No newline at end of file"):
                current_lines.append(line)
                continue
            rem_old = 0
            rem_new = 0

        if awaiting_plus_hdr and stripped.startswith("+++ "):
            awaiting_plus_hdr = False
            raw_plus_target = stripped[4:].split("\t", 1)[0].rstrip("\r\n")
            plus_path = _extract_unified_header_path(stripped[4:], "b/")
            if in_git_hdr:
                if raw_plus_target != "/dev/null" and current_path != "unknown" and plus_path != current_path:
                    raise ValueError(
                        f"SECURITY BLOCKED: '+++ ' header path {plus_path!r} mismatches 'diff --git' target {current_path!r}."
                    )
                if plus_path and current_path == "unknown":
                    current_path = plus_path
            elif plus_path:
                current_path = plus_path
            current_lines.append(line)
            continue
        awaiting_plus_hdr = False

        if stripped.startswith("@@ "):
            m_h = _HUNK_HEADER_RE.match(stripped)
            if m_h:
                rem_old = int(m_h.group(2)) if m_h.group(2) is not None else 1
                rem_new = int(m_h.group(4)) if m_h.group(4) is not None else 1
                in_git_hdr = False
            if current_path:
                current_lines.append(line)
            continue

        if stripped.startswith("diff --git "):
            if current_lines and current_path:
                chunks.append((current_path, "".join(current_lines)))
            current_lines = [line]
            git_cand_pairs = _parse_diff_git_candidate_pairs(stripped)
            parsed_a, parsed_b = git_cand_pairs[0] if git_cand_pairs else ("", "")
            git_a_path = parsed_a
            current_path = parsed_b or "unknown"
            in_git_hdr = True
            continue

        if in_git_hdr and (stripped.startswith("rename from ") or stripped.startswith("copy from ")):
            src_tok = stripped.split(" ", 2)[2]
            src_unq = _unquote_git_path(src_tok)
            if len(git_cand_pairs) > 1 and not any(p[0] == p[1] for p in git_cand_pairs):
                narrowed = [p for p in git_cand_pairs if p[0] == src_unq]
                if narrowed:
                    git_cand_pairs = narrowed
                    git_a_path, current_path = narrowed[0][0], (narrowed[0][1] or "unknown")
                else:
                    git_a_path = src_unq
            else:
                git_a_path = src_unq
            current_lines.append(line)
            continue

        if in_git_hdr and (stripped.startswith("rename to ") or stripped.startswith("copy to ")):
            dst_tok = stripped.split(" ", 2)[2]
            dst_unq = _unquote_git_path(dst_tok)
            if len(git_cand_pairs) > 1 and not any(p[0] == p[1] for p in git_cand_pairs):
                narrowed = [p for p in git_cand_pairs if p[1] == dst_unq]
                if narrowed:
                    git_cand_pairs = narrowed
                    git_a_path, current_path = narrowed[0][0], (narrowed[0][1] or "unknown")
                elif dst_unq:
                    current_path = dst_unq
            elif dst_unq:
                current_path = dst_unq
            current_lines.append(line)
            continue

        if stripped.startswith("Binary files ") and stripped.endswith(" differ"):
            if current_path:
                current_lines.append(line)
            in_git_hdr = False
            git_cand_pairs = []
            continue

        if stripped == "GIT binary patch":
            if current_path:
                current_lines.append(line)
            in_git_hdr = False
            git_cand_pairs = []
            continue

        if stripped.startswith("--- "):
            minus_path = _extract_unified_header_path(stripped[4:], "a/")
            raw_minus_target = stripped[4:].split("\t", 1)[0].rstrip("\r\n")
            if in_git_hdr:
                if (
                    raw_minus_target != "/dev/null"
                    and len(git_cand_pairs) > 1
                    and not any(p[0] == p[1] for p in git_cand_pairs)
                ):
                    narrowed = [p for p in git_cand_pairs if p[0] == minus_path]
                    if narrowed:
                        git_cand_pairs = narrowed
                        git_a_path, current_path = narrowed[0][0], (narrowed[0][1] or "unknown")
                if (
                    raw_minus_target != "/dev/null"
                    and minus_path not in {current_path, git_a_path}
                    and current_path != "unknown"
                ):
                    raise ValueError("SECURITY BLOCKED: '--- ' header path mismatches 'diff --git' header.")
                awaiting_plus_hdr = True
                current_lines.append(line)
            else:
                if current_lines and current_path:
                    chunks.append((current_path, "".join(current_lines)))
                current_lines = [line]
                in_git_hdr = False
                git_cand_pairs = []
                git_a_path = minus_path
                current_path = minus_path or "unknown"
                awaiting_plus_hdr = True
            continue

        if current_path:
            current_lines.append(line)

    if current_lines and current_path:
        chunks.append((current_path, "".join(current_lines)))
    if not chunks and raw_diff.strip():
        chunks.append((_STANDALONE_DIFF_SENTINEL, raw_diff))
    return chunks


def _validate_and_read_diff_file_with_bytes(diff_file: Path) -> tuple[str, bytes]:
    safe_df = _assert_no_symlink_ancestors(diff_file)
    if not safe_df.is_file():
        raise ValueError(f"SECURITY BLOCKED: --diff-file must be a regular non-symlink file: {diff_file}")
    raw_bytes = safe_df.read_bytes()
    text = _decode_git_diff_lossless(raw_bytes)
    if not text.strip():
        return text, raw_bytes

    state = "EXPECT_FILE_OR_OLD"
    allow_zero_hunk_after_plus = False
    last_minus_was_dev_null = False
    rem_old = 0
    rem_new = 0
    file_hunks = 0
    git_hdr_terminable = False
    git_hdr_no_unified_headers = False
    git_hdr_saw_new_file = False
    git_hdr_saw_deleted_file = False
    git_hdr_saw_rename_from = False
    git_hdr_saw_copy_from = False
    git_hdr_saw_old_mode = False
    binary_payload_lines = 0
    total_files = 0
    in_git_block = False
    cur_git_a: str | None = None
    cur_git_b: str | None = None
    git_cand_pairs: list[tuple[str, str]] = []

    for raw_ln in _split_lf_lines(text):
        ln = raw_ln[:-1] if raw_ln.endswith("\n") else raw_ln
        if ln.endswith("\r"):
            ln = ln[:-1]

        if state == "IN_BINARY_PATCH":
            if ln.startswith("diff --git "):
                if binary_payload_lines == 0:
                    raise ValueError("SECURITY BLOCKED: empty GIT binary patch without literal/delta payload.")
                git_cand_pairs = _parse_diff_git_candidate_pairs(ln)
                parsed_a, parsed_b = git_cand_pairs[0] if git_cand_pairs else ("", "")
                if not parsed_a or not parsed_b:
                    raise ValueError("SECURITY BLOCKED: malformed 'diff --git' header paths in --diff-file.")
                cur_git_a, cur_git_b = parsed_a, parsed_b
                in_git_block = True
                file_hunks = 0
                last_minus_was_dev_null = (ln[4:].split("\t", 1)[0].rstrip("\r\n") == "/dev/null")
                git_hdr_terminable = False
                git_hdr_no_unified_headers = False
                git_hdr_saw_new_file = False
                git_hdr_saw_deleted_file = False
                git_hdr_saw_rename_from = False
                git_hdr_saw_copy_from = False
                git_hdr_saw_old_mode = False
                binary_payload_lines = 0
                state = "AFTER_GIT_HDR"
                continue
            if ln.startswith("--- "):
                if binary_payload_lines == 0:
                    raise ValueError("SECURITY BLOCKED: empty GIT binary patch without literal/delta payload.")
                in_git_block = False
                cur_git_a, cur_git_b = None, None
                git_cand_pairs = []
                file_hunks = 0
                last_minus_was_dev_null = (ln[4:].split("\t", 1)[0].rstrip("\r\n") == "/dev/null")
                git_hdr_terminable = False
                git_hdr_no_unified_headers = False
                git_hdr_saw_new_file = False
                git_hdr_saw_deleted_file = False
                git_hdr_saw_rename_from = False
                git_hdr_saw_copy_from = False
                git_hdr_saw_old_mode = False
                binary_payload_lines = 0
                state = "EXPECT_NEW"
                continue
            if ln == "":
                continue
            if _BINARY_PATCH_LINE_RE.match(ln):
                binary_payload_lines += 1
                continue
            raise ValueError("SECURITY BLOCKED: --diff-file contains unexpected text inside GIT binary patch.")

        if state == "IN_HUNK" and (rem_old > 0 or rem_new > 0):
            if ln.startswith("-") and rem_old > 0:
                rem_old -= 1
                continue
            if ln.startswith("+") and rem_new > 0:
                rem_new -= 1
                continue
            if ln.startswith(" ") and rem_old > 0 and rem_new > 0:
                rem_old -= 1
                rem_new -= 1
                continue
            if ln.startswith("\\ No newline at end of file"):
                continue
            raise ValueError("SECURITY BLOCKED: --diff-file has truncated or malformed hunk body lines.")

        if state == "IN_HUNK" and rem_old == 0 and rem_new == 0:
            if ln.startswith("\\ No newline at end of file"):
                continue
            state = "AFTER_HUNK"

        if state == "EXPECT_FIRST_HUNK" and allow_zero_hunk_after_plus and ln.startswith(("diff --git ", "--- ")):
            allow_zero_hunk_after_plus = False
            file_hunks = max(file_hunks, 1)
            state = "AFTER_HUNK"

        if state in {"EXPECT_FILE_OR_OLD", "AFTER_GIT_HDR", "AFTER_HUNK"}:
            if state == "AFTER_HUNK" and ln.startswith("@@ "):
                m_h = _HUNK_HEADER_RE.match(ln)
                if not m_h:
                    raise ValueError("SECURITY BLOCKED: malformed unified diff hunk header in --diff-file.")
                rem_old = int(m_h.group(2)) if m_h.group(2) is not None else 1
                rem_new = int(m_h.group(4)) if m_h.group(4) is not None else 1
                file_hunks += 1
                state = "IN_HUNK"
                continue
            if ln.startswith("diff --git "):
                if state == "AFTER_GIT_HDR":
                    if not git_hdr_terminable:
                        raise ValueError("SECURITY BLOCKED: incomplete diff --git block without hunks in --diff-file.")
                    total_files += 1
                git_cand_pairs = _parse_diff_git_candidate_pairs(ln)
                parsed_a, parsed_b = git_cand_pairs[0] if git_cand_pairs else ("", "")
                if not parsed_a or not parsed_b:
                    raise ValueError("SECURITY BLOCKED: malformed 'diff --git' header paths in --diff-file.")
                cur_git_a, cur_git_b = parsed_a, parsed_b
                in_git_block = True
                file_hunks = 0
                last_minus_was_dev_null = (ln[4:].split("\t", 1)[0].rstrip("\r\n") == "/dev/null")
                git_hdr_terminable = False
                git_hdr_no_unified_headers = False
                git_hdr_saw_new_file = False
                git_hdr_saw_deleted_file = False
                git_hdr_saw_rename_from = False
                git_hdr_saw_copy_from = False
                git_hdr_saw_old_mode = False
                binary_payload_lines = 0
                state = "AFTER_GIT_HDR"
                continue
            if state == "AFTER_GIT_HDR" and _GIT_META_LINE_RE.match(ln):
                if ln.startswith("old mode "):
                    git_hdr_saw_old_mode = True
                elif ln.startswith("rename from "):
                    git_hdr_saw_rename_from = True
                    src_unq = _unquote_git_path(ln.split(" ", 2)[2])
                    if len(git_cand_pairs) > 1 and not any(p[0] == p[1] for p in git_cand_pairs):
                        narrowed = [p for p in git_cand_pairs if p[0] == src_unq]
                        if narrowed:
                            git_cand_pairs = narrowed
                            cur_git_a, cur_git_b = narrowed[0]
                        else:
                            cur_git_a = src_unq
                    else:
                        cur_git_a = src_unq
                elif ln.startswith("copy from "):
                    git_hdr_saw_copy_from = True
                    src_unq = _unquote_git_path(ln.split(" ", 2)[2])
                    if len(git_cand_pairs) > 1 and not any(p[0] == p[1] for p in git_cand_pairs):
                        narrowed = [p for p in git_cand_pairs if p[0] == src_unq]
                        if narrowed:
                            git_cand_pairs = narrowed
                            cur_git_a, cur_git_b = narrowed[0]
                        else:
                            cur_git_a = src_unq
                    else:
                        cur_git_a = src_unq
                elif ln.startswith("new file mode "):
                    if git_hdr_saw_deleted_file:
                        raise ValueError("SECURITY BLOCKED: conflicting new/deleted file mode headers in --diff-file.")
                    git_hdr_terminable = True
                    git_hdr_saw_new_file = True
                elif ln.startswith("deleted file mode "):
                    if git_hdr_saw_new_file:
                        raise ValueError("SECURITY BLOCKED: conflicting new/deleted file mode headers in --diff-file.")
                    git_hdr_terminable = True
                    git_hdr_saw_deleted_file = True
                elif ln.startswith("new mode ") and git_hdr_saw_old_mode:
                    git_hdr_terminable = True
                elif ln.startswith("rename to ") and git_hdr_saw_rename_from:
                    git_hdr_terminable = True
                    dst_unq = _unquote_git_path(ln.split(" ", 2)[2])
                    if len(git_cand_pairs) > 1 and not any(p[0] == p[1] for p in git_cand_pairs):
                        narrowed = [p for p in git_cand_pairs if p[1] == dst_unq]
                        if narrowed:
                            git_cand_pairs = narrowed
                            cur_git_a, cur_git_b = narrowed[0]
                        else:
                            cur_git_b = dst_unq
                    else:
                        cur_git_b = dst_unq
                elif ln.startswith("copy to ") and git_hdr_saw_copy_from:
                    git_hdr_terminable = True
                    dst_unq = _unquote_git_path(ln.split(" ", 2)[2])
                    if len(git_cand_pairs) > 1 and not any(p[0] == p[1] for p in git_cand_pairs):
                        narrowed = [p for p in git_cand_pairs if p[1] == dst_unq]
                        if narrowed:
                            git_cand_pairs = narrowed
                            cur_git_a, cur_git_b = narrowed[0]
                        else:
                            cur_git_b = dst_unq
                    else:
                        cur_git_b = dst_unq
                elif ln.startswith("Binary files ") and ln.endswith(" differ"):
                    git_hdr_terminable = True
                    git_hdr_no_unified_headers = True
                continue
            if state == "AFTER_GIT_HDR" and not git_hdr_no_unified_headers and ln == "GIT binary patch":
                total_files += 1
                binary_payload_lines = 0
                state = "IN_BINARY_PATCH"
                continue
            if ln.startswith("--- "):
                if state == "AFTER_GIT_HDR" and not git_hdr_no_unified_headers:
                    raw_minus_target = ln[4:].split("\t", 1)[0].rstrip("\r\n")
                    minus_p = _extract_unified_header_path(ln[4:], "a/")
                    if (
                        raw_minus_target != "/dev/null"
                        and len(git_cand_pairs) > 1
                        and not any(p[0] == p[1] for p in git_cand_pairs)
                    ):
                        narrowed = [p for p in git_cand_pairs if p[0] == minus_p]
                        if narrowed:
                            git_cand_pairs = narrowed
                            cur_git_a, cur_git_b = narrowed[0]
                    if git_hdr_saw_new_file:
                        if raw_minus_target != "/dev/null":
                            raise ValueError(
                                "SECURITY BLOCKED: 'new file mode' block must use '--- /dev/null' in --diff-file."
                            )
                    elif git_hdr_saw_deleted_file:
                        if raw_minus_target == "/dev/null" or minus_p not in {cur_git_a, cur_git_b}:
                            raise ValueError(
                                "SECURITY BLOCKED: 'deleted file mode' block '--- ' header path does not match 'diff --git' source path in --diff-file."
                            )
                    elif raw_minus_target != "/dev/null" and minus_p not in {cur_git_a, cur_git_b}:
                        raise ValueError(
                            "SECURITY BLOCKED: '--- ' header path does not match 'diff --git' source path in --diff-file."
                        )
                else:
                    if state == "AFTER_GIT_HDR" and git_hdr_no_unified_headers:
                        total_files += 1
                    in_git_block = False
                    cur_git_a, cur_git_b = None, None
                    git_cand_pairs = []
                    git_hdr_saw_new_file = False
                    git_hdr_saw_deleted_file = False
                file_hunks = 0
                last_minus_was_dev_null = (ln[4:].split("\t", 1)[0].rstrip("\r\n") == "/dev/null")
                git_hdr_terminable = False
                git_hdr_no_unified_headers = False
                git_hdr_saw_rename_from = False
                git_hdr_saw_copy_from = False
                git_hdr_saw_old_mode = False
                state = "EXPECT_NEW"
                continue
            raise ValueError("SECURITY BLOCKED: --diff-file contains unexpected non-diff text outside hunks.")

        if state == "EXPECT_NEW":
            if not ln.startswith("+++ "):
                raise ValueError("SECURITY BLOCKED: --diff-file missing '+++ ' header immediately after '--- '.")
            if in_git_block:
                raw_plus_target = ln[4:].split("\t", 1)[0].rstrip("\r\n")
                plus_p = _extract_unified_header_path(ln[4:], "b/")
                if git_hdr_saw_deleted_file:
                    if raw_plus_target != "/dev/null":
                        raise ValueError(
                            "SECURITY BLOCKED: 'deleted file mode' block must use '+++ /dev/null' in --diff-file."
                        )
                elif git_hdr_saw_new_file:
                    if raw_plus_target == "/dev/null" or plus_p != cur_git_b:
                        raise ValueError(
                            "SECURITY BLOCKED: 'new file mode' block '+++ ' header path does not match 'diff --git' target path in --diff-file."
                        )
                elif raw_plus_target != "/dev/null" and plus_p != cur_git_b:
                    raise ValueError(
                        "SECURITY BLOCKED: '+++ ' header path does not match 'diff --git' target path in --diff-file."
                    )
            raw_plus_check = ln[4:].split("\t", 1)[0].rstrip("\r\n")
            allow_zero_hunk_after_plus = bool(
                git_hdr_saw_new_file
                or git_hdr_saw_deleted_file
                or last_minus_was_dev_null
                or raw_plus_check == "/dev/null"
            )
            last_minus_was_dev_null = False
            git_hdr_saw_new_file = False
            git_hdr_saw_deleted_file = False
            total_files += 1
            state = "EXPECT_FIRST_HUNK"
            continue

        if state == "EXPECT_FIRST_HUNK":
            m_h = _HUNK_HEADER_RE.match(ln)
            if not m_h:
                raise ValueError("SECURITY BLOCKED: --diff-file missing '@@ ' hunk header after '+++ '.")
            allow_zero_hunk_after_plus = False
            rem_old = int(m_h.group(2)) if m_h.group(2) is not None else 1
            rem_new = int(m_h.group(4)) if m_h.group(4) is not None else 1
            file_hunks += 1
            state = "IN_HUNK"
            continue

    if state == "AFTER_GIT_HDR" and git_hdr_terminable:
        total_files += 1
        valid_end = True
    elif state == "IN_BINARY_PATCH" and binary_payload_lines > 0:
        valid_end = True
    elif state == "EXPECT_FIRST_HUNK" and allow_zero_hunk_after_plus:
        valid_end = True
    else:
        valid_end = file_hunks > 0 and state in {"IN_HUNK", "AFTER_HUNK"}

    if total_files == 0 or rem_old != 0 or rem_new != 0 or not valid_end:
        raise ValueError("SECURITY BLOCKED: --diff-file is incomplete or truncated.")
    return text, raw_bytes


def _validate_and_read_diff_file(diff_file: Path) -> str:
    return _validate_and_read_diff_file_with_bytes(diff_file)[0]


def _collect_reviewable_diff_with_raw_bytes(
    repo_root: Path,
    stage: str,
    base_ref: str = "",
    target_ref: str = "HEAD",
    diff_file: Path | None = None,
    exact_base: bool = False,
) -> tuple[str, str, str, list[str], dict[str, Any], str, bytes]:
    head_sha = "STAGED"
    resolved_base = "INDEX"
    stage_map: dict[str, str] = {}
    stage_modes: dict[str, str] = {}
    guard_mode = "worktree"
    diff_prefix_flags = ["--no-ext-diff", "--no-textconv", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/"]

    if diff_file is not None:
        cfg = check_guardrails.load_config(repo_root, mode="worktree")
        base_cfg = cfg
        raw_diff, raw_diff_bytes = _validate_and_read_diff_file_with_bytes(diff_file)
        head_sha = "DIFF_FILE"
        resolved_base = _sanitize_utf8_text(
            check_guardrails.redact_personal_paths(str(_assert_no_symlink_ancestors(diff_file).resolve()))
        )
    elif stage == "pre-commit":
        guard_mode = "pre-commit"
        ls = check_guardrails._git(repo_root, ["ls-files", "--stage", "-z"])
        for chunk in ls.stdout.decode("utf-8", errors="surrogateescape").split("\x00"):
            if "\t" in chunk:
                meta, rel = chunk.split("\t", 1)
                parts = meta.split()
                if len(parts) >= 3 and parts[2] == "0":
                    stage_modes[rel] = parts[0]
                    stage_map[rel] = parts[1]
        cfg = check_guardrails.load_config(repo_root, mode="pre-commit", stage_map=stage_map)
        raw_diff_bytes = check_guardrails._git(repo_root, ["diff", "--cached", *diff_prefix_flags]).stdout
        raw_diff = _decode_git_diff_lossless(raw_diff_bytes)
        p = check_guardrails._git(repo_root, ["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"], check=False)
        if p.returncode == 0:
            resolved_base = p.stdout.decode("ascii", errors="replace").strip()
            base_cfg = check_guardrails.load_config(repo_root, mode="ci", target_sha=resolved_base)
        else:
            resolved_base = "EMPTY"
            base_cfg = check_guardrails.default_config()
    else:
        guard_mode = "pre-push"
        head_sha = check_guardrails.resolve_target_sha(repo_root, target_ref)
        cfg = check_guardrails.load_config(repo_root, mode="pre-push", target_sha=head_sha)
        resolved_base = check_guardrails.resolve_base_ref(repo_root, base_ref, head_sha, cfg, exact_base=exact_base)
        p_base = check_guardrails._git(
            repo_root, ["rev-parse", "--verify", "--end-of-options", f"{resolved_base}^{{commit}}"], check=False
        )
        base_cfg = (
            check_guardrails.load_config(repo_root, mode="ci", target_sha=resolved_base)
            if p_base.returncode == 0
            else check_guardrails.default_config()
        )
        raw_diff_bytes = check_guardrails._git(repo_root, ["diff", *diff_prefix_flags, f"{resolved_base}..{head_sha}"]).stdout
        raw_diff = _decode_git_diff_lossless(raw_diff_bytes)

    # Mirror exclusions are strictly governed by baseline config so unratified branches cannot hide new prefixes from review
    mirrors = base_cfg.get("micro_pr", {}).get("generated_mirror_prefixes", [])
    target_for_mirror = "INDEX" if stage == "pre-commit" else head_sha

    filtered_chunks: list[str] = []
    reviewed_files: list[str] = []
    for rel_path, patch in _split_git_diff_by_file(raw_diff):
        if rel_path != _STANDALONE_DIFF_SENTINEL:
            ext = Path(rel_path).suffix.lower()
            has_text_hunk = "\n@@ " in patch or patch.startswith("@@ ")
            has_binary_notice = "\nBinary files " in patch or patch.startswith("Binary files ")
            has_git_binary_patch = (
                "\nGIT binary patch\n" in patch
                or "\nGIT binary patch\r\n" in patch
                or patch.endswith("\nGIT binary patch")
                or patch.endswith("\nGIT binary patch\r")
                or patch.startswith("GIT binary patch\n")
                or patch.startswith("GIT binary patch\r\n")
            )
            is_binary_notice = has_binary_notice and not has_text_hunk
            if diff_file is not None and (has_git_binary_patch or has_binary_notice) and has_text_hunk:
                raise ValueError("SECURITY BLOCKED: mixed binary notice and unified text hunk in single file block.")
            skip_exts = _SKIP_EXTENSIONS | {".bin"}
            if ext in skip_exts:
                if diff_file is None:
                    blob_b = check_guardrails._git_blob_bytes(repo_root, guard_mode, rel_path, target_for_mirror, stage_map)
                    if blob_b is not None and len(blob_b) > 0 and not check_guardrails._is_genuine_binary_blob(blob_b):
                        if is_binary_notice:
                            raise RuntimeError(
                                f"SECURITY BLOCKED: UTF-8 text disguised under binary extension {check_guardrails.redact_personal_paths(rel_path)!r} "
                                "produced a binary diff notice (review bypass is forbidden)."
                            )
                    elif not has_text_hunk:
                        continue
                elif not has_text_hunk:
                    continue
            elif is_binary_notice or (has_git_binary_patch and not has_text_hunk):
                if diff_file is not None:
                    raise ValueError(
                        f"SECURITY BLOCKED: binary diff notice on non-binary extension {check_guardrails.redact_personal_paths(rel_path)!r} "
                        "in --diff-file (review bypass is forbidden)."
                    )
                if is_binary_notice:
                    raise RuntimeError(
                        f"SECURITY BLOCKED: non-binary file {check_guardrails.redact_personal_paths(rel_path)!r} "
                        "produced a binary diff notice (-diff/.gitattributes review bypass is forbidden)."
                    )
            if diff_file is None:
                mirror_errs: list[str] = []
                if check_guardrails._verify_mirror_carveout(
                    repo_root,
                    guard_mode,
                    rel_path,
                    target_for_mirror,
                    stage_map,
                    mirrors,
                    mirror_errs,
                    resolved_base=resolved_base if resolved_base not in {"EMPTY", "INDEX"} else "",
                    stage_modes=stage_modes,
                ) and not mirror_errs:
                    continue
        if (
            patch.startswith("--- ")
            and filtered_chunks
            and filtered_chunks[-1].startswith("diff --git ")
            and "\n@@ " not in filtered_chunks[-1]
            and "\nBinary files " not in filtered_chunks[-1]
            and "\nGIT binary patch" not in filtered_chunks[-1]
        ):
            patch_lines = _split_lf_lines(patch)
            raw_m = patch_lines[0].rstrip("\r\n") if len(patch_lines) >= 1 else ""
            raw_p = patch_lines[1].rstrip("\r\n") if len(patch_lines) >= 2 else ""
            a_p = _extract_unified_header_path(raw_m[4:], "a/") if raw_m.startswith("--- ") else ""
            b_p = _extract_unified_header_path(raw_p[4:], "b/") if raw_p.startswith("+++ ") else ""
            eff_a = a_p or b_p or rel_path
            eff_b = b_p or a_p or rel_path
            patch = f"diff --git {_quote_git_path_token('a/', eff_a)} {_quote_git_path_token('b/', eff_b)}\n{patch}"
        reviewed_files.append(
            "<standalone-diff>" if rel_path == _STANDALONE_DIFF_SENTINEL else _sanitize_utf8_text(rel_path)
        )
        filtered_chunks.append(patch)

    combined = "".join(filtered_chunks)
    return combined, resolved_base, head_sha, reviewed_files, cfg, raw_diff, raw_diff_bytes


def collect_reviewable_diff(
    repo_root: Path,
    stage: str,
    base_ref: str = "",
    target_ref: str = "HEAD",
    diff_file: Path | None = None,
    exact_base: bool = False,
) -> tuple[str, str, str, list[str], dict[str, Any], str]:
    combined, resolved_base, head_sha, reviewed_files, cfg, raw_diff, _ = _collect_reviewable_diff_with_raw_bytes(
        repo_root=repo_root,
        stage=stage,
        base_ref=base_ref,
        target_ref=target_ref,
        diff_file=diff_file,
        exact_base=exact_base,
    )
    return combined, resolved_base, head_sha, reviewed_files, cfg, raw_diff


def batch_diff_chunks(raw_diff: str, max_chars: int = MAX_BATCH_CHARS) -> list[str]:
    if max_chars < 256:
        max_chars = 256
    # Redact personal OS paths BEFORE slicing oversized lines so split boundaries never break pattern matching
    sanitized_diff = check_guardrails.redact_personal_paths(raw_diff)
    file_chunks = _split_git_diff_by_file(sanitized_diff)
    if not file_chunks:
        return []
    batches: list[str] = []
    cur: list[str] = []
    cur_len = 0

    for rel_path, patch in file_chunks:
        if len(patch) <= max_chars:
            if cur and cur_len + len(patch) > max_chars:
                batches.append("".join(cur))
                cur, cur_len = [], 0
            cur.append(patch)
            cur_len += len(patch)
            continue

        if cur:
            batches.append("".join(cur))
            cur, cur_len = [], 0

        if rel_path == _STANDALONE_DIFF_SENTINEL:
            header_prefix = ""
        else:
            preamble_lines: list[str] = []
            for pln in _split_lf_lines(patch):
                pstrip = pln.rstrip("\r\n")
                if pstrip.startswith("@@ "):
                    break
                preamble_lines.append(_sanitize_utf8_text(pln))
            if preamble_lines:
                header_prefix = "".join(preamble_lines)
                if not header_prefix.endswith("\n"):
                    header_prefix += "\n"
                header_prefix += "@@ -1,0 +1,0 @@ [continuation slice of oversized file diff]\n"
            else:
                safe_rel_path = _sanitize_utf8_text(rel_path)
                if any(ch in safe_rel_path for ch in (' ', '\t', '"', '\\')):
                    esc_rel = safe_rel_path.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t")
                    header_prefix = f'diff --git "a/{esc_rel}" "b/{esc_rel}"\n'
                else:
                    header_prefix = f"diff --git a/{safe_rel_path} b/{safe_rel_path}\n"
        if len(header_prefix) >= max_chars // 2:
            header_prefix = ""
        budget = max_chars - len(header_prefix)

        part: list[str] = []
        part_len = 0
        first_slice = True
        for ln in _split_lf_lines(patch):
            if len(ln) > budget:
                if part:
                    prefix = "" if first_slice else header_prefix
                    batches.append(prefix + "".join(part))
                    part, part_len = [], 0
                    first_slice = False
                pos = 0
                while pos < len(ln):
                    prefix = "" if first_slice else header_prefix
                    seg_budget = max_chars - len(prefix)
                    raw_slice = ln[pos : pos + seg_budget]
                    step = len(raw_slice)
                    seg = raw_slice
                    if not seg.endswith("\n") and len(seg) < seg_budget:
                        seg += "\n"
                    batches.append(prefix + seg)
                    pos += step
                    first_slice = False
                continue

            eff_budget = max_chars if first_slice else budget
            if part and part_len + len(ln) > eff_budget:
                prefix = "" if first_slice else header_prefix
                batches.append(prefix + "".join(part))
                part, part_len = [], 0
                first_slice = False
            part.append(ln)
            part_len += len(ln)

        if part:
            prefix = "" if first_slice else header_prefix
            batches.append(prefix + "".join(part))
    if cur:
        batches.append("".join(cur))
    return batches


def _sanitize_cli_error(raw_err: str) -> str:
    chosen = ""
    for ln in raw_err.splitlines():
        s = ln.strip()
        if not s:
            continue
        low_s = s.lower()
        if not chosen or (not low_s.startswith("openai codex v") and not low_s.startswith("muse:")):
            chosen = s
    redacted = check_guardrails.redact_personal_paths(chosen)
    redacted = re.sub(r"[A-Za-z]:[\\/][^\s\"']+", "<redacted-path>", redacted)
    redacted = re.sub(r"/(?:Users|home)/[^\s\"']+", "<redacted-path>", redacted)
    return redacted[:200] if redacted else "no diagnostic line emitted"


def _build_reviewer_prompt(
    reviewer: str,
    stage: str,
    batch_idx: int,
    total_batches: int,
    diff_patch: str,
    block_severities: set[str],
) -> str:
    sanitized_patch = _sanitize_utf8_text(check_guardrails.redact_personal_paths(diff_patch))
    block_list = ", ".join(sorted(block_severities)) or "P0, P1, P2"
    non_blocking = sorted({"P0", "P1", "P2", "P3"} - block_severities)
    p3_desc = (
        "minor improvement or defense-in-depth note (configured as blocking for this run)."
        if "P3" in block_severities
        else "minor non-blocking improvement or defense-in-depth note."
    )
    warn_rule = (
        f'- Return `"verdict": "WARN"` if you report only non-blocking (`{", ".join(non_blocking)}`) findings.'
        if non_blocking
        else f'- Every severity (`{block_list}`) is blocking for this run; never return `"verdict": "WARN"` when findings are non-empty.'
    )
    sec_p3_note = (
        "(omit such hypotheticals from findings)."
        if "P3" in block_severities
        else "(use `P3` only for optional defense-in-depth notes)."
    )

    if reviewer == "codex-code-reviewer":
        return f"""You are `codex-code-reviewer`, an automated pre-commit/pre-push code reviewer for `SMard-Agent-Flow v0.7.0`.

You are running in a zero-tool, zero-file isolated sandbox. Evaluate strictly the self-contained unified diff provided below (`stage={stage}`, batch {batch_idx}/{total_batches}).

Focus strictly on real, reproducible engineering defects introduced or exposed by the diff:
1. Logic bugs, broken contracts, deleted/renamed symbols still referenced elsewhere, unhandled exceptions, off-by-one errors, invalid schemas, and silent data corruption.
2. Windows & UTF-8 correctness (e.g., unclosed SQLite handles before `os.replace`, `NaN`/`Infinity` accepted in strict JSON, non-ASCII path handling, shell/PowerShell quoting bugs).
3. Project domain invariants:
   - 25 v0.7.0 templates form a closed Hamiltonian document chain (`01-INTENT.md`..`25-PASSAGE-HANDOFF.md`) with 19 `26px` Mermaid diagrams (`<=12` nodes, `<=22`-char labels) and human-only ADR ratification (`Accepted` is never automated).
   - Append-only ledgers (`INTENT.md`, `BUG-TRIAGE-LEDGER.md`) preserve historical rows. (Note: cumulative PR file/line budgets and founding transition allowances are enforced deterministically at `pre-push`/CI by `check_guardrails.py`, so do not flag file or diff line counts in individual review batches.)

Rules:
- Set `"reviewer": "codex-code-reviewer"`.
- Report ONLY genuine, actionable defects introduced or exposed by the diff:
  - `P0`: catastrophic bug or guaranteed data loss.
  - `P1`: broken runtime path, crash, or silently wrong results.
  - `P2`: concrete edge-case bug, contract mismatch, or broken verification invariant.
  - `P3`: {p3_desc}
- Blocking severities for this run: `{block_list}`.
- Return `"verdict": "BLOCK"` if and only if you report at least one finding whose severity is in `{block_list}`.
{warn_rule}
- Return `"verdict": "PASS"` with `"findings": []` if no defects exist.
- Do NOT invent stylistic nitpicks, theoretical co-tenant OS kernel hypotheticals, or speculate about code not shown in the diff.

```diff
{sanitized_patch}
```
"""

    return f"""You are `codex-security-reviewer`, an automated pre-commit/pre-push security, privacy, and self-containment reviewer for `SMard-Agent-Flow v0.7.0`.

You are running in a zero-tool, zero-file isolated sandbox. Evaluate strictly the self-contained unified diff provided below (`stage={stage}`, batch {batch_idx}/{total_batches}).

Focus strictly on real security, privacy, portability, and governance defects introduced or exposed by the diff:
1. Security vulnerabilities: path traversal (unvalidated selectors or `..`/symlink escapes on external/CLI inputs), command injection (`shell=True`, `.bat`/`.cmd` metacharacter injection, or `shutil.which` CWD hijacking), SQL injection (string interpolation instead of bound parameters), insecure network binary downloads without SHA-256 verification, or hardcoded secrets/API keys.
2. Credential & Prompt Isolation:
   - No personal/PII data leaks, unapproved external data transmission, or unsafe ambient credential exposure (`OPENAI_API_KEY`, `auth.json` copied inside tracked checkouts).
   - Automated hooks/scripts must not spawn unrequested GUI/desktop windows or notification popups (`notify = []`, locked ephemeral `CODEX_HOME`).
3. Self-Contained Worktree Invariants:
   - No hardcoded machine-specific personal paths (Windows user profile directories, macOS `/Users/<name>`, Linux `/home/<name>`, or external sibling worktrees).
   - No tracked `.txt` files outside approved third-party allowances.

Rules:
- Set `"reviewer": "codex-security-reviewer"`.
- Blocking severities for this run: `{block_list}`.
- Do NOT flag synthetic negative test fixtures inside `tests/` that intentionally test rejection of vulnerable inputs, and do NOT treat the developer's own locally installed OS user environment or local test runner imports as hostile multi-tenant attackers {sec_p3_note}
- Return `"verdict": "BLOCK"` if and only if you report at least one finding whose severity is in `{block_list}`.
{warn_rule}
- Return `"verdict": "PASS"` with `"findings": []` if no defects exist.

```diff
{sanitized_patch}
```
"""


def _invoke_single_codex_reviewer(
    codex_argv_prefix: list[str],
    reviewer: str,
    stage: str,
    model: str,
    effort: str,
    batch_idx: int,
    total_batches: int,
    diff_patch: str,
    repo_root: Path,
    timeout_sec: int,
    block_severities: set[str],
) -> dict[str, Any]:
    safe_model, safe_effort = _validate_model_and_effort(model, effort, provider="codex")
    prompt = _build_reviewer_prompt(reviewer, stage, batch_idx, total_batches, diff_patch, block_severities)
    _scan_payload_with_gitleaks(prompt, repo_root=repo_root)

    auth_src = _resolve_codex_auth_source(repo_root)
    safe_tmp = _safe_external_temp_root(repo_root)
    with tempfile.TemporaryDirectory(prefix=f"smard-{reviewer}-", dir=str(safe_tmp)) as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        _secure_temp_subdir_check(tmp_root)
        codex_home = tmp_root / "codex_home"
        sandbox_dir = tmp_root / "empty_sandbox"
        codex_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        sandbox_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _secure_temp_subdir_check(codex_home)
        _secure_temp_subdir_check(sandbox_dir)

        (codex_home / "config.toml").write_text(LOCKED_CODEX_CONFIG_TOML, encoding="utf-8", newline="\n")
        if auth_src is not None:
            dst_auth = codex_home / "auth.json"
            shutil.copyfile(auth_src, dst_auth)
            if os.name != "nt":
                os.chmod(dst_auth, 0o600)

        schema_path = tmp_root / "verdict.schema.json"
        out_path = tmp_root / "verdict.out.json"
        schema_path.write_text(json.dumps(VERDICT_SCHEMA, indent=2), encoding="utf-8", newline="\n")

        cmd = [
            *codex_argv_prefix,
            "exec",
            "-C",
            str(sandbox_dir),
            "--skip-git-repo-check",
            "-s",
            "read-only",
            "--ephemeral",
            "-m",
            safe_model,
            "-c",
            f'model_reasoning_effort="{safe_effort}"',
            "-c",
            "notify=[]",
            "--output-schema",
            str(schema_path),
            "-o",
            str(out_path),
            "-",
        ]
        env = _build_codex_env(
            repo_root=repo_root,
            codex_home_dir=codex_home,
            sandbox_dir=sandbox_dir,
            use_copied_auth=(auth_src is not None),
        )
        import time

        max_attempts = 3
        last_err: Exception | None = None
        extra_popen_kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
        for attempt in range(max_attempts):
            out_path.unlink(missing_ok=True)
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(sandbox_dir),
                    env=env,
                    input=_sanitize_utf8_text(prompt).encode("utf-8"),
                    capture_output=True,
                    timeout=timeout_sec,
                    **extra_popen_kw,
                )
            except subprocess.TimeoutExpired as exc:
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} timed out after {timeout_sec}s"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err from exc
            if proc.returncode != 0:
                err = _sanitize_cli_error(proc.stderr.decode("utf-8", errors="replace"))
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} exited with rc={proc.returncode} ({err})"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err
            if not out_path.is_file():
                last_err = RuntimeError(f"{reviewer} batch {batch_idx}/{total_batches} did not produce verdict JSON.")
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err
            try:
                verdict_obj = check_guardrails.strict_json_loads(out_path.read_text(encoding="utf-8"))
                return validate_verdict_payload(
                    verdict_obj, expected_reviewer=reviewer, block_severities=block_severities
                )
            except (OSError, ValueError) as exc:
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} produced invalid verdict JSON: {check_guardrails.redact_personal_paths(str(exc))}"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err from exc
        raise last_err or RuntimeError(f"{reviewer} batch {batch_idx}/{total_batches} failed after retries")


def _invoke_single_muse_reviewer(
    muse_argv_prefix: list[str],
    reviewer: str,
    stage: str,
    model: str,
    effort: str,
    batch_idx: int,
    total_batches: int,
    diff_patch: str,
    repo_root: Path,
    timeout_sec: int,
    block_severities: set[str],
) -> dict[str, Any]:
    import time

    safe_model, safe_effort = _validate_model_and_effort(model, effort, provider="muse")
    prompt = _build_reviewer_prompt(reviewer, stage, batch_idx, total_batches, diff_patch, block_severities)
    _scan_payload_with_gitleaks(prompt, repo_root=repo_root)

    auth_src = _resolve_muse_auth_source(repo_root)
    safe_tmp = _safe_external_temp_root(repo_root)
    with tempfile.TemporaryDirectory(prefix=f"smard-muse-{reviewer}-", dir=str(safe_tmp)) as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        _secure_temp_subdir_check(tmp_root)
        muse_home = tmp_root / "muse_home"
        muse_cfg_dir = muse_home / ".config" / "muse"
        sandbox_dir = tmp_root / "empty_sandbox"
        muse_tmp_dir = tmp_root / "muse_tmp"
        muse_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        sandbox_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        muse_tmp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _secure_temp_subdir_check(muse_home)
        _secure_temp_subdir_check(sandbox_dir)
        _secure_temp_subdir_check(muse_tmp_dir)
        muse_cfg_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _secure_temp_subdir_check(muse_cfg_dir)

        locked_settings = {
            "schema_version": 1,
            "provider": "meta",
            "model": safe_model,
            "model_reasoning_efforts": {safe_model: safe_effort},
            "mcpServers": {},
        }
        (muse_cfg_dir / "settings.json").write_text(
            json.dumps(locked_settings, indent=2),
            encoding="utf-8",
            newline="\n",
        )
        if auth_src is not None:
            dst_auth = muse_cfg_dir / "auth.json"
            shutil.copyfile(auth_src, dst_auth)
            if os.name != "nt":
                os.chmod(dst_auth, 0o600)

        schema_path = tmp_root / "verdict.schema.json"
        prompt_path = tmp_root / "prompt.md"
        schema_path.write_text(json.dumps(VERDICT_SCHEMA, indent=2), encoding="utf-8", newline="\n")
        prompt_path.write_text(_sanitize_utf8_text(prompt), encoding="utf-8", newline="\n")

        cmd = [
            *muse_argv_prefix,
            "exec",
            "--preset",
            "empty",
            "--model",
            safe_model,
            "--reasoning-effort",
            safe_effort,
            "--output-schema",
            str(schema_path),
            "--prompt-file",
            str(prompt_path),
            "--disable-write",
            "--disable-shell",
            "--disable-web-tools",
            "--disable-reminders",
            "--disable-request-user-input",
            "--no-foreign-personal-context",
            "--no-session-log",
            "--approval-mode",
            "never",
            "--max-model-steps",
            "4",
        ]
        env = _build_muse_env(
            repo_root=repo_root,
            muse_home_dir=muse_home,
            sandbox_dir=sandbox_dir,
            muse_tmp_dir=muse_tmp_dir,
            use_copied_auth=(auth_src is not None),
        )

        max_attempts = 3
        last_err: Exception | None = None
        extra_popen_kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
        for attempt in range(max_attempts):
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(sandbox_dir),
                    env=env,
                    capture_output=True,
                    timeout=timeout_sec,
                    **extra_popen_kw,
                )
            except subprocess.TimeoutExpired as exc:
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} timed out after {timeout_sec}s"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err from exc
            if proc.returncode != 0:
                err = _sanitize_cli_error(proc.stderr.decode("utf-8", errors="replace"))
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} exited with rc={proc.returncode} ({err})"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err
            raw_stdout = proc.stdout.decode("utf-8", errors="replace").strip()
            if not raw_stdout:
                last_err = RuntimeError(f"{reviewer} batch {batch_idx}/{total_batches} did not produce verdict JSON.")
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err
            try:
                verdict_obj = check_guardrails.strict_json_loads(raw_stdout)
                return validate_verdict_payload(
                    verdict_obj, expected_reviewer=reviewer, block_severities=block_severities
                )
            except ValueError as exc:
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} returned invalid JSON verdict: {exc}"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err from exc
        raise last_err or RuntimeError(f"{reviewer} batch {batch_idx}/{total_batches} failed after retries")


def _invoke_single_kimi_reviewer(
    kimi_argv_prefix: list[str],
    reviewer: str,
    stage: str,
    model: str,
    effort: str,
    batch_idx: int,
    total_batches: int,
    diff_patch: str,
    repo_root: Path,
    timeout_sec: int,
    block_severities: set[str],
) -> dict[str, Any]:
    import time

    safe_model, safe_effort = _validate_model_and_effort(model, effort, provider="kimi")
    kimi_effort = "low" if safe_effort in {"none", "minimal"} else ("high" if safe_effort == "xhigh" else safe_effort)
    _scan_payload_with_gitleaks(diff_patch, repo_root=repo_root)
    base_prompt = _build_reviewer_prompt(reviewer, stage, batch_idx, total_batches, diff_patch, block_severities)
    schema_directive = (
        "\nCRITICAL: Output ONLY a single raw JSON object matching this exact JSON Schema "
        "(no markdown fences, no prose, no bullet prefix):\n"
        + json.dumps(VERDICT_SCHEMA, separators=(",", ":"))
        + "\n"
    )
    full_prompt = _sanitize_utf8_text(base_prompt + schema_directive)
    _scan_payload_with_gitleaks(full_prompt, repo_root=repo_root)

    forbidden = check_guardrails._discover_checkout_roots_no_git(repo_root)
    real_kc = Path.home() / ".kimi-code"
    real_kc_safe: Path | None = None
    if _local_lexists(real_kc) and not check_guardrails.is_reparse_or_symlink(real_kc) and real_kc.is_dir():
        try:
            kc_anc = _assert_no_symlink_ancestors(real_kc)
            kc_res = kc_anc.resolve(strict=True)
            if not check_guardrails._is_inside_any(kc_res, forbidden):
                real_kc_safe = kc_res
        except (OSError, ValueError):
            real_kc_safe = None

    ext_tmp_root = _safe_external_temp_root(repo_root)
    with tempfile.TemporaryDirectory(prefix="smard-kimi-rev-", dir=str(ext_tmp_root)) as tmp_root_str:
        tmp_p = Path(tmp_root_str)
        _secure_temp_subdir_check(tmp_p)
        fake_home = tmp_p / "home"
        kc = fake_home / ".kimi-code"
        sb = tmp_p / "sb"
        fake_home.mkdir(mode=0o700, parents=True, exist_ok=True)
        kc.mkdir(mode=0o700, parents=True, exist_ok=True)
        sb.mkdir(mode=0o700, parents=True, exist_ok=True)
        _secure_temp_subdir_check(fake_home)
        _secure_temp_subdir_check(kc)
        _secure_temp_subdir_check(sb)

        env = _build_kimi_env(repo_root=repo_root, kimi_home_dir=fake_home, sandbox_dir=sb)
        has_config = False
        if real_kc_safe is not None:
            dev_id = real_kc_safe / "device_id"
            if _local_lexists(dev_id) and not check_guardrails.is_reparse_or_symlink(dev_id) and dev_id.is_file():
                try:
                    dev_res = dev_id.resolve(strict=True)
                    if not check_guardrails._is_inside_any(dev_res, forbidden):
                        dst_dev = kc / "device_id"
                        shutil.copyfile(dev_res, dst_dev)
                        if os.name != "nt":
                            os.chmod(dst_dev, 0o600)
                except OSError:
                    pass

            real_creds = real_kc_safe / "credentials"
            if _local_lexists(real_creds) and not check_guardrails.is_reparse_or_symlink(real_creds) and real_creds.is_dir():
                try:
                    creds_res = real_creds.resolve(strict=True)
                    if not check_guardrails._is_inside_any(creds_res, forbidden):
                        dst_creds = kc / "credentials"
                        dst_creds.mkdir(mode=0o700, parents=True, exist_ok=True)
                        _secure_temp_subdir_check(dst_creds)
                        for child in creds_res.iterdir():
                            if _local_lexists(child) and not check_guardrails.is_reparse_or_symlink(child) and child.is_file():
                                c_res = child.resolve(strict=True)
                                if not check_guardrails._is_inside_any(c_res, forbidden):
                                    dst_c = dst_creds / child.name
                                    shutil.copyfile(c_res, dst_c)
                                    if os.name != "nt":
                                        os.chmod(dst_c, 0o600)
                except OSError:
                    pass

            real_cfg = real_kc_safe / "config.toml"
            if _local_lexists(real_cfg) and not check_guardrails.is_reparse_or_symlink(real_cfg) and real_cfg.is_file():
                cfg_res = real_cfg.resolve(strict=True)
                if not check_guardrails._is_inside_any(cfg_res, forbidden):
                    raw_cfg_txt = cfg_res.read_text(encoding="utf-8")
                    sanitized_cfg = (
                        _strip_kimi_config_sections(raw_cfg_txt).rstrip()
                        + f'\n\n[thinking]\nenabled = true\neffort = "{kimi_effort}"\n'
                    )
                    tomllib.loads(sanitized_cfg)
                    dst_cfg = kc / "config.toml"
                    dst_cfg.write_text(sanitized_cfg, encoding="utf-8", newline="\n")
                    if os.name != "nt":
                        os.chmod(dst_cfg, 0o600)
                    has_config = True

        if not has_config:
            if not any(k.upper() in {"KIMI_API_KEY", "MOONSHOT_API_KEY"} and env[k].strip() for k in env):
                raise RuntimeError(
                    "Kimi reviewer requires a non-symlinked local Kimi config.toml or KIMI_API_KEY/MOONSHOT_API_KEY."
                )
            dst_cfg = kc / "config.toml"
            dst_cfg.write_text(
                f'[thinking]\nenabled = true\neffort = "{kimi_effort}"\n',
                encoding="utf-8",
                newline="\n",
            )
            if os.name != "nt":
                os.chmod(dst_cfg, 0o600)

        agent_md = tmp_p / "zero_tool_reviewer.md"
        agent_header = (
            "---\n"
            "name: zero-tool-reviewer\n"
            "description: Isolated zero-tool JSON diff reviewer\n"
            f"effort: {kimi_effort}\n"
            "tools: []\n"
            "---\n"
            "Never call any tool. Output ONLY a single raw JSON object matching the user prompt schema.\n"
        )
        # On Windows, CreateProcessW caps command lines at 32,767 chars; place oversized prompts in the agent body.
        if os.name == "nt" and (len(full_prompt.encode("utf-16-le", errors="surrogatepass")) // 2) > 16_000:
            agent_md.write_text(agent_header + "\n" + full_prompt + "\n", encoding="utf-8", newline="\n")
            cli_prompt = (
                "Evaluate the unified diff provided in your system instructions above and output ONLY "
                "a single raw JSON object matching the exact JSON Schema."
            )
        else:
            agent_md.write_text(agent_header, encoding="utf-8", newline="\n")
            cli_prompt = full_prompt

        cmd = [
            *kimi_argv_prefix,
            "-m",
            safe_model,
            "--agent-file",
            str(agent_md),
            "--skills-dir",
            str(sb),
            "-p",
            cli_prompt,
        ]

        max_attempts = 2
        last_err: Exception | None = None
        extra_popen_kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
        for attempt in range(max_attempts):
            try:
                proc = subprocess.run(
                    cmd,
                    cwd=str(sb),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=timeout_sec,
                    **extra_popen_kw,
                )
            except subprocess.TimeoutExpired as exc:
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} timed out after {timeout_sec}s"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err from exc
            if proc.returncode != 0:
                err = _sanitize_cli_error(proc.stderr.decode("utf-8", errors="replace"))
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} exited with rc={proc.returncode} ({err})"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err
            raw_stdout = proc.stdout.decode("utf-8", errors="replace").strip()
            if not raw_stdout:
                last_err = RuntimeError(f"{reviewer} batch {batch_idx}/{total_batches} did not produce verdict JSON.")
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err
            try:
                verdict_obj = _parse_kimi_json_output(raw_stdout)
                return validate_verdict_payload(
                    verdict_obj, expected_reviewer=reviewer, block_severities=block_severities
                )
            except ValueError as exc:
                last_err = RuntimeError(
                    f"{reviewer} batch {batch_idx}/{total_batches} returned invalid JSON verdict: {exc}"
                )
                if attempt + 1 < max_attempts:
                    time.sleep(min(2.0 * (2 ** attempt), 8.0))
                    continue
                raise last_err from exc
        raise last_err or RuntimeError(f"{reviewer} batch {batch_idx}/{total_batches} failed after retries")


def _is_valid_finding_entry(f: Any, require_reviewer: bool = False) -> bool:
    if not isinstance(f, dict):
        return False
    expected_keys = _FINDING_RECEIPT_KEYS if require_reviewer else _FINDING_RAW_KEYS
    if set(f.keys()) != expected_keys:
        return False
    if require_reviewer:
        rev = f.get("reviewer")
        if not isinstance(rev, str) or rev not in {"codex-code-reviewer", "codex-security-reviewer"}:
            return False
    sev = f.get("severity")
    if not isinstance(sev, str) or sev not in {"P0", "P1", "P2", "P3"}:
        return False
    if not isinstance(f.get("file"), str) or not f["file"]:
        return False
    ln = f.get("line")
    if ln is not None and type(ln) is not int:
        return False
    if not isinstance(f.get("title"), str) or not isinstance(f.get("detail"), str) or not isinstance(f.get("suggested_fix"), str):
        return False
    return True


def validate_verdict_payload(
    payload: Any,
    expected_reviewer: str | None = None,
    block_severities: set[str] | None = None,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Verdict payload must be a JSON object.")
    if set(payload.keys()) != _VERDICT_TOP_KEYS:
        raise ValueError(f"Verdict payload keys {sorted(payload.keys())} do not match closed schema {sorted(_VERDICT_TOP_KEYS)}.")
    rev = payload["reviewer"]
    if not isinstance(rev, str) or rev not in {"codex-code-reviewer", "codex-security-reviewer"}:
        raise ValueError(f"Invalid reviewer {rev!r}.")
    if expected_reviewer and rev != expected_reviewer:
        raise ValueError(f"Expected reviewer {expected_reviewer!r}, got {rev!r}.")
    ver = payload["verdict"]
    if not isinstance(ver, str) or ver not in {"PASS", "WARN", "BLOCK"}:
        raise ValueError(f"Invalid verdict {ver!r}.")
    if not isinstance(payload["summary"], str):
        raise ValueError("`summary` must be a string.")
    clean_findings = payload["findings"]
    if not isinstance(clean_findings, list):
        raise ValueError("`findings` must be a list.")
    for f in clean_findings:
        if not _is_valid_finding_entry(f, require_reviewer=False):
            raise ValueError("Malformed finding entry does not conform to closed VERDICT_SCHEMA.")
    eff_sevs = (
        set(_MANDATORY_BLOCK_SEVERITIES)
        if block_severities is None
        else (set(_MANDATORY_BLOCK_SEVERITIES) | set(block_severities))
    )
    if ver == "PASS" and len(clean_findings) > 0:
        raise ValueError("Contradictory reviewer payload: verdict='PASS' cannot contain findings.")
    if ver == "WARN" and len(clean_findings) == 0:
        raise ValueError("Contradictory reviewer payload: verdict='WARN' requires at least one non-blocking finding.")
    if ver == "BLOCK" and len(clean_findings) == 0:
        raise ValueError("Contradictory reviewer payload: verdict='BLOCK' requires at least one finding.")
    has_blocking = any(f["severity"] in eff_sevs for f in clean_findings)
    if ver == "WARN" and has_blocking:
        raise ValueError("Contradictory reviewer payload: verdict='WARN' cannot contain blocking-severity findings.")
    if ver == "BLOCK" and not has_blocking:
        raise ValueError("Contradictory reviewer payload: verdict='BLOCK' requires at least one blocking-severity finding.")
    return payload


def receipt_paths(repo_root: Path, stage: str) -> tuple[Path, Path]:
    git_dir = _resolve_git_dir(repo_root)
    reviews_dir = git_dir / "smard-reviews"
    if reviews_dir.exists() and check_guardrails.is_reparse_or_symlink(reviews_dir):
        raise RuntimeError(f"SECURITY BLOCKED: symlink or junction smard-reviews directory {reviews_dir}")
    reviews_dir.mkdir(parents=True, exist_ok=True)
    if check_guardrails.is_reparse_or_symlink(reviews_dir):
        raise RuntimeError(f"SECURITY BLOCKED: symlink or junction smard-reviews directory {reviews_dir}")
    jp = reviews_dir / f"latest-{stage}-review.json"
    mp = reviews_dir / f"latest-{stage}-review.md"
    for p in (jp, mp):
        if p.exists() and check_guardrails.is_reparse_or_symlink(p):
            raise RuntimeError(f"SECURITY BLOCKED: symlink or junction review receipt {p}")
    return jp, mp


def _atomic_write_utf8(dest: Path, text: str) -> None:
    if check_guardrails.is_reparse_or_symlink(dest.parent):
        raise RuntimeError(f"SECURITY BLOCKED: refusing write inside symlink/junction parent {dest.parent}")
    if dest.exists() and check_guardrails.is_reparse_or_symlink(dest):
        raise RuntimeError(f"SECURITY BLOCKED: refusing to overwrite symlink/junction {dest}")
    fd, tmp_str = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_str)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(_sanitize_utf8_text(text).encode("utf-8"))
            fh.flush()
        if check_guardrails.is_reparse_or_symlink(dest.parent) or (dest.exists() and check_guardrails.is_reparse_or_symlink(dest)):
            raise RuntimeError(f"SECURITY BLOCKED: symlink/junction substitution detected at {dest}")
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise




def batch_cache_path(repo_root: Path) -> Path:
    jp, _ = receipt_paths(repo_root, "pre-commit")
    cp = jp.parent / "batch-cache.json"
    if cp.exists() and check_guardrails.is_reparse_or_symlink(cp):
        raise RuntimeError(f"SECURITY BLOCKED: symlink or junction batch cache {cp}")
    return cp


def _compute_content_addressed_cache_key(
    reviewer: str,
    effort: str,
    patch: str,
    block_severities: set[str],
    stage: str = "pre-commit",
    prompt_version: str = "v3",
) -> str:
    """Compute a provider- and model-agnostic SHA-256 verdict cache key from patch content.

    Args:
      reviewer: Logical reviewer role identifier.
      effort: Normalized reasoning effort string.
      patch: Unified diff patch payload under review.
      block_severities: Set of blocking severity levels.
      stage: Git lifecycle stage name.
      prompt_version: Version stamp invalidating cache on rubric changes.

    Returns:
      Lowercase 64-hex SHA-256 digest independent of provider or model slug.
    """
    sevs_key = ",".join(sorted(block_severities))
    schema_sha = hashlib.sha256(
        _sanitize_utf8_text(json.dumps(VERDICT_SCHEMA, sort_keys=True, separators=(",", ":"))).encode("utf-8")
    ).hexdigest()
    patch_sha = hashlib.sha256(_sanitize_utf8_text(patch).encode("utf-8")).hexdigest()
    raw = f"{prompt_version}-content\0{effort.strip().lower()}\0{stage}\0{reviewer}\0{sevs_key}\0{schema_sha}\0{patch_sha}"
    return hashlib.sha256(_sanitize_utf8_text(raw).encode("utf-8")).hexdigest()


def _compute_batch_cache_key(
    provider: str,
    model: str,
    effort: str,
    reviewer: str,
    patch: str,
    block_severities: set[str],
    stage: str = "pre-commit",
    batch_idx: int = 1,
    total_batches: int = 1,
    provider_agnostic: bool = False,
) -> str:
    if provider_agnostic:
        return _compute_content_addressed_cache_key(
            reviewer=reviewer,
            effort=effort,
            patch=patch,
            block_severities=block_severities,
            stage=stage,
        )
    sevs_key = ",".join(sorted(block_severities))
    prompt_txt = _build_reviewer_prompt(
        reviewer=reviewer,
        stage=stage,
        batch_idx=batch_idx,
        total_batches=total_batches,
        diff_patch=patch,
        block_severities=block_severities,
    )
    prompt_sha = hashlib.sha256(_sanitize_utf8_text(prompt_txt).encode("utf-8")).hexdigest()
    schema_sha = hashlib.sha256(
        _sanitize_utf8_text(json.dumps(VERDICT_SCHEMA, sort_keys=True, separators=(",", ":"))).encode("utf-8")
    ).hexdigest()
    patch_sha = hashlib.sha256(_sanitize_utf8_text(patch).encode("utf-8")).hexdigest()
    raw = f"v2\0{provider}\0{model}\0{effort}\0{stage}\0{reviewer}\0{sevs_key}\0{schema_sha}\0{prompt_sha}\0{patch_sha}"
    return hashlib.sha256(_sanitize_utf8_text(raw).encode("utf-8")).hexdigest()


def _load_batch_cache(repo_root: Path) -> dict[str, dict[str, Any]]:
    try:
        cp = batch_cache_path(repo_root)
    except Exception:
        return {}
    if not cp.is_file():
        return {}
    try:
        data = check_guardrails.strict_json_loads(cp.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    entries = data.get("entries")
    if not isinstance(entries, dict):
        return {}
    valid: dict[str, dict[str, Any]] = {}
    for k, v in entries.items():
        if (
            isinstance(k, str)
            and len(k) == 64
            and isinstance(v, dict)
            and v.get("verdict") == "PASS"
            and isinstance(v.get("reviewer"), str)
            and v.get("findings") == []
        ):
            valid[k] = v
    return valid


def _record_batch_cache_pass(repo_root: Path, key: str, reviewer: str, summary: str) -> None:
    with _BATCH_CACHE_LOCK:
        try:
            cp = batch_cache_path(repo_root)
        except Exception:
            return
        current = _load_batch_cache(repo_root)
        current[key] = {
            "reviewer": reviewer,
            "verdict": "PASS",
            "summary": summary[:500] if isinstance(summary, str) else "Cached PASS",
            "findings": [],
            "cached_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        if len(current) > _MAX_BATCH_CACHE_ENTRIES:
            ordered = sorted(
                current.items(),
                key=lambda kv: str(kv[1].get("cached_at_utc", "")),
                reverse=True,
            )[:_MAX_BATCH_CACHE_ENTRIES]
            current = dict(ordered)
        payload = {"schema_version": 1, "entries": current}
        try:
            _atomic_write_utf8(cp, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        except Exception:
            pass


def verify_existing_receipt(
    repo_root: Path,
    stage: str,
    expected_model: str = "",
    expected_effort: str = "",
    base_ref: str = "",
    target_ref: str = "HEAD",
    expected_provider: str = "",
    exact_base: bool = False,
) -> tuple[bool, str, dict[str, Any] | None]:
    json_path, _ = receipt_paths(repo_root, stage)
    if not json_path.is_file() or check_guardrails.is_reparse_or_symlink(json_path):
        return False, f"No regular receipt found at {json_path}", None
    try:
        receipt = check_guardrails.strict_json_loads(json_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"Corrupt receipt JSON: {exc}", None
    if not isinstance(receipt, dict):
        return False, "Receipt payload must be a JSON object", None

    if not _RECEIPT_REQUIRED_KEYS.issubset(set(receipt.keys())):
        missing_keys = sorted(_RECEIPT_REQUIRED_KEYS - set(receipt.keys()))
        return False, f"Receipt missing required keys: {missing_keys}", None

    diff_text, resolved_base, head_sha, expected_reviewed_files, cfg, raw_diff, raw_diff_bytes = _collect_reviewable_diff_with_raw_bytes(
        repo_root, stage=stage, base_ref=base_ref, target_ref=target_ref, exact_base=exact_base
    )
    safe_provider, safe_model, safe_effort = _resolve_provider_model_effort(
        cfg,
        provider=expected_provider,
        model=expected_model,
        effort=expected_effort,
        repo_root=repo_root,
        allow_local_discovery=not bool(expected_model),
    )
    block_severities = _effective_block_severities(cfg, repo_root=repo_root)
    diff_sha256 = hashlib.sha256(_sanitize_utf8_text(diff_text).encode("utf-8")).hexdigest()
    raw_diff_sha256 = hashlib.sha256(raw_diff_bytes).hexdigest()

    if receipt.get("advisory_unconfigured"):
        return False, "Advisory unconfigured receipt cannot satisfy enforced verification.", receipt
    if receipt.get("stage") != stage:
        return False, f"Receipt stage={receipt.get('stage')!r} != {stage!r}", receipt
    if receipt.get("base_sha") != resolved_base:
        return False, f"Receipt base_sha={receipt.get('base_sha')} != current {resolved_base}", receipt
    if receipt.get("head_sha") != head_sha:
        return False, f"Receipt head_sha={receipt.get('head_sha')} != current {head_sha}", receipt
    if receipt.get("diff_sha256") != diff_sha256:
        return False, "Receipt diff_sha256 does not match current filtered diff", receipt
    if receipt.get("raw_diff_sha256") != raw_diff_sha256:
        return False, "Receipt raw_diff_sha256 does not match current unfiltered Git diff", receipt
    if stage == "pre-commit":
        cur_idx_fp = _staged_index_fingerprint(repo_root)
        if receipt.get("index_fingerprint") != cur_idx_fp:
            return False, "Receipt staged index_fingerprint does not match current Git index", receipt
    if "provider" in receipt and receipt.get("provider") != safe_provider:
        return (
            False,
            f"Receipt provider ({receipt.get('provider')}) != ({safe_provider})",
            receipt,
        )
    expected_batches = len(batch_diff_chunks(diff_text)) if diff_text.strip() else 0
    rec_model = receipt.get("model")
    model_ok = (rec_model == safe_model) or (
        expected_batches == 0 and safe_model == "" and rec_model in {"", "unconfigured"}
    )
    if not model_ok or receipt.get("effort") != safe_effort:
        return (
            False,
            f"Receipt model/effort ({rec_model}/{receipt.get('effort')}) != ({safe_model}/{safe_effort})",
            receipt,
        )
    if receipt.get("overall_verdict") != "PASS":
        return False, f"Receipt verdict is {receipt.get('overall_verdict')}, expected PASS", receipt
    bc = receipt.get("blocking_count")
    if type(bc) is not int or bc != 0:
        return False, f"Receipt blocking_count={bc!r} must be exact integer 0", receipt

    rf = receipt.get("reviewed_files")
    if not isinstance(rf, list) or rf != expected_reviewed_files:
        return False, "Receipt reviewed_files list is missing or does not match current reviewable files", receipt
    tb = receipt.get("total_batches")
    if type(tb) is not int or tb != expected_batches:
        return False, f"Receipt total_batches={tb!r} does not match expected {expected_batches}", receipt
    if not isinstance(receipt.get("timestamp_utc"), str) or not receipt["timestamp_utc"].strip():
        return False, "Receipt timestamp_utc is missing or invalid", receipt

    findings = receipt.get("findings")
    if not isinstance(findings, list):
        return False, "Receipt findings field is malformed", receipt
    for f in findings:
        if not _is_valid_finding_entry(f, require_reviewer=True):
            return False, "Receipt contains malformed finding fields", receipt
        if f["severity"] in block_severities:
            return False, f"Receipt contains blocking finding severity {f['severity']}", receipt

    return True, f"Verified valid receipt for {head_sha[:12]} ({resolved_base[:12]}..{head_sha[:12]})", receipt


def _write_receipts(repo_root: Path, stage: str, receipt: dict[str, Any]) -> tuple[Path, Path]:
    json_path, md_path = receipt_paths(repo_root, stage)
    _atomic_write_utf8(json_path, json.dumps(receipt, indent=2, ensure_ascii=False) + "\n")

    lines = [
        f"# Dual Automated Review Receipt (`{stage}`)",
        "",
        f"- **Overall Verdict:** `{receipt['overall_verdict']}`",
        f"- **Model & Reasoning Effort:** `{receipt['model']}` (`effort={receipt['effort']}`)",
        f"- **Base -> Head:** `{receipt['base_sha']}` -> `{receipt['head_sha']}`",
        f"- **Diff SHA-256:** `{receipt['diff_sha256']}`",
        f"- **Raw Diff SHA-256:** `{receipt.get('raw_diff_sha256', '')}`",
        f"- **Reviewed Files:** `{len(receipt['reviewed_files'])}` (`{receipt['total_batches']}` batch(es))",
        f"- **Timestamp (UTC):** `{receipt['timestamp_utc']}`",
        "",
        "## Findings",
        "",
    ]
    if not receipt["findings"]:
        lines.append("- None (`0` blocking, `0` non-blocking).")
    else:
        for f in receipt["findings"]:
            loc = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
            rev_name_f = f.get("reviewer", "codex-security-reviewer")
            lines.append(f"- **[{f['severity']}] `{rev_name_f}`** `{loc}` — **{f['title']}**: {f['detail']}")
    _atomic_write_utf8(md_path, "\n".join(lines) + "\n")
    return json_path, md_path


def _check_index_immutability(repo_root: Path, baseline_fp: str) -> dict[str, Any] | None:
    if not baseline_fp:
        return None
    cur_fp = _staged_index_fingerprint(repo_root)
    if cur_fp != baseline_fp:
        return {
            "reviewer": "codex-security-reviewer",
            "severity": "P0",
            "file": ".git/index",
            "line": None,
            "title": "Staged Git index changed during pre-commit pipeline (TOCTOU)",
            "detail": "The staged Git index mutated after deterministic checks started; refusing to approve unverified staged bytes.",
            "suggested_fix": "Re-run `git commit` after staging settles.",
        }
    return None


def run_dual_review(
    repo_root: Path = REPO_ROOT,
    stage: str = "pre-commit",
    model: str = "",
    effort: str = "",
    base_ref: str = "",
    target_ref: str = "HEAD",
    diff_file: Path | None = None,
    reuse_valid_receipt: bool = False,
    timeout_sec: int = 600,
    expected_index_fingerprint: str = "",
    runner_fn: Any = None,
    emit_progress: bool = False,
    provider: str = "",
    use_batch_cache: bool | None = None,
    exact_base: bool = False,
    provider_agnostic_cache: bool | None = None,
) -> tuple[bool, dict[str, Any]]:
    pre_index_fp = ""
    if stage == "pre-commit" and diff_file is None:
        observed_fp = _staged_index_fingerprint(repo_root)
        if expected_index_fingerprint and observed_fp != expected_index_fingerprint:
            toctou_finding = {
                "reviewer": "codex-security-reviewer",
                "severity": "P0",
                "file": ".git/index",
                "line": None,
                "title": "Staged Git index mutated between deterministic guardrails and Codex reviewer (TOCTOU)",
                "detail": "Observed staged index fingerprint differs from the snapshot approved by check_guardrails.py.",
                "suggested_fix": "Re-run `git commit` without concurrent index modifications.",
            }
            fail_receipt = {
                "stage": stage,
                "overall_verdict": "BLOCK",
                "model": model or DEFAULT_MODEL,
                "effort": effort or DEFAULT_EFFORT,
                "base_sha": "INDEX",
                "head_sha": "STAGED",
                "diff_sha256": "",
                "raw_diff_sha256": "",
                "index_fingerprint": observed_fp,
                "reviewed_files": [],
                "total_batches": 0,
                "blocking_count": 1,
                "findings": [toctou_finding],
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            _write_receipts(repo_root, stage, fail_receipt)
            return False, fail_receipt
        pre_index_fp = expected_index_fingerprint or observed_fp

    diff_text, resolved_base, head_sha, reviewed_files, cfg, raw_diff, raw_diff_bytes = _collect_reviewable_diff_with_raw_bytes(
        repo_root=repo_root,
        stage=stage,
        base_ref=base_ref,
        target_ref=target_ref,
        diff_file=diff_file,
        exact_base=exact_base,
    )
    eff_provider, eff_model, eff_effort = _resolve_provider_model_effort(
        cfg,
        provider=provider,
        model=model,
        effort=effort,
        repo_root=repo_root,
        allow_local_discovery=(runner_fn is None),
        allow_mock_placeholder=(runner_fn is not None),
    )
    block_severities = _effective_block_severities(cfg, repo_root=repo_root)

    if reuse_valid_receipt and diff_file is None and stage in {"pre-push", "pre-merge"}:
        valid, _, existing = verify_existing_receipt(
            repo_root=repo_root,
            stage=stage,
            expected_model=eff_model,
            expected_effort=eff_effort,
            base_ref=base_ref,
            target_ref=target_ref,
            expected_provider=eff_provider,
            exact_base=exact_base,
        )
        if valid and existing is not None:
            existing["reused_cached_receipt"] = True
            return True, existing

    if raw_diff.strip():
        _scan_payload_with_gitleaks(raw_diff, repo_root=repo_root)

    diff_sha256 = hashlib.sha256(_sanitize_utf8_text(diff_text).encode("utf-8")).hexdigest()
    raw_diff_sha256 = hashlib.sha256(raw_diff_bytes).hexdigest()

    if not diff_text.strip():
        toctou_err = _check_index_immutability(repo_root, pre_index_fp)
        findings_empty = [toctou_err] if toctou_err else []
        ok_empty = toctou_err is None
        empty_receipt = {
            "stage": stage,
            "overall_verdict": "PASS" if ok_empty else "BLOCK",
            "provider": eff_provider,
            "model": (eff_model or "unconfigured"),
            "effort": eff_effort,
            "base_sha": resolved_base,
            "head_sha": head_sha,
            "diff_sha256": diff_sha256,
            "raw_diff_sha256": raw_diff_sha256,
            "index_fingerprint": pre_index_fp,
            "reviewed_files": reviewed_files,
            "total_batches": 0,
            "cached_batches": 0,
            "cached_tasks": 0,
            "blocking_count": 0 if ok_empty else 1,
            "findings": findings_empty,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        if diff_file is None:
            _write_receipts(repo_root, stage, empty_receipt)
        return ok_empty, empty_receipt

    _scan_payload_with_gitleaks(diff_text, repo_root=repo_root)
    batches = batch_diff_chunks(diff_text)

    if runner_fn is None and (eff_provider == "operator-local-env" or not eff_model):
        req_env = os.environ.get("SMARD_REQUIRE_REVIEWER", "").strip()
        if req_env == "1":
            raise RuntimeError(
                "SMARD_REQUIRE_REVIEWER=1 but no operator-local reviewer provider/model is configured "
                "(set SMARD_REVIEWER_PROVIDER and SMARD_REVIEWER_MODEL or configure local reviewer CLI)."
            )
        adv_env = os.environ.get("SMARD_ADVISORY_IF_UNCONFIGURED", "").strip()
        rev_cfg_unconf = _extract_reviewer_cfg(cfg, repo_root=repo_root)
        allow_advisory = (
            req_env == "0"
            or adv_env == "1"
            or bool(rev_cfg_unconf.get("allow_unconfigured_advisory", False))
        )
        toctou_unconf = _check_index_immutability(repo_root, pre_index_fp)
        if allow_advisory:
            findings_unconf = [toctou_unconf] if toctou_unconf is not None else []
            ok_unconf = toctou_unconf is None
            unconf_receipt = {
                "stage": stage,
                "overall_verdict": "WARN" if ok_unconf else "BLOCK",
                "provider": "operator-local-env",
                "model": "unconfigured",
                "effort": eff_effort,
                "base_sha": resolved_base,
                "head_sha": head_sha,
                "diff_sha256": diff_sha256,
                "raw_diff_sha256": raw_diff_sha256,
                "index_fingerprint": pre_index_fp,
                "reviewed_files": reviewed_files,
                "total_batches": len(batches),
                "cached_batches": 0,
                "cached_tasks": 0,
                "advisory_unconfigured": True,
                "blocking_count": len(findings_unconf),
                "findings": findings_unconf,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            if emit_progress:
                sys.stderr.write(
                    f"  [dual_reviewer:{stage}] Advisory skip: provider=operator-local-env with no local reviewer CLI configured; pre-flight shields passed.\n"
                )
                sys.stderr.flush()
            if diff_file is None:
                _write_receipts(repo_root, stage, unconf_receipt)
            return ok_unconf, unconf_receipt

        unconf_finding = {
            "reviewer": "codex-security-reviewer",
            "severity": "P1",
            "file": "<reviewer-config>",
            "line": None,
            "title": "No local automated reviewer CLI configured (fail-closed default)",
            "detail": (
                "No operator-local reviewer provider/model was configured or discovered; "
                "refusing to approve reviewable changes without automated code + security review."
            ),
            "suggested_fix": (
                "Configure a local reviewer CLI (set SMARD_REVIEWER_PROVIDER and SMARD_REVIEWER_MODEL "
                "or local CLI settings), or set SMARD_REQUIRE_REVIEWER=0 (or SMARD_ADVISORY_IF_UNCONFIGURED=1) "
                "explicitly for offline/unconfigured environments."
            ),
        }
        findings_fail = ([toctou_unconf] if toctou_unconf is not None else []) + [unconf_finding]
        fail_unconf_receipt = {
            "stage": stage,
            "overall_verdict": "BLOCK",
            "provider": "operator-local-env",
            "model": "unconfigured",
            "effort": eff_effort,
            "base_sha": resolved_base,
            "head_sha": head_sha,
            "diff_sha256": diff_sha256,
            "raw_diff_sha256": raw_diff_sha256,
            "index_fingerprint": pre_index_fp,
            "reviewed_files": reviewed_files,
            "total_batches": len(batches),
            "cached_batches": 0,
            "cached_tasks": 0,
            "advisory_unconfigured": True,
            "blocking_count": len(findings_fail),
            "findings": findings_fail,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        if diff_file is None:
            _write_receipts(repo_root, stage, fail_unconf_receipt)
        return False, fail_unconf_receipt

    if runner_fn is None:
        if eff_provider == "muse":
            muse_prefix = resolve_muse_argv_prefix(repo_root=repo_root)

            def _exec_task(rev_name: str, b_idx: int, patch: str) -> dict[str, Any]:
                return _invoke_single_muse_reviewer(
                    muse_argv_prefix=muse_prefix,
                    reviewer=rev_name,
                    stage=stage,
                    model=eff_model,
                    effort=eff_effort,
                    batch_idx=b_idx,
                    total_batches=len(batches),
                    diff_patch=patch,
                    repo_root=repo_root,
                    timeout_sec=timeout_sec,
                    block_severities=block_severities,
                )
        elif eff_provider == "kimi":
            kimi_prefix = resolve_kimi_argv_prefix(repo_root=repo_root)

            def _exec_task(rev_name: str, b_idx: int, patch: str) -> dict[str, Any]:
                return _invoke_single_kimi_reviewer(
                    kimi_argv_prefix=kimi_prefix,
                    reviewer=rev_name,
                    stage=stage,
                    model=eff_model,
                    effort=eff_effort,
                    batch_idx=b_idx,
                    total_batches=len(batches),
                    diff_patch=patch,
                    repo_root=repo_root,
                    timeout_sec=timeout_sec,
                    block_severities=block_severities,
                )
        else:
            codex_prefix = resolve_codex_argv_prefix(repo_root=repo_root)

            def _exec_task(rev_name: str, b_idx: int, patch: str) -> dict[str, Any]:
                return _invoke_single_codex_reviewer(
                    codex_argv_prefix=codex_prefix,
                    reviewer=rev_name,
                    stage=stage,
                    model=eff_model,
                    effort=eff_effort,
                    batch_idx=b_idx,
                    total_batches=len(batches),
                    diff_patch=patch,
                    repo_root=repo_root,
                    timeout_sec=timeout_sec,
                    block_severities=block_severities,
                )
    else:
        _exec_task = runner_fn

    eff_cache = (
        use_batch_cache
        if use_batch_cache is not None
        else (
            runner_fn is None
            and diff_file is None
            and os.environ.get("SMARD_NO_BATCH_CACHE", "").strip() != "1"
        )
    )
    cfg_agnostic = bool(_extract_reviewer_cfg(check_guardrails.load_config(repo_root), repo_root=repo_root).get("provider_agnostic_cache", False))
    eff_agnostic = cfg_agnostic if provider_agnostic_cache is None else bool(provider_agnostic_cache)
    cached_map = _load_batch_cache(repo_root) if eff_cache else {}
    cached_hits = 0
    cached_by_batch: dict[int, int] = {}

    all_findings: list[dict[str, Any]] = []
    explicit_block = False

    pending_tasks: list[tuple[str, int, str, str]] = []
    for b_idx, patch in enumerate(batches, 1):
        for rev_name in ("codex-code-reviewer", "codex-security-reviewer"):
            c_key = _compute_batch_cache_key(
                eff_provider,
                eff_model,
                eff_effort,
                rev_name,
                patch,
                block_severities,
                stage=stage,
                batch_idx=b_idx,
                total_batches=len(batches),
                provider_agnostic=eff_agnostic,
            )
            if eff_cache and c_key in cached_map:
                cached_hits += 1
                cached_by_batch[b_idx] = cached_by_batch.get(b_idx, 0) + 1
                if emit_progress:
                    sys.stderr.write(
                        f"  [batch {b_idx}/{len(batches)}] {rev_name} -> PASS (0 finding(s)) [cached]\n"
                    )
                    sys.stderr.flush()
            else:
                pending_tasks.append((rev_name, b_idx, patch, c_key))

    if pending_tasks:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            future_map = {
                pool.submit(_exec_task, rev_name, b_idx, patch): (rev_name, b_idx, c_key)
                for rev_name, b_idx, patch, c_key in pending_tasks
            }
            for fut in concurrent.futures.as_completed(future_map):
                rev_lbl, b_lbl, c_key = future_map[fut]
                try:
                    res = fut.result()
                except Exception as exc:
                    err_detail = _sanitize_utf8_text(check_guardrails.redact_personal_paths(str(exc))).strip()[:1500] or exc.__class__.__name__
                    res = {
                        "reviewer": rev_lbl,
                        "verdict": "BLOCK",
                        "summary": "Reviewer batch execution failed.",
                        "findings": [
                            {
                                "severity": "P0",
                                "file": "<reviewer-runtime>",
                                "line": None,
                                "title": f"Reviewer batch {b_lbl}/{len(batches)} failed ({exc.__class__.__name__})",
                                "detail": err_detail,
                                "suggested_fix": "Verify reviewer CLI quota/connectivity and re-run; completed PASS batches remain cached.",
                            }
                        ],
                        "_runtime_error": True,
                    }
                if (
                    eff_cache
                    and not res.get("_runtime_error")
                    and res.get("verdict") == "PASS"
                    and not res.get("findings")
                ):
                    _record_batch_cache_pass(
                        repo_root,
                        c_key,
                        reviewer=str(res.get("reviewer", rev_lbl)),
                        summary=str(res.get("summary", "Cached PASS")),
                    )
                if emit_progress:
                    sys.stderr.write(
                        f"  [batch {b_lbl}/{len(batches)}] {rev_lbl} -> {res['verdict']} ({len(res['findings'])} finding(s))\n"
                    )
                    for item in res["findings"]:
                        loc = f"{item['file']}:{item['line']}" if item.get("line") else item["file"]
                        sys.stderr.write(f"    -> [{item['severity']}] {loc} — {item['title']}\n")
                    sys.stderr.flush()
                batch_findings = res.get("findings") or []
                if res.get("verdict") == "BLOCK":
                    explicit_block = True
                    if not any(
                        isinstance(item, dict) and item.get("severity") in block_severities
                        for item in batch_findings
                    ):
                        all_findings.append(
                            {
                                "reviewer": res.get("reviewer", rev_lbl),
                                "severity": "P1",
                                "file": "<batch-verdict>",
                                "line": None,
                                "title": "Reviewer returned explicit BLOCK verdict without blocking-severity findings",
                                "detail": str(res.get("summary", ""))[:500] or "Batch returned BLOCK.",
                                "suggested_fix": "Inspect diff batch and re-run review.",
                            }
                        )
                for item in batch_findings:
                    enriched = dict(item)
                    enriched["reviewer"] = res.get("reviewer", rev_lbl)
                    all_findings.append(enriched)

    toctou_err = _check_index_immutability(repo_root, pre_index_fp)
    if toctou_err is not None:
        explicit_block = True
        all_findings.append(toctou_err)

    blocking = [f for f in all_findings if f["severity"] in block_severities]
    overall_ok = (not explicit_block) and (len(blocking) == 0)
    if not overall_ok:
        overall_verdict = "BLOCK"
    elif all_findings:
        overall_verdict = "WARN"
    else:
        overall_verdict = "PASS"

    receipt = {
        "stage": stage,
        "overall_verdict": overall_verdict,
        "provider": eff_provider,
        "model": (eff_model or "unconfigured"),
        "effort": eff_effort,
        "base_sha": resolved_base,
        "head_sha": head_sha,
        "diff_sha256": diff_sha256,
        "raw_diff_sha256": raw_diff_sha256,
        "index_fingerprint": pre_index_fp,
        "reviewed_files": reviewed_files,
        "total_batches": len(batches),
        "cached_batches": sum(1 for cnt in cached_by_batch.values() if cnt >= 2),
        "cached_tasks": cached_hits,
        "blocking_count": len(blocking),
        "findings": all_findings,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    if diff_file is None:
        _write_receipts(repo_root, stage, receipt)
    return overall_ok, receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run dual headless code + security reviewers.")
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    parser.add_argument("--stage", choices=("pre-commit", "pre-push", "pre-merge"), default="pre-commit")
    parser.add_argument("--provider", default="", help=f"Reviewer engine ('muse', 'codex', or 'kimi'; default: {DEFAULT_PROVIDER}).")
    parser.add_argument("--model", default="", help=f"Reviewer model slug (default: {DEFAULT_MODEL}).")
    parser.add_argument("--effort", default="", help=f"Reasoning effort (default: {DEFAULT_EFFORT}).")
    parser.add_argument("--base-ref", default="", help="Base ref for pre-push / pre-merge.")
    parser.add_argument("--exact-base", action="store_true", help="Require --base-ref to be an exact ancestor without parent fallback.")
    parser.add_argument("--target-ref", default="HEAD", help="Target commit ref for pre-push / pre-merge.")
    parser.add_argument("--diff-file", default="", help="Optional standalone unified diff file.")
    parser.add_argument("--expected-index-fingerprint", default="", help="Staged index SHA-256 captured before guardrails.")
    parser.add_argument("--reuse-valid-receipt", action="store_true")
    parser.add_argument("--no-batch-cache", action="store_true", help="Disable per-batch SHA-256 PASS cache.")
    parser.add_argument(
        "--provider-agnostic-cache",
        action="store_true",
        help="Reuse content-addressed PASS verdicts across providers and models at matching reasoning effort.",
    )
    parser.add_argument("--verify-receipt", action="store_true", help="Verify existing receipt for target without re-running.")
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    root = Path(args.repo_root).resolve()
    try:
        if args.verify_receipt:
            if args.diff_file:
                raise ValueError("--verify-receipt cannot be combined with --diff-file.")
            ok, msg, receipt = verify_existing_receipt(
                root,
                stage=args.stage,
                expected_model=args.model,
                expected_effort=args.effort,
                base_ref=args.base_ref,
                target_ref=args.target_ref,
                expected_provider=args.provider,
                exact_base=bool(args.exact_base),
            )
            if args.json:
                check_guardrails._write_utf8_json_stdout({"ok": ok, "message": msg, "receipt": receipt})
            else:
                print(f"[dual_reviewer:{args.stage}:verify] {'PASS' if ok else 'BLOCKED'} — {msg}")
            return 0 if ok else 1

        diff_fp = Path(args.diff_file) if args.diff_file else None
        ok, receipt = run_dual_review(
            repo_root=root,
            stage=args.stage,
            provider=args.provider,
            model=args.model,
            effort=args.effort,
            base_ref=args.base_ref,
            target_ref=args.target_ref,
            diff_file=diff_fp,
            reuse_valid_receipt=args.reuse_valid_receipt,
            timeout_sec=args.timeout,
            expected_index_fingerprint=args.expected_index_fingerprint,
            emit_progress=not args.json,
            use_batch_cache=(False if args.no_batch_cache else None),
            exact_base=bool(args.exact_base),
            provider_agnostic_cache=(True if args.provider_agnostic_cache else None),
        )
    except (RuntimeError, ValueError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            err_msg = f"Codex reviewer subprocess timed out after {exc.timeout}s"
        else:
            err_msg = _sanitize_utf8_text(check_guardrails.redact_personal_paths(str(exc)))
        if args.json:
            check_guardrails._write_utf8_json_stdout(
                {"stage": args.stage, "overall_verdict": "BLOCK", "error": err_msg, "findings": []}
            )
        else:
            sys.stderr.write(f"[dual_reviewer:{args.stage}] BLOCKED — {err_msg}\n")
        return 1
    if args.json:
        check_guardrails._write_utf8_json_stdout(receipt)
    else:
        cached = " (reused verified target receipt)" if receipt.get("reused_cached_receipt") else ""
        print(
            f"[dual_reviewer:{args.stage}] {receipt['overall_verdict']}{cached} | "
            f"provider={receipt.get('provider', DEFAULT_PROVIDER)} model={receipt['model']} effort={receipt['effort']} | "
            f"files={len(receipt['reviewed_files'])} batches={receipt['total_batches']} | "
            f"findings={len(receipt['findings'])}"
        )
        for f in receipt["findings"]:
            loc = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
            rev_name_f = f.get("reviewer", "codex-security-reviewer")
            sys.stderr.write(f"  - [{f['severity']}] ({rev_name_f}) {loc}: {f['title']} — {f['detail']}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
